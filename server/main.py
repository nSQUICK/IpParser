from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query, status
from fastapi.responses import HTMLResponse, PlainTextResponse, Response

from shared.schemas import (
    AgentCommandAck,
    AgentCommandRequest,
    AgentCommandView,
    AgentControlResponse,
    AgentEventInput,
    AgentEventListView,
    AgentEventView,
    AgentListView,
    AgentTaskBatch,
    AgentView,
    AppendCandidatesRequest,
    CreateRotationJobRequest,
    HeartbeatPayload,
    JobListView,
    JobView,
    ResultBatch,
)

from .agents import AgentManager
from .campaign import RotationCampaignManager
from .config import ServerSettings
from .coordinator import Coordinator
from .install_assets import build_agent_bundle, render_termux_install_script
from .storage import Storage

settings = ServerSettings.from_env()
storage = Storage(settings.database_path)
coordinator = Coordinator(storage)
agent_manager = AgentManager(storage)
campaign_manager = RotationCampaignManager(coordinator, settings.campaign_config_path, settings.campaign_state_path)
app = FastAPI(title=settings.title)
CAMPAIGN_PAGE_HTML = Path(__file__).with_name("campaign_page.html").read_text(encoding="utf-8")
SENSITIVE_STATUS_KEYS = {
    "raw",
    "token",
    "iam_token",
    "private_key",
    "public_key",
    "authorized_key",
    "authorized_key_file",
    "cloud_init",
    "user-data",
}
SENSITIVE_STATUS_KEY_FRAGMENTS = ("token", "secret", "password", "private", "credential")


def _require_token(expected_token: str, authorization: str | None) -> None:
    if not expected_token:
        return
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="missing bearer token")
    provided = authorization.removeprefix("Bearer ").strip()
    if provided != expected_token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid bearer token")


def require_admin(authorization: str | None = Header(default=None)) -> None:
    _require_token(settings.admin_token, authorization)


def require_agent(authorization: str | None = Header(default=None)) -> None:
    _require_token(settings.agent_token, authorization)


def _sanitize_campaign_status(value: Any) -> Any:
    if isinstance(value, dict):
        sanitized: dict[str, Any] = {}
        for key, item in value.items():
            normalized = str(key).lower().replace("-", "_")
            if normalized in SENSITIVE_STATUS_KEYS:
                continue
            if any(fragment in normalized for fragment in SENSITIVE_STATUS_KEY_FRAGMENTS):
                continue
            sanitized[key] = _sanitize_campaign_status(item)
        return sanitized
    if isinstance(value, list):
        return [_sanitize_campaign_status(item) for item in value]
    return value


@app.get("/health")
def healthcheck() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/api/install/termux.sh", response_class=PlainTextResponse)
def get_termux_install_script() -> str:
    return render_termux_install_script(settings.public_base_url)


@app.get("/api/install/agent.tar.gz")
def get_agent_bundle() -> Response:
    bundle = build_agent_bundle()
    return Response(
        content=bundle,
        media_type="application/gzip",
        headers={"Content-Disposition": "attachment; filename=ipparser-agent.tar.gz"},
    )


@app.get("/api/campaign/status")
def get_campaign_status() -> dict[str, object]:
    return _sanitize_campaign_status(campaign_manager.status())


@app.get("/api/campaign/config", dependencies=[Depends(require_admin)])
def get_campaign_config(config_path: str | None = Query(default=None)) -> dict[str, object]:
    try:
        return campaign_manager.load_config(config_path=config_path)
    except FileNotFoundError as error:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(error)) from error
    except json.JSONDecodeError as error:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"invalid config JSON: {error}") from error


@app.put("/api/campaign/config", dependencies=[Depends(require_admin)])
def save_campaign_config(payload: dict[str, Any], config_path: str | None = Query(default=None)) -> dict[str, object]:
    try:
        return campaign_manager.save_config(payload, config_path=config_path)
    except FileNotFoundError as error:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(error)) from error


@app.post("/api/campaign/start", dependencies=[Depends(require_admin)])
def start_campaign(config_path: str | None = Query(default=None)) -> dict[str, object]:
    try:
        return campaign_manager.start(config_path=config_path)
    except FileNotFoundError as error:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(error)) from error
    except RuntimeError as error:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(error)) from error


@app.post("/api/campaign/stop", dependencies=[Depends(require_admin)])
def stop_campaign(
    wait: bool = Query(default=True),
    timeout_seconds: float = Query(default=20.0, ge=0.0, le=120.0),
) -> dict[str, object]:
    return campaign_manager.stop(wait=wait, timeout_seconds=timeout_seconds)


@app.get("/campaign", response_class=HTMLResponse)
def get_campaign_page() -> str:
    return CAMPAIGN_PAGE_HTML


@app.post("/api/jobs", response_model=JobView, dependencies=[Depends(require_admin)])
def create_job(request: CreateRotationJobRequest) -> JobView:
    return coordinator.create_job(request)


@app.post("/api/jobs/{job_id}/candidates", response_model=JobView, dependencies=[Depends(require_admin)])
def append_candidates(job_id: str, request: AppendCandidatesRequest) -> JobView:
    try:
        return coordinator.append_candidates(job_id, [candidate.model_dump() for candidate in request.candidates])
    except KeyError as error:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"unknown job: {error.args[0]}") from error


@app.get("/api/jobs/{job_id}", response_model=JobView, dependencies=[Depends(require_admin)])
def get_job(job_id: str) -> JobView:
    try:
        return coordinator.get_job_view(job_id)
    except KeyError as error:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"unknown job: {error.args[0]}") from error


@app.get("/api/jobs", response_model=JobListView, dependencies=[Depends(require_admin)])
def list_jobs() -> JobListView:
    return coordinator.list_jobs()


@app.get("/api/agents/{agent_id}/tasks", response_model=AgentTaskBatch, dependencies=[Depends(require_agent)])
def lease_tasks(
    agent_id: str,
    limit: int = Query(default=1, ge=1, le=64),
) -> AgentTaskBatch:
    return AgentTaskBatch(tasks=coordinator.lease_tasks(agent_id, limit))


@app.post("/api/agents/{agent_id}/results", status_code=status.HTTP_202_ACCEPTED, dependencies=[Depends(require_agent)])
def submit_results(agent_id: str, batch: ResultBatch) -> dict[str, int | str]:
    coordinator.submit_results(batch)
    return {"status": "accepted", "count": len(batch.results)}


@app.post("/api/agents/{agent_id}/heartbeat", status_code=status.HTTP_202_ACCEPTED, dependencies=[Depends(require_agent)])
def heartbeat(agent_id: str, payload: HeartbeatPayload) -> dict[str, str]:
    storage.record_heartbeat(agent_id, payload.model_dump(mode="json"))
    return {"status": "ok"}


@app.post("/api/agents/{agent_id}/events", response_model=AgentEventView, dependencies=[Depends(require_agent)])
def post_agent_event(agent_id: str, payload: AgentEventInput) -> AgentEventView:
    return agent_manager.emit_event(agent_id, payload)


@app.get("/api/agents/{agent_id}/control", response_model=AgentControlResponse, dependencies=[Depends(require_agent)])
def get_agent_control(agent_id: str) -> AgentControlResponse:
    return agent_manager.get_control(agent_id)


@app.post(
    "/api/agents/{agent_id}/commands/{command_id}/ack",
    response_model=AgentCommandView,
    dependencies=[Depends(require_agent)],
)
def acknowledge_agent_command(agent_id: str, command_id: str, payload: AgentCommandAck) -> AgentCommandView:
    try:
        return agent_manager.acknowledge_command(agent_id, command_id, payload)
    except KeyError as error:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"unknown command: {error.args[0]}") from error


@app.get("/api/agents", response_model=AgentListView, dependencies=[Depends(require_admin)])
def list_agents() -> AgentListView:
    return agent_manager.list_agents()


@app.get("/api/agents/{agent_id}", response_model=AgentView, dependencies=[Depends(require_admin)])
def get_agent(agent_id: str) -> AgentView:
    return agent_manager.get_agent(agent_id)


@app.get("/api/agents/{agent_id}/events", response_model=AgentEventListView, dependencies=[Depends(require_admin)])
def list_agent_events(agent_id: str, limit: int = Query(default=50, ge=1, le=500)) -> AgentEventListView:
    return agent_manager.list_events(agent_id, limit=limit)


@app.get("/api/agents/{agent_id}/commands", response_model=list[AgentCommandView], dependencies=[Depends(require_admin)])
def list_agent_commands(agent_id: str, limit: int = Query(default=20, ge=1, le=200)) -> list[AgentCommandView]:
    return agent_manager.list_commands(agent_id, limit=limit)


@app.post("/api/agents/{agent_id}/commands", response_model=AgentCommandView, dependencies=[Depends(require_admin)])
def enqueue_agent_command(agent_id: str, payload: AgentCommandRequest) -> AgentCommandView:
    return agent_manager.enqueue_command(agent_id, payload)
