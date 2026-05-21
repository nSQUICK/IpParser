from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
import logging
import os
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
from dataclasses import dataclass
from logging.handlers import RotatingFileHandler
from pathlib import Path

import requests

from .protocol import (
    AgentCommandAck,
    AgentCommandType,
    AgentControlResponse,
    AgentEventInput,
    AgentEventLevel,
    AgentTaskBatch,
    HeartbeatPayload,
    ResultBatch,
)

from .config import AgentSettings
from .executor import ProbeExecutor


def configure_logging(log_file: str) -> None:
    formatter = logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s")
    root_logger = logging.getLogger()
    root_logger.setLevel(logging.INFO)
    root_logger.handlers.clear()

    stream_handler = logging.StreamHandler(sys.stdout)
    stream_handler.setFormatter(formatter)
    root_logger.addHandler(stream_handler)

    file_handler = RotatingFileHandler(log_file, maxBytes=1_000_000, backupCount=3)
    file_handler.setFormatter(formatter)
    root_logger.addHandler(file_handler)


@dataclass(slots=True)
class RuntimeState:
    started_at_monotonic: float
    restart_count: int
    status: str = "booting"
    current_task_id: str | None = None
    current_candidate_ip: str | None = None
    last_error: str | None = None
    last_command_id: str | None = None

    def uptime_seconds(self) -> int:
        return int(max(0, time.monotonic() - self.started_at_monotonic))


class AgentClient:
    def __init__(self, settings: AgentSettings) -> None:
        self.settings = settings
        self.session = requests.Session()
        self.session.headers.update(
            {
                "Authorization": f"Bearer {settings.token}",
                "Content-Type": "application/json",
            }
        )

    def fetch_tasks(self) -> AgentTaskBatch:
        response = self.session.get(
            f"{self.settings.server_url}/api/agents/{self.settings.agent_id}/tasks",
            params={"limit": self.settings.task_limit},
            timeout=15,
            verify=self.settings.verify_tls,
        )
        response.raise_for_status()
        return AgentTaskBatch.from_dict(response.json())

    def fetch_control(self) -> AgentControlResponse:
        response = self.session.get(
            f"{self.settings.server_url}/api/agents/{self.settings.agent_id}/control",
            timeout=15,
            verify=self.settings.verify_tls,
        )
        response.raise_for_status()
        return AgentControlResponse.from_dict(response.json())

    def submit_results(self, batch: ResultBatch) -> None:
        response = self.session.post(
            f"{self.settings.server_url}/api/agents/{self.settings.agent_id}/results",
            data=batch.to_json(),
            timeout=30,
            verify=self.settings.verify_tls,
        )
        response.raise_for_status()

    def heartbeat(self, payload: HeartbeatPayload) -> None:
        response = self.session.post(
            f"{self.settings.server_url}/api/agents/{self.settings.agent_id}/heartbeat",
            data=payload.to_json(),
            timeout=15,
            verify=self.settings.verify_tls,
        )
        response.raise_for_status()

    def post_event(self, payload: AgentEventInput) -> None:
        response = self.session.post(
            f"{self.settings.server_url}/api/agents/{self.settings.agent_id}/events",
            data=payload.to_json(),
            timeout=15,
            verify=self.settings.verify_tls,
        )
        response.raise_for_status()

    def acknowledge_command(self, command_id: str, payload: AgentCommandAck) -> None:
        response = self.session.post(
            f"{self.settings.server_url}/api/agents/{self.settings.agent_id}/commands/{command_id}/ack",
            data=payload.to_json(),
            timeout=15,
            verify=self.settings.verify_tls,
        )
        response.raise_for_status()


def safe_post_event(
    client: AgentClient,
    logger: logging.Logger,
    *,
    event_type: str,
    message: str,
    level: AgentEventLevel = AgentEventLevel.INFO,
    payload: dict | None = None,
) -> None:
    try:
        client.post_event(
            AgentEventInput(
                event_type=event_type,
                message=message,
                level=level,
                payload=payload or {},
            )
        )
    except requests.RequestException as error:
        logger.debug("Could not send event %s: %s", event_type, error)


def submit_results_with_retry(
    client: AgentClient,
    settings: AgentSettings,
    runtime: RuntimeState,
    logger: logging.Logger,
    batch: ResultBatch,
    *,
    mobile_interface: str | None = None,
    local_mobile_ip: str | None = None,
) -> None:
    attempts = 0
    while True:
        attempts += 1
        runtime.status = "submitting_results"
        try:
            client.submit_results(batch)
            runtime.last_error = None
            if attempts > 1:
                logger.info("Submitted %s task result(s) after %s attempts", len(batch.results), attempts)
            return
        except requests.RequestException as error:
            runtime.status = "submit_retry"
            runtime.last_error = str(error)
            logger.warning(
                "Could not submit %s task result(s); retrying in %ss: %s",
                len(batch.results),
                settings.poll_interval_seconds,
                error,
            )
            try:
                client.heartbeat(
                    build_heartbeat_payload(
                        settings,
                        runtime,
                        mobile_interface,
                        local_mobile_ip,
                    )
                )
            except requests.RequestException:
                pass
            time.sleep(settings.poll_interval_seconds)


def build_heartbeat_payload(
    settings: AgentSettings,
    runtime: RuntimeState,
    mobile_interface: str | None,
    local_mobile_ip: str | None,
) -> HeartbeatPayload:
    return HeartbeatPayload(
        hostname=socket.gethostname(),
        mobile_interface=mobile_interface,
        local_mobile_ip=local_mobile_ip,
        status=runtime.status,
        version=settings.version,
        pid=os.getpid(),
        uptime_seconds=runtime.uptime_seconds(),
        running_task_id=runtime.current_task_id,
        running_candidate_ip=runtime.current_candidate_ip,
        last_error=runtime.last_error,
        restart_count=runtime.restart_count,
        last_command_id=runtime.last_command_id,
    )


def restart_self(settings: AgentSettings, runtime: RuntimeState, logger: logging.Logger) -> None:
    next_restart_count = runtime.restart_count + 1
    os.environ["IPPARSER_RESTART_COUNT"] = str(next_restart_count)
    logger.info("Restarting agent process in-place")
    os.execv(sys.executable, [sys.executable, "-m", "agent.main"])


def safe_extract_tarball(archive_path: Path, target_dir: Path) -> None:
    target_dir = target_dir.resolve()
    with tarfile.open(archive_path, mode="r:gz") as archive:
        for member in archive.getmembers():
            member_path = (target_dir / member.name).resolve()
            if not str(member_path).startswith(str(target_dir)):
                raise RuntimeError(f"Unsafe archive path: {member.name}")
        archive.extractall(target_dir)


def python_has_ssl(python_bin: Path) -> bool:
    completed = subprocess.run(
        [str(python_bin), "-c", "import ssl; print(ssl.OPENSSL_VERSION)"],
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )
    return completed.returncode == 0


def have_vendored_requests(install_dir: Path) -> bool:
    return (install_dir / "agent_vendor" / "requests" / "__init__.py").exists()


def perform_self_update(
    client: AgentClient,
    settings: AgentSettings,
    runtime: RuntimeState,
    logger: logging.Logger,
    payload: dict,
) -> None:
    bundle_url = payload.get("bundle_url") or f"{settings.server_url.rstrip('/')}/api/install/agent.tar.gz"
    install_dir = settings.install_dir.resolve()
    install_dir.mkdir(parents=True, exist_ok=True)

    safe_post_event(
        client,
        logger,
        event_type="update_started",
        message="Downloading update bundle",
        payload={"bundle_url": bundle_url},
    )

    with tempfile.TemporaryDirectory(prefix="ipparser-update-") as tmp_dir:
        archive_path = Path(tmp_dir) / "agent.tar.gz"
        response = client.session.get(bundle_url, timeout=120, verify=settings.verify_tls)
        response.raise_for_status()
        archive_path.write_bytes(response.content)
        safe_extract_tarball(archive_path, install_dir)

    python_bin = install_dir / ".venv" / "bin" / "python"
    requirements_path = install_dir / "requirements-agent.txt"
    if not python_bin.exists():
        raise RuntimeError(f"Python venv not found at {python_bin}")
    if not requirements_path.exists():
        raise RuntimeError(f"Agent requirements not found at {requirements_path}")

    if python_has_ssl(python_bin):
        try:
            subprocess.run(
                [str(python_bin), "-m", "pip", "install", "-r", str(requirements_path)],
                check=True,
                timeout=600,
            )
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
            if not have_vendored_requests(install_dir):
                raise
            logger.warning("pip install failed during self-update; using vendored dependencies: %s", error)
    elif not have_vendored_requests(install_dir):
        raise RuntimeError("Python SSL is unavailable and vendored dependencies are missing")
    else:
        logger.warning("Python SSL is unavailable during self-update; using vendored dependencies.")

    safe_post_event(
        client,
        logger,
        event_type="update_finished",
        message="Update bundle applied",
        payload={"bundle_url": bundle_url, "version": settings.version},
    )


def handle_control_commands(
    client: AgentClient,
    settings: AgentSettings,
    runtime: RuntimeState,
    logger: logging.Logger,
) -> None:
    control = client.fetch_control()
    for command in control.commands:
        runtime.last_command_id = command.id
        if command.type == AgentCommandType.RESTART:
            safe_post_event(
                client,
                logger,
                event_type="restart_requested",
                message="Remote restart requested",
                payload={"command_id": command.id, "version": settings.version},
            )
            client.acknowledge_command(
                command.id,
                AgentCommandAck(
                    state="acknowledged",
                    result={"action": "execv", "version": settings.version},
                ),
            )
            runtime.status = "restarting"
            restart_self(settings, runtime, logger)
        if command.type == AgentCommandType.UPDATE:
            try:
                perform_self_update(client, settings, runtime, logger, command.payload)
                client.acknowledge_command(
                    command.id,
                    AgentCommandAck(
                        state="acknowledged",
                        result={"action": "update_and_restart", "version": settings.version},
                    ),
                )
                runtime.status = "restarting"
                restart_self(settings, runtime, logger)
            except Exception as error:
                client.acknowledge_command(
                    command.id,
                    AgentCommandAck(
                        state="failed",
                        result={"error": str(error)},
                    ),
                )
                safe_post_event(
                    client,
                    logger,
                    event_type="update_failed",
                    message="Agent update failed",
                    level=AgentEventLevel.ERROR,
                    payload={"error": str(error)},
                )
                continue
        client.acknowledge_command(
            command.id,
            AgentCommandAck(
                state="failed",
                result={"error": f"unsupported command type: {command.type.value}"},
            ),
        )


def main() -> int:
    settings = AgentSettings.from_env()
    settings.log_file.parent.mkdir(parents=True, exist_ok=True)
    configure_logging(str(settings.log_file))
    logger = logging.getLogger("ipparser.agent")
    executor = ProbeExecutor()
    client = AgentClient(settings)
    runtime = RuntimeState(
        started_at_monotonic=time.monotonic(),
        restart_count=int(os.getenv("IPPARSER_RESTART_COUNT", "0")),
    )

    last_heartbeat_at = 0.0
    last_control_poll_at = 0.0
    safe_post_event(
        client,
        logger,
        event_type="agent_started",
        message="Agent process started",
        payload={
            "version": settings.version,
            "restart_count": runtime.restart_count,
            "task_limit": settings.task_limit,
            "probe_workers": settings.probe_workers,
        },
    )

    with ThreadPoolExecutor(max_workers=settings.probe_workers, thread_name_prefix="probe") as probe_pool:
        while True:
            context = None
            try:
                context = executor.discover_mobile_interface(settings.mobile_interface)
                now = time.monotonic()

                if now - last_control_poll_at >= settings.control_interval_seconds:
                    handle_control_commands(client, settings, runtime, logger)
                    last_control_poll_at = now

                if now - last_heartbeat_at >= settings.heartbeat_interval_seconds:
                    client.heartbeat(
                        build_heartbeat_payload(
                            settings,
                            runtime,
                            context.mobile_interface,
                            context.local_mobile_ip,
                        )
                    )
                    last_heartbeat_at = now

                runtime.status = "polling"
                runtime.last_error = None
                batch = client.fetch_tasks()
                if not batch.tasks:
                    time.sleep(settings.poll_interval_seconds)
                    continue

                unique_candidate_ips = sorted({task.candidate_ip for task in batch.tasks})
                safe_post_event(
                    client,
                    logger,
                    event_type="tasks_fetched",
                    message=f"Fetched {len(batch.tasks)} task(s)",
                    payload={
                        "count": len(batch.tasks),
                        "candidate_count": len(unique_candidate_ips),
                        "probe_workers": settings.probe_workers,
                    },
                )

                runtime.status = "running_batch"
                runtime.current_task_id = batch.tasks[0].id if len(batch.tasks) == 1 else None
                runtime.current_candidate_ip = unique_candidate_ips[0] if len(unique_candidate_ips) == 1 else None

                futures = {}
                for task in batch.tasks:
                    safe_post_event(
                        client,
                        logger,
                        event_type="task_started",
                        message=f"Started {task.type.value} for {task.candidate_ip}",
                        payload={
                            "task_id": task.id,
                            "job_id": task.job_id,
                            "candidate_ip": task.candidate_ip,
                            "task_type": task.type.value,
                        },
                    )
                    futures[probe_pool.submit(executor.run_task, task, context)] = task

                results = []
                for future in as_completed(futures):
                    task = futures[future]
                    result = future.result()
                    results.append(result)
                    safe_post_event(
                        client,
                        logger,
                        event_type="task_finished",
                        message=f"Finished {task.type.value} for {task.candidate_ip}",
                        level=AgentEventLevel.INFO if result.success else AgentEventLevel.WARNING,
                        payload={
                            "task_id": task.id,
                            "candidate_ip": task.candidate_ip,
                            "task_type": task.type.value,
                            "success": result.success,
                            "latency_ms": result.latency_ms,
                            "http_status": result.http_status,
                            "error": result.error,
                        },
                    )

                runtime.current_task_id = None
                runtime.current_candidate_ip = None
                submit_results_with_retry(
                    client,
                    settings,
                    runtime,
                    logger,
                    ResultBatch(results=results),
                    mobile_interface=context.mobile_interface,
                    local_mobile_ip=context.local_mobile_ip,
                )
                runtime.status = "polling"
                logger.info(
                    "Submitted %s task result(s) across %s candidate(s) with %s probe worker(s)",
                    len(results),
                    len(unique_candidate_ips),
                    settings.probe_workers,
                )
            except requests.RequestException as error:
                runtime.status = "network_error"
                runtime.last_error = str(error)
                logger.warning("Network error while polling server: %s", error)
                time.sleep(settings.poll_interval_seconds)
            except Exception as error:
                runtime.status = "error"
                runtime.last_error = str(error)
                logger.exception("Agent loop failed: %s", error)
                safe_post_event(
                    client,
                    logger,
                    event_type="agent_error",
                    message="Agent loop failed",
                    level=AgentEventLevel.ERROR,
                    payload={"error": str(error)},
                )
                time.sleep(settings.poll_interval_seconds)


if __name__ == "__main__":
    raise SystemExit(main())
