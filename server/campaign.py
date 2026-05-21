from __future__ import annotations

import copy
import json
import shutil
import socket
import threading
import time
import traceback
import uuid
from datetime import datetime, timezone
from functools import lru_cache
from ipaddress import IPv4Address, ip_address
from pathlib import Path
from typing import Any

import requests

from shared.schemas import CandidateInput, CheckDefinition, CreateRotationJobRequest

from .coordinator import Coordinator
from .selectel import (
    SELECTEL_IDENTITY_URL,
    SELECTEL_RESELL_API_BASE,
    SelectelClient,
    SelectelCredentials,
    SelectelError,
    SelectelFloatingIP,
    SelectelServerCreateSpec,
)
from .timeweb import ServerCreateSpec, TimewebCloudClient, TimewebCredentials, TimewebError
from .yandex_cloud import (
    InstanceCreateSpec,
    YandexAuthorizedKey,
    YandexCloudClient,
    YandexCloudCredentials,
    YandexCloudError,
    YANDEX_COMPUTE_API_BASE,
    YANDEX_IAM_TOKEN_URL,
    YANDEX_OPERATION_API_BASE,
    YANDEX_STANDARD_IMAGES_FOLDER_ID,
)


DEFAULT_LISTENER_CLOUD_INIT = """#cloud-config
write_files:
  - path: /opt/ipparser/tcp443_listener.py
    permissions: "0755"
    owner: root:root
    content: |
      #!/usr/bin/env python3
      import socket

      RESPONSE = b"HTTP/1.1 200 OK\\r\\nContent-Length: 2\\r\\nConnection: close\\r\\n\\r\\nOK"

      sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
      sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
      sock.bind(("0.0.0.0", 443))
      sock.listen(128)

      while True:
          connection, _ = sock.accept()
          try:
              connection.sendall(RESPONSE)
          finally:
              connection.close()
  - path: /etc/systemd/system/ipparser-tcp443.service
    permissions: "0644"
    owner: root:root
    content: |
      [Unit]
      Description=IPParser TCP 443 listener
      After=network-online.target
      Wants=network-online.target

      [Service]
      Type=simple
      ExecStart=/usr/bin/python3 /opt/ipparser/tcp443_listener.py
      Restart=always
      RestartSec=2

      [Install]
      WantedBy=multi-user.target
runcmd:
  - mkdir -p /opt/ipparser
  - systemctl daemon-reload
  - systemctl enable --now ipparser-tcp443.service
"""

YANDEX_MOBILE_PREFIX_WHITELIST_SOURCE = "server/data/yandex_mobile_prefix_whitelist.txt"
YANDEX_MOBILE_PREFIX_WHITELIST_PATH = Path(__file__).with_name("data") / "yandex_mobile_prefix_whitelist.txt"
YANDEX_FILTERED_PREFIX_MIN_INTERVAL_SECONDS = 1.5
YANDEX_TRANSIENT_RETRY_DELAY_SECONDS = 5.0
SELECTEL_FILTERED_PREFIX_MIN_INTERVAL_SECONDS = 1.5


def utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


@lru_cache(maxsize=1)
def get_yandex_mobile_prefix_whitelist() -> frozenset[str]:
    if not YANDEX_MOBILE_PREFIX_WHITELIST_PATH.exists():
        raise RuntimeError(f"Missing Yandex mobile prefix whitelist: {YANDEX_MOBILE_PREFIX_WHITELIST_PATH}")
    prefixes = {
        line.strip()
        for line in YANDEX_MOBILE_PREFIX_WHITELIST_PATH.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    }
    if not prefixes:
        raise RuntimeError(f"Yandex mobile prefix whitelist is empty: {YANDEX_MOBILE_PREFIX_WHITELIST_PATH}")
    return frozenset(prefixes)


def extract_ipv4_ab_prefix(candidate_ip: str | None) -> str | None:
    if not candidate_ip:
        return None
    try:
        parsed_ip = ip_address(candidate_ip)
    except ValueError:
        return None
    if not isinstance(parsed_ip, IPv4Address):
        return None
    octets = str(parsed_ip).split(".")
    return f"{octets[0]}.{octets[1]}"


def _normalise_prefix_values(values: Any) -> frozenset[str]:
    if values is None:
        return frozenset()
    if isinstance(values, str):
        values = [values]
    try:
        return frozenset(str(value).strip() for value in values if str(value).strip())
    except TypeError:
        return frozenset()


def evaluate_yandex_mobile_prefix_filter(candidate_ip: str, provider: dict[str, Any] | None = None) -> dict[str, Any] | None:
    provider = provider or {}
    if provider.get("mobile_prefix_filter_enabled", True) is False:
        return None
    candidate_prefix = extract_ipv4_ab_prefix(candidate_ip)
    if candidate_prefix is None:
        return None

    denylist = _normalise_prefix_values(
        provider.get("mobile_prefix_denylist")
        or provider.get("prefix_denylist")
        or provider.get("excluded_mobile_prefixes")
        or provider.get("excluded_prefixes")
    )
    if candidate_prefix in denylist:
        return {
            "candidate_prefix": candidate_prefix,
            "matched": False,
            "filter_source": "provider.mobile_prefix_denylist",
        }

    configured_whitelist = _normalise_prefix_values(
        provider.get("mobile_prefix_whitelist")
        or provider.get("prefix_whitelist")
        or provider.get("allowed_mobile_prefixes")
        or provider.get("allowed_prefixes")
    )
    if configured_whitelist:
        return {
            "candidate_prefix": candidate_prefix,
            "matched": candidate_prefix in configured_whitelist,
            "filter_source": "provider.mobile_prefix_whitelist",
        }

    return {
        "candidate_prefix": candidate_prefix,
        "matched": candidate_prefix in get_yandex_mobile_prefix_whitelist(),
        "filter_source": YANDEX_MOBILE_PREFIX_WHITELIST_SOURCE,
        "whitelist_source": YANDEX_MOBILE_PREFIX_WHITELIST_SOURCE,
    }


def match_yandex_mobile_prefix(candidate_ip: str) -> dict[str, Any] | None:
    return evaluate_yandex_mobile_prefix_filter(candidate_ip)


def evaluate_selectel_mobile_prefix_filter(candidate_ip: str, provider: dict[str, Any] | None = None) -> dict[str, Any] | None:
    provider = provider or {}
    if provider.get("mobile_prefix_filter_enabled", True) is False:
        return None
    candidate_prefix = extract_ipv4_ab_prefix(candidate_ip)
    if candidate_prefix is None:
        return None

    denylist = _normalise_prefix_values(
        provider.get("mobile_prefix_denylist")
        or provider.get("prefix_denylist")
        or provider.get("excluded_mobile_prefixes")
        or provider.get("excluded_prefixes")
    )
    if candidate_prefix in denylist:
        return {
            "candidate_prefix": candidate_prefix,
            "matched": False,
            "filter_source": "provider.mobile_prefix_denylist",
        }

    configured_whitelist = _normalise_prefix_values(
        provider.get("mobile_prefix_whitelist")
        or provider.get("prefix_whitelist")
        or provider.get("allowed_mobile_prefixes")
        or provider.get("allowed_prefixes")
    )
    if configured_whitelist:
        return {
            "candidate_prefix": candidate_prefix,
            "matched": candidate_prefix in configured_whitelist,
            "filter_source": "provider.mobile_prefix_whitelist",
        }
    return None


def wait_for_minimum_elapsed(started_at: float, minimum_seconds: float) -> float:
    elapsed = max(0.0, time.monotonic() - started_at)
    remaining = max(0.0, minimum_seconds - elapsed)
    if remaining > 0:
        time.sleep(remaining)
    return remaining


def wait_local_tcp(
    ip: str,
    port: int = 443,
    *,
    timeout_seconds: int = 120,
    poll_interval_seconds: int = 5,
    stop_event: threading.Event | None = None,
) -> list[dict[str, Any]]:
    deadline = time.monotonic() + timeout_seconds
    checks: list[dict[str, Any]] = []
    while time.monotonic() < deadline and not (stop_event and stop_event.is_set()):
        ok = False
        detail = None
        latency_ms = None
        try:
            started = time.perf_counter()
            with socket.create_connection((ip, port), timeout=5) as sock:
                sock.sendall(b"HEAD / HTTP/1.1\r\nHost: ipparser\r\nConnection: close\r\n\r\n")
                data = sock.recv(128)
                latency_ms = round((time.perf_counter() - started) * 1000, 2)
                ok = True
                detail = data.decode("latin1", "replace")
        except Exception as error:  # pragma: no cover - exercised in live runs
            detail = repr(error)
        checks.append(
            {
                "timestamp": utcnow_iso(),
                "ok": ok,
                "latency_ms": latency_ms,
                "detail": detail,
            }
        )
        if ok:
            return checks
        delay = max(1, poll_interval_seconds)
        if stop_event:
            if stop_event.wait(delay):
                break
        else:
            time.sleep(delay)
    return checks


def compact_job(job: Any) -> dict[str, Any]:
    payload = job.model_dump(mode="json") if hasattr(job, "model_dump") else job
    candidate = (payload.get("candidates") or [{}])[0]
    tasks = candidate.get("tasks") or []
    by_type = {task.get("type"): task for task in tasks}
    ping_result = (by_type.get("ping") or {}).get("result") or {}
    tcp_result = (by_type.get("tcp") or {}).get("result") or {}
    return {
        "job_id": payload.get("id"),
        "job_state": payload.get("state"),
        "candidate_ip": candidate.get("ip"),
        "candidate_state": candidate.get("state"),
        "accepted_candidate_ips": payload.get("accepted_candidate_ips", []),
        "ping": {
            "success": ping_result.get("success"),
            "packet_loss": ping_result.get("packet_loss"),
            "latency_ms": ping_result.get("latency_ms"),
            "source_ip": ping_result.get("source_ip"),
            "error": ping_result.get("error"),
        },
        "tcp_443": {
            "success": tcp_result.get("success"),
            "latency_ms": tcp_result.get("latency_ms"),
            "source_ip": tcp_result.get("source_ip"),
            "error": tcp_result.get("error"),
        },
    }


def parse_provider_error(error: Exception) -> dict[str, Any]:
    text = str(error)
    payload: dict[str, Any] = {"message": text}
    start = text.find("{")
    if start != -1:
        try:
            payload["details"] = json.loads(text[start:])
        except Exception:
            pass
    return payload


class RotationCampaignManager:
    def __init__(self, coordinator: Coordinator, config_path: Path, state_path: Path) -> None:
        self.coordinator = coordinator
        self.config_path = Path(config_path)
        self.state_path = Path(state_path)
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        self.editable_config_dir = (self.state_path.parent / "campaign-configs").resolve()
        self.editable_config_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._state = self._load_existing_state()

    def _load_existing_state(self) -> dict[str, Any]:
        if self.state_path.exists():
            try:
                state = json.loads(self.state_path.read_text(encoding="utf-8"))
                if state.get("state") == "running":
                    recovery_ts = utcnow_iso()
                    state["state"] = "stopped"
                    state["phase"] = None
                    state["finished_at"] = state.get("finished_at") or recovery_ts
                    state["updated_at"] = recovery_ts
                    state["logs"] = list(state.get("logs") or [])[-299:]
                    state["logs"].append(
                        {
                            "timestamp": recovery_ts,
                            "level": "warning",
                            "message": "Recovered stale running campaign state after process restart",
                        }
                    )
                return state
            except Exception:
                pass
        return {
            "campaign_id": None,
            "state": "idle",
            "started_at": None,
            "updated_at": utcnow_iso(),
            "finished_at": None,
            "phase": None,
            "config_path": str(self.config_path),
            "stop_requested": False,
            "providers": [],
            "logs": [],
            "error": None,
        }

    def _write_state_locked(self) -> None:
        self._state["updated_at"] = utcnow_iso()
        self.state_path.write_text(json.dumps(self._state, ensure_ascii=False, indent=2), encoding="utf-8")

    def _log_locked(self, level: str, message: str, **extra: Any) -> None:
        entry = {"timestamp": utcnow_iso(), "level": level, "message": message}
        if extra:
            entry["extra"] = extra
        self._state.setdefault("logs", []).append(entry)
        self._state["logs"] = self._state["logs"][-300:]
        self._write_state_locked()

    def status(self) -> dict[str, Any]:
        with self._lock:
            return copy.deepcopy(self._state)

    def _readonly_config_dir(self) -> Path:
        return self.config_path.parent.resolve()

    def _editable_config_path_for(self, path: Path) -> Path:
        return (self.editable_config_dir / path.name).resolve()

    def _resolve_config_path(self, config_path: str | None = None, *, for_write: bool = False) -> Path:
        requested = Path(config_path).resolve() if config_path else self.config_path.resolve()
        readonly_dir = self._readonly_config_dir()
        if requested.is_relative_to(readonly_dir):
            editable = self._editable_config_path_for(requested)
            if requested.exists() and (for_write or not editable.exists()):
                shutil.copyfile(requested, editable)
            return editable if editable.exists() else requested
        return requested

    def list_config_paths(self) -> list[str]:
        paths = {self._resolve_config_path()}
        for candidate in self._readonly_config_dir().glob("campaign-config*.json"):
            paths.add(candidate.resolve())
        for candidate in self.editable_config_dir.glob("campaign-config*.json"):
            paths.add(candidate.resolve())
        ordered = sorted(paths, key=lambda path: (0 if path.parent == self.editable_config_dir else 1, str(path)))
        return [str(path) for path in ordered]

    def load_config(self, config_path: str | None = None) -> dict[str, Any]:
        actual_config_path = self._resolve_config_path(config_path)
        payload = json.loads(actual_config_path.read_text(encoding="utf-8"))
        return {
            "config_path": str(actual_config_path),
            "available_config_paths": self.list_config_paths(),
            "config": payload,
        }

    def save_config(self, config: dict[str, Any], config_path: str | None = None) -> dict[str, Any]:
        actual_config_path = self._resolve_config_path(config_path, for_write=True)
        actual_config_path.parent.mkdir(parents=True, exist_ok=True)
        actual_config_path.write_text(json.dumps(config, ensure_ascii=False, indent=2), encoding="utf-8")
        return self.load_config(str(actual_config_path))

    def start(self, config_path: str | None = None) -> dict[str, Any]:
        with self._lock:
            if self._thread and self._thread.is_alive():
                raise RuntimeError("campaign is already running")

            actual_config_path = Path(config_path).resolve() if config_path else self.config_path
            config = json.loads(actual_config_path.read_text(encoding="utf-8"))
            self._stop_event.clear()
            campaign_id = str(uuid.uuid4())
            self._state = {
                "campaign_id": campaign_id,
                "state": "running",
                "started_at": utcnow_iso(),
                "updated_at": utcnow_iso(),
                "finished_at": None,
                "phase": "initializing",
                "config_path": str(actual_config_path),
                "stop_requested": False,
                "providers": [],
                "logs": [],
                "error": None,
            }
            self._write_state_locked()
            self._thread = threading.Thread(
                target=self._run_campaign,
                args=(campaign_id, actual_config_path, config),
                name="rotation-campaign",
                daemon=True,
            )
            self._thread.start()
            return copy.deepcopy(self._state)

    def stop(self, *, wait: bool = False, timeout_seconds: float = 30.0) -> dict[str, Any]:
        with self._lock:
            self._stop_event.set()
            self._state["stop_requested"] = True
            self._log_locked("warning", "Stop requested by operator")
            thread = self._thread
            state = copy.deepcopy(self._state)
        if wait and thread and thread.is_alive() and threading.current_thread() is not thread:
            thread.join(timeout=max(0.0, float(timeout_seconds)))
            with self._lock:
                state = copy.deepcopy(self._state)
        return state

    def _should_stop(self) -> bool:
        return self._stop_event.is_set()

    def _add_provider_locked(self, provider_state: dict[str, Any]) -> dict[str, Any]:
        self._state["providers"].append(provider_state)
        self._write_state_locked()
        return provider_state

    def _finish_provider(
        self,
        provider_state: dict[str, Any],
        *,
        state: str,
        error: Exception | None = None,
        extra: dict[str, Any] | None = None,
    ) -> None:
        provider_state["state"] = state
        provider_state["finished_at"] = utcnow_iso()
        if error is not None:
            provider_state["error"] = parse_provider_error(error)
        if extra:
            provider_state.update(extra)
        with self._lock:
            self._write_state_locked()

    @staticmethod
    def _stop_on_local_failure(provider: dict[str, Any]) -> bool:
        return bool(provider.get("stop_on_local_failure", True))

    def _abort_provider_on_local_failure(
        self,
        provider_state: dict[str, Any],
        *,
        provider_name: str,
        provider_type: str,
        candidate_ip: str,
        attempt: dict[str, Any],
    ) -> None:
        detail = None
        if attempt.get("local_ready_checks"):
            detail = attempt["local_ready_checks"][-1].get("detail")
        error_payload = {
            "message": "Local port 443 readiness check failed; refusing to rotate further on the same node.",
            "ip": candidate_ip,
            "detail": detail,
        }
        provider_state["preserve_resource"] = True
        with self._lock:
            self._log_locked(
                "error",
                "Provider stopped on local readiness failure",
                provider=provider_name,
                provider_type=provider_type,
                ip=candidate_ip,
                detail=detail,
            )
        self._finish_provider(provider_state, state="infra_failed", extra={"last_infra_error": error_payload})

    def _abort_provider_on_probe_failure(
        self,
        provider_state: dict[str, Any],
        *,
        provider_name: str,
        provider_type: str,
        candidate_ip: str,
        error: Exception | dict[str, Any],
    ) -> None:
        error_payload = parse_provider_error(error) if isinstance(error, Exception) else error
        error_payload.setdefault("ip", candidate_ip)
        provider_state["preserve_resource"] = True
        with self._lock:
            self._log_locked(
                "error",
                "Provider stopped because agent did not return a usable verdict",
                provider=provider_name,
                provider_type=provider_type,
                ip=candidate_ip,
                error=error_payload,
            )
        self._finish_provider(provider_state, state="probe_failed", extra={"last_probe_error": error_payload})

    @staticmethod
    def _derive_campaign_final_state(providers: list[dict[str, Any]], stop_requested: bool) -> str:
        if stop_requested:
            return "stopped"
        if not providers:
            return "completed"
        if any(provider.get("accepted_ips") for provider in providers):
            return "completed"

        states = [str(provider.get("state") or "") for provider in providers]
        if any(state == "failed" for state in states):
            return "failed"
        if any(state == "probe_failed" for state in states):
            return "probe_failed"
        if any(state == "infra_failed" for state in states):
            return "infra_failed"
        if any(state == "limit_reached" for state in states):
            return "limit_reached"
        if all(state == "stopped" for state in states):
            return "stopped"
        return "completed"

    def _run_campaign(self, campaign_id: str, config_path: Path, config: dict[str, Any]) -> None:
        try:
            with self._lock:
                self._log_locked("info", "Campaign started", campaign_id=campaign_id, config_path=str(config_path))

            for account in config.get("timeweb_accounts", []):
                if self._should_stop():
                    break
                try:
                    self._run_timeweb_account(account, config)
                except Exception as error:  # pragma: no cover - exercised in live runs
                    with self._lock:
                        self._log_locked("error", "Timeweb account failed", provider=account.get("name"), error=str(error))

            if not self._should_stop() and config.get("yandex"):
                try:
                    self._run_yandex(config["yandex"], config)
                except Exception as error:  # pragma: no cover - exercised in live runs
                    with self._lock:
                        self._log_locked("error", "Yandex rotation failed", provider=config["yandex"].get("name", "yandex"), error=str(error))

            if not self._should_stop() and config.get("selectel"):
                try:
                    self._run_selectel(config["selectel"], config)
                except Exception as error:  # pragma: no cover - exercised in live runs
                    with self._lock:
                        self._log_locked(
                            "error",
                            "Selectel rotation failed",
                            provider=config["selectel"].get("name", "selectel"),
                            error=str(error),
                        )

            with self._lock:
                self._state["phase"] = None
                self._state["finished_at"] = utcnow_iso()
                self._state["state"] = self._derive_campaign_final_state(
                    self._state.get("providers", []),
                    self._should_stop(),
                )
                self._log_locked("info", "Campaign finished", final_state=self._state["state"])
        except Exception as error:  # pragma: no cover - exercised in live runs
            with self._lock:
                self._state["state"] = "failed"
                self._state["finished_at"] = utcnow_iso()
                self._state["error"] = {
                    "message": str(error),
                    "traceback": traceback.format_exc(),
                }
                self._log_locked("error", "Campaign failed", error=str(error))

    def _build_checks(self, config: dict[str, Any]) -> list[CheckDefinition]:
        checks_payload = config.get("checks") or [
            {"type": "ping", "count": 2, "timeout_seconds": 3},
            {"type": "tcp", "port": 443, "timeout_seconds": 5},
        ]
        return [CheckDefinition.model_validate(item) for item in checks_payload]

    def _submit_probe(
        self,
        *,
        label: str,
        agent_id: str,
        candidate_ip: str,
        metadata: dict[str, Any],
        checks: list[CheckDefinition],
        timeout_seconds: int = 900,
    ) -> dict[str, Any]:
        request = CreateRotationJobRequest(
            label=label,
            agent_id=agent_id,
            success_mode="any",
            candidates=[CandidateInput(ip=candidate_ip, metadata=metadata)],
            checks=checks,
        )
        job = self.coordinator.create_job(request)
        deadline = time.monotonic() + timeout_seconds
        while time.monotonic() < deadline:
            current = self.coordinator.get_job_view(job.id)
            if current.state.value in {"completed", "failed"}:
                return compact_job(current)
            if self._should_stop():
                return compact_job(current)
            time.sleep(2)
        message = f"job {job.id} did not finish in {timeout_seconds} seconds"
        self.coordinator.fail_job_due_to_timeout(job.id, message)
        raise RuntimeError(message)

    def _resolve_timeweb_server(self, client: TimewebCloudClient, provider: dict[str, Any]) -> dict[str, Any]:
        server_id = provider.get("server_id")
        if server_id:
            return client.get_server(server_id)

        spec = ServerCreateSpec(
            name=provider.get("name_prefix", "ipparser-node-tw"),
            os_id=int(provider.get("os_id", 99)),
            availability_zone=provider.get("availability_zone", "msk-1"),
            configurator_id=int(provider.get("configurator_id", 31)),
            cpu=int(provider.get("cpu", 1)),
            ram_gb=int(provider.get("ram_gb", 1)),
            disk_gb=int(provider.get("disk_gb", 15)),
            cloud_init=provider.get("cloud_init") or DEFAULT_LISTENER_CLOUD_INIT,
        )
        server = client.create_server(spec)
        return client.wait_for_server(server["id"], timeout_seconds=int(provider.get("wait_timeout", 900)))

    @staticmethod
    def _timeweb_protection(provider: dict[str, Any]) -> tuple[set[str], set[str], set[str]]:
        protected_server_ids = {str(value) for value in provider.get("protected_server_ids", [])}
        protected_ips = {str(value) for value in provider.get("protected_ips", [])}
        protected_floating_ip_ids = {str(value) for value in provider.get("protected_floating_ip_ids", [])}
        return protected_server_ids, protected_ips, protected_floating_ip_ids

    def _assert_timeweb_server_allowed(self, provider: dict[str, Any], server: dict[str, Any]) -> None:
        protected_server_ids, protected_ips, _ = self._timeweb_protection(provider)
        server_id = str(server.get("id"))
        if server_id and server_id in protected_server_ids:
            raise RuntimeError(f"Refusing to use protected Timeweb server {server_id}")
        for network in server.get("networks", []) or []:
            for ip_info in network.get("ips", []) or []:
                ip = str(ip_info.get("ip") or "")
                if ip and ip in protected_ips:
                    raise RuntimeError(f"Refusing to use Timeweb server {server_id} because it owns protected IP {ip}")

    def _assert_timeweb_floating_ip_allowed(self, provider: dict[str, Any], floating_ip: dict[str, Any]) -> None:
        _, protected_ips, protected_floating_ip_ids = self._timeweb_protection(provider)
        floating_ip_id = str(floating_ip.get("id") or "")
        ip = str(floating_ip.get("ip") or "")
        if floating_ip_id and floating_ip_id in protected_floating_ip_ids:
            raise RuntimeError(f"Refusing to use protected Timeweb floating IP id {floating_ip_id}")
        if ip and ip in protected_ips:
            raise RuntimeError(f"Refusing to use protected Timeweb IP {ip}")

    def _find_bound_timeweb_floating_ip(self, client: TimewebCloudClient, server_id: int | str) -> dict[str, Any] | None:
        for floating_ip in client.list_floating_ips():
            resource_id = floating_ip.get("resource_id")
            if resource_id is not None and str(resource_id) == str(server_id):
                return floating_ip
        return None

    def _ensure_timeweb_floating_ip(self, client: TimewebCloudClient, provider: dict[str, Any], server_id: int | str) -> dict[str, Any]:
        floating_ip = self._find_bound_timeweb_floating_ip(client, server_id)
        if floating_ip:
            return floating_ip
        floating_ip = client.create_floating_ip(availability_zone=provider.get("availability_zone", "msk-1"))
        client.bind_floating_ip(floating_ip["id"], resource_id=server_id, resource_type="server")
        return client.get_floating_ip(floating_ip["id"])

    def _swap_timeweb_floating_ip(
        self,
        client: TimewebCloudClient,
        provider: dict[str, Any],
        current_floating_ip: dict[str, Any],
        server_id: int | str,
    ) -> dict[str, Any]:
        operations: dict[str, Any] = {}
        try:
            operations["unbind"] = client.unbind_floating_ip(current_floating_ip["id"])
        except Exception as error:
            operations["unbind_error"] = parse_provider_error(error)
        operations["delete"] = client.delete_floating_ip(current_floating_ip["id"])
        new_floating_ip = client.create_floating_ip(availability_zone=provider.get("availability_zone", "msk-1"))
        operations["create"] = new_floating_ip
        operations["bind"] = client.bind_floating_ip(new_floating_ip["id"], resource_id=server_id, resource_type="server")
        bound = client.get_floating_ip(new_floating_ip["id"])
        bound["_operations"] = operations
        return bound

    @staticmethod
    def _is_timeweb_freshvm_mode(provider: dict[str, Any]) -> bool:
        raw_mode = str(provider.get("mode") or provider.get("rotation_mode") or "").strip().lower()
        return raw_mode in {"fresh_vm", "freshvm"}

    @staticmethod
    def _timeweb_stop_on_accept(provider: dict[str, Any]) -> bool:
        return bool(provider.get("stop_on_accept", False))

    @staticmethod
    def _timeweb_stop_on_probe_error(provider: dict[str, Any]) -> bool:
        return bool(provider.get("stop_on_probe_error", True))

    @staticmethod
    def _timeweb_cleanup_unbound_ips_enabled(provider: dict[str, Any]) -> bool:
        return bool(provider.get("cleanup_unbound_ips", True))

    @staticmethod
    def _timeweb_max_attempts(provider: dict[str, Any]) -> int:
        try:
            return max(0, int(provider.get("max_attempts", 0)))
        except (TypeError, ValueError):
            return 0

    @staticmethod
    def _is_timeweb_limit_error(payload: dict[str, Any]) -> bool:
        details = payload.get("details") if isinstance(payload, dict) else None
        text = json.dumps(payload, ensure_ascii=False).lower() if isinstance(payload, dict) else str(payload).lower()
        if "daily_limit_exceeded" in text or "limit exceeded" in text:
            return True
        if isinstance(details, dict):
            error_code = str(details.get("error_code") or "").lower()
            if error_code == "daily_limit_exceeded":
                return True
        return False

    def _cleanup_timeweb_unbound_floating_ips(self, client: TimewebCloudClient, provider: dict[str, Any]) -> list[dict[str, Any]]:
        deleted: list[dict[str, Any]] = []
        for floating_ip in client.list_floating_ips():
            resource_id = floating_ip.get("resource_id")
            if resource_id not in (None, "", 0, "0"):
                continue
            self._assert_timeweb_floating_ip_allowed(provider, floating_ip)
            client.delete_floating_ip(str(floating_ip["id"]))
            deleted.append({"id": floating_ip.get("id"), "ip": floating_ip.get("ip")})
        return deleted

    def _create_fresh_timeweb_server(self, client: TimewebCloudClient, provider: dict[str, Any], attempt_index: int) -> dict[str, Any]:
        name_prefix = provider.get("name_prefix") or provider["name"]
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%dt%H%M%Sz").lower()
        spec = ServerCreateSpec(
            name=f"{name_prefix}-fresh-{timestamp}-{attempt_index:03d}",
            os_id=int(provider.get("os_id", 99)),
            availability_zone=provider.get("availability_zone", "msk-1"),
            configurator_id=int(provider.get("configurator_id", 31)),
            cpu=int(provider.get("cpu", 1)),
            ram_gb=int(provider.get("ram_gb", 1)),
            disk_gb=int(provider.get("disk_gb", 15)),
            cloud_init=provider.get("cloud_init") or DEFAULT_LISTENER_CLOUD_INIT,
        )
        created = client.create_server(spec)
        server = client.wait_for_server(created["id"], timeout_seconds=int(provider.get("wait_timeout", 900)))
        self._assert_timeweb_server_allowed(provider, server)
        return server

    def _attach_timeweb_ipv4_and_refresh(self, client: TimewebCloudClient, server_id: int | str) -> tuple[dict[str, Any], dict[str, Any]]:
        attached = client.add_server_ip(server_id, "ipv4")
        time.sleep(5)
        server = client.wait_for_server(server_id, timeout_seconds=180, poll_interval_seconds=5)
        return attached, server

    @staticmethod
    def _extract_timeweb_public_ipv4(server: dict[str, Any], attached: dict[str, Any] | None = None) -> dict[str, Any]:
        for network in server.get("networks", []) or []:
            for ip_info in network.get("ips", []) or []:
                if str(ip_info.get("type") or "").lower() == "ipv4":
                    return {"id": ip_info.get("id"), "ip": ip_info.get("ip"), "type": "ipv4"}
        if attached:
            ip = attached.get("ip") or attached.get("address")
            if ip:
                return {"id": attached.get("id"), "ip": ip, "type": attached.get("type") or "ipv4"}
        raise RuntimeError(f"No public IPv4 found on server {server.get('id')}")

    def _safe_delete_timeweb_server(self, client: TimewebCloudClient, provider: dict[str, Any], server_id: int | str) -> dict[str, Any]:
        server = client.get_server(server_id)
        self._assert_timeweb_server_allowed(provider, server)
        return client.delete_server(server_id)

    def _safe_delete_timeweb_floating_ip(
        self,
        client: TimewebCloudClient,
        provider: dict[str, Any],
        floating_ip: dict[str, Any] | None,
    ) -> dict[str, Any] | None:
        if not floating_ip or not floating_ip.get("id"):
            return None
        self._assert_timeweb_floating_ip_allowed(provider, floating_ip)
        return client.delete_floating_ip(str(floating_ip["id"]))

    @staticmethod
    def _build_timeweb_freshvm_candidate_metadata(account: str, server_id: int | str, ip_id: str | None) -> dict[str, Any]:
        return {
            "provider": "timeweb_campaign_freshvm",
            "account": account,
            "server_id": server_id,
            "floating_ip_id": ip_id,
        }

    def _run_timeweb_freshvm_account(self, provider: dict[str, Any], config: dict[str, Any]) -> None:
        provider_state = {
            "name": provider["name"],
            "type": "timeweb",
            "mode": "fresh_vm",
            "state": "running",
            "started_at": utcnow_iso(),
            "finished_at": None,
            "attempts": [],
            "accepted_ips": [],
            "attempt_count": 0,
            "server": {},
            "orphan_cleanup": [],
            "preserve_resource": False,
            "summary": {
                "attempts": 0,
                "accepted": 0,
                "agent_rejected": 0,
                "infra_errors": 0,
                "local_failures": 0,
                "probe_errors": 0,
            },
        }
        with self._lock:
            self._state["phase"] = provider["name"]
            self._add_provider_locked(provider_state)
            self._log_locked("info", "Starting Timeweb fresh VM account", provider=provider["name"])

        client = TimewebCloudClient(TimewebCredentials(token=provider["token"]))
        checks = self._build_checks(config)
        max_attempts = self._timeweb_max_attempts(provider)

        while not self._should_stop() and (max_attempts <= 0 or provider_state["attempt_count"] < max_attempts):
            provider_state["attempt_count"] += 1
            provider_state["summary"]["attempts"] = provider_state["attempt_count"]
            attempt: dict[str, Any] = {
                "index": provider_state["attempt_count"],
                "started_at": utcnow_iso(),
                "ip": None,
                "floating_ip_id": None,
                "server": None,
                "attach_ipv4": None,
                "local_ready_checks": [],
                "local_ready": None,
                "agent_result": None,
                "cleanup": {},
            }
            provider_state["attempts"].append(attempt)
            with self._lock:
                self._write_state_locked()

            if self._timeweb_cleanup_unbound_ips_enabled(provider):
                try:
                    deleted = self._cleanup_timeweb_unbound_floating_ips(client, provider)
                    if deleted:
                        cleanup_entry = {"timestamp": utcnow_iso(), "deleted": deleted}
                        provider_state["orphan_cleanup"].append(cleanup_entry)
                        with self._lock:
                            self._write_state_locked()
                except Exception as error:
                    attempt["orphan_cleanup_error"] = parse_provider_error(error) if isinstance(error, Exception) else error
                    with self._lock:
                        self._write_state_locked()

            server: dict[str, Any] | None = None
            public_ipv4: dict[str, Any] | None = None
            preserve_resource = False

            try:
                server = self._create_fresh_timeweb_server(client, provider, provider_state["attempt_count"])
                attempt["server"] = client.extract_server_summary(server)
                provider_state["server"] = {
                    "id": server.get("id"),
                    "name": server.get("name"),
                    "status": server.get("status"),
                    "availability_zone": provider.get("availability_zone", "msk-1"),
                }
                with self._lock:
                    self._write_state_locked()

                attached, server = self._attach_timeweb_ipv4_and_refresh(client, server["id"])
                attempt["attach_ipv4"] = attached
                attempt["server_after_attach"] = client.extract_server_summary(server)
                public_ipv4 = self._extract_timeweb_public_ipv4(server, attached)
                attempt["ip"] = public_ipv4["ip"]
                attempt["floating_ip_id"] = public_ipv4.get("id")
                with self._lock:
                    self._write_state_locked()

                attempt["local_ready_checks"] = wait_local_tcp(
                    str(public_ipv4["ip"]),
                    timeout_seconds=int(provider.get("local_ready_timeout", 90)),
                    poll_interval_seconds=int(provider.get("local_ready_poll_interval", 5)),
                )
                attempt["local_ready"] = any(check["ok"] for check in attempt["local_ready_checks"])
                with self._lock:
                    self._write_state_locked()

                if not attempt["local_ready"]:
                    provider_state["summary"]["infra_errors"] += 1
                    provider_state["summary"]["local_failures"] += 1
                    attempt["infrastructure_error"] = "Port 443 was not reachable from the local host."
                    attempt["result"] = "local_not_ready"
                    with self._lock:
                        self._write_state_locked()
                    if self._stop_on_local_failure(provider):
                        preserve_resource = True
                        provider_state["preserve_resource"] = True
                        self._abort_provider_on_local_failure(
                            provider_state,
                            provider_name=provider["name"],
                            provider_type="timeweb",
                            candidate_ip=str(public_ipv4["ip"]),
                            attempt=attempt,
                        )
                        return
                    continue

                job = self._submit_probe(
                    label=f"{provider['name']}-freshvm-{public_ipv4['ip']}",
                    agent_id=config["agent_id"],
                    candidate_ip=str(public_ipv4["ip"]),
                    metadata=self._build_timeweb_freshvm_candidate_metadata(
                        provider["name"],
                        server["id"],
                        str(public_ipv4.get("id") or ""),
                    ),
                    checks=checks,
                    timeout_seconds=int(config.get("job_timeout_seconds", 900)),
                )
                attempt["agent_result"] = job
                verdict = job.get("candidate_state")
                attempt["result"] = verdict
                with self._lock:
                    self._write_state_locked()

                if verdict == "accepted":
                    provider_state["accepted_ips"].append(str(public_ipv4["ip"]))
                    provider_state["summary"]["accepted"] += 1
                    preserve_resource = True
                    provider_state["preserve_resource"] = True
                    attempt["preserved"] = {
                        "timestamp": utcnow_iso(),
                        "server_id": server["id"],
                        "server_name": server.get("name"),
                        "ip": public_ipv4["ip"],
                        "floating_ip_id": public_ipv4.get("id"),
                        "job_id": job.get("job_id"),
                    }
                    with self._lock:
                        self._write_state_locked()
                    if self._timeweb_stop_on_accept(provider):
                        self._finish_provider(provider_state, state="completed")
                        return
                    continue

                if verdict == "rejected":
                    provider_state["summary"]["agent_rejected"] += 1
                    with self._lock:
                        self._write_state_locked()
                    continue

                provider_state["summary"]["probe_errors"] += 1
                attempt["probe_error"] = {
                    "message": "Agent job finished without accepted/rejected candidate verdict.",
                    "job_id": job.get("job_id"),
                    "job_state": job.get("job_state"),
                    "candidate_state": verdict,
                }
                with self._lock:
                    self._write_state_locked()
                if self._timeweb_stop_on_probe_error(provider):
                    preserve_resource = True
                    provider_state["preserve_resource"] = True
                    self._abort_provider_on_probe_failure(
                        provider_state,
                        provider_name=provider["name"],
                        provider_type="timeweb",
                        candidate_ip=str(public_ipv4["ip"]),
                        error=attempt["probe_error"],
                    )
                    return
            except TimewebError as error:
                payload = parse_provider_error(error)
                attempt["provider_error"] = payload
                if self._is_timeweb_limit_error(payload):
                    provider_state["limit_error"] = payload
                    with self._lock:
                        self._write_state_locked()
                        self._log_locked(
                            "warning",
                            "Timeweb fresh VM account stopped on provider limit/error",
                            provider=provider["name"],
                            error=str(error),
                        )
                    self._finish_provider(provider_state, state="limit_reached")
                    return
                with self._lock:
                    self._write_state_locked()
                    self._log_locked("error", "Timeweb fresh VM account failed", provider=provider["name"], error=str(error))
                self._finish_provider(provider_state, state="failed", error=error)
                return
            except Exception as error:
                attempt["error"] = parse_provider_error(error) if isinstance(error, Exception) else error
                with self._lock:
                    self._write_state_locked()
                if self._timeweb_stop_on_probe_error(provider) and public_ipv4 is not None:
                    preserve_resource = True
                    provider_state["preserve_resource"] = True
                    self._abort_provider_on_probe_failure(
                        provider_state,
                        provider_name=provider["name"],
                        provider_type="timeweb",
                        candidate_ip=str(public_ipv4["ip"]),
                        error=error,
                    )
                    return
                self._finish_provider(provider_state, state="failed", error=error if isinstance(error, Exception) else None)
                return
            finally:
                if not preserve_resource and server is not None:
                    try:
                        attempt["cleanup"]["server_delete"] = self._safe_delete_timeweb_server(client, provider, server["id"])
                    except Exception as error:
                        attempt["cleanup"]["server_delete_error"] = parse_provider_error(error) if isinstance(error, Exception) else error
                    try:
                        attempt["cleanup"]["floating_ip"] = public_ipv4
                        attempt["cleanup"]["floating_ip_delete"] = self._safe_delete_timeweb_floating_ip(client, provider, public_ipv4)
                    except Exception as error:
                        attempt["cleanup"]["floating_ip_delete_error"] = parse_provider_error(error) if isinstance(error, Exception) else error
                    with self._lock:
                        self._write_state_locked()

        final_state = "stopped" if self._should_stop() else "completed"
        self._finish_provider(provider_state, state=final_state)

    def _run_timeweb_account(self, provider: dict[str, Any], config: dict[str, Any]) -> None:
        if self._is_timeweb_freshvm_mode(provider):
            self._run_timeweb_freshvm_account(provider, config)
            return

        provider_state = {
            "name": provider["name"],
            "type": "timeweb",
            "state": "running",
            "started_at": utcnow_iso(),
            "finished_at": None,
            "attempts": [],
            "accepted_ips": [],
            "attempt_count": 0,
            "server": {},
            "preserve_resource": False,
            "summary": {"attempts": 0, "accepted": 0, "agent_rejected": 0, "infra_errors": 0},
        }
        with self._lock:
            self._state["phase"] = provider["name"]
            self._add_provider_locked(provider_state)
            self._log_locked("info", "Starting Timeweb account", provider=provider["name"])

        client = TimewebCloudClient(TimewebCredentials(token=provider["token"]))
        checks = self._build_checks(config)

        try:
            server = self._resolve_timeweb_server(client, provider)
            self._assert_timeweb_server_allowed(provider, server)
            server_id = server["id"]
            provider_state["server"] = {
                "id": server_id,
                "name": server.get("name"),
                "status": server.get("status"),
                "availability_zone": provider.get("availability_zone", "msk-1"),
            }
            current_floating_ip = self._ensure_timeweb_floating_ip(client, provider, server_id)
            self._assert_timeweb_floating_ip_allowed(provider, current_floating_ip)
            with self._lock:
                self._write_state_locked()
        except Exception as error:
            self._finish_provider(provider_state, state="failed", error=error)
            with self._lock:
                self._log_locked("error", "Timeweb setup failed", provider=provider["name"], error=str(error))
            return

        while not self._should_stop():
            provider_state["attempt_count"] += 1
            provider_state["summary"]["attempts"] = provider_state["attempt_count"]
            candidate_ip = current_floating_ip["ip"]
            attempt = {
                "index": provider_state["attempt_count"],
                "ip": candidate_ip,
                "floating_ip_id": current_floating_ip["id"],
            }
            attempt["local_ready_checks"] = wait_local_tcp(
                candidate_ip,
                timeout_seconds=int(provider.get("local_ready_timeout", 90)),
                poll_interval_seconds=int(provider.get("local_ready_poll_interval", 5)),
            )
            attempt["local_ready"] = any(check["ok"] for check in attempt["local_ready_checks"])
            if not attempt["local_ready"]:
                provider_state["summary"]["infra_errors"] += 1
                attempt["infrastructure_error"] = "Port 443 was not reachable from the local host."
                provider_state["attempts"].append(attempt)
                with self._lock:
                    self._write_state_locked()
                if self._stop_on_local_failure(provider):
                    self._abort_provider_on_local_failure(
                        provider_state,
                        provider_name=provider["name"],
                        provider_type="timeweb",
                        candidate_ip=candidate_ip,
                        attempt=attempt,
                    )
                    return
                continue

            try:
                job = self._submit_probe(
                    label=f"{provider['name']}-{provider_state['attempt_count']:03d}",
                    agent_id=config["agent_id"],
                    candidate_ip=candidate_ip,
                    metadata={
                        "provider": "timeweb_campaign",
                        "campaign": {
                            "account": provider["name"],
                            "server_id": server_id,
                            "floating_ip_id": current_floating_ip["id"],
                        },
                    },
                    checks=checks,
                    timeout_seconds=int(config.get("job_timeout_seconds", 900)),
                )
            except Exception as error:
                attempt["probe_error"] = parse_provider_error(error)
                provider_state["attempts"].append(attempt)
                with self._lock:
                    self._write_state_locked()
                self._abort_provider_on_probe_failure(
                    provider_state,
                    provider_name=provider["name"],
                    provider_type="timeweb",
                    candidate_ip=candidate_ip,
                    error=error,
                )
                return

            attempt["agent_result"] = job
            verdict = job.get("candidate_state")
            if verdict == "accepted":
                provider_state["accepted_ips"].append(candidate_ip)
                provider_state["summary"]["accepted"] += 1
                provider_state["preserve_resource"] = True
                provider_state["attempts"].append(attempt)
                with self._lock:
                    self._write_state_locked()
                self._finish_provider(provider_state, state="completed")
                return
            if verdict != "rejected":
                attempt["probe_error"] = {
                    "message": "Agent job finished without accepted/rejected candidate verdict.",
                    "job_id": job.get("job_id"),
                    "job_state": job.get("job_state"),
                    "candidate_state": verdict,
                }
                provider_state["attempts"].append(attempt)
                with self._lock:
                    self._write_state_locked()
                self._abort_provider_on_probe_failure(
                    provider_state,
                    provider_name=provider["name"],
                    provider_type="timeweb",
                    candidate_ip=candidate_ip,
                    error=attempt["probe_error"],
                )
                return

            provider_state["summary"]["agent_rejected"] += 1
            provider_state["attempts"].append(attempt)
            with self._lock:
                self._write_state_locked()

            try:
                current_floating_ip = self._swap_timeweb_floating_ip(client, provider, current_floating_ip, server_id)
                self._assert_timeweb_floating_ip_allowed(provider, current_floating_ip)
                attempt["swap"] = current_floating_ip.pop("_operations", {})
                with self._lock:
                    self._write_state_locked()
            except Exception as error:
                attempt["swap_error"] = parse_provider_error(error)
                provider_state["limit_error"] = parse_provider_error(error)
                with self._lock:
                    self._write_state_locked()
                    self._log_locked("warning", "Timeweb account stopped on provider limit/error", provider=provider["name"], error=str(error))
                self._finish_provider(provider_state, state="limit_reached")
                return

        self._finish_provider(provider_state, state="stopped")

    @staticmethod
    def _build_selectel_credentials(provider: dict[str, Any]) -> SelectelCredentials:
        def float_config(name: str, default: float) -> float:
            try:
                return float(provider.get(name, default))
            except (TypeError, ValueError):
                return default

        def int_config(name: str, default: int) -> int:
            try:
                return int(provider.get(name, default))
            except (TypeError, ValueError):
                return default

        request_options = {
            "request_connect_timeout_seconds": float_config("request_connect_timeout_seconds", 20.0),
            "request_read_timeout_seconds": float_config("request_read_timeout_seconds", 60.0),
            "request_attempts": int_config("request_attempts", 3),
            "request_retry_delay_seconds": float_config("request_retry_delay_seconds", 5.0),
        }
        if provider.get("service_user_name") or provider.get("service_user_password") or provider.get("account_id"):
            username = str(provider.get("service_user_name") or "").strip()
            password = str(provider.get("service_user_password") or "").strip()
            account_id = str(provider.get("account_id") or "").strip()
            if not username:
                raise SelectelError("selectel.service_user_name is required")
            if not password:
                raise SelectelError("selectel.service_user_password is required")
            if not account_id:
                raise SelectelError("selectel.account_id is required")
            return SelectelCredentials(
                username=username,
                password=password,
                account_id=account_id,
                project_id=str(provider.get("project_id") or "").strip() or None,
                project_name=str(provider.get("project_name") or "").strip() or None,
                identity_url=str(provider.get("identity_url") or SELECTEL_IDENTITY_URL).rstrip("/"),
                resell_api_base=str(provider.get("resell_api_base") or SELECTEL_RESELL_API_BASE).rstrip("/"),
                **request_options,
            )
        credentials = SelectelCredentials.from_env()
        credentials.request_connect_timeout_seconds = request_options["request_connect_timeout_seconds"]
        credentials.request_read_timeout_seconds = request_options["request_read_timeout_seconds"]
        credentials.request_attempts = request_options["request_attempts"]
        credentials.request_retry_delay_seconds = request_options["request_retry_delay_seconds"]
        return credentials

    @staticmethod
    def _selectel_region_number(region: str, fallback: int = 0) -> int:
        digits = "".join(ch for ch in region if ch.isdigit())
        return int(digits) if digits else fallback

    @staticmethod
    def _selectel_name(prefix: str, region: str, suffix: str | None = None) -> str:
        clean_region = "".join(ch if ch.isalnum() else "-" for ch in region.lower()).strip("-")
        name = f"{prefix}-{clean_region}"
        if suffix:
            name = f"{name}-{suffix}"
        return name[:63]

    def _selectel_regions(self, client: SelectelClient, provider: dict[str, Any]) -> list[str]:
        configured = [str(region).strip() for region in provider.get("regions", []) if str(region).strip()]
        if configured:
            return configured
        return list(client.available_regions("compute", ru_only=True))

    @staticmethod
    def _selectel_choose_flavor(client: SelectelClient, region: str, provider: dict[str, Any]) -> str:
        flavor_id = str(provider.get("flavor_id") or "").strip()
        if flavor_id:
            return flavor_id
        flavors = client.list_flavors(region)
        flavor_name = str(provider.get("flavor_name") or "").strip().lower()
        for flavor in flavors:
            if str(flavor.get("name") or "").strip().lower() == flavor_name:
                if int(flavor.get("disk") or 0) <= 0 and not provider.get("boot_from_volume", False):
                    continue
                return str(flavor["id"])
        candidates = [
            flavor
            for flavor in flavors
            if int(flavor.get("vcpus") or 0) >= 1 and int(flavor.get("ram") or 0) >= 512
            and int(flavor.get("disk") or 0) > 0
        ]
        if not candidates:
            raise SelectelError(f"Selectel region {region} returned no usable flavors")
        candidates.sort(key=lambda item: (int(item.get("vcpus") or 0), int(item.get("ram") or 0), str(item.get("name") or "")))
        return str(candidates[0]["id"])

    @staticmethod
    def _selectel_choose_image(client: SelectelClient, region: str, provider: dict[str, Any]) -> str:
        image_id = str(provider.get("image_id") or "").strip()
        if image_id:
            return image_id
        images = [
            image for image in client.list_images(region)
            if str(image.get("status") or "").lower() == "active"
        ]
        exact_names = [
            str(provider.get("image_name") or "").strip(),
            "Ubuntu 20.04 LTS 64-bit",
            "Ubuntu 22.04 LTS 64-bit",
            "Ubuntu 24.04 LTS 64-bit",
        ]
        for exact_name in [name for name in exact_names if name]:
            for image in images:
                if str(image.get("name") or "").strip().lower() == exact_name.lower():
                    return str(image["id"])
        contains = str(provider.get("image_name_contains") or "ubuntu").strip().lower()
        preferred = [
            image for image in images
            if contains in str(image.get("name") or "").lower()
            and "mks" not in str(image.get("name") or "").lower()
            and "gpu" not in str(image.get("name") or "").lower()
        ]
        fallback = preferred or [image for image in images if contains in str(image.get("name") or "").lower()]
        if not fallback:
            raise SelectelError(f"Selectel region {region} returned no usable Ubuntu images")
        fallback.sort(key=lambda item: str(item.get("name") or ""))
        return str(fallback[0]["id"])

    def _selectel_ensure_network_stack(self, client: SelectelClient, region: str, provider: dict[str, Any]) -> dict[str, Any]:
        network_id = str(provider.get("network_id") or "").strip()
        if network_id:
            return {"network_id": network_id, "created": False}

        network_name = self._selectel_name(str(provider.get("network_name_prefix") or "ipparser-net"), region)
        subnet_name = self._selectel_name(str(provider.get("subnet_name_prefix") or "ipparser-subnet"), region)
        router_name = self._selectel_name(str(provider.get("router_name_prefix") or "ipparser-router"), region)

        network = next((item for item in client.list_networks(region) if item.get("name") == network_name), None)
        created = False
        if network is None:
            network = client.create_network(region, name=network_name)
            created = True
        network_id = str(network.get("id") or "").strip()
        if not network_id:
            raise SelectelError(f"Selectel network {network_name} has no id")

        subnet = next((item for item in client.list_subnets(region, network_id=network_id) if item.get("name") == subnet_name), None)
        if subnet is None:
            region_number = self._selectel_region_number(region, fallback=1)
            cidr = str((provider.get("subnet_cidrs") or {}).get(region) or provider.get("subnet_cidr") or f"10.{40 + region_number}.0.0/24")
            subnet = client.create_subnet(
                region,
                network_id=network_id,
                name=subnet_name,
                cidr=cidr,
                dns_nameservers=provider.get("dns_nameservers") or ["1.1.1.1", "8.8.8.8"],
            )
            created = True

        router = next((item for item in client.list_routers(region) if item.get("name") == router_name), None)
        if router is None:
            router = client.create_router(region, name=router_name, external_network_id=client.get_external_network_id(region))
            created = True
        try:
            client.add_router_interface(region, router_id=str(router["id"]), subnet_id=str(subnet["id"]))
        except SelectelError as error:
            text = str(error).lower()
            if "already" not in text and "409" not in text and "in use" not in text:
                raise

        return {
            "network_id": network_id,
            "network_name": network_name,
            "subnet_id": subnet.get("id"),
            "subnet_name": subnet_name,
            "router_id": router.get("id"),
            "router_name": router_name,
            "created": created,
        }

    @staticmethod
    def _selectel_server_port_id(client: SelectelClient, region: str, server_id: str) -> str | None:
        ports = client.list_ports(region, device_id=server_id)
        ports = [port for port in ports if str(port.get("status") or "").upper() in {"ACTIVE", "DOWN", "BUILD"}]
        if not ports:
            return None
        ports.sort(key=lambda item: str(item.get("created_at") or ""))
        return str(ports[0].get("id") or "").strip() or None

    def _selectel_wait_for_server(
        self,
        client: SelectelClient,
        region: str,
        server_id: str,
        provider: dict[str, Any],
    ) -> dict[str, Any]:
        deadline = time.monotonic() + int(provider.get("operation_timeout", 900))
        poll_interval = max(1, int(provider.get("operation_poll_interval", 5)))
        last_server: dict[str, Any] | None = None
        while time.monotonic() < deadline and not self._should_stop():
            server = client.get_server(region, server_id)
            last_server = server
            status = str(server.get("status") or "").upper()
            if status == "ACTIVE":
                return server
            if status == "ERROR":
                raise SelectelError(f"Selectel server {server_id} entered ERROR state: {server}")
            if self._stop_event.wait(poll_interval):
                break
        if self._should_stop():
            raise RuntimeError("Stop requested while waiting for Selectel server")
        raise SelectelError(f"Selectel server {server_id} did not become ACTIVE; last={last_server}")

    def _selectel_wait_for_port_id(
        self,
        client: SelectelClient,
        region: str,
        server_id: str,
        provider: dict[str, Any],
    ) -> str:
        deadline = time.monotonic() + int(provider.get("operation_timeout", 900))
        poll_interval = max(1, int(provider.get("operation_poll_interval", 5)))
        while time.monotonic() < deadline and not self._should_stop():
            port_id = self._selectel_server_port_id(client, region, server_id)
            if port_id:
                return port_id
            if self._stop_event.wait(poll_interval):
                break
        if self._should_stop():
            raise RuntimeError("Stop requested while waiting for Selectel server port")
        raise SelectelError(f"Selectel server {server_id} has no Neutron port")

    def _selectel_find_reusable_server(
        self,
        client: SelectelClient,
        region: str,
        provider: dict[str, Any],
        worker_index: int,
    ) -> dict[str, Any] | None:
        if provider.get("reuse_existing_instances", True) is False:
            return None
        server_name = self._selectel_name(str(provider.get("name_prefix") or "ipparser-sel"), region, f"w{worker_index + 1:02d}")
        candidates = [
            server for server in client.list_servers(region)
            if server.get("name") == server_name and str(server.get("status") or "").upper() in {"ACTIVE", "BUILD"}
        ]
        if not candidates:
            return None
        candidates.sort(key=lambda item: str(item.get("created") or item.get("updated") or ""), reverse=True)
        return candidates[0]

    def _selectel_delete_floating_ip(self, client: SelectelClient, region: str, floating_ip: SelectelFloatingIP | None) -> dict[str, Any] | None:
        if not floating_ip or not floating_ip.id:
            return None
        client.delete_floating_ip(region, floating_ip.id)
        return {"id": floating_ip.id, "address": floating_ip.address}

    @staticmethod
    def _selectel_filtered_prefix_min_interval_seconds(provider: dict[str, Any]) -> float:
        raw_value = provider.get("filtered_prefix_min_interval_seconds", SELECTEL_FILTERED_PREFIX_MIN_INTERVAL_SECONDS)
        try:
            value = float(raw_value)
        except (TypeError, ValueError):
            value = SELECTEL_FILTERED_PREFIX_MIN_INTERVAL_SECONDS
        return max(0.0, value)

    @staticmethod
    def _is_retryable_selectel_worker_error(error: Exception) -> bool:
        if isinstance(error, (requests.exceptions.ConnectionError, requests.exceptions.Timeout)):
            return True
        text = str(error).lower()
        retryable_fragments = (
            "connection aborted",
            "connection reset by peer",
            "max retries exceeded",
            "remote end closed connection without response",
            "server disconnected",
            "read timed out",
            "timed out",
            "temporarily unavailable",
        )
        if any(fragment in text for fragment in retryable_fragments):
            return True
        if isinstance(error, SelectelError):
            return any(code in text for code in (" 429 ", " 500 ", " 502 ", " 503 ", " 504 "))
        return False

    def _run_selectel(self, provider: dict[str, Any], config: dict[str, Any]) -> None:
        provider_state = {
            "name": provider.get("name", "selectel"),
            "type": "selectel",
            "state": "running",
            "started_at": utcnow_iso(),
            "finished_at": None,
            "attempts": [],
            "accepted_ips": [],
            "attempt_count": 0,
            "workers": [],
            "summary": {"attempts": 0, "accepted": 0, "agent_rejected": 0, "infra_errors": 0, "filtered": 0},
        }
        with self._lock:
            self._state["phase"] = provider_state["name"]
            self._add_provider_locked(provider_state)
            self._log_locked("info", "Starting Selectel rotation", provider=provider_state["name"])

        checks = self._build_checks(config)
        max_attempts = int(provider.get("max_attempts", 1000000))
        stop_on_accept = bool(provider.get("stop_on_accept", True))
        provider_stop = threading.Event()
        probe_concurrency = max(1, int(config.get("max_concurrent_agent_probes", 1)))
        probe_slots = threading.Semaphore(probe_concurrency)

        seed_client = SelectelClient(self._build_selectel_credentials(provider))
        regions = self._selectel_regions(seed_client, provider)
        if not regions:
            raise SelectelError("Selectel returned no usable regions")
        parallel_workers = max(1, int(provider.get("parallel_workers", len(regions))))

        def set_worker_state(
            worker_state: dict[str, Any],
            state: str,
            *,
            error: Exception | dict[str, Any] | None = None,
            extra: dict[str, Any] | None = None,
        ) -> None:
            with self._lock:
                worker_state["state"] = state
                if state in {"completed", "stopped", "failed", "infra_failed", "probe_failed", "limit_reached"}:
                    worker_state["finished_at"] = utcnow_iso()
                if isinstance(error, Exception):
                    worker_state["error"] = parse_provider_error(error)
                elif error is not None:
                    worker_state["error"] = error
                if extra:
                    worker_state.update(extra)
                self._write_state_locked()

        def add_summary(worker_state: dict[str, Any], key: str, delta: int = 1) -> None:
            with self._lock:
                worker_state["summary"][key] = int(worker_state["summary"].get(key, 0)) + delta
                provider_state["summary"][key] = int(provider_state["summary"].get(key, 0)) + delta
                self._write_state_locked()

        def append_attempt(worker_state: dict[str, Any], attempt: dict[str, Any]) -> None:
            with self._lock:
                worker_state["attempts"].append(attempt)
                provider_state["attempts"].append(attempt)
                self._write_state_locked()

        def allocate_attempt(worker_state: dict[str, Any]) -> tuple[int, int] | None:
            with self._lock:
                if self._should_stop() or provider_stop.is_set() or provider_state["attempt_count"] >= max_attempts:
                    return None
                provider_state["attempt_count"] += 1
                provider_state["summary"]["attempts"] = provider_state["attempt_count"]
                worker_state["attempt_count"] += 1
                worker_state["summary"]["attempts"] = worker_state["attempt_count"]
                self._write_state_locked()
                return provider_state["attempt_count"], worker_state["attempt_count"]

        def cleanup_worker_resources(
            client: SelectelClient,
            worker_provider: dict[str, Any],
            worker_state: dict[str, Any],
            floating_ip: SelectelFloatingIP | None,
        ) -> None:
            cleanup: dict[str, Any] = {}
            if floating_ip and worker_provider.get("delete_floating_ip_on_finish", True):
                try:
                    cleanup["floating_ip"] = self._selectel_delete_floating_ip(client, worker_state["region"], floating_ip)
                except Exception as error:
                    cleanup["floating_ip_error"] = parse_provider_error(error)
            server_id = (worker_state.get("server") or {}).get("id")
            if (
                server_id
                and worker_provider.get("delete_server_on_finish", worker_provider.get("delete_instance_on_finish", True))
                and (worker_state.get("server") or {}).get("created_by_campaign")
                and worker_state["summary"].get("accepted", 0) == 0
                and not worker_state.get("preserve_resource", False)
            ):
                try:
                    client.delete_server(worker_state["region"], str(server_id))
                    cleanup["server"] = {"id": server_id}
                except Exception as error:
                    cleanup["server_error"] = parse_provider_error(error)
            if cleanup:
                with self._lock:
                    worker_state["cleanup"] = cleanup
                    self._write_state_locked()

        def worker_loop(worker_state: dict[str, Any]) -> None:
            worker_provider = copy.deepcopy(provider)
            region = worker_state["region"]
            client: SelectelClient | None = None
            current_floating_ip: SelectelFloatingIP | None = None
            try:
                bootstrap_retry_attempts = max(1, int(worker_provider.get("bootstrap_retry_attempts", 30)))
                bootstrap_retry_delay = max(1, int(worker_provider.get("bootstrap_retry_delay_seconds", 10)))
                last_bootstrap_error: Exception | None = None
                server_summary: dict[str, Any] | None = None
                network_stack: dict[str, Any] | None = None
                port_id: str | None = None
                for bootstrap_attempt in range(bootstrap_retry_attempts):
                    try:
                        set_worker_state(worker_state, "preparing")
                        client = SelectelClient(self._build_selectel_credentials(worker_provider))
                        network_stack = self._selectel_ensure_network_stack(client, region, worker_provider)
                        flavor_id = self._selectel_choose_flavor(client, region, worker_provider)
                        image_id = self._selectel_choose_image(client, region, worker_provider)
                        security_group_names = worker_provider.get("security_group_names") or [worker_provider.get("security_group_name") or "default"]
                        server = self._selectel_find_reusable_server(client, region, worker_provider, worker_state["index"] - 1)
                        created_here = False
                        if server is None:
                            server_name = self._selectel_name(
                                str(worker_provider.get("name_prefix") or "ipparser-sel"),
                                region,
                                f"w{worker_state['index']:02d}",
                            )
                            created = client.create_server(
                                region,
                                SelectelServerCreateSpec(
                                    name=server_name,
                                    image_id=image_id,
                                    flavor_id=flavor_id,
                                    network_id=network_stack["network_id"],
                                    security_group_ids=[str(name) for name in security_group_names if str(name).strip()],
                                    cloud_init=worker_provider.get("cloud_init") or DEFAULT_LISTENER_CLOUD_INIT,
                                    key_name=worker_provider.get("key_name"),
                                ),
                            )
                            server_id = str(created.get("id") or "").strip()
                            if not server_id:
                                raise SelectelError(f"Selectel create server returned no id: {created}")
                            created_here = True
                            server = self._selectel_wait_for_server(client, region, server_id, worker_provider)
                        else:
                            server = self._selectel_wait_for_server(client, region, str(server["id"]), worker_provider)

                        server_summary = client.extract_server_summary(server)
                        server_summary["region"] = region
                        server_summary["created_by_campaign"] = created_here
                        port_id = self._selectel_wait_for_port_id(client, region, str(server_summary["id"]), worker_provider)
                        last_bootstrap_error = None
                        break
                    except Exception as error:
                        last_bootstrap_error = error
                        if (
                            self._should_stop()
                            or provider_stop.is_set()
                            or bootstrap_attempt + 1 >= bootstrap_retry_attempts
                            or not self._is_retryable_selectel_worker_error(error)
                        ):
                            raise
                        set_worker_state(
                            worker_state,
                            "preparing",
                            extra={
                                "bootstrap_retry": {
                                    "attempt": bootstrap_attempt + 1,
                                    "attempts_total": bootstrap_retry_attempts,
                                    "last_error": parse_provider_error(error),
                                }
                            },
                        )
                        if self._stop_event.wait(bootstrap_retry_delay):
                            break
                if client is None or server_summary is None or network_stack is None or port_id is None:
                    raise last_bootstrap_error or RuntimeError("Selectel worker failed before server bootstrap completed")
                with self._lock:
                    worker_state["state"] = "running"
                    worker_state["server"] = server_summary
                    worker_state["network"] = network_stack
                    worker_state["port_id"] = port_id
                    self._write_state_locked()

                while not self._should_stop() and not provider_stop.is_set():
                    allocated = allocate_attempt(worker_state)
                    if allocated is None:
                        break
                    attempt_started_at = time.monotonic()
                    global_attempt_index, worker_attempt_index = allocated
                    attempt = {
                        "index": global_attempt_index,
                        "worker_index": worker_state["index"],
                        "worker_name": worker_state["name"],
                        "worker_attempt": worker_attempt_index,
                        "region": region,
                        "server_id": server_summary["id"],
                    }
                    try:
                        current_floating_ip = client.create_floating_ip(region)
                        current_floating_ip = client.associate_floating_ip(
                            region,
                            floating_ip_id=current_floating_ip.id,
                            port_id=port_id,
                        )
                    except Exception as error:
                        attempt["floating_ip_error"] = parse_provider_error(error)
                        append_attempt(worker_state, attempt)
                        set_worker_state(worker_state, "limit_reached", error=error)
                        return

                    candidate_ip = current_floating_ip.address
                    attempt["ip"] = candidate_ip
                    attempt["floating_ip_id"] = current_floating_ip.id
                    with self._lock:
                        worker_state["current_ip"] = candidate_ip
                        self._write_state_locked()

                    prefix_filter = evaluate_selectel_mobile_prefix_filter(candidate_ip, worker_provider)
                    if prefix_filter is not None and not prefix_filter["matched"]:
                        add_summary(worker_state, "filtered")
                        attempt["skip_reason"] = "prefix_filtered"
                        attempt["filter_result"] = prefix_filter
                        try:
                            attempt["cleanup"] = {"floating_ip": self._selectel_delete_floating_ip(client, region, current_floating_ip)}
                        except Exception as error:
                            attempt["cleanup_error"] = parse_provider_error(error)
                        current_floating_ip = None
                        append_attempt(worker_state, attempt)
                        if self._should_stop() or provider_stop.is_set() or provider_state["attempt_count"] >= max_attempts:
                            break
                        wait_for_minimum_elapsed(
                            attempt_started_at,
                            self._selectel_filtered_prefix_min_interval_seconds(worker_provider),
                        )
                        continue

                    attempt["local_ready_checks"] = wait_local_tcp(
                        candidate_ip,
                        timeout_seconds=int(worker_provider.get("local_ready_timeout", 180)),
                        poll_interval_seconds=int(worker_provider.get("local_ready_poll_interval", 5)),
                        stop_event=self._stop_event,
                    )
                    attempt["local_ready"] = any(check["ok"] for check in attempt["local_ready_checks"])
                    if self._should_stop() or provider_stop.is_set():
                        append_attempt(worker_state, attempt)
                        break
                    if not attempt["local_ready"]:
                        add_summary(worker_state, "infra_errors")
                        attempt["infrastructure_error"] = "Port 443 was not reachable from the local host."
                        append_attempt(worker_state, attempt)
                        if self._stop_on_local_failure(worker_provider):
                            set_worker_state(worker_state, "infra_failed", extra={"last_infra_error": {"ip": candidate_ip}})
                            return
                        attempt["cleanup"] = {"floating_ip": self._selectel_delete_floating_ip(client, region, current_floating_ip)}
                        current_floating_ip = None
                        continue

                    probe_slot_acquired = False
                    while not self._should_stop() and not provider_stop.is_set():
                        if probe_slots.acquire(timeout=1):
                            probe_slot_acquired = True
                            break
                    if not probe_slot_acquired:
                        append_attempt(worker_state, attempt)
                        break

                    try:
                        set_worker_state(worker_state, "probing")
                        job = self._submit_probe(
                            label=f"{provider_state['name']}-{worker_state['name']}-{worker_attempt_index:03d}",
                            agent_id=config["agent_id"],
                            candidate_ip=candidate_ip,
                            metadata={
                                "provider": "selectel_campaign",
                                "campaign": {
                                    "server_id": server_summary["id"],
                                    "floating_ip_id": current_floating_ip.id,
                                    "region": region,
                                    "worker": worker_state["name"],
                                },
                            },
                            checks=checks,
                            timeout_seconds=int(config.get("job_timeout_seconds", 900)),
                        )
                    except Exception as error:
                        attempt["probe_error"] = parse_provider_error(error)
                        append_attempt(worker_state, attempt)
                        if self._should_stop():
                            break
                        set_worker_state(worker_state, "probe_failed", error=error)
                        return
                    finally:
                        probe_slots.release()

                    attempt["agent_result"] = job
                    verdict = job.get("candidate_state")
                    append_attempt(worker_state, attempt)
                    if self._should_stop() or provider_stop.is_set():
                        break
                    if verdict == "accepted":
                        with self._lock:
                            worker_state["accepted_ips"].append(candidate_ip)
                            provider_state["accepted_ips"].append(candidate_ip)
                            worker_state["summary"]["accepted"] += 1
                            provider_state["summary"]["accepted"] += 1
                            worker_state["preserve_resource"] = True
                            self._write_state_locked()
                        if stop_on_accept:
                            provider_stop.set()
                        set_worker_state(worker_state, "completed")
                        return
                    if verdict != "rejected":
                        set_worker_state(
                            worker_state,
                            "probe_failed",
                            error={
                                "message": "Agent job finished without accepted/rejected candidate verdict.",
                                "job_id": job.get("job_id"),
                                "job_state": job.get("job_state"),
                                "candidate_state": verdict,
                            },
                        )
                        return

                    add_summary(worker_state, "agent_rejected")
                    attempt["cleanup"] = {"floating_ip": self._selectel_delete_floating_ip(client, region, current_floating_ip)}
                    current_floating_ip = None
                    set_worker_state(worker_state, "running")

                set_worker_state(worker_state, "stopped" if self._should_stop() or provider_stop.is_set() else "completed")
            except Exception as error:
                if self._should_stop():
                    set_worker_state(worker_state, "stopped", error=error)
                else:
                    set_worker_state(worker_state, "failed", error=error)
                    with self._lock:
                        self._log_locked(
                            "error",
                            "Selectel worker failed",
                            provider=provider_state["name"],
                            worker=worker_state["name"],
                            error=str(error),
                        )
            finally:
                if client is not None:
                    cleanup_worker_resources(client, worker_provider, worker_state, current_floating_ip)

        worker_threads: list[threading.Thread] = []
        for worker_index in range(parallel_workers):
            region = regions[worker_index % len(regions)]
            worker_state = {
                "index": worker_index + 1,
                "name": f"{region}-worker-{worker_index + 1}",
                "region": region,
                "zone_id": region,
                "state": "starting",
                "started_at": utcnow_iso(),
                "finished_at": None,
                "attempts": [],
                "accepted_ips": [],
                "attempt_count": 0,
                "server": {},
                "summary": {"attempts": 0, "accepted": 0, "agent_rejected": 0, "infra_errors": 0, "filtered": 0},
                "preserve_resource": False,
            }
            with self._lock:
                provider_state["workers"].append(worker_state)
                self._write_state_locked()
            thread = threading.Thread(
                target=worker_loop,
                args=(worker_state,),
                name=f"selectel-worker-{worker_index + 1}",
                daemon=True,
            )
            worker_threads.append(thread)
            thread.start()

        for thread in worker_threads:
            thread.join()

        worker_states = provider_state["workers"]
        if provider_state["summary"].get("accepted", 0) > 0:
            final_state = "completed"
        elif self._should_stop() or provider_stop.is_set():
            final_state = "stopped"
        elif any(worker["state"] == "failed" for worker in worker_states):
            final_state = "failed"
        elif any(worker["state"] == "probe_failed" for worker in worker_states):
            final_state = "probe_failed"
        elif any(worker["state"] == "infra_failed" for worker in worker_states):
            final_state = "infra_failed"
        elif any(worker["state"] == "limit_reached" for worker in worker_states):
            final_state = "limit_reached"
        else:
            final_state = "completed"
        self._finish_provider(provider_state, state=final_state)

    def _build_yandex_credentials(self, provider: dict[str, Any]) -> YandexCloudCredentials:
        fallback: YandexCloudCredentials | None = None
        folder_id = str(provider.get("folder_id", "")).strip()
        zone_id = str(provider.get("zone_id", "")).strip()
        subnet_id = str(provider.get("subnet_id", "")).strip()
        authorized_key = None
        iam_token = str(provider.get("iam_token", "")).strip() or None
        if provider.get("authorized_key_file"):
            authorized_key = YandexAuthorizedKey.from_file(provider["authorized_key_file"])
        if not folder_id or not zone_id or not subnet_id or (not iam_token and authorized_key is None):
            fallback = YandexCloudCredentials.from_env()
            if not folder_id:
                folder_id = fallback.folder_id
            if not zone_id:
                zone_id = fallback.zone_id
            if not subnet_id:
                subnet_id = fallback.subnet_id
            if not iam_token and authorized_key is None:
                authorized_key = fallback.authorized_key
                iam_token = fallback.iam_token

        if not iam_token and authorized_key is None:
            raise YandexCloudError("Yandex authorized key or IAM token is required")
        return YandexCloudCredentials(
            folder_id=folder_id,
            zone_id=zone_id,
            subnet_id=subnet_id,
            iam_token=iam_token,
            authorized_key=authorized_key,
            compute_base_url=provider.get("compute_base_url") or (fallback.compute_base_url if fallback else YANDEX_COMPUTE_API_BASE),
            operation_base_url=provider.get("operation_base_url") or (fallback.operation_base_url if fallback else YANDEX_OPERATION_API_BASE),
            standard_images_folder_id=provider.get("standard_images_folder_id") or (fallback.standard_images_folder_id if fallback else YANDEX_STANDARD_IMAGES_FOLDER_ID),
            iam_token_url=provider.get("iam_token_url") or (fallback.iam_token_url if fallback else YANDEX_IAM_TOKEN_URL),
        )

    @staticmethod
    def _yandex_zone_subnet_pairs(provider: dict[str, Any]) -> list[dict[str, str]]:
        pairs: list[dict[str, str]] = []
        for item in provider.get("zone_subnet_pairs", []) or []:
            zone_id = str(item.get("zone_id", "")).strip()
            subnet_id = str(item.get("subnet_id", "")).strip()
            if zone_id and subnet_id:
                pairs.append({"zone_id": zone_id, "subnet_id": subnet_id})
        if pairs:
            return pairs
        zone_id = str(provider.get("zone_id", "")).strip()
        subnet_id = str(provider.get("subnet_id", "")).strip()
        if zone_id and subnet_id:
            pairs.append({"zone_id": zone_id, "subnet_id": subnet_id})
        return pairs

    def _build_yandex_worker_provider(self, provider: dict[str, Any], worker_index: int) -> dict[str, Any]:
        worker_provider = copy.deepcopy(provider)
        zone_pairs = self._yandex_zone_subnet_pairs(provider)
        if zone_pairs:
            selected = zone_pairs[worker_index % len(zone_pairs)]
            worker_provider["zone_id"] = selected["zone_id"]
            worker_provider["subnet_id"] = selected["subnet_id"]
        return worker_provider

    def _yandex_worker_instance_name(self, provider: dict[str, Any], worker_index: int) -> str:
        parallel_workers = max(1, int(provider.get("parallel_workers", 1)))
        name_prefix = provider.get("name_prefix", "ipparser-yc")
        if parallel_workers > 1:
            return f"{name_prefix}-{worker_index + 1:02d}"
        return provider.get("instance_name", name_prefix)

    def _is_yandex_not_found_error(self, error: Exception) -> bool:
        if not isinstance(error, YandexCloudError):
            return False
        text = str(error).lower()
        return " 404 " in text and "not found" in text

    @staticmethod
    def _yandex_protection(provider: dict[str, Any]) -> tuple[set[str], set[str], set[str], set[str]]:
        protected_instance_ids = {str(value) for value in provider.get("protected_instance_ids", []) if str(value)}
        protected_instance_names = {str(value) for value in provider.get("protected_instance_names", []) if str(value)}
        protected_ips = {str(value) for value in provider.get("protected_ips", []) if str(value)}
        protected_address_ids = {str(value) for value in provider.get("protected_address_ids", []) if str(value)}
        return protected_instance_ids, protected_instance_names, protected_ips, protected_address_ids

    def _yandex_instance_public_ips(self, client: YandexCloudClient, instance: dict[str, Any]) -> set[str]:
        summary = client.extract_instance_summary(instance)
        return {str(ip) for ip in summary.get("public_ipv4", []) if ip}

    def _is_yandex_instance_protected(
        self,
        client: YandexCloudClient,
        provider: dict[str, Any],
        instance: dict[str, Any],
    ) -> bool:
        protected_instance_ids, protected_instance_names, protected_ips, protected_address_ids = self._yandex_protection(provider)
        instance_id = str(instance.get("id") or "")
        instance_name = str(instance.get("name") or "")
        if instance_id and instance_id in protected_instance_ids:
            return True
        if instance_name and instance_name in protected_instance_names:
            return True
        if self._yandex_instance_public_ips(client, instance) & protected_ips:
            return True
        raw_text = json.dumps(instance, ensure_ascii=False)
        return bool(protected_address_ids and any(address_id in raw_text for address_id in protected_address_ids))

    def _assert_yandex_instance_allowed(
        self,
        client: YandexCloudClient,
        provider: dict[str, Any],
        instance: dict[str, Any],
        *,
        action: str,
    ) -> None:
        if self._is_yandex_instance_protected(client, provider, instance):
            instance_id = instance.get("id")
            instance_name = instance.get("name")
            public_ips = sorted(self._yandex_instance_public_ips(client, instance))
            raise RuntimeError(
                f"Refusing to {action} protected Yandex instance {instance_id} "
                f"({instance_name}) with public IPs {public_ips}"
            )

    @staticmethod
    def _remember_yandex_protected_resource(provider: dict[str, Any], *, instance_id: str | None, ip: str | None) -> None:
        if instance_id:
            protected_instance_ids = list(provider.get("protected_instance_ids") or [])
            if instance_id not in {str(value) for value in protected_instance_ids}:
                protected_instance_ids.append(instance_id)
                provider["protected_instance_ids"] = protected_instance_ids
        if ip:
            protected_ips = list(provider.get("protected_ips") or [])
            if ip not in {str(value) for value in protected_ips}:
                protected_ips.append(ip)
                provider["protected_ips"] = protected_ips

    @staticmethod
    def _yandex_filtered_prefix_min_interval_seconds(provider: dict[str, Any]) -> float:
        raw_value = provider.get("filtered_prefix_min_interval_seconds", YANDEX_FILTERED_PREFIX_MIN_INTERVAL_SECONDS)
        try:
            value = float(raw_value)
        except (TypeError, ValueError):
            value = YANDEX_FILTERED_PREFIX_MIN_INTERVAL_SECONDS
        return max(0.0, value)

    def _load_runtime_campaign_config(self) -> dict[str, Any] | None:
        with self._lock:
            config_path = self._state.get("config_path")
        if not config_path:
            return None
        try:
            return json.loads(Path(str(config_path)).read_text(encoding="utf-8"))
        except Exception:
            return None

    def _current_yandex_filtered_prefix_min_interval_seconds(self, provider: dict[str, Any]) -> float:
        runtime_config = self._load_runtime_campaign_config()
        runtime_provider = runtime_config.get("yandex") if isinstance(runtime_config, dict) else None
        if isinstance(runtime_provider, dict):
            runtime_provider_name = str(runtime_provider.get("name") or "yandex").strip() or "yandex"
            provider_name = str(provider.get("name") or "yandex").strip() or "yandex"
            if runtime_provider_name == provider_name:
                return self._yandex_filtered_prefix_min_interval_seconds(runtime_provider)
        return self._yandex_filtered_prefix_min_interval_seconds(provider)

    @staticmethod
    def _is_retryable_yandex_worker_error(error: Exception) -> bool:
        if isinstance(error, (requests.exceptions.ConnectionError, requests.exceptions.Timeout)):
            return True
        text = str(error).lower()
        retryable_fragments = (
            "connection aborted",
            "remote end closed connection without response",
            "connection reset by peer",
            "server disconnected",
            "read timed out",
            "timed out",
            "cancelled received from server",
            "canceled received from server",
        )
        if any(fragment in text for fragment in retryable_fragments):
            return True
        if isinstance(error, YandexCloudError):
            retryable_codes = (' 429 ', ' 499 ', ' 500 ', ' 502 ', ' 503 ', ' 504 ')
            retryable_operation_errors = (
                '"code": 8',
                "'code': 8",
                "resource_exhausted",
                "quota limit",
                "quota exceeded",
            )
            return any(code in text for code in retryable_codes) or any(
                fragment in text for fragment in retryable_operation_errors
            )
        return False

    def _find_reusable_yandex_instance(
        self,
        client: YandexCloudClient,
        provider: dict[str, Any],
        worker_index: int,
    ) -> dict[str, Any] | None:
        if provider.get("reuse_existing_instances", True) is False:
            return None

        instance_name = self._yandex_worker_instance_name(provider, worker_index)
        zone_id = str(provider.get("zone_id", "")).strip()
        folder_id = provider.get("folder_id")
        candidates: list[dict[str, Any]] = []
        for instance in client.list_instances(folder_id=folder_id):
            if instance.get("name") != instance_name:
                continue
            if zone_id and instance.get("zoneId") != zone_id:
                continue
            if self._is_yandex_instance_protected(client, provider, instance):
                continue
            status = str(instance.get("status") or "").upper()
            if status not in {"RUNNING", "STARTING"}:
                continue
            candidates.append(instance)
        if not candidates:
            return None
        candidates.sort(key=lambda item: str(item.get("createdAt") or ""), reverse=True)
        return client.get_instance(candidates[0]["id"])

    def _resolve_yandex_instance(
        self,
        client: YandexCloudClient,
        provider: dict[str, Any],
        worker_index: int = 0,
    ) -> tuple[dict[str, Any], bool]:
        instance_ids = provider.get("instance_ids") or []
        instance_id = None
        if worker_index < len(instance_ids):
            instance_id = instance_ids[worker_index]
        if instance_id is None and worker_index == 0:
            instance_id = provider.get("instance_id")
        if instance_id:
            try:
                instance = client.get_instance(instance_id)
                self._assert_yandex_instance_allowed(client, provider, instance, action="use")
                return instance, False
            except Exception as error:
                if not self._is_yandex_not_found_error(error):
                    raise

        reusable_instance = self._find_reusable_yandex_instance(client, provider, worker_index)
        if reusable_instance is not None:
            self._assert_yandex_instance_allowed(client, provider, reusable_instance, action="reuse")
            return reusable_instance, False

        instance_name = self._yandex_worker_instance_name(provider, worker_index)
        parallel_workers = max(1, int(provider.get("parallel_workers", 1)))
        hostname = provider.get("hostname")
        if hostname and parallel_workers > 1:
            hostname = f"{hostname}-{worker_index + 1:02d}"
        image = {"id": provider["image_id"]} if provider.get("image_id") else client.get_latest_image_by_family(
            provider.get("image_family", "ubuntu-2404-lts")
        )
        spec = InstanceCreateSpec(
            name=instance_name,
            zone_id=provider["zone_id"],
            subnet_id=provider["subnet_id"],
            image_id=image["id"],
            cores=int(provider.get("cores", 2)),
            memory_gb=int(provider.get("memory_gb", 2)),
            disk_gb=int(provider.get("disk_gb", 15)),
            core_fraction=int(provider.get("core_fraction", 20)),
            platform_id=provider.get("platform_id", "standard-v3"),
            hostname=hostname,
            cloud_init=provider.get("cloud_init") or DEFAULT_LISTENER_CLOUD_INIT,
        )
        create_operation = client.create_instance(spec)
        create_result = client.wait_operation(create_operation["id"], timeout_seconds=int(provider.get("operation_timeout", 900)))
        instance_id = (create_result.get("metadata") or {}).get("instanceId") or (create_operation.get("metadata") or {}).get("instanceId")
        if not instance_id:
            raise RuntimeError(f"Could not resolve Yandex instance ID from create operation: {create_result}")
        return client.get_instance(instance_id), True

    def _delete_yandex_instance(self, client: YandexCloudClient, provider: dict[str, Any], instance_id: str) -> dict[str, Any]:
        instance = client.get_instance(instance_id)
        self._assert_yandex_instance_allowed(client, provider, instance, action="delete")
        delete_operation = client.delete_instance(instance_id)
        delete_result = client.wait_operation(delete_operation["id"], timeout_seconds=int(provider.get("operation_timeout", 900)))
        return {"delete_operation": delete_operation, "delete_result": delete_result}

    def _run_yandex(self, provider: dict[str, Any], config: dict[str, Any]) -> None:
        provider_state = {
            "name": provider.get("name", "yandex"),
            "type": "yandex",
            "state": "running",
            "started_at": utcnow_iso(),
            "finished_at": None,
            "attempts": [],
            "accepted_ips": [],
            "attempt_count": 0,
            "instance": {},
            "workers": [],
            "preserve_resource": False,
            "summary": {"attempts": 0, "accepted": 0, "agent_rejected": 0, "infra_errors": 0, "filtered": 0},
        }
        with self._lock:
            self._state["phase"] = provider_state["name"]
            self._add_provider_locked(provider_state)
            self._log_locked("info", "Starting Yandex rotation", provider=provider_state["name"])

        checks = self._build_checks(config)
        max_attempts = int(provider.get("max_attempts", 200))
        zone_pairs = self._yandex_zone_subnet_pairs(provider)
        parallel_workers = max(1, int(provider.get("parallel_workers", len(zone_pairs) or 1)))
        stop_on_accept = bool(provider.get("stop_on_accept", True))
        provider_stop = threading.Event()
        probe_concurrency = max(1, int(config.get("max_concurrent_agent_probes", 1)))
        probe_slots = threading.Semaphore(probe_concurrency)

        def set_worker_state(
            worker_state: dict[str, Any],
            state: str,
            *,
            error: Exception | dict[str, Any] | None = None,
            extra: dict[str, Any] | None = None,
        ) -> None:
            with self._lock:
                worker_state["state"] = state
                worker_state["finished_at"] = utcnow_iso()
                if isinstance(error, Exception):
                    worker_state["error"] = parse_provider_error(error)
                elif error is not None:
                    worker_state["error"] = error
                if extra:
                    worker_state.update(extra)
                provider_state["preserve_resource"] = bool(
                    provider_state.get("preserve_resource", False) or worker_state.get("preserve_resource", False)
                )
                self._write_state_locked()

        def allocate_attempt(worker_state: dict[str, Any]) -> tuple[int, int] | None:
            with self._lock:
                if self._should_stop() or provider_stop.is_set():
                    return None
                if provider_state["attempt_count"] >= max_attempts:
                    return None
                provider_state["attempt_count"] += 1
                provider_state["summary"]["attempts"] = provider_state["attempt_count"]
                worker_state["attempt_count"] += 1
                worker_state["summary"]["attempts"] = worker_state["attempt_count"]
                self._write_state_locked()
                return provider_state["attempt_count"], worker_state["attempt_count"]

        def append_attempt(worker_state: dict[str, Any], attempt: dict[str, Any]) -> None:
            with self._lock:
                worker_state["attempts"].append(attempt)
                provider_state["attempts"].append(attempt)
                self._write_state_locked()

        def add_summary(worker_state: dict[str, Any], key: str, delta: int = 1) -> None:
            with self._lock:
                worker_state["summary"][key] = int(worker_state["summary"].get(key, 0)) + delta
                provider_state["summary"][key] = int(provider_state["summary"].get(key, 0)) + delta
                self._write_state_locked()

        def retry_yandex_worker_action(
            worker_state: dict[str, Any],
            action_name: str,
            action: Any,
            *,
            candidate_ip: str | None = None,
        ) -> Any:
            retry_count = 0
            while True:
                try:
                    return action()
                except Exception as error:
                    if not self._is_retryable_yandex_worker_error(error) or self._should_stop() or provider_stop.is_set():
                        raise
                    retry_count += 1
                    error_payload = parse_provider_error(error)
                    with self._lock:
                        worker_state["last_retryable_error"] = {
                            "action": action_name,
                            "retry_count": retry_count,
                            "retry_delay_seconds": YANDEX_TRANSIENT_RETRY_DELAY_SECONDS,
                            "ip": candidate_ip,
                            "error": error_payload,
                        }
                        self._write_state_locked()
                        self._log_locked(
                            "warning",
                            "Yandex worker hit a transient error and will retry",
                            provider=provider_state["name"],
                            worker=worker_state["name"],
                            action=action_name,
                            ip=candidate_ip,
                            retry_count=retry_count,
                            retry_delay_seconds=YANDEX_TRANSIENT_RETRY_DELAY_SECONDS,
                            error=error_payload,
                        )
                    time.sleep(YANDEX_TRANSIENT_RETRY_DELAY_SECONDS)

        def add_yandex_public_ipv4_with_retry(
            *,
            client: YandexCloudClient,
            worker_state: dict[str, Any],
            worker_provider: dict[str, Any],
            current_instance: dict[str, Any],
            internal_ip: str,
            action_name: str,
            candidate_ip: str | None = None,
        ) -> dict[str, Any]:
            def add_and_wait() -> dict[str, Any]:
                add_operation = client.add_one_to_one_nat(current_instance["id"], internal_address=internal_ip)
                add_result = client.wait_operation(
                    add_operation["id"],
                    timeout_seconds=int(worker_provider.get("operation_timeout", 900)),
                )
                return {"add_operation": add_operation, "add_result": add_result}

            return retry_yandex_worker_action(
                worker_state,
                action_name,
                add_and_wait,
                candidate_ip=candidate_ip,
            )

        def rotate_yandex_public_ipv4(
            *,
            client: YandexCloudClient,
            worker_state: dict[str, Any],
            worker_provider: dict[str, Any],
            current_instance: dict[str, Any],
            internal_ip: str,
            created_here: bool,
            attempt: dict[str, Any],
        ) -> dict[str, Any]:
            self._assert_yandex_instance_allowed(
                client,
                worker_provider,
                current_instance,
                action="rotate public IPv4 on",
            )
            remove_operation = retry_yandex_worker_action(
                worker_state,
                "remove_one_to_one_nat",
                lambda: client.remove_one_to_one_nat(current_instance["id"], internal_address=internal_ip),
                candidate_ip=attempt.get("ip"),
            )
            remove_result = retry_yandex_worker_action(
                worker_state,
                "wait_remove_one_to_one_nat",
                lambda: client.wait_operation(
                    remove_operation["id"],
                    timeout_seconds=int(worker_provider.get("operation_timeout", 900)),
                ),
                candidate_ip=attempt.get("ip"),
            )
            add_record = add_yandex_public_ipv4_with_retry(
                client=client,
                worker_state=worker_state,
                worker_provider=worker_provider,
                current_instance=current_instance,
                internal_ip=internal_ip,
                action_name="add_one_to_one_nat",
                candidate_ip=attempt.get("ip"),
            )
            rotated_instance = retry_yandex_worker_action(
                worker_state,
                "get_instance_after_rotate",
                lambda: client.get_instance(current_instance["id"]),
                candidate_ip=attempt.get("ip"),
            )
            attempt["rotate"] = {
                "remove_operation": remove_operation,
                "remove_result": remove_result,
                "add_operation": add_record["add_operation"],
                "add_result": add_record["add_result"],
                "next_public_ipv4": client.get_instance_public_ipv4(rotated_instance),
            }
            with self._lock:
                worker_state["instance"] = client.extract_instance_summary(rotated_instance)
                worker_state["instance"]["created_by_campaign"] = created_here
                if worker_state["index"] == 1:
                    provider_state["instance"] = worker_state["instance"]
                self._write_state_locked()
            return rotated_instance

        def worker_loop(worker_state: dict[str, Any]) -> None:
            client: YandexCloudClient | None = None
            current_instance: dict[str, Any] | None = None
            worker_provider = self._build_yandex_worker_provider(provider, worker_state["index"] - 1)
            try:
                bootstrap_retry_attempts = max(1, int(worker_provider.get("bootstrap_retry_attempts", 5)))
                bootstrap_retry_delay = max(1, int(worker_provider.get("bootstrap_retry_delay_seconds", 5)))
                created_here = False
                last_bootstrap_error: Exception | None = None
                for bootstrap_attempt in range(bootstrap_retry_attempts):
                    try:
                        client = YandexCloudClient(self._build_yandex_credentials(worker_provider))
                        current_instance, created_here = self._resolve_yandex_instance(
                            client,
                            worker_provider,
                            worker_state["index"] - 1,
                        )
                        last_bootstrap_error = None
                        break
                    except Exception as error:
                        last_bootstrap_error = error
                        if bootstrap_attempt + 1 >= bootstrap_retry_attempts or not (
                            "503" in str(error) or self._is_retryable_yandex_worker_error(error)
                        ):
                            raise
                        with self._lock:
                            worker_state["bootstrap_retry"] = {
                                "attempt": bootstrap_attempt + 1,
                                "attempts_total": bootstrap_retry_attempts,
                                "last_error": parse_provider_error(error),
                            }
                            self._write_state_locked()
                        time.sleep(bootstrap_retry_delay)
                if current_instance is None:
                    raise last_bootstrap_error or RuntimeError("Yandex worker failed before instance bootstrap completed")
                with self._lock:
                    worker_state["state"] = "running"
                    worker_state["instance"] = client.extract_instance_summary(current_instance)
                    worker_state["instance"]["created_by_campaign"] = created_here
                    if worker_state["index"] == 1:
                        provider_state["instance"] = worker_state["instance"]
                    self._write_state_locked()

                    if not client.get_instance_public_ipv4(current_instance):
                        self._assert_yandex_instance_allowed(
                            client,
                            worker_provider,
                            current_instance,
                            action="attach public IPv4 to",
                        )
                        internal_address = client.get_instance_internal_ipv4(current_instance)
                        if not internal_address:
                            raise RuntimeError(f"Yandex instance {current_instance.get('id')} has no internal IPv4")
                        attach_record = add_yandex_public_ipv4_with_retry(
                            client=client,
                            worker_state=worker_state,
                            worker_provider=worker_provider,
                            current_instance=current_instance,
                            internal_ip=internal_address,
                            action_name="initial_add_one_to_one_nat",
                        )
                        current_instance = retry_yandex_worker_action(
                            worker_state,
                            "get_instance_after_initial_attach",
                            lambda: client.get_instance(current_instance["id"]),
                        )
                        with self._lock:
                            worker_state["instance"] = client.extract_instance_summary(current_instance)
                        worker_state["instance"]["created_by_campaign"] = created_here
                        worker_state["instance"]["initial_attach"] = {
                            "add_operation": attach_record["add_operation"],
                            "add_result": attach_record["add_result"],
                            "public_ipv4": client.get_instance_public_ipv4(current_instance),
                        }
                        if worker_state["index"] == 1:
                            provider_state["instance"] = worker_state["instance"]
                        self._write_state_locked()

                while not self._should_stop() and not provider_stop.is_set():
                    allocated = allocate_attempt(worker_state)
                    if allocated is None:
                        break
                    global_attempt_index, worker_attempt_index = allocated
                    attempt_started_at = time.monotonic()
                    candidate_ip = client.get_instance_public_ipv4(current_instance)
                    internal_ip = client.get_instance_internal_ipv4(current_instance)
                    if not candidate_ip and internal_ip:
                        recovery_record = add_yandex_public_ipv4_with_retry(
                            client=client,
                            worker_state=worker_state,
                            worker_provider=worker_provider,
                            current_instance=current_instance,
                            internal_ip=internal_ip,
                            action_name="recover_missing_public_ipv4",
                        )
                        current_instance = retry_yandex_worker_action(
                            worker_state,
                            "get_instance_after_public_ipv4_recovery",
                            lambda: client.get_instance(current_instance["id"]),
                        )
                        candidate_ip = client.get_instance_public_ipv4(current_instance)
                        worker_state["last_public_ipv4_recovery"] = recovery_record
                    if not candidate_ip or not internal_ip:
                        raise RuntimeError(f"Yandex instance {current_instance.get('id')} has no public/internal IPv4")

                    attempt = {
                        "index": global_attempt_index,
                        "worker_index": worker_state["index"],
                        "worker_name": worker_state["name"],
                        "worker_attempt": worker_attempt_index,
                        "instance_id": current_instance["id"],
                        "ip": candidate_ip,
                    }
                    prefix_filter = evaluate_yandex_mobile_prefix_filter(candidate_ip, worker_provider)
                    if prefix_filter is not None and not prefix_filter["matched"]:
                        add_summary(worker_state, "filtered")
                        attempt["skip_reason"] = "prefix_filtered"
                        attempt["filter_result"] = prefix_filter
                        append_attempt(worker_state, attempt)
                        if self._should_stop() or provider_stop.is_set() or provider_state["attempt_count"] >= max_attempts:
                            break
                        filter_delay_seconds = wait_for_minimum_elapsed(
                            attempt_started_at,
                            self._current_yandex_filtered_prefix_min_interval_seconds(provider),
                        )
                        if filter_delay_seconds > 0:
                            attempt["filter_delay_seconds"] = round(filter_delay_seconds, 3)
                        current_instance = rotate_yandex_public_ipv4(
                            client=client,
                            worker_state=worker_state,
                            worker_provider=worker_provider,
                            current_instance=current_instance,
                            internal_ip=internal_ip,
                            created_here=created_here,
                            attempt=attempt,
                        )
                        continue
                    attempt["local_ready_checks"] = wait_local_tcp(
                        candidate_ip,
                        timeout_seconds=int(worker_provider.get("local_ready_timeout", 90)),
                        poll_interval_seconds=int(worker_provider.get("local_ready_poll_interval", 5)),
                    )
                    attempt["local_ready"] = any(check["ok"] for check in attempt["local_ready_checks"])
                    if not attempt["local_ready"]:
                        add_summary(worker_state, "infra_errors")
                        attempt["infrastructure_error"] = "Port 443 was not reachable from the local host."
                        append_attempt(worker_state, attempt)
                        if self._stop_on_local_failure(worker_provider):
                            detail = None
                            if attempt.get("local_ready_checks"):
                                detail = attempt["local_ready_checks"][-1].get("detail")
                            if worker_provider.get("preserve_on_local_failure", True):
                                worker_state["preserve_resource"] = True
                            set_worker_state(
                                worker_state,
                                "infra_failed",
                                extra={
                                    "last_infra_error": {
                                        "message": "Local port 443 readiness check failed; current IP preserved for inspection.",
                                        "ip": candidate_ip,
                                        "detail": detail,
                                    }
                                },
                            )
                            with self._lock:
                                self._log_locked(
                                    "error",
                                    "Yandex worker stopped on local readiness failure",
                                    provider=provider_state["name"],
                                    worker=worker_state["name"],
                                    ip=candidate_ip,
                                    detail=detail,
                            )
                            return
                        continue

                    probe_queue_started_at = time.monotonic()
                    probe_queue_started_iso = utcnow_iso()
                    with self._lock:
                        worker_state["state"] = "waiting_probe_slot"
                        worker_state["probe_queue"] = {
                            "queued_at": probe_queue_started_iso,
                            "queue_limit": probe_concurrency,
                        }
                        self._write_state_locked()

                    probe_slot_acquired = False
                    while not self._should_stop() and not provider_stop.is_set():
                        if probe_slots.acquire(timeout=1):
                            probe_slot_acquired = True
                            break

                    if not probe_slot_acquired:
                        attempt["probe_error"] = {
                            "message": "Probe request was not submitted because the campaign stopped while waiting for an agent slot."
                        }
                        attempt["probe_queue"] = {
                            "queued_at": probe_queue_started_iso,
                            "wait_seconds": round(max(0.0, time.monotonic() - probe_queue_started_at), 3),
                            "queue_limit": probe_concurrency,
                        }
                        append_attempt(worker_state, attempt)
                        if worker_provider.get("preserve_on_probe_cancel", False):
                            worker_state["preserve_resource"] = True
                        set_worker_state(
                            worker_state,
                            "stopped",
                            extra={
                                "last_probe_error": {
                                    **attempt["probe_error"],
                                    "ip": candidate_ip,
                                }
                            },
                        )
                        return

                    attempt["probe_queue"] = {
                        "queued_at": probe_queue_started_iso,
                        "started_at": utcnow_iso(),
                        "wait_seconds": round(max(0.0, time.monotonic() - probe_queue_started_at), 3),
                        "queue_limit": probe_concurrency,
                    }
                    with self._lock:
                        worker_state["state"] = "probing"
                        worker_state["probe_queue"] = attempt["probe_queue"]
                        self._write_state_locked()

                    try:
                        try:
                            job = retry_yandex_worker_action(
                                worker_state,
                                "submit_probe",
                                lambda: self._submit_probe(
                                    label=f"{provider_state['name']}-{worker_state['name']}-{worker_attempt_index:03d}",
                                    agent_id=config["agent_id"],
                                    candidate_ip=candidate_ip,
                                    metadata={
                                        "provider": "yandex_campaign",
                                        "campaign": {
                                            "instance_id": current_instance["id"],
                                            "zone_id": worker_provider["zone_id"],
                                            "subnet_id": worker_provider["subnet_id"],
                                            "worker": worker_state["name"],
                                        },
                                    },
                                    checks=checks,
                                    timeout_seconds=int(config.get("job_timeout_seconds", 900)),
                                ),
                                candidate_ip=candidate_ip,
                            )
                        finally:
                            probe_slots.release()
                            with self._lock:
                                worker_state.pop("probe_queue", None)
                                if worker_state.get("state") in {"waiting_probe_slot", "probing"}:
                                    worker_state["state"] = "running"
                                self._write_state_locked()
                    except Exception as error:
                        attempt["probe_error"] = parse_provider_error(error)
                        append_attempt(worker_state, attempt)
                        if worker_provider.get("preserve_on_probe_failure", True):
                            worker_state["preserve_resource"] = True
                        set_worker_state(
                            worker_state,
                            "probe_failed",
                            extra={
                                "last_probe_error": {
                                    **attempt["probe_error"],
                                    "ip": candidate_ip,
                                }
                            },
                        )
                        with self._lock:
                            self._log_locked(
                                "error",
                                "Yandex worker stopped because agent did not return a usable verdict",
                                provider=provider_state["name"],
                                worker=worker_state["name"],
                                ip=candidate_ip,
                                error=attempt["probe_error"],
                            )
                        return

                    attempt["agent_result"] = job
                    verdict = job.get("candidate_state")
                    if verdict == "accepted":
                        preserved_resource = {
                            "timestamp": utcnow_iso(),
                            "instance_id": current_instance["id"],
                            "instance_name": current_instance.get("name"),
                            "zone_id": worker_provider["zone_id"],
                            "subnet_id": worker_provider["subnet_id"],
                            "ip": candidate_ip,
                            "job_id": job.get("job_id"),
                            "worker": worker_state["name"],
                        }
                        attempt["preserved"] = preserved_resource
                        with self._lock:
                            worker_state["accepted_ips"].append(candidate_ip)
                            provider_state["accepted_ips"].append(candidate_ip)
                            provider_state["preserve_resource"] = True
                            worker_state.setdefault("preserved_resources", []).append(preserved_resource)
                            worker_state["summary"]["accepted"] += 1
                            provider_state["summary"]["accepted"] += 1
                            self._write_state_locked()
                        append_attempt(worker_state, attempt)
                        if stop_on_accept:
                            worker_state["preserve_resource"] = True
                            set_worker_state(worker_state, "completed")
                            provider_stop.set()
                            return
                        self._remember_yandex_protected_resource(
                            worker_provider,
                            instance_id=str(current_instance["id"]),
                            ip=str(candidate_ip),
                        )
                        worker_state["replacement_count"] = int(worker_state.get("replacement_count", 0)) + 1
                        replacement_prefix = provider.get("replacement_name_prefix") or provider.get("name_prefix", "ipparser-yc")
                        worker_provider["name_prefix"] = (
                            f"{replacement_prefix}-cont-{worker_state['index']:02d}-"
                            f"{worker_state['replacement_count']:03d}"
                        )
                        worker_provider["instance_ids"] = []
                        worker_provider.pop("instance_id", None)
                        worker_provider["reuse_existing_instances"] = False
                        set_worker_state(worker_state, "replacing_after_accept")
                        current_instance, created_here = self._resolve_yandex_instance(
                            client,
                            worker_provider,
                            worker_state["index"] - 1,
                        )
                        if not client.get_instance_public_ipv4(current_instance):
                            self._assert_yandex_instance_allowed(
                                client,
                                worker_provider,
                                current_instance,
                                action="attach public IPv4 to replacement",
                            )
                            replacement_internal_address = client.get_instance_internal_ipv4(current_instance)
                            if not replacement_internal_address:
                                raise RuntimeError(f"Yandex replacement instance {current_instance.get('id')} has no internal IPv4")
                            add_yandex_public_ipv4_with_retry(
                                client=client,
                                worker_state=worker_state,
                                worker_provider=worker_provider,
                                current_instance=current_instance,
                                internal_ip=replacement_internal_address,
                                action_name="replacement_add_one_to_one_nat",
                            )
                            current_instance = retry_yandex_worker_action(
                                worker_state,
                                "get_replacement_after_initial_attach",
                                lambda: client.get_instance(current_instance["id"]),
                            )
                        with self._lock:
                            worker_state["instance"] = client.extract_instance_summary(current_instance)
                            worker_state["instance"]["created_by_campaign"] = created_here
                            if worker_state["index"] == 1:
                                provider_state["instance"] = worker_state["instance"]
                            self._write_state_locked()
                        set_worker_state(worker_state, "running")
                        continue

                    if verdict != "rejected":
                        attempt["probe_error"] = {
                            "message": "Agent job finished without accepted/rejected candidate verdict.",
                            "job_id": job.get("job_id"),
                            "job_state": job.get("job_state"),
                            "candidate_state": verdict,
                        }
                        append_attempt(worker_state, attempt)
                        if worker_provider.get("preserve_on_probe_failure", True):
                            worker_state["preserve_resource"] = True
                        set_worker_state(
                            worker_state,
                            "probe_failed",
                            extra={
                                "last_probe_error": {
                                    **attempt["probe_error"],
                                    "ip": candidate_ip,
                                }
                            },
                        )
                        with self._lock:
                            self._log_locked(
                                "error",
                                "Yandex worker stopped because agent returned no final verdict",
                                provider=provider_state["name"],
                                worker=worker_state["name"],
                                ip=candidate_ip,
                                error=attempt["probe_error"],
                            )
                        return

                    add_summary(worker_state, "agent_rejected")
                    append_attempt(worker_state, attempt)
                    if self._should_stop() or provider_stop.is_set() or provider_state["attempt_count"] >= max_attempts:
                        break

                    current_instance = rotate_yandex_public_ipv4(
                        client=client,
                        worker_state=worker_state,
                        worker_provider=worker_provider,
                        current_instance=current_instance,
                        internal_ip=internal_ip,
                        created_here=created_here,
                        attempt=attempt,
                    )

                terminal_state = "stopped" if self._should_stop() or provider_stop.is_set() else "completed"
                if worker_state["state"] == "running":
                    set_worker_state(worker_state, terminal_state)
            except Exception as error:
                set_worker_state(worker_state, "failed", error=error)
                with self._lock:
                    self._log_locked(
                        "error",
                        "Yandex worker failed",
                        provider=provider_state["name"],
                        worker=worker_state["name"],
                        error=str(error),
                    )
            finally:
                if (
                    client is not None
                    and worker_provider.get("delete_instance_on_finish")
                    and worker_state.get("instance", {}).get("created_by_campaign")
                    and worker_state.get("instance", {}).get("id")
                    and worker_state["summary"].get("accepted", 0) == 0
                    and not worker_state.get("preserve_resource", False)
                ):
                    try:
                        cleanup = self._delete_yandex_instance(client, worker_provider, worker_state["instance"]["id"])
                        with self._lock:
                            worker_state["instance"]["cleanup"] = cleanup
                            if worker_state["index"] == 1:
                                provider_state["instance"] = worker_state["instance"]
                            self._write_state_locked()
                    except Exception as error:
                        with self._lock:
                            worker_state["instance"]["cleanup_error"] = parse_provider_error(error)
                            if worker_state["index"] == 1:
                                provider_state["instance"] = worker_state["instance"]
                            self._write_state_locked()

        worker_threads: list[threading.Thread] = []
        for worker_index in range(parallel_workers):
            worker_provider = self._build_yandex_worker_provider(provider, worker_index)
            worker_state = {
                "index": worker_index + 1,
                "name": f"{worker_provider.get('zone_id', 'zone')}-worker-{worker_index + 1}",
                "zone_id": worker_provider.get("zone_id"),
                "subnet_id": worker_provider.get("subnet_id"),
                "state": "starting",
                "started_at": utcnow_iso(),
                "finished_at": None,
                "attempts": [],
                "accepted_ips": [],
                "attempt_count": 0,
                "instance": {},
                "preserve_resource": False,
                "summary": {"attempts": 0, "accepted": 0, "agent_rejected": 0, "infra_errors": 0, "filtered": 0},
            }
            with self._lock:
                provider_state["workers"].append(worker_state)
                self._write_state_locked()
            thread = threading.Thread(
                target=worker_loop,
                args=(worker_state,),
                name=f"yandex-worker-{worker_index + 1}",
                daemon=True,
            )
            worker_threads.append(thread)
            thread.start()

        for thread in worker_threads:
            thread.join()

        worker_states = provider_state["workers"]
        if provider_state["summary"].get("accepted", 0) > 0:
            final_state = "completed"
        elif self._should_stop():
            final_state = "stopped"
        elif worker_states and all(worker["state"] == "infra_failed" for worker in worker_states):
            final_state = "infra_failed"
        elif worker_states and all(worker["state"] in {"infra_failed", "probe_failed"} for worker in worker_states):
            final_state = "probe_failed" if any(worker["state"] == "probe_failed" for worker in worker_states) else "infra_failed"
        elif any(worker["state"] == "failed" for worker in worker_states):
            final_state = "failed"
        elif any(worker["state"] == "limit_reached" for worker in worker_states):
            final_state = "limit_reached"
        else:
            final_state = "completed"
        self._finish_provider(provider_state, state=final_state)
