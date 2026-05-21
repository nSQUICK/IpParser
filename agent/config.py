from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(slots=True)
class AgentSettings:
    server_url: str
    agent_id: str
    token: str
    mobile_interface: str | None
    log_file: Path
    install_dir: Path
    version: str
    poll_interval_seconds: int = 10
    heartbeat_interval_seconds: int = 60
    control_interval_seconds: int = 5
    task_limit: int = 16
    probe_workers: int = 16
    verify_tls: bool = True

    @classmethod
    def from_env(cls) -> "AgentSettings":
        task_limit = max(1, int(os.getenv("IPPARSER_TASK_LIMIT", "16")))
        probe_workers = max(1, int(os.getenv("IPPARSER_PROBE_WORKERS", str(task_limit))))
        return cls(
            server_url=os.getenv("IPPARSER_SERVER_URL", "http://127.0.0.1:8000").rstrip("/"),
            agent_id=os.getenv("IPPARSER_AGENT_ID", "android-node-1"),
            token=os.getenv("IPPARSER_AGENT_TOKEN", "change-agent-token"),
            mobile_interface=os.getenv("IPPARSER_MOBILE_INTERFACE"),
            log_file=Path(os.getenv("IPPARSER_AGENT_LOG", "/data/local/tmp/ipparser-agent.log")),
            install_dir=Path(os.getenv("IPPARSER_AGENT_HOME", Path(__file__).resolve().parents[1])),
            version=os.getenv("IPPARSER_AGENT_VERSION", "dev"),
            poll_interval_seconds=int(os.getenv("IPPARSER_POLL_INTERVAL", "10")),
            heartbeat_interval_seconds=int(os.getenv("IPPARSER_HEARTBEAT_INTERVAL", "60")),
            control_interval_seconds=int(os.getenv("IPPARSER_CONTROL_INTERVAL", "5")),
            task_limit=task_limit,
            probe_workers=probe_workers,
            verify_tls=os.getenv("IPPARSER_VERIFY_TLS", "1") not in {"0", "false", "False"},
        )
