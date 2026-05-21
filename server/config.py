from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(slots=True)
class ServerSettings:
    database_path: Path
    admin_token: str
    agent_token: str
    public_base_url: str
    campaign_config_path: Path
    campaign_state_path: Path
    title: str = "IP Parser Coordinator"

    @classmethod
    def from_env(cls) -> "ServerSettings":
        return cls(
            database_path=Path(os.getenv("IPPARSER_DB_PATH", "ipparser.sqlite3")).resolve(),
            admin_token=os.getenv("IPPARSER_ADMIN_TOKEN", "change-admin-token"),
            agent_token=os.getenv("IPPARSER_AGENT_TOKEN", "change-agent-token"),
            public_base_url=os.getenv("IPPARSER_PUBLIC_BASE_URL", "http://127.0.0.1:8000").rstrip("/"),
            campaign_config_path=Path(os.getenv("IPPARSER_CAMPAIGN_CONFIG_PATH", "secrets/campaign-config.json")).resolve(),
            campaign_state_path=Path(os.getenv("IPPARSER_CAMPAIGN_STATE_PATH", "output/campaign-state.json")).resolve(),
        )
