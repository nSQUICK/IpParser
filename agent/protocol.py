from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any


def parse_datetime(value: str | datetime | None) -> datetime | None:
    if value is None or isinstance(value, datetime):
        return value
    normalized = value.replace("Z", "+00:00")
    return datetime.fromisoformat(normalized)


class TaskType(str, Enum):
    PING = "ping"
    TCP = "tcp"
    HTTP = "http"


class AgentCommandType(str, Enum):
    RESTART = "restart"
    UPDATE = "update"


class AgentEventLevel(str, Enum):
    INFO = "info"
    WARNING = "warning"
    ERROR = "error"


@dataclass(slots=True)
class AgentTask:
    id: str
    job_id: str
    candidate_id: str
    candidate_ip: str
    type: TaskType
    port: int | None = None
    count: int = 3
    timeout_seconds: int = 5
    method: str = "GET"
    path: str = "/"
    headers: dict[str, str] = field(default_factory=dict)
    expect_statuses: list[int] = field(default_factory=list)
    created_at: datetime | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AgentTask":
        return cls(
            id=data["id"],
            job_id=data["job_id"],
            candidate_id=data["candidate_id"],
            candidate_ip=data["candidate_ip"],
            type=TaskType(data["type"]),
            port=data.get("port"),
            count=int(data.get("count", 3)),
            timeout_seconds=int(data.get("timeout_seconds", 5)),
            method=data.get("method", "GET"),
            path=data.get("path", "/"),
            headers=dict(data.get("headers", {})),
            expect_statuses=list(data.get("expect_statuses", [])),
            created_at=parse_datetime(data.get("created_at")),
            metadata=dict(data.get("metadata", {})),
        )


@dataclass(slots=True)
class AgentTaskBatch:
    tasks: list[AgentTask] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AgentTaskBatch":
        return cls(tasks=[AgentTask.from_dict(item) for item in data.get("tasks", [])])


@dataclass(slots=True)
class ProbeResult:
    task_id: str
    success: bool
    latency_ms: float | None = None
    packet_loss: float | None = None
    http_status: int | None = None
    source_ip: str | None = None
    error: str | None = None
    stdout: str = ""
    stderr: str = ""
    started_at: datetime | None = None
    finished_at: datetime | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "task_id": self.task_id,
            "success": self.success,
            "latency_ms": self.latency_ms,
            "packet_loss": self.packet_loss,
            "http_status": self.http_status,
            "source_ip": self.source_ip,
            "error": self.error,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "finished_at": self.finished_at.isoformat() if self.finished_at else None,
            "extra": self.extra,
        }


@dataclass(slots=True)
class ResultBatch:
    results: list[ProbeResult] = field(default_factory=list)

    def to_json(self) -> str:
        return json.dumps({"results": [result.to_dict() for result in self.results]})


@dataclass(slots=True)
class HeartbeatPayload:
    hostname: str | None = None
    mobile_interface: str | None = None
    local_mobile_ip: str | None = None
    status: str = "idle"
    version: str | None = None
    pid: int | None = None
    uptime_seconds: int | None = None
    running_task_id: str | None = None
    running_candidate_ip: str | None = None
    last_error: str | None = None
    restart_count: int = 0
    last_command_id: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    def to_json(self) -> str:
        return json.dumps(
            {
                "hostname": self.hostname,
                "mobile_interface": self.mobile_interface,
                "local_mobile_ip": self.local_mobile_ip,
                "status": self.status,
                "version": self.version,
                "pid": self.pid,
                "uptime_seconds": self.uptime_seconds,
                "running_task_id": self.running_task_id,
                "running_candidate_ip": self.running_candidate_ip,
                "last_error": self.last_error,
                "restart_count": self.restart_count,
                "last_command_id": self.last_command_id,
                "extra": self.extra,
            }
        )


@dataclass(slots=True)
class AgentEventInput:
    event_type: str
    message: str
    level: AgentEventLevel = AgentEventLevel.INFO
    payload: dict[str, Any] = field(default_factory=dict)

    def to_json(self) -> str:
        return json.dumps(
            {
                "event_type": self.event_type,
                "message": self.message,
                "level": self.level.value,
                "payload": self.payload,
            }
        )


@dataclass(slots=True)
class AgentCommandAck:
    state: str = "acknowledged"
    result: dict[str, Any] = field(default_factory=dict)

    def to_json(self) -> str:
        return json.dumps({"state": self.state, "result": self.result})


@dataclass(slots=True)
class AgentCommand:
    id: str
    agent_id: str
    type: AgentCommandType
    state: str
    payload: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AgentCommand":
        return cls(
            id=data["id"],
            agent_id=data["agent_id"],
            type=AgentCommandType(data["type"]),
            state=data.get("state", "pending"),
            payload=dict(data.get("payload", {})),
        )


@dataclass(slots=True)
class AgentControlResponse:
    commands: list[AgentCommand] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AgentControlResponse":
        return cls(commands=[AgentCommand.from_dict(item) for item in data.get("commands", [])])
