from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator, model_validator


class TaskType(str, Enum):
    PING = "ping"
    TCP = "tcp"
    HTTP = "http"


class JobState(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class CandidateState(str, Enum):
    PENDING = "pending"
    PROBING = "probing"
    ACCEPTED = "accepted"
    REJECTED = "rejected"


class CandidateCleanupState(str, Enum):
    NOT_REQUIRED = "not_required"
    DELETED = "deleted"
    DELETE_FAILED = "delete_failed"
    SKIPPED = "skipped"


class TaskState(str, Enum):
    QUEUED = "queued"
    LEASED = "leased"
    COMPLETED = "completed"
    FAILED = "failed"


class AgentCommandType(str, Enum):
    RESTART = "restart"
    UPDATE = "update"


class AgentCommandState(str, Enum):
    PENDING = "pending"
    ACKNOWLEDGED = "acknowledged"
    FAILED = "failed"
    CANCELLED = "cancelled"


class AgentEventLevel(str, Enum):
    INFO = "info"
    WARNING = "warning"
    ERROR = "error"


class CandidateInput(BaseModel):
    ip: str
    metadata: dict[str, Any] = Field(default_factory=dict)


class CheckDefinition(BaseModel):
    type: TaskType
    port: int | None = None
    count: int = 3
    timeout_seconds: int = 5
    method: str = "GET"
    path: str = "/"
    headers: dict[str, str] = Field(default_factory=dict)
    expect_statuses: list[int] = Field(default_factory=lambda: [200])

    @field_validator("count")
    @classmethod
    def validate_count(cls, value: int) -> int:
        if value < 1:
            raise ValueError("count must be >= 1")
        return value

    @field_validator("timeout_seconds")
    @classmethod
    def validate_timeout(cls, value: int) -> int:
        if value < 1:
            raise ValueError("timeout_seconds must be >= 1")
        return value

    @model_validator(mode="after")
    def validate_task_shape(self) -> "CheckDefinition":
        if self.type == TaskType.TCP and self.port is None:
            raise ValueError("tcp checks require a port")
        if self.type == TaskType.HTTP and self.port is None:
            self.port = 80
        if self.type != TaskType.HTTP:
            self.method = "GET"
            self.path = "/"
            self.headers = {}
            self.expect_statuses = []
        return self


class CreateRotationJobRequest(BaseModel):
    label: str
    agent_id: str
    candidates: list[CandidateInput]
    checks: list[CheckDefinition]
    success_mode: Literal["all", "any"] = "all"

    @field_validator("label", "agent_id")
    @classmethod
    def not_blank(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("must not be blank")
        return value

    @field_validator("candidates", "checks")
    @classmethod
    def not_empty(cls, value: list[Any]) -> list[Any]:
        if not value:
            raise ValueError("must not be empty")
        return value


class AppendCandidatesRequest(BaseModel):
    candidates: list[CandidateInput]

    @field_validator("candidates")
    @classmethod
    def candidates_required(cls, value: list[CandidateInput]) -> list[CandidateInput]:
        if not value:
            raise ValueError("candidates must not be empty")
        return value


class AgentTask(BaseModel):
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
    headers: dict[str, str] = Field(default_factory=dict)
    expect_statuses: list[int] = Field(default_factory=list)
    created_at: datetime
    metadata: dict[str, Any] = Field(default_factory=dict)


class AgentTaskBatch(BaseModel):
    tasks: list[AgentTask] = Field(default_factory=list)


class ProbeResult(BaseModel):
    task_id: str
    success: bool
    latency_ms: float | None = None
    packet_loss: float | None = None
    http_status: int | None = None
    source_ip: str | None = None
    error: str | None = None
    stdout: str = ""
    stderr: str = ""
    started_at: datetime
    finished_at: datetime
    extra: dict[str, Any] = Field(default_factory=dict)


class ResultBatch(BaseModel):
    results: list[ProbeResult] = Field(default_factory=list)


class HeartbeatPayload(BaseModel):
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
    extra: dict[str, Any] = Field(default_factory=dict)


class AgentCommandRequest(BaseModel):
    type: AgentCommandType
    payload: dict[str, Any] = Field(default_factory=dict)


class AgentCommandAck(BaseModel):
    state: Literal["acknowledged", "failed"] = "acknowledged"
    result: dict[str, Any] = Field(default_factory=dict)


class AgentCommandView(BaseModel):
    id: str
    agent_id: str
    type: AgentCommandType
    state: AgentCommandState
    payload: dict[str, Any] = Field(default_factory=dict)
    result: dict[str, Any] | None = None
    created_at: datetime
    updated_at: datetime
    acknowledged_at: datetime | None = None


class AgentControlResponse(BaseModel):
    commands: list[AgentCommandView] = Field(default_factory=list)


class AgentEventInput(BaseModel):
    event_type: str
    message: str
    level: AgentEventLevel = AgentEventLevel.INFO
    payload: dict[str, Any] = Field(default_factory=dict)

    @field_validator("event_type", "message")
    @classmethod
    def validate_not_blank(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("must not be blank")
        return value


class AgentEventView(BaseModel):
    id: str
    agent_id: str
    event_type: str
    message: str
    level: AgentEventLevel
    payload: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime


class AgentEventListView(BaseModel):
    events: list[AgentEventView] = Field(default_factory=list)


class AgentView(BaseModel):
    agent_id: str
    last_seen_at: datetime | None = None
    heartbeat: HeartbeatPayload | None = None
    pending_commands: int = 0
    recent_commands: list[AgentCommandView] = Field(default_factory=list)
    recent_events: list[AgentEventView] = Field(default_factory=list)


class AgentListView(BaseModel):
    agents: list[AgentView] = Field(default_factory=list)


class TaskView(BaseModel):
    id: str
    type: TaskType
    state: TaskState
    payload: dict[str, Any]
    result: dict[str, Any] | None = None
    created_at: datetime
    updated_at: datetime


class CandidateProbeSummary(BaseModel):
    total_tasks: int = 0
    successful_tasks: int = 0
    failed_tasks: int = 0
    passed: bool | None = None
    started_at: datetime | None = None
    finished_at: datetime | None = None


class CandidateCleanupView(BaseModel):
    state: CandidateCleanupState = CandidateCleanupState.NOT_REQUIRED
    provider: str | None = None
    resource_id: str | None = None
    message: str | None = None
    details: dict[str, Any] = Field(default_factory=dict)


class CandidateView(BaseModel):
    id: str
    ip: str
    state: CandidateState
    position: int
    metadata: dict[str, Any] = Field(default_factory=dict)
    tasks: list[TaskView] = Field(default_factory=list)
    probe_summary: CandidateProbeSummary = Field(default_factory=CandidateProbeSummary)
    cleanup: CandidateCleanupView = Field(default_factory=CandidateCleanupView)
    created_at: datetime
    updated_at: datetime


class JobStatsView(BaseModel):
    total_candidates: int = 0
    pending_candidates: int = 0
    probing_candidates: int = 0
    accepted_candidates: int = 0
    rejected_candidates: int = 0
    deleted_candidates: int = 0
    cleanup_failed_candidates: int = 0
    cleanup_skipped_candidates: int = 0


class JobView(BaseModel):
    id: str
    label: str
    agent_id: str
    state: JobState
    success_mode: Literal["all", "any"]
    created_at: datetime
    updated_at: datetime
    active_candidate_id: str | None = None
    final_candidate_ip: str | None = None
    accepted_candidate_ips: list[str] = Field(default_factory=list)
    stats: JobStatsView = Field(default_factory=JobStatsView)
    checks: list[CheckDefinition]
    candidates: list[CandidateView] = Field(default_factory=list)


class JobListView(BaseModel):
    jobs: list[JobView] = Field(default_factory=list)
