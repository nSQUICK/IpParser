from __future__ import annotations

import json
import uuid

from shared.schemas import (
    AgentCommandAck,
    AgentCommandRequest,
    AgentCommandState,
    AgentCommandView,
    AgentControlResponse,
    AgentEventInput,
    AgentEventListView,
    AgentEventView,
    AgentListView,
    AgentView,
    HeartbeatPayload,
)

from .storage import Storage


class AgentManager:
    def __init__(self, storage: Storage) -> None:
        self.storage = storage

    def emit_event(self, agent_id: str, event: AgentEventInput) -> AgentEventView:
        event_id = str(uuid.uuid4())
        self.storage.insert_agent_event(
            event_id=event_id,
            agent_id=agent_id,
            event_type=event.event_type,
            level=event.level.value,
            message=event.message,
            payload=event.payload,
        )
        row = self.storage.list_agent_events(agent_id, limit=1)[0]
        return self._row_to_event(row)

    def enqueue_command(self, agent_id: str, request: AgentCommandRequest) -> AgentCommandView:
        command_id = str(uuid.uuid4())
        self.storage.insert_agent_command(
            command_id=command_id,
            agent_id=agent_id,
            command_type=request.type.value,
            state=AgentCommandState.PENDING.value,
            payload=request.payload,
        )
        self.emit_event(
            agent_id,
            AgentEventInput(
                event_type="command_enqueued",
                message=f"Command {request.type.value} queued",
                payload={"command_id": command_id, "command_type": request.type.value, **request.payload},
            ),
        )
        return self.get_command(agent_id, command_id)

    def acknowledge_command(self, agent_id: str, command_id: str, ack: AgentCommandAck) -> AgentCommandView:
        self.storage.acknowledge_agent_command(
            agent_id=agent_id,
            command_id=command_id,
            state=ack.state,
            result=ack.result,
        )
        self.emit_event(
            agent_id,
            AgentEventInput(
                event_type="command_acknowledged" if ack.state == "acknowledged" else "command_failed",
                message=f"Command {command_id} {ack.state}",
                payload={"command_id": command_id, **ack.result},
            ),
        )
        return self.get_command(agent_id, command_id)

    def get_control(self, agent_id: str) -> AgentControlResponse:
        return AgentControlResponse(
            commands=[self._row_to_command(row) for row in self.storage.list_pending_agent_commands(agent_id)]
        )

    def get_command(self, agent_id: str, command_id: str) -> AgentCommandView:
        row = self.storage.get_agent_command(command_id)
        if row is None or row["agent_id"] != agent_id:
            raise KeyError(command_id)
        return self._row_to_command(row)

    def list_commands(self, agent_id: str, limit: int = 20) -> list[AgentCommandView]:
        return [self._row_to_command(row) for row in self.storage.list_agent_commands(agent_id, limit)]

    def list_events(self, agent_id: str, limit: int = 50) -> AgentEventListView:
        return AgentEventListView(events=[self._row_to_event(row) for row in self.storage.list_agent_events(agent_id, limit)])

    def get_agent(self, agent_id: str) -> AgentView:
        heartbeat_row = self.storage.get_heartbeat(agent_id)
        heartbeat = None
        last_seen_at = None
        if heartbeat_row is not None:
            heartbeat = HeartbeatPayload.model_validate(json.loads(heartbeat_row["payload_json"]))
            last_seen_at = heartbeat_row["updated_at"]
        return AgentView(
            agent_id=agent_id,
            last_seen_at=last_seen_at,
            heartbeat=heartbeat,
            pending_commands=self.storage.count_pending_agent_commands(agent_id),
            recent_commands=self.list_commands(agent_id, limit=10),
            recent_events=self.list_events(agent_id, limit=20).events,
        )

    def list_agents(self) -> AgentListView:
        return AgentListView(agents=[self.get_agent(agent_id) for agent_id in self.storage.list_agent_ids()])

    @staticmethod
    def _row_to_command(row) -> AgentCommandView:
        return AgentCommandView(
            id=row["id"],
            agent_id=row["agent_id"],
            type=row["type"],
            state=row["state"],
            payload=json.loads(row["payload_json"]),
            result=json.loads(row["result_json"]) if row["result_json"] else None,
            created_at=row["created_at"],
            updated_at=row["updated_at"],
            acknowledged_at=row["acknowledged_at"],
        )

    @staticmethod
    def _row_to_event(row) -> AgentEventView:
        return AgentEventView(
            id=row["id"],
            agent_id=row["agent_id"],
            event_type=row["event_type"],
            message=row["message"],
            level=row["level"],
            payload=json.loads(row["payload_json"]),
            created_at=row["created_at"],
        )
