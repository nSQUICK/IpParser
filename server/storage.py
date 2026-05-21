from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any


_UNSET = object()


def utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class Storage:
    def __init__(self, database_path: Path) -> None:
        self.database_path = Path(database_path)
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.database_path, check_same_thread=False)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys=ON;")
        return connection

    @contextmanager
    def _session(self):
        connection = self._connect()
        try:
            yield connection
            connection.commit()
        finally:
            connection.close()

    def _initialize(self) -> None:
        with self._lock, self._session() as connection:
            connection.executescript(
                """
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS jobs (
                    id TEXT PRIMARY KEY,
                    label TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    state TEXT NOT NULL,
                    success_mode TEXT NOT NULL,
                    checks_json TEXT NOT NULL,
                    active_candidate_id TEXT,
                    final_candidate_ip TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS candidates (
                    id TEXT PRIMARY KEY,
                    job_id TEXT NOT NULL,
                    ip TEXT NOT NULL,
                    state TEXT NOT NULL,
                    position INTEGER NOT NULL,
                    metadata_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    FOREIGN KEY(job_id) REFERENCES jobs(id)
                );

                CREATE TABLE IF NOT EXISTS tasks (
                    id TEXT PRIMARY KEY,
                    job_id TEXT NOT NULL,
                    candidate_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    type TEXT NOT NULL,
                    state TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    result_json TEXT,
                    leased_at TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    FOREIGN KEY(job_id) REFERENCES jobs(id),
                    FOREIGN KEY(candidate_id) REFERENCES candidates(id)
                );

                CREATE TABLE IF NOT EXISTS heartbeats (
                    agent_id TEXT PRIMARY KEY,
                    payload_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS agent_commands (
                    id TEXT PRIMARY KEY,
                    agent_id TEXT NOT NULL,
                    type TEXT NOT NULL,
                    state TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    result_json TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    acknowledged_at TEXT
                );

                CREATE TABLE IF NOT EXISTS agent_events (
                    id TEXT PRIMARY KEY,
                    agent_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    level TEXT NOT NULL,
                    message TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )

    def create_job(
        self,
        *,
        job_id: str,
        label: str,
        agent_id: str,
        state: str,
        success_mode: str,
        checks: list[dict[str, Any]],
    ) -> None:
        now = utcnow_iso()
        with self._lock, self._session() as connection:
            connection.execute(
                """
                INSERT INTO jobs (id, label, agent_id, state, success_mode, checks_json, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (job_id, label, agent_id, state, success_mode, json.dumps(checks), now, now),
            )

    def append_candidates(self, job_id: str, candidates: list[dict[str, Any]]) -> None:
        now = utcnow_iso()
        with self._lock, self._session() as connection:
            current_max = connection.execute(
                "SELECT COALESCE(MAX(position), -1) AS max_position FROM candidates WHERE job_id = ?",
                (job_id,),
            ).fetchone()["max_position"]
            for offset, candidate in enumerate(candidates, start=1):
                connection.execute(
                    """
                    INSERT INTO candidates (id, job_id, ip, state, position, metadata_json, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        candidate["id"],
                        job_id,
                        candidate["ip"],
                        candidate["state"],
                        current_max + offset,
                        json.dumps(candidate["metadata"]),
                        now,
                        now,
                    ),
                )

    def insert_tasks(self, tasks: list[dict[str, Any]]) -> None:
        if not tasks:
            return
        now = utcnow_iso()
        with self._lock, self._session() as connection:
            connection.executemany(
                """
                INSERT INTO tasks (id, job_id, candidate_id, agent_id, type, state, payload_json, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        task["id"],
                        task["job_id"],
                        task["candidate_id"],
                        task["agent_id"],
                        task["type"],
                        task["state"],
                        json.dumps(task["payload"]),
                        now,
                        now,
                    )
                    for task in tasks
                ],
            )

    def get_job(self, job_id: str) -> sqlite3.Row | None:
        with self._lock, self._session() as connection:
            return connection.execute("SELECT * FROM jobs WHERE id = ?", (job_id,)).fetchone()

    def list_jobs(self) -> list[sqlite3.Row]:
        with self._lock, self._session() as connection:
            return connection.execute("SELECT * FROM jobs ORDER BY created_at DESC").fetchall()

    def get_candidates_for_job(self, job_id: str) -> list[sqlite3.Row]:
        with self._lock, self._session() as connection:
            return connection.execute(
                "SELECT * FROM candidates WHERE job_id = ? ORDER BY position ASC",
                (job_id,),
            ).fetchall()

    def get_candidate(self, candidate_id: str) -> sqlite3.Row | None:
        with self._lock, self._session() as connection:
            return connection.execute("SELECT * FROM candidates WHERE id = ?", (candidate_id,)).fetchone()

    def get_next_pending_candidate(self, job_id: str) -> sqlite3.Row | None:
        with self._lock, self._session() as connection:
            return connection.execute(
                """
                SELECT * FROM candidates
                WHERE job_id = ? AND state = 'pending'
                ORDER BY position ASC
                LIMIT 1
                """,
                (job_id,),
            ).fetchone()

    def update_job(
        self,
        job_id: str,
        *,
        state: str | None = None,
        active_candidate_id: str | None | object = _UNSET,
        final_candidate_ip: str | None | object = _UNSET,
    ) -> None:
        assignments: list[str] = ["updated_at = ?"]
        values: list[Any] = [utcnow_iso()]
        if state is not None:
            assignments.append("state = ?")
            values.append(state)
        if active_candidate_id is not _UNSET:
            assignments.append("active_candidate_id = ?")
            values.append(active_candidate_id)
        if final_candidate_ip is not _UNSET:
            assignments.append("final_candidate_ip = ?")
            values.append(final_candidate_ip)
        values.append(job_id)
        with self._lock, self._session() as connection:
            connection.execute(f"UPDATE jobs SET {', '.join(assignments)} WHERE id = ?", values)

    def clear_active_candidate(self, job_id: str) -> None:
        with self._lock, self._session() as connection:
            connection.execute(
                "UPDATE jobs SET active_candidate_id = NULL, updated_at = ? WHERE id = ?",
                (utcnow_iso(), job_id),
            )

    def update_candidate(
        self,
        candidate_id: str,
        *,
        state: str | object = _UNSET,
        metadata: dict[str, Any] | object = _UNSET,
    ) -> None:
        assignments: list[str] = ["updated_at = ?"]
        values: list[Any] = [utcnow_iso()]
        if state is not _UNSET:
            assignments.append("state = ?")
            values.append(state)
        if metadata is not _UNSET:
            assignments.append("metadata_json = ?")
            values.append(json.dumps(metadata))
        values.append(candidate_id)
        with self._lock, self._session() as connection:
            connection.execute(
                f"UPDATE candidates SET {', '.join(assignments)} WHERE id = ?",
                values,
            )

    def get_tasks_for_candidate(self, candidate_id: str) -> list[sqlite3.Row]:
        with self._lock, self._session() as connection:
            return connection.execute(
                "SELECT * FROM tasks WHERE candidate_id = ? ORDER BY created_at ASC",
                (candidate_id,),
            ).fetchall()

    def get_task(self, task_id: str) -> sqlite3.Row | None:
        with self._lock, self._session() as connection:
            return connection.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()

    def lease_tasks(self, agent_id: str, limit: int) -> list[sqlite3.Row]:
        leased_at = utcnow_iso()
        with self._lock, self._session() as connection:
            rows = connection.execute(
                """
                SELECT * FROM tasks
                WHERE agent_id = ? AND state = 'queued'
                ORDER BY created_at ASC
                LIMIT ?
                """,
                (agent_id, limit),
            ).fetchall()
            for row in rows:
                connection.execute(
                    """
                    UPDATE tasks
                    SET state = 'leased', leased_at = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (leased_at, leased_at, row["id"]),
                )
            return [
                connection.execute("SELECT * FROM tasks WHERE id = ?", (row["id"],)).fetchone()
                for row in rows
            ]

    def reset_stale_task_leases(self, *, agent_id: str | None = None, older_than_seconds: int = 300) -> int:
        now = utcnow_iso()
        cutoff = (datetime.now(timezone.utc) - timedelta(seconds=max(1, older_than_seconds))).isoformat()
        query = """
            UPDATE tasks
            SET state = 'queued', leased_at = NULL, updated_at = ?
            WHERE state = 'leased' AND leased_at IS NOT NULL AND leased_at < ?
        """
        values: list[Any] = [now, cutoff]
        if agent_id is not None:
            query += " AND agent_id = ?"
            values.append(agent_id)
        with self._lock, self._session() as connection:
            cursor = connection.execute(query, values)
            return int(cursor.rowcount)

    def save_task_result(self, task_id: str, *, state: str, result: dict[str, Any]) -> None:
        updated_at = utcnow_iso()
        with self._lock, self._session() as connection:
            connection.execute(
                """
                UPDATE tasks
                SET state = ?, result_json = ?, updated_at = ?
                WHERE id = ?
                """,
                (state, json.dumps(result), updated_at, task_id),
            )

    def all_tasks_finished(self, candidate_id: str) -> bool:
        with self._lock, self._session() as connection:
            row = connection.execute(
                """
                SELECT COUNT(*) AS remaining
                FROM tasks
                WHERE candidate_id = ? AND state IN ('queued', 'leased')
                """,
                (candidate_id,),
            ).fetchone()
            return row["remaining"] == 0

    def record_heartbeat(self, agent_id: str, payload: dict[str, Any]) -> None:
        now = utcnow_iso()
        with self._lock, self._session() as connection:
            connection.execute(
                """
                INSERT INTO heartbeats (agent_id, payload_json, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(agent_id) DO UPDATE SET
                    payload_json = excluded.payload_json,
                    updated_at = excluded.updated_at
                """,
                (agent_id, json.dumps(payload), now),
            )

    def get_heartbeat(self, agent_id: str) -> sqlite3.Row | None:
        with self._lock, self._session() as connection:
            return connection.execute(
                "SELECT * FROM heartbeats WHERE agent_id = ?",
                (agent_id,),
            ).fetchone()

    def list_agent_ids(self) -> list[str]:
        with self._lock, self._session() as connection:
            rows = connection.execute(
                """
                SELECT agent_id FROM heartbeats
                UNION
                SELECT agent_id FROM agent_commands
                UNION
                SELECT agent_id FROM agent_events
                UNION
                SELECT agent_id FROM jobs
                ORDER BY agent_id ASC
                """
            ).fetchall()
            return [row["agent_id"] for row in rows]

    def insert_agent_command(
        self,
        *,
        command_id: str,
        agent_id: str,
        command_type: str,
        state: str,
        payload: dict[str, Any],
    ) -> None:
        now = utcnow_iso()
        with self._lock, self._session() as connection:
            connection.execute(
                """
                INSERT INTO agent_commands (id, agent_id, type, state, payload_json, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (command_id, agent_id, command_type, state, json.dumps(payload), now, now),
            )

    def get_agent_command(self, command_id: str) -> sqlite3.Row | None:
        with self._lock, self._session() as connection:
            return connection.execute(
                "SELECT * FROM agent_commands WHERE id = ?",
                (command_id,),
            ).fetchone()

    def list_agent_commands(self, agent_id: str, limit: int = 20) -> list[sqlite3.Row]:
        with self._lock, self._session() as connection:
            return connection.execute(
                """
                SELECT * FROM agent_commands
                WHERE agent_id = ?
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (agent_id, limit),
            ).fetchall()

    def list_pending_agent_commands(self, agent_id: str) -> list[sqlite3.Row]:
        with self._lock, self._session() as connection:
            return connection.execute(
                """
                SELECT * FROM agent_commands
                WHERE agent_id = ? AND state = 'pending'
                ORDER BY created_at ASC
                """,
                (agent_id,),
            ).fetchall()

    def count_pending_agent_commands(self, agent_id: str) -> int:
        with self._lock, self._session() as connection:
            row = connection.execute(
                """
                SELECT COUNT(*) AS count
                FROM agent_commands
                WHERE agent_id = ? AND state = 'pending'
                """,
                (agent_id,),
            ).fetchone()
            return int(row["count"])

    def acknowledge_agent_command(
        self,
        *,
        agent_id: str,
        command_id: str,
        state: str,
        result: dict[str, Any],
    ) -> None:
        now = utcnow_iso()
        with self._lock, self._session() as connection:
            connection.execute(
                """
                UPDATE agent_commands
                SET state = ?, result_json = ?, updated_at = ?, acknowledged_at = ?
                WHERE id = ? AND agent_id = ?
                """,
                (state, json.dumps(result), now, now, command_id, agent_id),
            )

    def insert_agent_event(
        self,
        *,
        event_id: str,
        agent_id: str,
        event_type: str,
        level: str,
        message: str,
        payload: dict[str, Any],
    ) -> None:
        with self._lock, self._session() as connection:
            connection.execute(
                """
                INSERT INTO agent_events (id, agent_id, event_type, level, message, payload_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (event_id, agent_id, event_type, level, message, json.dumps(payload), utcnow_iso()),
            )

    def list_agent_events(self, agent_id: str, limit: int = 50) -> list[sqlite3.Row]:
        with self._lock, self._session() as connection:
            return connection.execute(
                """
                SELECT * FROM agent_events
                WHERE agent_id = ?
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (agent_id, limit),
            ).fetchall()
