from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Any

from shared.schemas import (
    AgentTask,
    CandidateCleanupState,
    CandidateCleanupView,
    CandidateState,
    CandidateView,
    CheckDefinition,
    CreateRotationJobRequest,
    JobListView,
    JobState,
    JobStatsView,
    JobView,
    ResultBatch,
    TaskState,
    TaskView,
    CandidateProbeSummary,
)

from .storage import Storage
from .timeweb import TimewebCloudClient, TimewebCredentials, TimewebError


class Coordinator:
    def __init__(
        self,
        storage: Storage,
        timeweb_client: TimewebCloudClient | None = None,
        *,
        task_lease_timeout_seconds: int = 300,
    ) -> None:
        self.storage = storage
        self.timeweb_client = timeweb_client or self._build_timeweb_client()
        self.task_lease_timeout_seconds = max(1, task_lease_timeout_seconds)

    @staticmethod
    def _build_timeweb_client() -> TimewebCloudClient | None:
        try:
            return TimewebCloudClient(TimewebCredentials.from_env())
        except TimewebError:
            return None

    def create_job(self, request: CreateRotationJobRequest) -> JobView:
        job_id = str(uuid.uuid4())
        checks = [check.model_dump() for check in request.checks]
        self.storage.create_job(
            job_id=job_id,
            label=request.label,
            agent_id=request.agent_id,
            state=JobState.PENDING.value,
            success_mode=request.success_mode,
            checks=checks,
        )
        self.storage.append_candidates(
            job_id,
            [
                {
                    "id": str(uuid.uuid4()),
                    "ip": candidate.ip,
                    "metadata": candidate.metadata,
                    "state": CandidateState.PENDING.value,
                }
                for candidate in request.candidates
            ],
        )
        self._activate_next_candidate(job_id)
        return self.get_job_view(job_id)

    def append_candidates(self, job_id: str, candidates: list[dict[str, Any]]) -> JobView:
        job = self.storage.get_job(job_id)
        if job is None:
            raise KeyError(job_id)
        self.storage.append_candidates(
            job_id,
            [
                {
                    "id": str(uuid.uuid4()),
                    "ip": candidate["ip"],
                    "metadata": candidate.get("metadata", {}),
                    "state": CandidateState.PENDING.value,
                }
                for candidate in candidates
            ],
        )
        if job["state"] in {JobState.PENDING.value, JobState.RUNNING.value} and not job["active_candidate_id"]:
            self._activate_next_candidate(job_id)
        return self.get_job_view(job_id)

    def _activate_next_candidate(self, job_id: str) -> None:
        job = self.storage.get_job(job_id)
        if job is None:
            raise KeyError(job_id)
        candidate = self.storage.get_next_pending_candidate(job_id)
        if candidate is None:
            self._complete_job(job_id)
            return

        self.storage.update_candidate(candidate["id"], state=CandidateState.PROBING.value)
        tasks = []
        checks = [CheckDefinition.model_validate(item) for item in json.loads(job["checks_json"])]
        created_at = datetime.now(timezone.utc)
        for check in checks:
            task_id = str(uuid.uuid4())
            task = AgentTask(
                id=task_id,
                job_id=job_id,
                candidate_id=candidate["id"],
                candidate_ip=candidate["ip"],
                type=check.type,
                port=check.port,
                count=check.count,
                timeout_seconds=check.timeout_seconds,
                method=check.method,
                path=check.path,
                headers=check.headers,
                expect_statuses=check.expect_statuses,
                created_at=created_at,
                metadata=json.loads(candidate["metadata_json"]),
            )
            tasks.append(
                {
                    "id": task_id,
                    "job_id": job_id,
                    "candidate_id": candidate["id"],
                    "agent_id": job["agent_id"],
                    "type": check.type.value,
                    "state": TaskState.QUEUED.value,
                    "payload": task.model_dump(mode="json"),
                }
            )
        self.storage.insert_tasks(tasks)
        self.storage.update_job(job_id, state=JobState.RUNNING.value, active_candidate_id=candidate["id"])

    def _complete_job(self, job_id: str) -> None:
        accepted_ips = [
            candidate["ip"]
            for candidate in self.storage.get_candidates_for_job(job_id)
            if candidate["state"] == CandidateState.ACCEPTED.value
        ]
        final_candidate_ip = accepted_ips[0] if accepted_ips else None
        state = JobState.COMPLETED.value if accepted_ips else JobState.FAILED.value
        self.storage.update_job(
            job_id,
            state=state,
            active_candidate_id=None,
            final_candidate_ip=final_candidate_ip,
        )

    def lease_tasks(self, agent_id: str, limit: int) -> list[AgentTask]:
        self.storage.reset_stale_task_leases(
            agent_id=agent_id,
            older_than_seconds=self.task_lease_timeout_seconds,
        )
        rows = self.storage.lease_tasks(agent_id, limit)
        return [AgentTask.model_validate(json.loads(row["payload_json"])) for row in rows]

    def fail_job_due_to_timeout(self, job_id: str, message: str) -> JobView:
        job = self.storage.get_job(job_id)
        if job is None:
            raise KeyError(job_id)
        if job["state"] in {JobState.COMPLETED.value, JobState.FAILED.value, JobState.CANCELLED.value}:
            return self.get_job_view(job_id)

        active_candidate_id = job["active_candidate_id"]
        if active_candidate_id:
            candidate = self.storage.get_candidate(active_candidate_id)
            if candidate is not None:
                now = datetime.now(timezone.utc).isoformat()
                for task in self.storage.get_tasks_for_candidate(active_candidate_id):
                    if task["state"] in {TaskState.QUEUED.value, TaskState.LEASED.value}:
                        self.storage.save_task_result(
                            task["id"],
                            state=TaskState.FAILED.value,
                            result={
                                "task_id": task["id"],
                                "success": False,
                                "error": message,
                                "stdout": "",
                                "stderr": "",
                                "started_at": now,
                                "finished_at": now,
                                "extra": {"reason": "job_timeout"},
                            },
                        )
                metadata = json.loads(candidate["metadata_json"])
                metadata["cleanup"] = CandidateCleanupView(
                    state=CandidateCleanupState.SKIPPED,
                    provider=str(metadata.get("provider") or "") or None,
                    message=message,
                ).model_dump(mode="json", exclude_none=True)
                self.storage.update_candidate(
                    active_candidate_id,
                    state=CandidateState.REJECTED.value,
                    metadata=metadata,
                )

        self.storage.update_job(
            job_id,
            state=JobState.FAILED.value,
            active_candidate_id=None,
            final_candidate_ip=None,
        )
        return self.get_job_view(job_id)

    def submit_results(self, batch: ResultBatch) -> None:
        touched_candidates: set[str] = set()
        for result in batch.results:
            task = self.storage.get_task(result.task_id)
            if task is None:
                continue
            state = TaskState.COMPLETED.value if result.success else TaskState.FAILED.value
            self.storage.save_task_result(task["id"], state=state, result=result.model_dump(mode="json"))
            touched_candidates.add(task["candidate_id"])
        for candidate_id in touched_candidates:
            self._evaluate_candidate(candidate_id)

    def _evaluate_candidate(self, candidate_id: str) -> None:
        if not self.storage.all_tasks_finished(candidate_id):
            return
        candidate = self.storage.get_candidate(candidate_id)
        if candidate is None:
            return
        job = self.storage.get_job(candidate["job_id"])
        if job is None:
            return

        tasks = self.storage.get_tasks_for_candidate(candidate_id)
        probe_summary = self._build_probe_summary(tasks, job["success_mode"])
        if probe_summary.passed is None:
            return

        if probe_summary.passed:
            self.storage.update_candidate(candidate_id, state=CandidateState.ACCEPTED.value)
            self._activate_next_candidate(job["id"])
            return

        metadata = json.loads(candidate["metadata_json"])
        cleanup = self._cleanup_rejected_candidate(metadata)
        metadata["cleanup"] = cleanup.model_dump(mode="json", exclude_none=True)
        self.storage.update_candidate(
            candidate_id,
            state=CandidateState.REJECTED.value,
            metadata=metadata,
        )
        self._activate_next_candidate(job["id"])

    def _cleanup_rejected_candidate(self, metadata: dict[str, Any]) -> CandidateCleanupView:
        provider, resource_id = self._extract_cleanup_target(metadata)
        if provider != "timeweb" or not resource_id:
            return CandidateCleanupView(
                state=CandidateCleanupState.SKIPPED,
                provider=provider,
                resource_id=resource_id,
                message="Cleanup target is not configured in candidate metadata.",
            )
        if self.timeweb_client is None:
            return CandidateCleanupView(
                state=CandidateCleanupState.SKIPPED,
                provider="timeweb",
                resource_id=resource_id,
                message="TIMEWEB_CLOUD_TOKEN is not configured on the coordinator.",
            )
        try:
            result = self.timeweb_client.delete_server(resource_id)
        except Exception as error:
            return CandidateCleanupView(
                state=CandidateCleanupState.DELETE_FAILED,
                provider="timeweb",
                resource_id=resource_id,
                message=str(error),
            )
        return CandidateCleanupView(
            state=CandidateCleanupState.DELETED,
            provider="timeweb",
            resource_id=resource_id,
            message="Timeweb server deleted after failed probe.",
            details=result,
        )

    @staticmethod
    def _extract_cleanup_target(metadata: dict[str, Any]) -> tuple[str | None, str | None]:
        provider = metadata.get("provider")
        if provider is not None:
            provider = str(provider).strip().lower() or None

        timeweb_metadata = metadata.get("timeweb")
        if isinstance(timeweb_metadata, dict):
            provider = provider or "timeweb"
            server_id = timeweb_metadata.get("server_id") or timeweb_metadata.get("id")
            return provider, str(server_id) if server_id is not None else None

        if provider == "timeweb":
            server_id = metadata.get("timeweb_server_id") or metadata.get("server_id")
            return provider, str(server_id) if server_id is not None else None

        if metadata.get("timeweb_server_id") is not None:
            return "timeweb", str(metadata["timeweb_server_id"])

        return provider, None

    @staticmethod
    def _build_probe_summary(tasks: list[Any], success_mode: str) -> CandidateProbeSummary:
        if not tasks:
            return CandidateProbeSummary()

        total_tasks = len(tasks)
        results = []
        for task in tasks:
            if task["result_json"] is None:
                return CandidateProbeSummary(total_tasks=total_tasks)
            results.append(json.loads(task["result_json"]))

        successful_tasks = sum(1 for result in results if result.get("success"))
        failed_tasks = total_tasks - successful_tasks
        started_at_values = [result["started_at"] for result in results if result.get("started_at")]
        finished_at_values = [result["finished_at"] for result in results if result.get("finished_at")]
        passed = all(result.get("success") for result in results) if success_mode == "all" else any(
            result.get("success") for result in results
        )
        return CandidateProbeSummary(
            total_tasks=total_tasks,
            successful_tasks=successful_tasks,
            failed_tasks=failed_tasks,
            passed=passed,
            started_at=min(started_at_values) if started_at_values else None,
            finished_at=max(finished_at_values) if finished_at_values else None,
        )

    @staticmethod
    def _build_cleanup_view(metadata: dict[str, Any]) -> CandidateCleanupView:
        cleanup_payload = metadata.get("cleanup")
        if not isinstance(cleanup_payload, dict):
            return CandidateCleanupView()
        return CandidateCleanupView.model_validate(cleanup_payload)

    @staticmethod
    def _build_job_stats(candidates: list[CandidateView]) -> JobStatsView:
        stats = JobStatsView(total_candidates=len(candidates))
        for candidate in candidates:
            if candidate.state == CandidateState.PENDING:
                stats.pending_candidates += 1
            elif candidate.state == CandidateState.PROBING:
                stats.probing_candidates += 1
            elif candidate.state == CandidateState.ACCEPTED:
                stats.accepted_candidates += 1
            elif candidate.state == CandidateState.REJECTED:
                stats.rejected_candidates += 1

            if candidate.cleanup.state == CandidateCleanupState.DELETED:
                stats.deleted_candidates += 1
            elif candidate.cleanup.state == CandidateCleanupState.DELETE_FAILED:
                stats.cleanup_failed_candidates += 1
            elif candidate.cleanup.state == CandidateCleanupState.SKIPPED:
                stats.cleanup_skipped_candidates += 1
        return stats

    def get_job_view(self, job_id: str) -> JobView:
        job = self.storage.get_job(job_id)
        if job is None:
            raise KeyError(job_id)

        candidates = []
        for candidate in self.storage.get_candidates_for_job(job_id):
            metadata = json.loads(candidate["metadata_json"])
            task_rows = self.storage.get_tasks_for_candidate(candidate["id"])
            tasks = []
            for task in task_rows:
                payload = json.loads(task["payload_json"])
                result = json.loads(task["result_json"]) if task["result_json"] else None
                tasks.append(
                    TaskView(
                        id=task["id"],
                        type=payload["type"],
                        state=task["state"],
                        payload=payload,
                        result=result,
                        created_at=task["created_at"],
                        updated_at=task["updated_at"],
                    )
                )
            candidates.append(
                CandidateView(
                    id=candidate["id"],
                    ip=candidate["ip"],
                    state=candidate["state"],
                    position=candidate["position"],
                    metadata=metadata,
                    tasks=tasks,
                    probe_summary=self._build_probe_summary(task_rows, job["success_mode"]),
                    cleanup=self._build_cleanup_view(metadata),
                    created_at=candidate["created_at"],
                    updated_at=candidate["updated_at"],
                )
            )

        accepted_candidate_ips = [candidate.ip for candidate in candidates if candidate.state == CandidateState.ACCEPTED]
        checks = [CheckDefinition.model_validate(item) for item in json.loads(job["checks_json"])]
        return JobView(
            id=job["id"],
            label=job["label"],
            agent_id=job["agent_id"],
            state=job["state"],
            success_mode=job["success_mode"],
            created_at=job["created_at"],
            updated_at=job["updated_at"],
            active_candidate_id=job["active_candidate_id"],
            final_candidate_ip=job["final_candidate_ip"] or (accepted_candidate_ips[0] if accepted_candidate_ips else None),
            accepted_candidate_ips=accepted_candidate_ips,
            stats=self._build_job_stats(candidates),
            checks=checks,
            candidates=candidates,
        )

    def list_jobs(self) -> JobListView:
        return JobListView(jobs=[self.get_job_view(job["id"]) for job in self.storage.list_jobs()])
