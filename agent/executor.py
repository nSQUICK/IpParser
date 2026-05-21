from __future__ import annotations

import http.client
import logging
import re
import shutil
import socket
import subprocess
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

from .protocol import AgentTask, ProbeResult, TaskType

logger = logging.getLogger(__name__)

CELLULAR_PREFIXES = ("rmnet", "ccmni", "pdp", "wwan", "usb")


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


@dataclass(slots=True)
class ProbeContext:
    mobile_interface: str
    local_mobile_ip: str | None


class ProbeExecutor:
    def discover_mobile_interface(self, preferred_interface: str | None = None) -> ProbeContext:
        if preferred_interface:
            return ProbeContext(preferred_interface, self._get_interface_ipv4(preferred_interface))
        interfaces_output = self._run_command(["ip", "-o", "link", "show"], timeout=5)
        for line in interfaces_output.stdout.splitlines():
            parts = line.split(":")
            if len(parts) < 2:
                continue
            interface = parts[1].strip()
            if interface.startswith(CELLULAR_PREFIXES):
                return ProbeContext(interface, self._get_interface_ipv4(interface))
        raise RuntimeError("could not detect mobile interface; set IPPARSER_MOBILE_INTERFACE explicitly")

    def _get_interface_ipv4(self, interface: str) -> str | None:
        try:
            output = self._run_command(["ip", "-4", "-o", "addr", "show", "dev", interface], timeout=5)
        except subprocess.SubprocessError:
            return None
        match = re.search(r"inet\s+(\d+\.\d+\.\d+\.\d+)", output.stdout)
        return match.group(1) if match else None

    def run_task(self, task: AgentTask, context: ProbeContext) -> ProbeResult:
        started_at = utcnow()
        try:
            if task.type == TaskType.PING:
                result = self._ping(task, context)
            elif task.type == TaskType.TCP:
                result = self._tcp(task, context)
            elif task.type == TaskType.HTTP:
                result = self._http(task, context)
            else:
                raise RuntimeError(f"unsupported task type: {task.type}")
        except Exception as error:
            logger.exception("Task %s failed unexpectedly", task.id)
            finished_at = utcnow()
            return ProbeResult(
                task_id=task.id,
                success=False,
                error=str(error),
                started_at=started_at,
                finished_at=finished_at,
            )
        result.task_id = task.id
        result.started_at = started_at
        result.finished_at = utcnow()
        return result

    def _ping(self, task: AgentTask, context: ProbeContext) -> ProbeResult:
        command = [
            "ping",
            "-I",
            context.mobile_interface,
            "-c",
            str(task.count),
            "-W",
            str(task.timeout_seconds),
            task.candidate_ip,
        ]
        completed = self._run_command(command, timeout=task.timeout_seconds * task.count + 2, check=False)
        packet_loss = None
        latency_ms = None
        loss_match = re.search(r"([\d.]+)% packet loss", completed.stdout)
        if loss_match:
            packet_loss = float(loss_match.group(1))
        latency_match = re.search(r"=\s*[\d.]+/([\d.]+)/", completed.stdout)
        if latency_match:
            latency_ms = float(latency_match.group(1))
        success = completed.returncode == 0
        return ProbeResult(
            task_id=task.id,
            success=success,
            latency_ms=latency_ms,
            packet_loss=packet_loss,
            source_ip=context.local_mobile_ip,
            stdout=completed.stdout.strip(),
            stderr=completed.stderr.strip(),
            started_at=utcnow(),
            finished_at=utcnow(),
        )

    def _tcp(self, task: AgentTask, context: ProbeContext) -> ProbeResult:
        if task.port is None:
            raise RuntimeError("tcp task requires a port")
        start = time.monotonic()
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(task.timeout_seconds)
        try:
            if hasattr(socket, "SO_BINDTODEVICE"):
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, context.mobile_interface.encode() + b"\x00")
            elif context.local_mobile_ip:
                sock.bind((context.local_mobile_ip, 0))
            sock.connect((task.candidate_ip, task.port))
            latency_ms = round((time.monotonic() - start) * 1000, 2)
            local_ip = sock.getsockname()[0]
            return ProbeResult(
                task_id=task.id,
                success=True,
                latency_ms=latency_ms,
                source_ip=local_ip,
                stdout=f"tcp connect ok {task.candidate_ip}:{task.port}",
                started_at=utcnow(),
                finished_at=utcnow(),
            )
        except OSError as error:
            latency_ms = round((time.monotonic() - start) * 1000, 2)
            return ProbeResult(
                task_id=task.id,
                success=False,
                latency_ms=latency_ms,
                error=str(error),
                source_ip=context.local_mobile_ip,
                stderr=f"tcp connect failed {task.candidate_ip}:{task.port}",
                started_at=utcnow(),
                finished_at=utcnow(),
            )
        finally:
            sock.close()

    def _http(self, task: AgentTask, context: ProbeContext) -> ProbeResult:
        if shutil.which("curl"):
            return self._http_via_curl(task, context)
        return self._http_via_socket(task, context)

    def _http_via_curl(self, task: AgentTask, context: ProbeContext) -> ProbeResult:
        if task.port is None:
            raise RuntimeError("http task requires a port")
        scheme = "https" if task.port == 443 else "http"
        url = f"{scheme}://{task.candidate_ip}:{task.port}{task.path}"
        header_args: list[str] = []
        for name, value in task.headers.items():
            header_args.extend(["-H", f"{name}: {value}"])
        command = [
            "curl",
            "--interface",
            context.mobile_interface,
            "--silent",
            "--show-error",
            "--output",
            "/dev/null",
            "--write-out",
            "%{http_code} %{time_total} %{local_ip}",
            "--max-time",
            str(task.timeout_seconds),
            "--request",
            task.method,
            *header_args,
            url,
        ]
        completed = self._run_command(command, timeout=task.timeout_seconds + 2, check=False)
        parts = completed.stdout.strip().split()
        http_status = int(parts[0]) if len(parts) >= 1 and parts[0].isdigit() else None
        latency_ms = round(float(parts[1]) * 1000, 2) if len(parts) >= 2 else None
        source_ip = parts[2] if len(parts) >= 3 else context.local_mobile_ip
        success = completed.returncode == 0 and http_status in set(task.expect_statuses or [200])
        return ProbeResult(
            task_id=task.id,
            success=success,
            latency_ms=latency_ms,
            http_status=http_status,
            source_ip=source_ip,
            stdout=completed.stdout.strip(),
            stderr=completed.stderr.strip(),
            error=None if success else completed.stderr.strip() or f"unexpected status {http_status}",
            started_at=utcnow(),
            finished_at=utcnow(),
        )

    def _http_via_socket(self, task: AgentTask, context: ProbeContext) -> ProbeResult:
        if task.port is None:
            raise RuntimeError("http task requires a port")
        scheme = "https" if task.port == 443 else "http"
        target = f"{scheme}://{task.candidate_ip}:{task.port}{task.path}"
        parsed = urlparse(target)
        start = time.monotonic()
        source_ip = context.local_mobile_ip
        try:
            raw_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            raw_socket.settimeout(task.timeout_seconds)
            if hasattr(socket, "SO_BINDTODEVICE"):
                raw_socket.setsockopt(
                    socket.SOL_SOCKET,
                    socket.SO_BINDTODEVICE,
                    context.mobile_interface.encode() + b"\x00",
                )
            elif context.local_mobile_ip:
                raw_socket.bind((context.local_mobile_ip, 0))
            raw_socket.connect((parsed.hostname, parsed.port))
            source_ip = raw_socket.getsockname()[0]
            if parsed.scheme == "https":
                raise RuntimeError("curl is required for https tasks on this build")
            connection = http.client.HTTPConnection(parsed.hostname, parsed.port, timeout=task.timeout_seconds)
            connection.sock = raw_socket
            connection.request(task.method, parsed.path or "/", headers=task.headers)
            response = connection.getresponse()
            response.read()
            latency_ms = round((time.monotonic() - start) * 1000, 2)
            success = response.status in set(task.expect_statuses or [200])
            return ProbeResult(
                task_id=task.id,
                success=success,
                latency_ms=latency_ms,
                http_status=response.status,
                source_ip=source_ip,
                stdout=f"http {response.status}",
                error=None if success else f"unexpected status {response.status}",
                started_at=utcnow(),
                finished_at=utcnow(),
            )
        except OSError as error:
            latency_ms = round((time.monotonic() - start) * 1000, 2)
            return ProbeResult(
                task_id=task.id,
                success=False,
                latency_ms=latency_ms,
                error=str(error),
                source_ip=source_ip,
                started_at=utcnow(),
                finished_at=utcnow(),
            )

    def _run_command(
        self,
        command: list[str],
        *,
        timeout: int,
        check: bool = True,
    ) -> subprocess.CompletedProcess[str]:
        logger.debug("Running command: %s", " ".join(command))
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        if check and completed.returncode != 0:
            raise subprocess.CalledProcessError(
                completed.returncode,
                command,
                output=completed.stdout,
                stderr=completed.stderr,
            )
        return completed
