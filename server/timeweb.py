from __future__ import annotations

import os
import time
from dataclasses import dataclass
from typing import Any

import requests


TIMEWEB_API_BASE = "https://api.timeweb.cloud/api/v1"


class TimewebError(RuntimeError):
    """Raised when the Timeweb API returns an error."""


@dataclass(slots=True)
class TimewebCredentials:
    token: str
    base_url: str = TIMEWEB_API_BASE

    @classmethod
    def from_env(cls) -> "TimewebCredentials":
        token = os.getenv("TIMEWEB_CLOUD_TOKEN", "").strip()
        if not token:
            raise TimewebError("TIMEWEB_CLOUD_TOKEN is required")
        base_url = os.getenv("TIMEWEB_CLOUD_API_BASE", TIMEWEB_API_BASE).rstrip("/")
        return cls(token=token, base_url=base_url)


@dataclass(slots=True)
class ServerCreateSpec:
    name: str
    os_id: int
    availability_zone: str
    configurator_id: int
    cpu: int
    ram_gb: int
    disk_gb: int
    gpu: int = 0
    bandwidth_mbps: int | None = None
    is_ddos_guard: bool = False
    project_id: int | None = None
    hostname: str | None = None
    ssh_key_ids: list[int] | None = None
    cloud_init: str | None = None

    def to_payload(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "name": self.name,
            "os_id": self.os_id,
            "availability_zone": self.availability_zone,
            "is_ddos_guard": self.is_ddos_guard,
            "configuration": {
                "configurator_id": self.configurator_id,
                "cpu": self.cpu,
                "ram": self.ram_gb * 1024,
                "disk": self.disk_gb * 1024,
            },
        }
        if self.gpu:
            payload["configuration"]["gpu"] = self.gpu
        if self.bandwidth_mbps is not None:
            payload["bandwidth"] = self.bandwidth_mbps
        if self.project_id is not None:
            payload["project_id"] = self.project_id
        if self.hostname:
            payload["hostname"] = self.hostname
        if self.ssh_key_ids:
            payload["ssh_keys_ids"] = self.ssh_key_ids
        if self.cloud_init:
            payload["cloud_init"] = self.cloud_init
        return payload


class TimewebCloudClient:
    def __init__(self, credentials: TimewebCredentials) -> None:
        self.credentials = credentials
        self.session = requests.Session()
        self.session.headers.update(
            {
                "Authorization": f"Bearer {credentials.token}",
                "Content-Type": "application/json",
                "Accept": "application/json",
            }
        )

    def _url(self, path: str) -> str:
        return f"{self.credentials.base_url}{path}"

    def _request(self, method: str, path: str, **kwargs: Any) -> dict[str, Any]:
        response = self.session.request(method, self._url(path), timeout=60, **kwargs)
        if response.status_code >= 400:
            raise TimewebError(f"{method} {path} failed: {response.status_code} {response.text}")
        if not response.content:
            return {}
        return response.json()

    def get_server_presets(self) -> dict[str, Any]:
        return self._request("GET", "/presets/servers")

    def get_os_list(self) -> dict[str, Any]:
        return self._request("GET", "/os/servers")

    def get_configurators(self) -> dict[str, Any]:
        return self._request("GET", "/configurator/servers")

    def list_servers(self) -> list[dict[str, Any]]:
        payload = self._request("GET", "/servers")
        return payload.get("servers", [])

    def get_server(self, server_id: int | str) -> dict[str, Any]:
        payload = self._request("GET", f"/servers/{server_id}")
        return payload.get("server") or payload

    def get_server_ips(self, server_id: int | str) -> list[dict[str, Any]]:
        payload = self._request("GET", f"/servers/{server_id}/ips")
        return payload.get("ips", [])

    def list_floating_ips(self) -> list[dict[str, Any]]:
        payload = self._request("GET", "/floating-ips")
        return payload.get("floating_ips") or payload.get("ips") or []

    def get_floating_ip(self, floating_ip_id: str) -> dict[str, Any]:
        payload = self._request("GET", f"/floating-ips/{floating_ip_id}")
        return payload.get("floating_ip") or payload.get("ip") or payload

    def create_floating_ip(
        self,
        *,
        availability_zone: str,
        ip_type: str = "ipv4",
        is_ddos_guard: bool = False,
        comment: str = "",
        ptr: str | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "type": ip_type,
            "availability_zone": availability_zone,
            "is_ddos_guard": is_ddos_guard,
            "comment": comment,
        }
        if ptr:
            body["ptr"] = ptr
        payload = self._request("POST", "/floating-ips", json=body)
        return payload.get("floating_ip") or payload.get("ip") or payload

    def bind_floating_ip(
        self,
        floating_ip_id: str,
        *,
        resource_id: int | str,
        resource_type: str = "server",
    ) -> dict[str, Any]:
        body = {"resource_id": resource_id, "resource_type": resource_type}
        return self._request("POST", f"/floating-ips/{floating_ip_id}/bind", json=body)

    def unbind_floating_ip(self, floating_ip_id: str) -> dict[str, Any]:
        return self._request("POST", f"/floating-ips/{floating_ip_id}/unbind")

    def delete_floating_ip(self, floating_ip_id: str) -> dict[str, Any]:
        return self._request("DELETE", f"/floating-ips/{floating_ip_id}")

    def add_server_ip(self, server_id: int | str, ip_type: str = "ipv4", ptr: str | None = None) -> dict[str, Any]:
        body: dict[str, Any] = {"type": ip_type}
        if ptr:
            body["ptr"] = ptr
        payload = self._request("POST", f"/servers/{server_id}/ips", json=body)
        return payload.get("server_ip") or payload

    def create_server(self, spec: ServerCreateSpec) -> dict[str, Any]:
        payload = self._request("POST", "/servers", json=spec.to_payload())
        return payload.get("server") or payload

    def delete_server(self, server_id: int | str) -> dict[str, Any]:
        return self._request("DELETE", f"/servers/{server_id}")

    def reboot_server(self, server_id: int | str) -> dict[str, Any]:
        return self._request("POST", f"/servers/{server_id}/reboot")

    def wait_for_server(
        self,
        server_id: int | str,
        *,
        desired_statuses: set[str] | None = None,
        timeout_seconds: int = 900,
        poll_interval_seconds: int = 10,
    ) -> dict[str, Any]:
        desired_statuses = desired_statuses or {"on", "off", "blocked", "configuring"}
        deadline = time.monotonic() + timeout_seconds
        last_server: dict[str, Any] | None = None
        while time.monotonic() < deadline:
            server = self.get_server(server_id)
            last_server = server
            status = str(server.get("status", "")).lower()
            if status in desired_statuses:
                return server
            time.sleep(poll_interval_seconds)
        raise TimewebError(f"server {server_id} did not reach expected state in time; last={last_server}")

    def extract_server_summary(self, server: dict[str, Any], ips: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        ips = ips if ips is not None else []
        public_ips: list[str] = []
        private_ips: list[str] = []
        public_ipv4: list[str] = []
        public_ipv6: list[str] = []

        for network in server.get("networks", []) or []:
            for ip_info in network.get("ips", []) or []:
                address = ip_info.get("ip") or ip_info.get("address")
                if not address:
                    continue
                if ip_info.get("is_main") or ip_info.get("type") in {"ipv4", "public"}:
                    public_ips.append(address)
                    if ":" in address:
                        public_ipv6.append(address)
                    else:
                        public_ipv4.append(address)
                else:
                    private_ips.append(address)

        for ip_item in ips:
            address = ip_item.get("ip") or ip_item.get("address")
            if not address:
                continue
            if ip_item.get("is_main") or ip_item.get("type") in {"ipv4", "public"}:
                if address not in public_ips:
                    public_ips.append(address)
                if ":" in address:
                    if address not in public_ipv6:
                        public_ipv6.append(address)
                else:
                    if address not in public_ipv4:
                        public_ipv4.append(address)
            elif address not in private_ips:
                private_ips.append(address)

        disks = server.get("disks", []) or []
        return {
            "id": server.get("id"),
            "name": server.get("name"),
            "status": server.get("status"),
            "created_at": server.get("created_at"),
            "location": server.get("location"),
            "availability_zone": server.get("availability_zone") or server.get("availabilityZone"),
            "os": (server.get("os") or {}).get("name"),
            "preset_id": server.get("preset_id") or server.get("presetId"),
            "configurator_id": server.get("configurator_id") or server.get("configuratorId"),
            "cpu": server.get("cpu"),
            "ram_mb": server.get("ram"),
            "gpu": server.get("gpu"),
            "root_password": server.get("root_pass") or server.get("rootPass"),
            "vnc_password": server.get("vnc_pass") or server.get("vncPass"),
            "public_ips": public_ips,
            "public_ipv4": public_ipv4,
            "public_ipv6": public_ipv6,
            "private_ips": private_ips,
            "disk_mb": sum(int(disk.get("size", 0) or 0) for disk in disks),
            "raw": server,
        }

    @staticmethod
    def stringify_error(error: Exception) -> str:
        return str(error)
