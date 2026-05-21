from __future__ import annotations

import os
import time
import base64
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

import requests


SELECTEL_IDENTITY_URL = "https://cloud.api.selcloud.ru/identity/v3/auth/tokens"
SELECTEL_RESELL_API_BASE = "https://api.selectel.ru/vpc/resell/v2"
SELECTEL_HTTP_CONNECT_TIMEOUT_SECONDS = 20
SELECTEL_HTTP_READ_TIMEOUT_SECONDS = 60
SELECTEL_HTTP_REQUEST_ATTEMPTS = 3
SELECTEL_HTTP_RETRY_DELAY_SECONDS = 5
SELECTEL_RETRYABLE_STATUS_CODES = {429, 500, 502, 503, 504}
SELECTEL_RETRYABLE_METHODS = {"GET", "DELETE", "PUT"}


class SelectelError(RuntimeError):
    """Raised when the Selectel API returns an error."""


def _env_float(name: str, default: float) -> float:
    raw_value = os.getenv(name, "").strip()
    if not raw_value:
        return default
    try:
        return float(raw_value)
    except ValueError:
        return default


def _env_int(name: str, default: int) -> int:
    raw_value = os.getenv(name, "").strip()
    if not raw_value:
        return default
    try:
        return int(raw_value)
    except ValueError:
        return default


@dataclass(slots=True)
class SelectelCredentials:
    username: str
    password: str
    account_id: str
    project_id: str | None = None
    project_name: str | None = None
    identity_url: str = SELECTEL_IDENTITY_URL
    resell_api_base: str = SELECTEL_RESELL_API_BASE
    request_connect_timeout_seconds: float = SELECTEL_HTTP_CONNECT_TIMEOUT_SECONDS
    request_read_timeout_seconds: float = SELECTEL_HTTP_READ_TIMEOUT_SECONDS
    request_attempts: int = SELECTEL_HTTP_REQUEST_ATTEMPTS
    request_retry_delay_seconds: float = SELECTEL_HTTP_RETRY_DELAY_SECONDS

    @classmethod
    def from_env(cls) -> "SelectelCredentials":
        username = os.getenv("SELECTEL_SERVICE_USER_NAME", "").strip()
        password = os.getenv("SELECTEL_SERVICE_USER_PASSWORD", "").strip()
        account_id = os.getenv("SELECTEL_ACCOUNT_ID", "").strip()
        project_id = os.getenv("SELECTEL_PROJECT_ID", "").strip() or None
        project_name = os.getenv("SELECTEL_PROJECT_NAME", "").strip() or None
        if not username:
            raise SelectelError("SELECTEL_SERVICE_USER_NAME is required")
        if not password:
            raise SelectelError("SELECTEL_SERVICE_USER_PASSWORD is required")
        if not account_id:
            raise SelectelError("SELECTEL_ACCOUNT_ID is required")
        return cls(
            username=username,
            password=password,
            account_id=account_id,
            project_id=project_id,
            project_name=project_name,
            identity_url=os.getenv("SELECTEL_IDENTITY_URL", SELECTEL_IDENTITY_URL).rstrip("/"),
            resell_api_base=os.getenv("SELECTEL_RESELL_API_BASE", SELECTEL_RESELL_API_BASE).rstrip("/"),
            request_connect_timeout_seconds=_env_float(
                "SELECTEL_HTTP_CONNECT_TIMEOUT_SECONDS",
                SELECTEL_HTTP_CONNECT_TIMEOUT_SECONDS,
            ),
            request_read_timeout_seconds=_env_float(
                "SELECTEL_HTTP_READ_TIMEOUT_SECONDS",
                SELECTEL_HTTP_READ_TIMEOUT_SECONDS,
            ),
            request_attempts=_env_int("SELECTEL_HTTP_REQUEST_ATTEMPTS", SELECTEL_HTTP_REQUEST_ATTEMPTS),
            request_retry_delay_seconds=_env_float(
                "SELECTEL_HTTP_RETRY_DELAY_SECONDS",
                SELECTEL_HTTP_RETRY_DELAY_SECONDS,
            ),
        )


@dataclass(slots=True)
class SelectelFloatingIP:
    id: str
    address: str
    region: str
    project_id: str = ""
    status: str = ""
    port_id: str = ""
    fixed_ip_address: str = ""

    @classmethod
    def from_payload(cls, payload: dict[str, Any], *, region: str | None = None) -> "SelectelFloatingIP":
        return cls(
            id=str(payload.get("id") or "").strip(),
            address=str(payload.get("floating_ip_address") or "").strip(),
            region=str(payload.get("region") or region or "").strip(),
            project_id=str(payload.get("project_id") or "").strip(),
            status=str(payload.get("status") or "").strip(),
            port_id=str(payload.get("port_id") or "").strip(),
            fixed_ip_address=str(payload.get("fixed_ip_address") or "").strip(),
        )


@dataclass(slots=True)
class SelectelServerCreateSpec:
    name: str
    image_id: str
    flavor_id: str
    network_id: str
    security_group_ids: list[str] | None = None
    cloud_init: str | None = None
    key_name: str | None = None
    config_drive: bool = True

    def to_payload(self) -> dict[str, Any]:
        server: dict[str, Any] = {
            "name": self.name,
            "imageRef": self.image_id,
            "flavorRef": self.flavor_id,
            "networks": [{"uuid": self.network_id}],
            "config_drive": self.config_drive,
        }
        if self.security_group_ids:
            server["security_groups"] = [{"name": sg} for sg in self.security_group_ids]
        if self.cloud_init:
            server["user_data"] = base64.b64encode(self.cloud_init.encode("utf-8")).decode("ascii")
        if self.key_name:
            server["key_name"] = self.key_name
        return {"server": server}


class SelectelClient:
    def __init__(self, credentials: SelectelCredentials) -> None:
        self.credentials = credentials
        self.session = requests.Session()
        self.session.headers.update(
            {
                "Accept": "application/json",
                "Content-Type": "application/json",
            }
        )
        self._account_token: str | None = None
        self._account_token_expires_at: datetime | None = None
        self._project_token: str | None = None
        self._project_token_expires_at: datetime | None = None
        self._service_catalog: dict[str, dict[str, str]] = {}
        self._external_network_ids: dict[str, str] = {}
        self._account_auth_lock = threading.Lock()
        self._project_auth_lock = threading.Lock()

    @staticmethod
    def _is_token_fresh(token: str | None, expires_at: datetime | None) -> bool:
        if not token:
            return False
        if expires_at is None:
            return True
        return datetime.now(timezone.utc) + timedelta(minutes=5) < expires_at

    def _request(self, method: str, url: str, **kwargs: Any) -> requests.Response:
        method_upper = method.upper()
        timeout = (
            max(1.0, float(self.credentials.request_connect_timeout_seconds)),
            max(1.0, float(self.credentials.request_read_timeout_seconds)),
        )
        retryable_method = method_upper in SELECTEL_RETRYABLE_METHODS or url.rstrip("/") == self.credentials.identity_url.rstrip("/")
        max_attempts = max(1, int(self.credentials.request_attempts if retryable_method else 1))
        last_error: Exception | None = None
        for attempt_index in range(1, max_attempts + 1):
            try:
                response = self.session.request(
                    method,
                    url,
                    timeout=timeout,
                    verify=False,
                    **kwargs,
                )
            except (requests.exceptions.Timeout, requests.exceptions.ConnectionError) as error:
                last_error = error
                if attempt_index >= max_attempts:
                    raise
                self._sleep_before_retry(attempt_index)
                continue
            if method_upper == "DELETE" and response.status_code == 404:
                return response
            if response.status_code in SELECTEL_RETRYABLE_STATUS_CODES and attempt_index < max_attempts:
                last_error = SelectelError(f"{method} {url} failed: {response.status_code} {response.text}")
                self._sleep_before_retry(attempt_index)
                continue
            if response.status_code >= 400:
                raise SelectelError(f"{method} {url} failed: {response.status_code} {response.text}")
            return response
        if last_error is not None:
            raise last_error
        raise SelectelError(f"{method} {url} failed without response")

    def _sleep_before_retry(self, attempt_index: int) -> None:
        delay = max(0.0, float(self.credentials.request_retry_delay_seconds))
        if delay > 0:
            time.sleep(delay * attempt_index)

    def _build_account_scope_payload(self) -> dict[str, Any]:
        return {
            "auth": {
                "identity": {
                    "methods": ["password"],
                    "password": {
                        "user": {
                            "name": self.credentials.username,
                            "password": self.credentials.password,
                            "domain": {"name": self.credentials.account_id},
                        }
                    },
                },
                "scope": {"domain": {"name": self.credentials.account_id}},
            }
        }

    def _build_project_scope_payload(self) -> dict[str, Any]:
        scope: dict[str, Any]
        if self.credentials.project_id:
            scope = {"project": {"id": self.credentials.project_id}}
        elif self.credentials.project_name:
            scope = {
                "project": {
                    "name": self.credentials.project_name,
                    "domain": {"name": self.credentials.account_id},
                }
            }
        else:
            raise SelectelError("Selectel project_id or project_name is required for project-scoped auth")

        return {
            "auth": {
                "identity": {
                    "methods": ["password"],
                    "password": {
                        "user": {
                            "name": self.credentials.username,
                            "password": self.credentials.password,
                            "domain": {"name": self.credentials.account_id},
                        }
                    },
                },
                "scope": scope,
            }
        }

    @staticmethod
    def _parse_expires_at(payload: dict[str, Any]) -> datetime | None:
        raw_value = str(payload.get("token", {}).get("expires_at", "")).strip()
        if not raw_value:
            return None
        normalized = raw_value[:-1] + "+00:00" if raw_value.endswith("Z") else raw_value
        try:
            dt = datetime.fromisoformat(normalized)
        except ValueError:
            return None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)

    def authenticate_account(self) -> str:
        response = self._request("POST", self.credentials.identity_url, json=self._build_account_scope_payload())
        self._account_token = response.headers.get("X-Subject-Token", "").strip() or None
        if not self._account_token:
            raise SelectelError("Selectel account auth returned no X-Subject-Token header")
        self._account_token_expires_at = self._parse_expires_at(response.json())
        return self._account_token

    def ensure_account_token(self) -> str:
        if not self._is_token_fresh(self._account_token, self._account_token_expires_at):
            with self._account_auth_lock:
                if not self._is_token_fresh(self._account_token, self._account_token_expires_at):
                    self.authenticate_account()
        assert self._account_token
        return self._account_token

    def authenticate_project(self) -> str:
        response = self._request("POST", self.credentials.identity_url, json=self._build_project_scope_payload())
        self._project_token = response.headers.get("X-Subject-Token", "").strip() or None
        if not self._project_token:
            raise SelectelError("Selectel project auth returned no X-Subject-Token header")
        payload = response.json()
        self._project_token_expires_at = self._parse_expires_at(payload)
        token_project = payload.get("token", {}).get("project") or {}
        resolved_project_id = str(token_project.get("id") or "").strip()
        resolved_project_name = str(token_project.get("name") or "").strip()
        if resolved_project_id:
            self.credentials.project_id = resolved_project_id
        if resolved_project_name:
            self.credentials.project_name = resolved_project_name
        self._service_catalog = self._extract_service_catalog(payload)
        return self._project_token

    def ensure_project_token(self) -> str:
        if not self._is_token_fresh(self._project_token, self._project_token_expires_at):
            with self._project_auth_lock:
                if not self._is_token_fresh(self._project_token, self._project_token_expires_at):
                    self.authenticate_project()
        assert self._project_token
        return self._project_token

    @staticmethod
    def _extract_service_catalog(payload: dict[str, Any]) -> dict[str, dict[str, str]]:
        catalog: dict[str, dict[str, str]] = {}
        for service in payload.get("token", {}).get("catalog", []):
            service_type = str(service.get("type") or "").strip().lower()
            if service_type not in {"network", "compute", "image"}:
                continue
            for endpoint in service.get("endpoints", []):
                if endpoint.get("interface") != "public":
                    continue
                region = str(endpoint.get("region_id") or endpoint.get("region") or "").strip()
                url = str(endpoint.get("url") or "").strip().rstrip("/")
                if not region or not url:
                    continue
                catalog.setdefault(service_type, {})[region] = url
        return catalog

    def available_regions(self, service_type: str = "network", *, ru_only: bool = False) -> tuple[str, ...]:
        self.ensure_project_token()
        regions = sorted(self._service_catalog.get(service_type, {}).keys())
        if ru_only:
            regions = [region for region in regions if region.startswith("ru-")]
        return tuple(regions)

    def project_headers(self) -> dict[str, str]:
        return {"X-Auth-Token": self.ensure_project_token(), "Accept": "application/json", "Content-Type": "application/json"}

    def account_headers(self) -> dict[str, str]:
        return {"X-Auth-Token": self.ensure_account_token(), "Accept": "application/json", "Content-Type": "application/json"}

    def list_projects(self) -> list[dict[str, Any]]:
        response = self._request("GET", f"{self.credentials.resell_api_base}/projects", headers=self.account_headers())
        return response.json().get("projects", [])

    def get_project(self, project_id: str | None = None) -> dict[str, Any]:
        target_project_id = (project_id or self.credentials.project_id or "").strip()
        if not target_project_id:
            raise SelectelError("Selectel project_id is required")
        response = self._request("GET", f"{self.credentials.resell_api_base}/projects/{target_project_id}", headers={"X-Token": os.getenv("SELECTEL_API_KEY", "").strip()} if os.getenv("SELECTEL_API_KEY", "").strip() else self.account_headers())
        return response.json().get("project") or response.json()

    def _service_url(self, service_type: str, region: str) -> str:
        self.ensure_project_token()
        url = self._service_catalog.get(service_type, {}).get(region, "").strip()
        if not url:
            raise SelectelError(f"Selectel service catalog has no {service_type} endpoint for region {region}")
        return url

    def list_servers(self, region: str) -> list[dict[str, Any]]:
        response = self._request("GET", f"{self._service_url('compute', region)}/servers/detail", headers=self.project_headers())
        return response.json().get("servers", [])

    def get_server(self, region: str, server_id: str) -> dict[str, Any]:
        response = self._request("GET", f"{self._service_url('compute', region)}/servers/{server_id}", headers=self.project_headers())
        return response.json().get("server") or response.json()

    def list_flavors(self, region: str) -> list[dict[str, Any]]:
        response = self._request("GET", f"{self._service_url('compute', region)}/flavors/detail", headers=self.project_headers())
        return response.json().get("flavors", [])

    def list_images(self, region: str) -> list[dict[str, Any]]:
        response = self._request("GET", f"{self._service_url('image', region)}/v2/images", headers=self.project_headers())
        return response.json().get("images", [])

    def create_server(self, region: str, spec: SelectelServerCreateSpec) -> dict[str, Any]:
        response = self._request(
            "POST",
            f"{self._service_url('compute', region)}/servers",
            headers=self.project_headers(),
            json=spec.to_payload(),
        )
        return response.json().get("server") or response.json()

    def delete_server(self, region: str, server_id: str) -> None:
        self._request("DELETE", f"{self._service_url('compute', region)}/servers/{server_id}", headers=self.project_headers())

    def wait_for_server(
        self,
        region: str,
        server_id: str,
        *,
        desired_statuses: set[str] | None = None,
        timeout_seconds: int = 900,
        poll_interval_seconds: int = 10,
    ) -> dict[str, Any]:
        desired_statuses = {status.upper() for status in (desired_statuses or {"ACTIVE"})}
        deadline = time.monotonic() + timeout_seconds
        last_server: dict[str, Any] | None = None
        while time.monotonic() < deadline:
            server = self.get_server(region, server_id)
            last_server = server
            status = str(server.get("status") or "").upper()
            if status in desired_statuses:
                return server
            time.sleep(max(1, poll_interval_seconds))
        raise SelectelError(f"server {server_id} did not reach expected state in time; last={last_server}")

    def list_networks(self, region: str, **params: Any) -> list[dict[str, Any]]:
        response = self._request("GET", f"{self._service_url('network', region)}/v2.0/networks", headers=self.project_headers(), params=params or None)
        return response.json().get("networks", [])

    def create_network(self, region: str, *, name: str) -> dict[str, Any]:
        response = self._request(
            "POST",
            f"{self._service_url('network', region)}/v2.0/networks",
            headers=self.project_headers(),
            json={"network": {"name": name, "admin_state_up": True}},
        )
        return response.json().get("network") or response.json()

    def list_subnets(self, region: str, **params: Any) -> list[dict[str, Any]]:
        response = self._request("GET", f"{self._service_url('network', region)}/v2.0/subnets", headers=self.project_headers(), params=params or None)
        return response.json().get("subnets", [])

    def create_subnet(
        self,
        region: str,
        *,
        network_id: str,
        name: str,
        cidr: str,
        gateway_ip: str | None = None,
        enable_dhcp: bool = True,
        dns_nameservers: list[str] | None = None,
    ) -> dict[str, Any]:
        subnet: dict[str, Any] = {
            "network_id": network_id,
            "name": name,
            "ip_version": 4,
            "cidr": cidr,
            "enable_dhcp": enable_dhcp,
        }
        if gateway_ip is not None:
            subnet["gateway_ip"] = gateway_ip
        if dns_nameservers:
            subnet["dns_nameservers"] = dns_nameservers
        response = self._request(
            "POST",
            f"{self._service_url('network', region)}/v2.0/subnets",
            headers=self.project_headers(),
            json={"subnet": subnet},
        )
        return response.json().get("subnet") or response.json()

    def list_ports(self, region: str, **params: Any) -> list[dict[str, Any]]:
        response = self._request("GET", f"{self._service_url('network', region)}/v2.0/ports", headers=self.project_headers(), params=params or None)
        return response.json().get("ports", [])

    def list_routers(self, region: str, **params: Any) -> list[dict[str, Any]]:
        response = self._request("GET", f"{self._service_url('network', region)}/v2.0/routers", headers=self.project_headers(), params=params or None)
        return response.json().get("routers", [])

    def create_router(self, region: str, *, name: str, external_network_id: str | None = None) -> dict[str, Any]:
        router: dict[str, Any] = {"name": name, "admin_state_up": True}
        if external_network_id:
            router["external_gateway_info"] = {"network_id": external_network_id}
        response = self._request(
            "POST",
            f"{self._service_url('network', region)}/v2.0/routers",
            headers=self.project_headers(),
            json={"router": router},
        )
        return response.json().get("router") or response.json()

    def add_router_interface(self, region: str, *, router_id: str, subnet_id: str) -> dict[str, Any]:
        response = self._request(
            "PUT",
            f"{self._service_url('network', region)}/v2.0/routers/{router_id}/add_router_interface",
            headers=self.project_headers(),
            json={"subnet_id": subnet_id},
        )
        return response.json()

    def list_security_groups(self, region: str, **params: Any) -> list[dict[str, Any]]:
        response = self._request(
            "GET",
            f"{self._service_url('network', region)}/v2.0/security-groups",
            headers=self.project_headers(),
            params=params or None,
        )
        return response.json().get("security_groups", [])

    def create_security_group(self, region: str, *, name: str, description: str = "") -> dict[str, Any]:
        response = self._request(
            "POST",
            f"{self._service_url('network', region)}/v2.0/security-groups",
            headers=self.project_headers(),
            json={"security_group": {"name": name, "description": description}},
        )
        return response.json().get("security_group") or response.json()

    def create_security_group_rule(
        self,
        region: str,
        *,
        security_group_id: str,
        direction: str,
        ethertype: str = "IPv4",
        protocol: str | None = None,
        port_range_min: int | None = None,
        port_range_max: int | None = None,
        remote_ip_prefix: str | None = None,
    ) -> dict[str, Any]:
        rule: dict[str, Any] = {
            "security_group_id": security_group_id,
            "direction": direction,
            "ethertype": ethertype,
        }
        if protocol is not None:
            rule["protocol"] = protocol
        if port_range_min is not None:
            rule["port_range_min"] = port_range_min
        if port_range_max is not None:
            rule["port_range_max"] = port_range_max
        if remote_ip_prefix is not None:
            rule["remote_ip_prefix"] = remote_ip_prefix
        response = self._request(
            "POST",
            f"{self._service_url('network', region)}/v2.0/security-group-rules",
            headers=self.project_headers(),
            json={"security_group_rule": rule},
        )
        return response.json().get("security_group_rule") or response.json()

    def list_floating_ips(self, region: str) -> list[SelectelFloatingIP]:
        response = self._request("GET", f"{self._service_url('network', region)}/v2.0/floatingips", headers=self.project_headers())
        items = response.json().get("floatingips", [])
        return [SelectelFloatingIP.from_payload(item, region=region) for item in items if isinstance(item, dict)]

    def get_external_network_id(self, region: str) -> str:
        cached = self._external_network_ids.get(region, "").strip()
        if cached:
            return cached
        networks = self.list_networks(region, **{"router:external": True, "status": "ACTIVE"})
        if not networks:
            raise SelectelError(f"Selectel region {region} has no active external networks")
        network_id = str(networks[0].get("id") or "").strip()
        if not network_id:
            raise SelectelError(f"Selectel region {region} returned an external network without an id")
        self._external_network_ids[region] = network_id
        return network_id

    def create_floating_ip(self, region: str) -> SelectelFloatingIP:
        payload = {"floatingip": {"floating_network_id": self.get_external_network_id(region)}}
        response = self._request(
            "POST",
            f"{self._service_url('network', region)}/v2.0/floatingips",
            headers=self.project_headers(),
            json=payload,
        )
        floating_ip = response.json().get("floatingip") or {}
        if not floating_ip:
            raise SelectelError(f"Selectel create floating IP returned an empty payload for region {region}")
        return SelectelFloatingIP.from_payload(floating_ip, region=region)

    def associate_floating_ip(self, region: str, *, floating_ip_id: str, port_id: str) -> SelectelFloatingIP:
        response = self._request(
            "PUT",
            f"{self._service_url('network', region)}/v2.0/floatingips/{floating_ip_id}",
            headers=self.project_headers(),
            json={"floatingip": {"port_id": port_id}},
        )
        payload = response.json().get("floatingip") or {}
        if not payload:
            raise SelectelError(f"Selectel associate floating IP returned an empty payload for region {region}")
        return SelectelFloatingIP.from_payload(payload, region=region)

    def delete_floating_ip(self, region: str, floating_ip_id: str) -> None:
        self._request(
            "DELETE",
            f"{self._service_url('network', region)}/v2.0/floatingips/{floating_ip_id}",
            headers=self.project_headers(),
        )

    @staticmethod
    def extract_server_summary(server: dict[str, Any]) -> dict[str, Any]:
        public_ipv4: list[str] = []
        private_ipv4: list[str] = []
        for network_name, addresses in (server.get("addresses") or {}).items():
            if not isinstance(addresses, list):
                continue
            for address_info in addresses:
                if not isinstance(address_info, dict):
                    continue
                address = str(address_info.get("addr") or "").strip()
                if not address:
                    continue
                if str(address_info.get("OS-EXT-IPS:type") or "").lower() == "floating":
                    if ":" not in address and address not in public_ipv4:
                        public_ipv4.append(address)
                elif ":" not in address and address not in private_ipv4:
                    private_ipv4.append(address)
        flavor = server.get("flavor") or {}
        image = server.get("image") or {}
        return {
            "id": server.get("id"),
            "name": server.get("name"),
            "status": server.get("status"),
            "region": server.get("region"),
            "tenant_id": server.get("tenant_id"),
            "flavor_id": flavor.get("id"),
            "image_id": image.get("id"),
            "public_ipv4": public_ipv4,
            "private_ipv4": private_ipv4,
            "raw": server,
        }
