from __future__ import annotations

import base64
import json
import os
import re
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import requests
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding


YANDEX_COMPUTE_API_BASE = "https://compute.api.cloud.yandex.net/compute/v1"
YANDEX_OPERATION_API_BASE = "https://operation.api.cloud.yandex.net/operations"
YANDEX_STANDARD_IMAGES_FOLDER_ID = "standard-images"
YANDEX_IAM_TOKEN_URL = "https://iam.api.cloud.yandex.net/iam/v1/tokens"


class YandexCloudError(RuntimeError):
    """Raised when the Yandex Cloud API returns an error."""


def _base64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _parse_yandex_timestamp(value: Any) -> datetime:
    text = str(value).replace("Z", "+00:00")
    match = re.match(r"^(?P<prefix>.+?\.)(?P<fraction>\d{1,9})(?P<suffix>[+-]\d{2}:\d{2})$", text)
    if match:
        text = f"{match.group('prefix')}{match.group('fraction')[:6]:0<6}{match.group('suffix')}"
    return datetime.fromisoformat(text)


@dataclass(slots=True)
class YandexAuthorizedKey:
    key_id: str
    service_account_id: str
    private_key: str
    public_key: str | None = None

    @classmethod
    def from_file(cls, path: str | Path) -> "YandexAuthorizedKey":
        payload = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(
            key_id=str(payload["id"]),
            service_account_id=str(payload["service_account_id"]),
            private_key=str(payload["private_key"]),
            public_key=payload.get("public_key"),
        )

    def build_jwt(self, *, now: datetime | None = None, ttl_seconds: int = 3600) -> str:
        now = now or datetime.now(timezone.utc)
        issued_at = int(now.timestamp())
        expires_at = int((now + timedelta(seconds=ttl_seconds)).timestamp())
        header = {
            "typ": "JWT",
            "alg": "PS256",
            "kid": self.key_id,
        }
        payload = {
            "iss": self.service_account_id,
            "aud": YANDEX_IAM_TOKEN_URL,
            "iat": issued_at,
            "exp": expires_at,
        }
        encoded_header = _base64url(json.dumps(header, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
        encoded_payload = _base64url(json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
        signing_input = f"{encoded_header}.{encoded_payload}".encode("ascii")
        private_key = serialization.load_pem_private_key(self.private_key.encode("utf-8"), password=None)
        signature = private_key.sign(
            signing_input,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=hashes.SHA256().digest_size),
            hashes.SHA256(),
        )
        encoded_signature = _base64url(signature)
        return f"{encoded_header}.{encoded_payload}.{encoded_signature}"


@dataclass(slots=True)
class YandexCloudCredentials:
    folder_id: str
    zone_id: str
    subnet_id: str
    iam_token: str | None = None
    authorized_key: YandexAuthorizedKey | None = None
    compute_base_url: str = YANDEX_COMPUTE_API_BASE
    operation_base_url: str = YANDEX_OPERATION_API_BASE
    standard_images_folder_id: str = YANDEX_STANDARD_IMAGES_FOLDER_ID
    iam_token_url: str = YANDEX_IAM_TOKEN_URL

    @classmethod
    def from_env(cls) -> "YandexCloudCredentials":
        folder_id = os.getenv("YC_FOLDER_ID", "").strip()
        zone_id = os.getenv("YC_ZONE_ID", "").strip()
        subnet_id = os.getenv("YC_SUBNET_ID", "").strip()
        if not folder_id:
            raise YandexCloudError("YC_FOLDER_ID is required")
        if not zone_id:
            raise YandexCloudError("YC_ZONE_ID is required")
        if not subnet_id:
            raise YandexCloudError("YC_SUBNET_ID is required")

        iam_token = os.getenv("YC_IAM_TOKEN", "").strip() or None
        authorized_key_path = os.getenv("YC_AUTHORIZED_KEY_FILE", "").strip()
        if not authorized_key_path:
            for candidate in (
                Path("secrets/authorized_key.json"),
                Path("secrets/yc-ipparser-sa-key.json"),
            ):
                if candidate.exists():
                    authorized_key_path = str(candidate)
                    break
        authorized_key = YandexAuthorizedKey.from_file(authorized_key_path) if authorized_key_path else None
        if not iam_token and authorized_key is None:
            raise YandexCloudError("YC_IAM_TOKEN or YC_AUTHORIZED_KEY_FILE is required")

        compute_base_url = os.getenv("YC_COMPUTE_API_BASE", YANDEX_COMPUTE_API_BASE).rstrip("/")
        operation_base_url = os.getenv("YC_OPERATION_API_BASE", YANDEX_OPERATION_API_BASE).rstrip("/")
        standard_images_folder_id = os.getenv("YC_STANDARD_IMAGES_FOLDER_ID", YANDEX_STANDARD_IMAGES_FOLDER_ID).strip()
        iam_token_url = os.getenv("YC_IAM_TOKEN_URL", YANDEX_IAM_TOKEN_URL).rstrip("/")
        return cls(
            folder_id=folder_id,
            zone_id=zone_id,
            subnet_id=subnet_id,
            iam_token=iam_token,
            authorized_key=authorized_key,
            compute_base_url=compute_base_url,
            operation_base_url=operation_base_url,
            standard_images_folder_id=standard_images_folder_id or YANDEX_STANDARD_IMAGES_FOLDER_ID,
            iam_token_url=iam_token_url or YANDEX_IAM_TOKEN_URL,
        )


@dataclass(slots=True)
class InstanceCreateSpec:
    name: str
    zone_id: str
    subnet_id: str
    image_id: str
    cores: int = 2
    memory_gb: int = 2
    disk_gb: int = 15
    core_fraction: int = 20
    platform_id: str = "standard-v3"
    hostname: str | None = None
    assign_public_ipv4: bool = True
    preemptible: bool = False
    cloud_init: str | None = None
    serial_port_enable: bool = False
    ssh_username: str | None = None
    ssh_public_key: str | None = None

    def to_payload(self, folder_id: str) -> dict[str, Any]:
        metadata: dict[str, str] = {}
        if self.cloud_init:
            metadata["user-data"] = self.cloud_init
        if self.serial_port_enable:
            metadata["serial-port-enable"] = "1"
        if self.ssh_username and self.ssh_public_key:
            metadata["ssh-keys"] = f"{self.ssh_username}:{self.ssh_public_key.strip()}"

        network_interface: dict[str, Any] = {"subnetId": self.subnet_id}
        if self.assign_public_ipv4:
            network_interface["primaryV4AddressSpec"] = {"oneToOneNatSpec": {"ipVersion": "IPV4"}}

        payload: dict[str, Any] = {
            "folderId": folder_id,
            "name": self.name,
            "zoneId": self.zone_id,
            "platformId": self.platform_id,
            "resourcesSpec": {
                "cores": str(self.cores),
                "memory": str(self.memory_gb * 1024 * 1024 * 1024),
                "coreFraction": str(self.core_fraction),
            },
            "bootDiskSpec": {
                "autoDelete": True,
                "diskSpec": {
                    "size": str(self.disk_gb * 1024 * 1024 * 1024),
                    "imageId": self.image_id,
                },
            },
            "networkInterfaceSpecs": [network_interface],
        }
        if self.hostname:
            payload["hostname"] = self.hostname
        if metadata:
            payload["metadata"] = metadata
        if self.preemptible:
            payload["schedulingPolicy"] = {"preemptible": True}
        return payload


class YandexCloudClient:
    def __init__(self, credentials: YandexCloudCredentials) -> None:
        self.credentials = credentials
        self.session = requests.Session()
        self.session.headers.update(
            {
                "Content-Type": "application/json",
                "Accept": "application/json",
            }
        )
        self._iam_token: str | None = credentials.iam_token
        self._iam_token_expires_at: datetime | None = None
        if self._iam_token:
            self.session.headers["Authorization"] = f"Bearer {self._iam_token}"

    def _compute_url(self, path: str) -> str:
        return f"{self.credentials.compute_base_url}{path}"

    def _operation_url(self, operation_id: str) -> str:
        return f"{self.credentials.operation_base_url}/{operation_id}"

    def _token_is_fresh(self) -> bool:
        if not self._iam_token:
            return False
        if self._iam_token_expires_at is None:
            return True
        return datetime.now(timezone.utc) + timedelta(minutes=5) < self._iam_token_expires_at

    def _fetch_iam_token(self) -> tuple[str, datetime]:
        authorized_key = self.credentials.authorized_key
        if authorized_key is None:
            raise YandexCloudError("Authorized key is not configured")
        jwt_token = authorized_key.build_jwt()
        response = requests.post(
            self.credentials.iam_token_url,
            json={"jwt": jwt_token},
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            timeout=60,
        )
        if response.status_code >= 400:
            raise YandexCloudError(
                f"POST {self.credentials.iam_token_url} failed: {response.status_code} {response.text}"
            )
        payload = response.json()
        expires_at_raw = payload.get("expiresAt")
        if not payload.get("iamToken") or not expires_at_raw:
            raise YandexCloudError(f"IAM token response is missing required fields: {payload}")
        expires_at = _parse_yandex_timestamp(expires_at_raw)
        return str(payload["iamToken"]), expires_at.astimezone(timezone.utc)

    def _ensure_authorized(self, *, force_refresh: bool = False) -> None:
        if not force_refresh and self._token_is_fresh():
            return
        if self.credentials.authorized_key is None:
            if self._iam_token:
                self.session.headers["Authorization"] = f"Bearer {self._iam_token}"
                return
            raise YandexCloudError("No Yandex Cloud authentication method is configured")
        self._iam_token, self._iam_token_expires_at = self._fetch_iam_token()
        self.session.headers["Authorization"] = f"Bearer {self._iam_token}"

    def _request(self, method: str, url: str, **kwargs: Any) -> dict[str, Any]:
        self._ensure_authorized()
        response = self.session.request(method, url, timeout=60, **kwargs)
        if response.status_code == 401 and self.credentials.authorized_key is not None:
            self._ensure_authorized(force_refresh=True)
            response = self.session.request(method, url, timeout=60, **kwargs)
        if response.status_code >= 400:
            raise YandexCloudError(f"{method} {url} failed: {response.status_code} {response.text}")
        if not response.content:
            return {}
        return response.json()

    def get_latest_image_by_family(self, family: str, *, folder_id: str | None = None) -> dict[str, Any]:
        folder_id = folder_id or self.credentials.standard_images_folder_id
        return self._request(
            "GET",
            self._compute_url("/images:latestByFamily"),
            params={"folderId": folder_id, "family": family},
        )

    def create_instance(self, spec: InstanceCreateSpec) -> dict[str, Any]:
        return self._request("POST", self._compute_url("/instances"), json=spec.to_payload(self.credentials.folder_id))

    def list_instances(
        self,
        *,
        folder_id: str | None = None,
        page_size: int = 100,
    ) -> list[dict[str, Any]]:
        folder_id = folder_id or self.credentials.folder_id
        instances: list[dict[str, Any]] = []
        page_token: str | None = None
        while True:
            params: dict[str, Any] = {"folderId": folder_id, "pageSize": page_size}
            if page_token:
                params["pageToken"] = page_token
            payload = self._request("GET", self._compute_url("/instances"), params=params)
            items = payload.get("instances") or []
            if isinstance(items, list):
                instances.extend(items)
            page_token = payload.get("nextPageToken")
            if not page_token:
                break
        return instances

    def get_instance(self, instance_id: str) -> dict[str, Any]:
        return self._request("GET", self._compute_url(f"/instances/{instance_id}"))

    def delete_instance(self, instance_id: str) -> dict[str, Any]:
        return self._request("DELETE", self._compute_url(f"/instances/{instance_id}"))

    def add_one_to_one_nat(
        self,
        instance_id: str,
        *,
        internal_address: str,
        network_interface_index: str = "0",
        nat_ip_address: str | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "networkInterfaceIndex": network_interface_index,
            "internalAddress": internal_address,
            "oneToOneNatSpec": {"ipVersion": "IPV4"},
        }
        if nat_ip_address:
            body["oneToOneNatSpec"]["address"] = nat_ip_address
        return self._request("POST", self._compute_url(f"/instances/{instance_id}/addOneToOneNat"), json=body)

    def remove_one_to_one_nat(
        self,
        instance_id: str,
        *,
        internal_address: str,
        network_interface_index: str = "0",
    ) -> dict[str, Any]:
        body = {
            "networkInterfaceIndex": network_interface_index,
            "internalAddress": internal_address,
        }
        return self._request("POST", self._compute_url(f"/instances/{instance_id}/removeOneToOneNat"), json=body)

    def wait_operation(
        self,
        operation_id: str,
        *,
        timeout_seconds: int = 900,
        poll_interval_seconds: int = 5,
    ) -> dict[str, Any]:
        deadline = time.monotonic() + timeout_seconds
        last_operation: dict[str, Any] | None = None
        while time.monotonic() < deadline:
            operation = self._request("GET", self._operation_url(operation_id))
            last_operation = operation
            if operation.get("done"):
                if operation.get("error"):
                    raise YandexCloudError(
                        f"operation {operation_id} failed: {json.dumps(operation.get('error'), ensure_ascii=False)}"
                    )
                return operation
            time.sleep(poll_interval_seconds)
        raise YandexCloudError(
            f"operation {operation_id} did not finish in time; last={last_operation}"
        )

    @staticmethod
    def get_instance_internal_ipv4(instance: dict[str, Any], interface_index: int = 0) -> str | None:
        interfaces = instance.get("networkInterfaces") or []
        if len(interfaces) <= interface_index:
            return None
        return ((interfaces[interface_index].get("primaryV4Address") or {}).get("address"))

    @staticmethod
    def get_instance_public_ipv4(instance: dict[str, Any], interface_index: int = 0) -> str | None:
        interfaces = instance.get("networkInterfaces") or []
        if len(interfaces) <= interface_index:
            return None
        primary_v4 = interfaces[interface_index].get("primaryV4Address") or {}
        nat = primary_v4.get("oneToOneNat") or {}
        return nat.get("address")

    def extract_instance_summary(self, instance: dict[str, Any]) -> dict[str, Any]:
        private_ipv4: list[str] = []
        public_ipv4: list[str] = []
        public_ipv6: list[str] = []

        for interface in instance.get("networkInterfaces") or []:
            primary_v4 = interface.get("primaryV4Address") or {}
            internal_v4 = primary_v4.get("address")
            if internal_v4 and internal_v4 not in private_ipv4:
                private_ipv4.append(internal_v4)
            nat = primary_v4.get("oneToOneNat") or {}
            public_v4 = nat.get("address")
            if public_v4 and public_v4 not in public_ipv4:
                public_ipv4.append(public_v4)

            primary_v6 = interface.get("primaryV6Address") or {}
            public_v6 = primary_v6.get("address")
            if public_v6 and public_v6 not in public_ipv6:
                public_ipv6.append(public_v6)

        boot_disk = instance.get("bootDisk") or {}
        resources = instance.get("resources") or {}
        return {
            "id": instance.get("id"),
            "name": instance.get("name"),
            "status": instance.get("status"),
            "created_at": instance.get("createdAt"),
            "folder_id": instance.get("folderId"),
            "zone_id": instance.get("zoneId"),
            "hostname": instance.get("hostname"),
            "fqdn": instance.get("fqdn"),
            "platform_id": instance.get("platformId"),
            "cores": resources.get("cores"),
            "memory_gb": int(resources.get("memory", 0) or 0) / (1024 * 1024 * 1024),
            "core_fraction": resources.get("coreFraction"),
            "boot_disk_id": boot_disk.get("diskId"),
            "public_ipv4": public_ipv4,
            "public_ipv6": public_ipv6,
            "private_ipv4": private_ipv4,
            "raw": instance,
        }

    @staticmethod
    def stringify_error(error: Exception) -> str:
        return str(error)
