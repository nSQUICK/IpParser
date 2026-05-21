from __future__ import annotations

import tempfile
import time
import unittest
from pathlib import Path

import requests

from server.campaign import RotationCampaignManager, evaluate_selectel_mobile_prefix_filter
from server.coordinator import Coordinator
from server.selectel import SelectelClient, SelectelCredentials
from server.storage import Storage


class SelectelCampaignRoutingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tempdir = tempfile.TemporaryDirectory()
        root = Path(self.tempdir.name)
        self.manager = RotationCampaignManager(
            Coordinator(Storage(root / "ipparser.sqlite3")),
            root / "secrets" / "campaign-config.json",
            root / "output" / "campaign-state.json",
        )

    def tearDown(self) -> None:
        self.tempdir.cleanup()

    def test_run_campaign_invokes_selectel_provider(self) -> None:
        calls: list[dict[str, object]] = []

        def fake_run_selectel(provider: dict[str, object], config: dict[str, object]) -> None:
            calls.append({"provider": provider, "config": config})

        self.manager._run_selectel = fake_run_selectel  # type: ignore[method-assign]
        self.manager._run_campaign(
            "campaign-id",
            self.manager.config_path,
            {
                "agent_id": "android-node-1",
                "selectel": {"name": "selectel-test"},
            },
        )

        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["provider"], {"name": "selectel-test"})
        self.assertEqual(self.manager.status()["state"], "completed")

    def test_stop_wait_returns_after_worker_exits(self) -> None:
        def fake_run_selectel(provider: dict[str, object], config: dict[str, object]) -> None:
            while not self.manager._should_stop():
                time.sleep(0.01)

        self.manager._run_selectel = fake_run_selectel  # type: ignore[method-assign]
        self.manager.config_path.parent.mkdir(parents=True, exist_ok=True)
        self.manager.config_path.write_text(
            '{"agent_id":"android-node-1","selectel":{"name":"selectel-test"}}',
            encoding="utf-8",
        )

        self.manager.start()
        stopped = self.manager.stop(wait=True, timeout_seconds=2)

        self.assertEqual(stopped["state"], "stopped")
        self.assertFalse(self.manager._thread and self.manager._thread.is_alive())


class SelectelFlavorSelectionTests(unittest.TestCase):
    def test_default_flavor_skips_zero_disk_flavors(self) -> None:
        class FakeClient:
            def list_flavors(self, region: str) -> list[dict[str, object]]:
                return [
                    {"id": "1", "name": "m1.tiny", "ram": 512, "vcpus": 1, "disk": 0},
                    {"id": "1311", "name": "SL1.1-1024-8", "ram": 1024, "vcpus": 1, "disk": 8},
                ]

        flavor_id = RotationCampaignManager._selectel_choose_flavor(FakeClient(), "ru-7", {})  # type: ignore[arg-type]

        self.assertEqual(flavor_id, "1311")


class SelectelPrefixFilterTests(unittest.TestCase):
    def test_provider_denylist_rejects_matching_prefix(self) -> None:
        result = evaluate_selectel_mobile_prefix_filter("155.212.237.124", {"mobile_prefix_denylist": ["155.212"]})

        self.assertEqual(
            result,
            {
                "candidate_prefix": "155.212",
                "matched": False,
                "filter_source": "provider.mobile_prefix_denylist",
            },
        )

    def test_no_configured_prefix_filter_leaves_ip_unfiltered(self) -> None:
        self.assertIsNone(evaluate_selectel_mobile_prefix_filter("155.212.237.124", {}))


class SelectelRetryableErrorTests(unittest.TestCase):
    def test_connect_timeout_is_retryable_bootstrap_error(self) -> None:
        error = requests.exceptions.ConnectTimeout("identity timed out")

        self.assertTrue(RotationCampaignManager._is_retryable_selectel_worker_error(error))

    def test_provider_limit_is_not_retryable_bootstrap_error(self) -> None:
        error = RuntimeError("ExternalIpAddressExhausted: Unable to find any IP address")

        self.assertFalse(RotationCampaignManager._is_retryable_selectel_worker_error(error))


class SelectelClientRetryTests(unittest.TestCase):
    def test_request_retries_transient_timeout(self) -> None:
        credentials = SelectelCredentials(
            username="user",
            password="password",
            account_id="account",
            request_attempts=2,
            request_retry_delay_seconds=0,
        )
        client = SelectelClient(credentials)
        calls: list[str] = []

        class FakeResponse:
            status_code = 200
            text = "{}"

        def fake_request(method: str, url: str, **kwargs: object) -> FakeResponse:
            calls.append(url)
            if len(calls) == 1:
                raise requests.exceptions.ReadTimeout("slow")
            return FakeResponse()

        client.session.request = fake_request  # type: ignore[method-assign]

        response = client._request("GET", "https://example.test")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(calls), 2)

    def test_delete_request_treats_missing_resource_as_success(self) -> None:
        credentials = SelectelCredentials(username="user", password="password", account_id="account")
        client = SelectelClient(credentials)

        class FakeResponse:
            status_code = 404
            text = '{"error":"not found"}'

        client.session.request = lambda method, url, **kwargs: FakeResponse()  # type: ignore[method-assign]

        response = client._request("DELETE", "https://example.test/missing")

        self.assertEqual(response.status_code, 404)


if __name__ == "__main__":
    unittest.main()
