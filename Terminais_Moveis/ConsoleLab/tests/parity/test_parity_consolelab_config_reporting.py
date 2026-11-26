"""Testes de paridade PARITY-05 e Contrato OpenAPI v0.3.0 do ConsoleLab."""

import base64
import csv
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from whalebone_check.adapters.android import parse_ui_nodes
from whalebone_check.adapters.config import EnvConfigLoader
from whalebone_check.adapters.consolelab import ConsoleLabClient
from whalebone_check.adapters.reporting import JsonCsvReportWriter
from whalebone_check.application.orchestrator import AuditSessionOrchestrator
from whalebone_check.domain.models import (
    AuditConfig,
    AuditReport,
    CellularApnTelemetry,
    ChromeURLResult,
    ConfigError,
    ConsoleLabConfig,
    DeviceInfo,
    DeviceUnavailableError,
    DnsConnectivityResult,
    EndpointProbeResult,
    PrivateDNSStatus,
    SimActionResult,
    SimInitialState,
)


class TestParityConsoleLabConfigReporting(unittest.TestCase):
    def test_config_requires_explicit_dns_servers_and_block_ips(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            loader = EnvConfigLoader(base_dir=Path(tmp), environ={})
            with self.assertRaises(ConfigError) as ctx:
                loader.load()
            self.assertIn("DNS_SERVERS", str(ctx.exception))
            self.assertIn("BLOCK_IPS", str(ctx.exception))

    def test_consolelab_openapi_v030_full_lifecycle_contract(self) -> None:
        calls: List[Tuple[str, str, Optional[Dict[str, Any]]]] = []

        def fake_requester(
            method: str,
            url: str,
            headers: Dict[str, str],
            payload: Optional[Dict[str, Any]],
            timeout: int,
        ) -> Tuple[int, bytes]:
            calls.append((method, url, payload))
            if method == "POST" and url.endswith("/api/v1/auth/login"):
                return 200, json.dumps({"access_token": "jwt-token-123", "token_type": "bearer"}).encode("utf-8")
            if method == "GET" and "/api/v1/android/reservations/available-devices" in url:
                self.assertEqual(headers.get("Authorization"), "Bearer jwt-token-123")
                return 200, json.dumps(
                    {
                        "items": [
                            {
                                "device_id": 42,
                                "device_name": "Galaxy S24",
                                "platform": "android",
                                "android_version": "14",
                                "adb_serial": "RFCW12345",
                            }
                        ]
                    }
                ).encode("utf-8")
            if method == "POST" and url.endswith("/api/wd/hub/session"):
                # Garante regra W3C do ConsoleLab Appium 3.x: alwaysMatch sem firstMatch
                self.assertIn("capabilities", payload or {})
                self.assertIn("alwaysMatch", (payload or {})["capabilities"])
                self.assertNotIn("firstMatch", (payload or {})["capabilities"])
                self.assertEqual((payload or {})["capabilities"]["alwaysMatch"]["appium:udid"], "RFCW12345")
                return 200, json.dumps(
                    {
                        "value": {
                            "sessionId": "appium-sess-901",
                            "capabilities": {"deviceUDID": "RFCW12345", "platformVersion": "14"},
                        }
                    }
                ).encode("utf-8")
            if method == "POST" and url.endswith("/api/v1/android/42/adb/shell"):
                return 200, json.dumps({"returncode": 0, "stdout": "ok\n", "stderr": ""}).encode("utf-8")
            if method == "GET" and url.endswith("/api/wd/hub/session/appium-sess-901/screenshot"):
                png_b64 = base64.b64encode(b"\x89PNGmock").decode("ascii")
                return 200, json.dumps({"value": png_b64}).encode("utf-8")
            if method == "GET" and url.endswith("/api/wd/hub/session/appium-sess-901/source"):
                return 200, json.dumps({"value": "<hierarchy><node text='ok'/></hierarchy>"}).encode("utf-8")
            if method == "POST" and url.endswith("/api/wd/hub/session/appium-sess-901/actions"):
                return 200, json.dumps({"value": None}).encode("utf-8")
            if method == "DELETE" and url.endswith("/api/wd/hub/session/appium-sess-901"):
                return 200, json.dumps({"value": None}).encode("utf-8")
            return 404, b"{}"

        client = ConsoleLabClient(
            config=ConsoleLabConfig(
                base_url="https://consolelab.duckdns.org/consolelab/api/v1",
                username="qa@example.com",
                password="secret",
            ),
            requester=fake_requester,
        )

        devices = client.list_devices()
        self.assertEqual(len(devices), 1)
        self.assertEqual(devices[0].udid, "RFCW12345")
        self.assertEqual(devices[0].device_id, 42)

        session_id, backend = client.create_session("RFCW12345")
        self.assertEqual(session_id, "appium-sess-901")
        rc, out, _ = backend.shell("echo ok")
        self.assertEqual(rc, 0)
        self.assertEqual(out.strip(), "ok")
        self.assertIn("<hierarchy>", backend.dump_ui_xml())
        backend.tap(100, 200)

        with tempfile.TemporaryDirectory() as tmp:
            shot = Path(tmp) / "screen.png"
            self.assertTrue(backend.screencap(shot))
            self.assertEqual(shot.read_bytes(), b"\x89PNGmock")

        client.close_session(session_id)
        self.assertTrue(
            any(m == "DELETE" and u.endswith("/api/wd/hub/session/appium-sess-901") for m, u, _ in calls)
        )

    def test_consolelab_list_devices_falls_back_to_inventory_when_available_empty(self) -> None:
        def fake_requester(
            method: str,
            url: str,
            headers: Dict[str, str],
            payload: Optional[Dict[str, Any]],
            timeout: int,
        ) -> Tuple[int, bytes]:
            if method == "GET" and "/api/v1/android/reservations/available-devices" in url:
                return 200, json.dumps({"items": []}).encode("utf-8")
            if method == "GET" and url.endswith("/api/v1/devices/"):
                return 200, json.dumps(
                    {
                        "devices": [
                            {
                                "id": 159,
                                "name": "Samsung S23 #1",
                                "serial_number": "RFCWA18H07N",
                                "adb_serial": "RFCWA18H07N",
                                "adb_enabled": True,
                                "status": "available",
                                "android_version": "17",
                                "device_category": "mobile",
                                "cpe_type": "android_phone",
                            },
                            {
                                "id": 99,
                                "name": "Router CPE",
                                "device_category": "cpe",
                                "adb_enabled": False,
                            },
                        ]
                    }
                ).encode("utf-8")
            return 404, b"{}"

        client = ConsoleLabClient(
            config=ConsoleLabConfig(base_url="https://consolelab.duckdns.org/consolelab", api_key="tok"),
            requester=fake_requester,
        )
        devices = client.list_devices()
        self.assertEqual(len(devices), 1)
        self.assertEqual(devices[0].udid, "RFCWA18H07N")
        self.assertEqual(devices[0].device_id, 159)
        self.assertEqual(devices[0].platform_version, "17")

    def test_consolelab_client_409_raises_device_unavailable_and_does_not_abort_loop(self) -> None:
        def fake_requester(
            method: str,
            url: str,
            headers: Dict[str, str],
            payload: Optional[Dict[str, Any]],
            timeout: int,
        ) -> Tuple[int, bytes]:
            if method == "POST" and url.endswith("/api/wd/hub/session"):
                return 409, json.dumps({"detail": "Device busy"}).encode("utf-8")
            return 200, b"{}"

        client = ConsoleLabClient(
            config=ConsoleLabConfig(
                base_url="https://consolelab.duckdns.org/consolelab",
                api_key="tok",
            ),
            requester=fake_requester,
        )
        with self.assertRaises(DeviceUnavailableError):
            client.create_session("101")

        orchestrator = AuditSessionOrchestrator(
            report_writer=JsonCsvReportWriter(),
            prober_factory=lambda _: None,  # type: ignore[arg-type, return-value]
            dns_prober_factory=lambda _: None,  # type: ignore[arg-type, return-value]
            ui_xml_parser=parse_ui_nodes,
            device_farm_client=client,
        )
        with tempfile.TemporaryDirectory() as tmp:
            cfg = AuditConfig(
                dns_servers=("8.8.8.8",),
                block_ips=("198.51.100.10",),
                output_dir=Path(tmp),
            )
            rc, reports = orchestrator.run_remote_devices(["101", "102"], config=cfg)
            self.assertEqual(rc, 2)
            self.assertEqual(set(reports.keys()), {"101", "102"})
            for udid in ("101", "102"):
                self.assertEqual(reports[udid].status, "DEVICE_UNAVAILABLE")
                match_dir = next(Path(tmp).glob(f"*_{udid}_results_*"))
                rep_json = json.loads((match_dir / "report.json").read_text(encoding="utf-8"))
                self.assertEqual(rep_json["status"], "DEVICE_UNAVAILABLE")
                self.assertTrue((match_dir / "report.csv").exists())

    def test_report_writer_generates_json_csv_and_msisdn_screenshots_without_waterfall(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            shot = out_dir / "screenshots" / "chrome_01_test.png"
            shot.parent.mkdir(parents=True, exist_ok=True)
            shot.write_bytes(b"\x89PNGtest")

            report = AuditReport(
                generated_at="2026-11-20T10:00:00+00:00",
                device=DeviceInfo(serial="UDID-OK", model="Pixel", android_version="14", sdk="34"),
                private_dns=PrivateDNSStatus(
                    android_mode="off",
                    chrome_secure_dns_state="off",
                    bypass_risk="SAFE",
                    reason="ok",
                ),
                sim_initial=SimInitialState(sim1_msisdn="+5511999998888"),
                sim_actions=SimActionResult(target_slot=1, restored_successfully=True, actions=["wifi_disabled"]),
                cellular_apn=CellularApnTelemetry(
                    apn_name="internet.apn",
                    interface="rmnet0",
                    ipv4_addresses=["100.64.0.1"],
                    dns_addresses=["8.8.8.8"],
                    internet_connected=True,
                ),
                dns_connectivity=[DnsConnectivityResult(server="8.8.8.8", status="REACHABLE", ping_ok=True)],
                chrome_urls=[
                    ChromeURLResult(
                        url="https://blocked.test",
                        status="BLOCKED",
                        ui_classification="BLOCKED",
                        screenshot_path=str(shot),
                        probe_result=EndpointProbeResult(url="https://blocked.test", resolved_ips=["0.0.0.0"], status="BLOCKED"),
                    )
                ],
            )

            writer = JsonCsvReportWriter()
            json_path, csv_path = writer.write(report, out_dir, active_msisdn="+5511999998888")

            self.assertTrue(json_path.exists())
            self.assertTrue(csv_path.exists())
            self.assertFalse((out_dir / "waterfall.html").exists())
            self.assertTrue(shot.exists())

            data = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(data["chrome_urls"][0]["screenshot_path"], str(shot))
            self.assertIn("cellular_apn", data["telemetry"])
            self.assertNotIn("waterfalls", data["telemetry"])

            with csv_path.open("r", encoding="utf-8") as handle:
                rows = list(csv.DictReader(handle))
            categories = {r["category"] for r in rows}
            self.assertTrue(
                {"private_dns", "sim_management", "cellular_apn", "dns_connectivity", "chrome_url"}.issubset(categories)
            )

    def test_repro_on_device_prober_strips_non_utf8_bytes_from_curl_output(self) -> None:
        """Reproducao BUG-20261126-S5U2: curl em paginas ISO-8859-1 (byte 0xe7) nao deve causar HTTP 502 no adb/shell."""
        from whalebone_check.adapters.consolelab.backend import ConsoleLabBackend
        from whalebone_check.adapters.probing.on_device_prober import OnDeviceEndpointProber

        def fake_requester(method, url, headers, payload, timeout):
            if method == "POST" and url.endswith("/api/v1/android/160/adb/shell"):
                cmd = str((payload or {}).get("command") or "")
                if "getent hosts" in cmd:
                    return 200, json.dumps({"returncode": 0, "stdout": "142.251.154.119 www.google.com\n", "stderr": ""}).encode("utf-8")
                if "curl" in cmd:
                    raw_curl_bytes = (
                        b"<html><body>Pesquisa avan\xe7ada</body></html>\n"
                        b"__HTTP_CODE__:200\n__TIME_DNS__:0.042\n__TIME_TOTAL__:0.185"
                    )
                    if "tr -cd" in cmd:
                        raw_curl_bytes = bytes(b for b in raw_curl_bytes if b in (9, 10, 13) or 32 <= b <= 126)
                    try:
                        decoded_stdout = raw_curl_bytes.decode("utf-8")
                    except UnicodeDecodeError as exc:
                        return 502, json.dumps({"detail": json.dumps({"detail": str(exc)})}).encode("utf-8")
                    return 200, json.dumps({"returncode": 0, "stdout": decoded_stdout, "stderr": ""}).encode("utf-8")
            return 404, b"{}"

        client = ConsoleLabClient(
            config=ConsoleLabConfig(base_url="https://consolelab.test", api_key="tok"),
            requester=fake_requester,
        )
        backend = ConsoleLabBackend(
            client=client,
            appium_session_id="sess-160",
            udid="RZCX105159D",
            device_id=160,
        )
        prober = OnDeviceEndpointProber(backend=backend)
        res = prober.probe("https://www.google.com")
        self.assertEqual(res.http_status, 200)
        self.assertEqual(res.status, "LOADED")
        self.assertEqual(res.error, "")

    def test_repro_consolelab_backend_shell_falls_back_to_appium_mobile_shell_on_http_500(self) -> None:
        """Reproducao BUG-20261126-S5U2: HTTP 500 em /adb/shell deve acionar fallback Appium mobile: shell."""
        from whalebone_check.adapters.consolelab.backend import ConsoleLabBackend

        def fake_requester(method, url, headers, payload, timeout):
            if method == "POST" and url.endswith("/api/v1/android/160/adb/shell"):
                return 500, json.dumps({"detail": "Internal server error", "error_type": "unhandled_exception"}).encode("utf-8")
            if method == "POST" and url.endswith("/api/wd/hub/session/sess-160/execute/sync"):
                self.assertEqual((payload or {}).get("script"), "mobile: shell")
                return 200, json.dumps({"value": {"returncode": 0, "stdout": "fallback_ok\n", "stderr": ""}}).encode("utf-8")
            return 404, b"{}"

        client = ConsoleLabClient(
            config=ConsoleLabConfig(base_url="https://consolelab.test", api_key="tok"),
            requester=fake_requester,
        )
        backend = ConsoleLabBackend(
            client=client,
            appium_session_id="sess-160",
            udid="RZCX105159D",
            device_id=160,
        )
        rc, out, err = backend.shell("echo test")
        self.assertEqual(rc, 0)
        self.assertEqual(out.strip(), "fallback_ok")
        self.assertEqual(err, "")


if __name__ == "__main__":
    unittest.main()
