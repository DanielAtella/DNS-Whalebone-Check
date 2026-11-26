"""Testes de paridade para execucao paralela de multiplos dispositivos por UDID (001-execucao-paralela-udids)."""

import json
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from whalebone_check.adapters.android import PillowEvidenceRenderer, parse_ui_nodes
from whalebone_check.adapters.consolelab import ConsoleLabClient
from whalebone_check.adapters.reporting import JsonCsvReportWriter
from whalebone_check.application.orchestrator import AuditSessionOrchestrator
from whalebone_check.domain.models import (
    AuditConfig,
    ConsoleLabConfig,
    DeviceInfo,
    DeviceUnavailableError,
    DnsConnectivityResult,
    EndpointProbeResult,
)


class _ParallelFakeBackend:
    def __init__(self, udid: str, delay_s: float = 0.0) -> None:
        self.execution_mode = "consolelab"
        self.shell_supported = True
        self._udid = udid
        self._delay_s = delay_s
        self.restored = False

    def shell(self, command: str, timeout: int = 30) -> Tuple[int, str, str]:
        if command == "settings get global wifi_on":
            return 0, "0", ""
        if command == "settings get global private_dns_mode":
            return 0, "off", ""
        if command == "settings get global private_dns_specifier":
            return 0, "", ""
        if command == "settings get global airplane_mode_on":
            return 0, "0", ""
        if "content://telephony/siminfo" in command:
            return 0, "Row: 0 sim_id=0, number=912345678, icc_id=895501\n", ""
        if command == "dumpsys connectivity":
            if self._delay_s > 0:
                time.sleep(self._delay_s)
            return 0, "extra: umts InterfaceName: rmnet0 LinkAddresses: [10.0.0.1/24]", ""
        if "ping -c 1" in command:
            return 0, "1 received", ""
        return 0, "", ""

    def screencap(self, dest_path: Path) -> bool:
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        dest_path.write_bytes(b"\x89PNG" + b"0" * 5000)
        return True

    def get_device_info(self) -> DeviceInfo:
        return DeviceInfo(serial=self._udid, model="SM-S911B", android_version="17", sdk="36")

    def get_installed_packages(self) -> Set[str]:
        return set()

    def dump_ui_xml(self) -> str:
        return '<hierarchy><node text="Example Domain" bounds="[0,0][100,100]" /></hierarchy>'

    def tap(self, x: int, y: int) -> None:
        pass

    def swipe(self, x1: int, y1: int, x2: int, y2: int, duration_ms: int = 300) -> None:
        pass

    def keyevent(self, keycode: str) -> None:
        pass

    def input_text(self, text: str) -> None:
        pass


class _StubProber:
    def probe(self, url: str, block_ips: Any = (), timeout_seconds: int = 15) -> EndpointProbeResult:
        return EndpointProbeResult(url=url, resolved_ips=["93.184.216.34"], status="LOADED")


class _StubDnsProber:
    def check_servers(self, dns_servers: Any, output_dir: Optional[Path] = None) -> List[DnsConnectivityResult]:
        return [DnsConnectivityResult(server=s, status="REACHABLE", ping_ok=True) for s in dns_servers]


class _TrackingDeviceFarmClient:
    def __init__(self, delay_s: float = 0.0, unavailable_udids: Optional[Set[str]] = None) -> None:
        self._delay_s = delay_s
        self._unavailable = unavailable_udids or set()
        self._lock = threading.Lock()
        self.active_count = 0
        self.max_concurrent = 0
        self.closed_sessions: List[str] = []

    def list_devices(self, device_name: str = "", platform_version: str = "") -> list:
        return []

    def create_session(self, udid: str, capabilities: Optional[Dict[str, Any]] = None):
        if udid in self._unavailable:
            raise DeviceUnavailableError(f"{udid} ocupado")
        with self._lock:
            self.active_count += 1
            self.max_concurrent = max(self.max_concurrent, self.active_count)
        return f"sess-{udid}", _ParallelFakeBackend(udid=udid, delay_s=self._delay_s)

    def close_session(self, session_id: str) -> None:
        with self._lock:
            self.active_count -= 1
            self.closed_sessions.append(session_id)


class TestParityParallelDevices(unittest.TestCase):
    def _make_orchestrator(self, client: Any) -> AuditSessionOrchestrator:
        return AuditSessionOrchestrator(
            report_writer=JsonCsvReportWriter(),
            prober_factory=lambda _: _StubProber(),
            dns_prober_factory=lambda _: _StubDnsProber(),
            ui_xml_parser=parse_ui_nodes,
            evidence_renderer=PillowEvidenceRenderer(),
            device_farm_client=client,
            sleep_fn=lambda _: None,
        )

    def test_parallel_execution_runs_concurrently_and_isolates_dirs_and_run_logs(self) -> None:
        farm = _TrackingDeviceFarmClient(delay_s=0.35)
        orch = self._make_orchestrator(farm)
        with tempfile.TemporaryDirectory() as tmp:
            cfg = AuditConfig(
                dns_servers=("8.8.8.8",),
                block_ips=("198.51.100.10",),
                target_msisdn="912345678",
                urls=("https://example.com",),
                output_dir=Path(tmp),
                max_workers=4,
            )
            t0 = time.monotonic()
            rc, reports = orch.run_remote_devices(["UDID-A", "UDID-B"], config=cfg)
            elapsed = time.monotonic() - t0

            self.assertEqual(rc, 0)
            self.assertEqual(set(reports.keys()), {"UDID-A", "UDID-B"})
            self.assertEqual(farm.max_concurrent, 2)
            self.assertLess(elapsed, 0.65)

            dirs = sorted(p.name for p in Path(tmp).iterdir() if p.is_dir())
            self.assertEqual(len(dirs), 2)
            self.assertTrue(any(d.startswith("912345678_UDID-A_results_") for d in dirs))
            self.assertTrue(any(d.startswith("912345678_UDID-B_results_") for d in dirs))

            for udid in ("UDID-A", "UDID-B"):
                other = "UDID-B" if udid == "UDID-A" else "UDID-A"
                match_dir = next(Path(tmp).glob(f"912345678_{udid}_results_*"))
                self.assertTrue((match_dir / "report.json").exists())
                self.assertTrue((match_dir / "report.csv").exists())
                log_text = (match_dir / "run.log").read_text(encoding="utf-8")
                self.assertIn(udid, log_text)
                self.assertNotIn(other, log_text)

    def test_partial_failure_does_not_abort_other_parallel_devices(self) -> None:
        farm = _TrackingDeviceFarmClient(delay_s=0.05, unavailable_udids={"UDID-FAIL"})
        orch = self._make_orchestrator(farm)
        with tempfile.TemporaryDirectory() as tmp:
            cfg = AuditConfig(
                dns_servers=("8.8.8.8",),
                block_ips=("198.51.100.10",),
                urls=("https://example.com",),
                output_dir=Path(tmp),
                max_workers=4,
            )
            rc, reports = orch.run_remote_devices(["UDID-FAIL", "UDID-OK"], config=cfg)
            self.assertEqual(rc, 2)
            self.assertEqual(reports["UDID-FAIL"].status, "DEVICE_UNAVAILABLE")
            self.assertIsNone(reports["UDID-OK"].status)

            fail_dir = next(Path(tmp).glob("unknown_msisdn_UDID-FAIL_results_*"))
            ok_dir = next(Path(tmp).glob("*_UDID-OK_results_*"))
            self.assertEqual(json.loads((fail_dir / "report.json").read_text(encoding="utf-8"))["status"], "DEVICE_UNAVAILABLE")
            self.assertTrue((ok_dir / "report.json").exists())

    def test_max_workers_one_forces_sequential_execution(self) -> None:
        farm = _TrackingDeviceFarmClient(delay_s=0.05)
        orch = self._make_orchestrator(farm)
        with tempfile.TemporaryDirectory() as tmp:
            cfg = AuditConfig(
                dns_servers=("8.8.8.8",),
                block_ips=("198.51.100.10",),
                output_dir=Path(tmp),
                max_workers=1,
            )
            rc, reports = orch.run_remote_devices(["U1", "U2", "U3"], config=cfg)
            self.assertEqual(rc, 0)
            self.assertEqual(len(reports), 3)
            self.assertEqual(farm.max_concurrent, 1)

    def test_consolelab_client_authentication_is_thread_safe(self) -> None:
        login_calls = 0
        lock = threading.Lock()

        def fake_requester(
            method: str,
            url: str,
            headers: Dict[str, str],
            payload: Optional[Dict[str, Any]],
            timeout: int,
        ) -> Tuple[int, bytes]:
            nonlocal login_calls
            if method == "POST" and url.endswith("/api/v1/auth/login"):
                time.sleep(0.05)
                with lock:
                    login_calls += 1
                return 200, json.dumps({"access_token": "tok-shared"}).encode("utf-8")
            if method == "GET" and "/api/v1/android/reservations/available-devices" in url:
                return 200, json.dumps({"items": []}).encode("utf-8")
            if method == "GET" and url.endswith("/api/v1/devices/"):
                return 200, json.dumps({"devices": []}).encode("utf-8")
            return 404, b"{}"

        client = ConsoleLabClient(
            config=ConsoleLabConfig(
                base_url="https://consolelab.duckdns.org/consolelab",
                username="qa@example.com",
                password="secret",
            ),
            requester=fake_requester,
        )
        threads = [threading.Thread(target=client.list_devices) for _ in range(5)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(login_calls, 1)


if __name__ == "__main__":
    unittest.main()
