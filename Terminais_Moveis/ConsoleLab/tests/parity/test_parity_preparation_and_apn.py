"""Testes de paridade PARITY-02 e PARITY-03: Preparacao, APN, restauracao e ordem Chrome->Probe."""

import tempfile
import unittest
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple

from whalebone_check.adapters.android import PillowEvidenceRenderer, parse_ui_nodes
from whalebone_check.adapters.reporting import JsonCsvReportWriter
from whalebone_check.application.navigation import AppAndChromeAuditService
from whalebone_check.application.orchestrator import AuditSessionOrchestrator
from whalebone_check.application.preparation import ApnRegistrationWaiter
from whalebone_check.domain.classification import BlockingClassifier
from whalebone_check.domain.models import (
    ApnRegistrationError,
    AuditConfig,
    DeviceInfo,
    DnsConnectivityResult,
    EndpointProbeResult,
)


class FakeBackend:
    """Backend em memoria que registra todas as chamadas de shell e UI."""

    def __init__(self, apn_registered: bool = False) -> None:
        self.execution_mode = "consolelab"
        self.shell_supported = True
        self.apn_registered = apn_registered
        self.commands: List[str] = []
        self.events: List[str] = []
        self.installed_packages: Set[str] = set()
        self.ui_xml = '<hierarchy><node text="Example Domain" bounds="[0,0][100,100]" /></hierarchy>'

    def shell(self, command: str, timeout: int = 30) -> Tuple[int, str, str]:
        self.commands.append(command)
        if "am start" in command and "com.android.chrome" in command:
            self.events.append("chrome_open")
        if command == "settings get global wifi_on":
            return 0, "1", ""
        if command == "settings get global private_dns_mode":
            return 0, "hostname", ""
        if command == "settings get global private_dns_specifier":
            return 0, "dns.google", ""
        if command == "settings get global airplane_mode_on":
            return 0, "0", ""
        if "content://telephony/siminfo" in command:
            return (
                0,
                "Row: 0 sim_id=0, number=11988887777, icc_id=895501\n"
                "Row: 1 sim_id=1, number=+5511999998888, icc_id=895502\n",
                "",
            )
        if command == "dumpsys connectivity":
            if self.apn_registered:
                return 0, "Extra: internet.apn InterfaceName: rmnet0 100.64.0.10", ""
            return 0, "No active cellular network", ""
        if "ping -c 1" in command:
            return (0, "1 received", "") if self.apn_registered else (1, "", "unreachable")
        return 0, "", ""

    def screencap(self, dest_path: Path) -> bool:
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        # > 4096 bytes para nao ser considerado blank
        dest_path.write_bytes(b"\x89PNG" + b"0" * 5000)
        return True

    def get_device_info(self) -> DeviceInfo:
        return DeviceInfo(serial="UDID-TEST-01", model="Pixel", android_version="14", sdk="34")

    def get_installed_packages(self) -> Set[str]:
        return set(self.installed_packages)

    def dump_ui_xml(self) -> str:
        return self.ui_xml

    def tap(self, x: int, y: int) -> None:
        self.events.append(f"tap:{x},{y}")

    def swipe(self, x1: int, y1: int, x2: int, y2: int, duration_ms: int = 300) -> None:
        self.events.append("swipe")

    def keyevent(self, keycode: str) -> None:
        self.events.append(f"keyevent:{keycode}")

    def input_text(self, text: str) -> None:
        self.events.append(f"input_text:{text}")


class SpyEndpointProber:
    def __init__(self, events: List[str]) -> None:
        self._events = events
        self.probed_urls: List[str] = []

    def probe(
        self,
        url: str,
        block_ips: Sequence[str] = (),
        timeout_seconds: int = 15,
    ) -> EndpointProbeResult:
        self._events.append(f"probe:{url}")
        self.probed_urls.append(url)
        return EndpointProbeResult(url=url, resolved_ips=["93.184.216.34"], status="LOADED")


class StubDnsProber:
    def check_servers(
        self,
        dns_servers: Sequence[str],
        output_dir: Optional[Path] = None,
    ) -> List[DnsConnectivityResult]:
        return [DnsConnectivityResult(server=s, status="REACHABLE", ping_ok=True) for s in dns_servers]


class FakeDeviceFarmClient:
    def __init__(self, backend: FakeBackend) -> None:
        self._backend = backend
        self.closed_sessions: List[str] = []

    def list_devices(self, device_name: str = "", platform_version: str = "") -> list:
        return []

    def create_session(self, udid: str, capabilities: Optional[Dict[str, object]] = None):
        return f"sess-{udid}", self._backend

    def close_session(self, session_id: str) -> None:
        self.closed_sessions.append(session_id)


class TestParityPreparationAndApn(unittest.TestCase):
    def test_apn_timeout_generates_card_and_raises_error(self) -> None:
        backend = FakeBackend(apn_registered=False)
        sleeps: List[float] = []
        waiter = ApnRegistrationWaiter(
            backend=backend,
            evidence_renderer=PillowEvidenceRenderer(),
            sleep_fn=sleeps.append,
        )
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            with self.assertRaises(ApnRegistrationError):
                waiter.wait(output_dir=out_dir, expected_dns_servers=["8.8.8.8"])

            self.assertEqual(sum(sleeps), 300)
            card = out_dir / "screenshots" / "03c_apn_registration_failed.png"
            self.assertTrue(card.exists())

    def test_apn_missing_with_ipv4_respects_allow_missing_apn_flag(self) -> None:
        class Ipv4NoApnBackend(FakeBackend):
            def shell(self, command: str, timeout: int = 30) -> Tuple[int, str, str]:
                if command == "dumpsys connectivity":
                    return 0, "InterfaceName: rmnet0 LinkAddresses: [10.36.61.3/32]", ""
                if "ping -c 1" in command:
                    return 1, "", "icmp blocked"
                return super().shell(command, timeout=timeout)

        backend = Ipv4NoApnBackend()
        waiter = ApnRegistrationWaiter(
            backend=backend,
            evidence_renderer=PillowEvidenceRenderer(),
            sleep_fn=lambda _: None,
        )
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            # Comportamento normal (padrao False): continua falhando se APN nao for reportada
            with self.assertRaises(ApnRegistrationError):
                waiter.wait(output_dir=out_dir, expected_dns_servers=["8.8.8.8"])

            # Com flag allow_missing_apn=True e IPv4 presente (mesmo com ping bloqueado): prossegue
            telemetry = waiter.wait(
                output_dir=out_dir,
                expected_dns_servers=["8.8.8.8"],
                allow_missing_apn=True,
            )
            self.assertEqual(telemetry.apn_name, "")
            self.assertIn("10.36.61.3", telemetry.ipv4_addresses)
            self.assertFalse(telemetry.internet_connected)

    def test_restore_in_finally_and_close_session_on_apn_error(self) -> None:
        backend = FakeBackend(apn_registered=False)
        farm = FakeDeviceFarmClient(backend)
        orchestrator = AuditSessionOrchestrator(
            report_writer=JsonCsvReportWriter(),
            prober_factory=lambda b: SpyEndpointProber(b.events),
            dns_prober_factory=lambda _: StubDnsProber(),
            ui_xml_parser=parse_ui_nodes,
            evidence_renderer=PillowEvidenceRenderer(),
            device_farm_client=farm,
            sleep_fn=lambda _: None,
        )
        with tempfile.TemporaryDirectory() as tmp:
            cfg = AuditConfig(
                dns_servers=("8.8.8.8",),
                block_ips=("198.51.100.10",),
                target_msisdn="11999998888",
                output_dir=Path(tmp),
            )
            rc, report = orchestrator.run_remote_session(udid="UDID-01", config=cfg)

            self.assertEqual(rc, 1)
            self.assertEqual(report.status, "ABORTED")
            self.assertEqual(farm.closed_sessions, ["sess-UDID-01"])
            # Verifica restauracao dos recursos alterados (Wi-Fi e Private DNS)
            self.assertIn("svc wifi enable", backend.commands)
            self.assertIn("settings put global private_dns_mode hostname", backend.commands)

    def test_output_directory_matches_legacy_msisdn_results_tree(self) -> None:
        from whalebone_check.adapters.probing import OnDeviceDnsReachabilityProber
        from whalebone_check.domain.models import AppSpec

        backend = FakeBackend(apn_registered=True)
        renderer = PillowEvidenceRenderer()
        orchestrator = AuditSessionOrchestrator(
            report_writer=JsonCsvReportWriter(),
            prober_factory=lambda b: SpyEndpointProber(b.events),
            dns_prober_factory=lambda b: OnDeviceDnsReachabilityProber(b, evidence_renderer=renderer),
            ui_xml_parser=parse_ui_nodes,
            evidence_renderer=renderer,
            sleep_fn=lambda _: None,
        )
        with tempfile.TemporaryDirectory() as tmp:
            cfg = AuditConfig(
                dns_servers=("10.36.41.115",),
                block_ips=("10.36.41.115",),
                target_msisdn="11999998888",
                apps=(AppSpec(name="reddit", package="com.reddit.frontpage"),),
                urls=("https://www.google.com",),
                output_dir=Path(tmp),
            )
            rc, _ = orchestrator.run_with_backend(backend=backend, config=cfg)
            self.assertEqual(rc, 0)

            run_dirs = [p for p in Path(tmp).iterdir() if p.is_dir()]
            self.assertEqual(len(run_dirs), 1)
            run_dir = run_dirs[0]
            self.assertRegex(run_dir.name, r"^11999998888_results_\d{8}_\d{6}$")
            self.assertTrue((run_dir / "report.json").exists())
            self.assertTrue((run_dir / "report.csv").exists())
            self.assertTrue((run_dir / "run.log").exists())
            self.assertTrue((run_dir / "screenshots" / "04_dns_connectivity_01_10.36.41.115.png").exists())
            self.assertFalse((run_dir / "screenshots" / "app_01_reddit.png").exists())
            self.assertTrue((run_dir / "screenshots" / "chrome_01_www.google.com.png").exists())
            self.assertTrue((run_dir / "ui_dumps" / "chrome_01_www.google.com.xml").exists())

    def test_probe_runs_strictly_after_chrome_navigation_without_monkey_patch(self) -> None:
        backend = FakeBackend(apn_registered=True)
        spy_prober = SpyEndpointProber(backend.events)
        service = AppAndChromeAuditService(
            backend=backend,
            endpoint_prober=spy_prober,
            classifier=BlockingClassifier(),
            ui_xml_parser=parse_ui_nodes,
            evidence_renderer=PillowEvidenceRenderer(),
            sleep_fn=lambda _: None,
            chrome_milestones=(1,),
        )
        with tempfile.TemporaryDirectory() as tmp:
            results = service.audit_chrome_urls(
                urls=["https://example.com"],
                output_dir=Path(tmp),
                block_ips=["198.51.100.10"],
            )
            self.assertEqual(len(results), 1)
            self.assertEqual(spy_prober.probed_urls, ["https://example.com"])
            self.assertLess(
                backend.events.index("chrome_open"),
                backend.events.index("probe:https://example.com"),
            )

    def test_repro_android17_masked_msisdn_uses_ui_fallback(self) -> None:
        """Reproducao BUG-20261124-P7M2: Android 17 mascara isub e bloqueia siminfo; UI tem o numero."""
        from whalebone_check.application.preparation import DevicePreparationService
        from whalebone_check.domain.bypass import BypassRiskEvaluator
        from whalebone_check.domain.sim import SimSlotSelector

        class Android17MaskedBackend(FakeBackend):
            def __init__(self) -> None:
                super().__init__(apn_registered=True)
                self.ui_xml = (
                    "<hierarchy>"
                    '<node text="SIM 1" bounds="[40,200][300,260]" />'
                    '<node text="+351 912 345 678" bounds="[40,270][500,320]" />'
                    '<node text="SIM 2" bounds="[40,420][300,480]" />'
                    '<node text="8935103220000000001" bounds="[40,490][500,540]" />'
                    "</hierarchy>"
                )

            def shell(self, command: str, timeout: int = 30) -> Tuple[int, str, str]:
                if "content://telephony/siminfo" in command:
                    return 0, "SecurityException: Access SIMINFO table from not phone/system UID", ""
                if command == "dumpsys isub":
                    return 0, "[SubscriptionInfoInternal: simSlotIndex=0 number=+3519[****] iccId=893510322[****]]", ""
                return super().shell(command, timeout=timeout)

        backend = Android17MaskedBackend()
        prep = DevicePreparationService(
            backend=backend,
            sim_selector=SimSlotSelector(),
            bypass_evaluator=BypassRiskEvaluator(),
            apn_waiter=ApnRegistrationWaiter(backend=backend, sleep_fn=lambda _: None),
            ui_xml_parser=parse_ui_nodes,
            sleep_fn=lambda _: None,
        )
        state = prep.inspect_sim_state()
        self.assertEqual(state.sim1_msisdn, "+351912345678")
        self.assertEqual(state.sim2_msisdn, "")

    def test_regression_unmasked_shell_msisdn_skips_ui(self) -> None:
        """Regressao BUG-20261124-P7M2: se shell ja retornou MSISDN valido, nao abre Configuracoes."""
        from whalebone_check.application.preparation import DevicePreparationService
        from whalebone_check.domain.bypass import BypassRiskEvaluator
        from whalebone_check.domain.sim import SimSlotSelector

        backend = FakeBackend(apn_registered=True)
        prep = DevicePreparationService(
            backend=backend,
            sim_selector=SimSlotSelector(),
            bypass_evaluator=BypassRiskEvaluator(),
            apn_waiter=ApnRegistrationWaiter(backend=backend, sleep_fn=lambda _: None),
            ui_xml_parser=parse_ui_nodes,
            sleep_fn=lambda _: None,
        )
        state = prep.inspect_sim_state()
        self.assertEqual(state.sim1_msisdn, "11988887777")
        self.assertEqual(state.sim2_msisdn, "+5511999998888")
        self.assertFalse(any("android.settings" in c for c in backend.commands))

    def test_repro_imei_and_iccids_logged_with_ui_fallback(self) -> None:
        """Reproducao BUG-20261124-I4K9: coleta IMEI via UI quando shell bloqueia e loga IMEI/ICCIDs."""
        from whalebone_check.application.preparation import DevicePreparationService
        from whalebone_check.domain.bypass import BypassRiskEvaluator
        from whalebone_check.domain.sim import SimSlotSelector

        class ImeiUiBackend(FakeBackend):
            def __init__(self) -> None:
                super().__init__(apn_registered=True)
                self.ui_xml = (
                    "<hierarchy>"
                    '<node text="IMEI (slot 1)" bounds="[40,200][400,250]" />'
                    '<node text="356789012345678" bounds="[40,260][500,310]" />'
                    "</hierarchy>"
                )

            def shell(self, command: str, timeout: int = 30) -> Tuple[int, str, str]:
                if "iphonesubinfo" in command:
                    return 0, "Result: Parcel(\tfffffffc ffffffff 00000000  '............')", ""
                return super().shell(command, timeout=timeout)

        backend = ImeiUiBackend()
        prep = DevicePreparationService(
            backend=backend,
            sim_selector=SimSlotSelector(),
            bypass_evaluator=BypassRiskEvaluator(),
            apn_waiter=ApnRegistrationWaiter(backend=backend, sleep_fn=lambda _: None),
            ui_xml_parser=parse_ui_nodes,
            sleep_fn=lambda _: None,
        )
        with tempfile.TemporaryDirectory() as tmp:
            cfg = AuditConfig(dns_servers=("8.8.8.8",), block_ips=("198.51.100.10",), output_dir=Path(tmp))
            with self.assertLogs(prep._log, level="INFO") as cm:
                ctx = prep.prepare(config=cfg, output_dir=Path(tmp))
            joined = "\n".join(cm.output)
            self.assertEqual(ctx.device_imei, "356789012345678")
            self.assertIn("IMEI=356789012345678", joined)
            self.assertIn("ICCID=895501", joined)
            self.assertIn("ICCID=895502", joined)

    def test_regression_imei_decoded_from_shell_parcel_without_ui(self) -> None:
        """Regressao BUG-20261124-I4K9: decodifica IMEI de Parcel UTF-16 sem abrir UI."""
        from whalebone_check.application.preparation import DevicePreparationService
        from whalebone_check.domain.bypass import BypassRiskEvaluator
        from whalebone_check.domain.sim import SimSlotSelector

        class ImeiParcelBackend(FakeBackend):
            def shell(self, command: str, timeout: int = 30) -> Tuple[int, str, str]:
                if command == "service call iphonesubinfo 1":
                    return 0, "Result: Parcel(\n  0x00000000: 00000000 0000000f 00350033 00370036 '........3.5.6.7.'\n  0x00000010: 00390038 00310030 00330032 00350034 '8.9.0.1.2.3.4.5.'\n  0x00000020: 00370036 00000038                   '6.7.8...        ')", ""
                return super().shell(command, timeout=timeout)

        backend = ImeiParcelBackend()
        prep = DevicePreparationService(
            backend=backend,
            sim_selector=SimSlotSelector(),
            bypass_evaluator=BypassRiskEvaluator(),
            apn_waiter=ApnRegistrationWaiter(backend=backend, sleep_fn=lambda _: None),
            ui_xml_parser=parse_ui_nodes,
            sleep_fn=lambda _: None,
        )
        self.assertEqual(prep.read_device_imei(), "356789012345678")
        self.assertFalse(any("DEVICE_INFO_SETTINGS" in c for c in backend.commands))

    def test_samsung_gestor_sim_menu_navigation_extracts_msisdn(self) -> None:
        from whalebone_check.application.preparation import DevicePreparationService
        from whalebone_check.domain.bypass import BypassRiskEvaluator
        from whalebone_check.domain.sim import SimSlotSelector

        class SamsungGestorSimBackend(FakeBackend):
            def __init__(self) -> None:
                super().__init__(apn_registered=True)
                self._screen = "wireless"

            def shell(self, command: str, timeout: int = 30) -> Tuple[int, str, str]:
                if "content://telephony/siminfo" in command:
                    return 0, "SecurityException", ""
                if command == "dumpsys isub":
                    return 0, "[SubscriptionInfoInternal: simSlotIndex=0 number=+3519[****] iccId=893510322[****]]", ""
                if "SimCardMgrActivity" in command:
                    return 0, "Error type 3", ""
                return super().shell(command, timeout=timeout)

            def tap(self, x: int, y: int) -> None:
                super().tap(x, y)
                self._screen = "sim_mgr"

            def dump_ui_xml(self) -> str:
                if self._screen == "wireless":
                    return '<hierarchy><node text="Gestor SIM" bounds="[40,300][400,360]" /></hierarchy>'
                return (
                    '<hierarchy>'
                    '<node text="SIM 1" bounds="[40,200][200,250]" />'
                    '<node text="+351 931 084 999" bounds="[40,260][450,310]" />'
                    '</hierarchy>'
                )

        backend = SamsungGestorSimBackend()
        prep = DevicePreparationService(
            backend=backend,
            sim_selector=SimSlotSelector(),
            bypass_evaluator=BypassRiskEvaluator(),
            apn_waiter=ApnRegistrationWaiter(backend=backend, sleep_fn=lambda _: None),
            ui_xml_parser=parse_ui_nodes,
            sleep_fn=lambda _: None,
        )
        state = prep.inspect_sim_state()
        self.assertEqual(state.sim1_msisdn, "+351931084999")

    def test_skips_device_when_target_msisdn_does_not_match(self) -> None:
        backend = FakeBackend(apn_registered=True)
        orchestrator = AuditSessionOrchestrator(
            report_writer=JsonCsvReportWriter(),
            prober_factory=lambda b: SpyEndpointProber(b.events),
            dns_prober_factory=lambda _: StubDnsProber(),
            ui_xml_parser=parse_ui_nodes,
            evidence_renderer=PillowEvidenceRenderer(),
            sleep_fn=lambda _: None,
        )
        with tempfile.TemporaryDirectory() as tmp:
            cfg = AuditConfig(
                dns_servers=("8.8.8.8",),
                block_ips=("198.51.100.10",),
                target_msisdn="+351999000111",
                urls=("https://example.com",),
                output_dir=Path(tmp),
            )
            rc, report = orchestrator.run_with_backend(backend=backend, config=cfg)
            self.assertEqual(rc, 0)
            self.assertEqual(report.status, "SKIPPED")
            self.assertEqual(report.chrome_urls, [])
            self.assertEqual(list(Path(tmp).iterdir()), [])
            self.assertFalse(
                any("com.android.chrome" in c or "example.com" in c for c in backend.commands)
            )
            self.assertFalse(
                any("svc wifi" in c or "svc data" in c for c in backend.commands)
            )

    def test_target_msisdn_isolates_sim2_and_forces_mobile_data(self) -> None:
        backend = FakeBackend(apn_registered=True)
        orchestrator = AuditSessionOrchestrator(
            report_writer=JsonCsvReportWriter(),
            prober_factory=lambda b: SpyEndpointProber(b.events),
            dns_prober_factory=lambda _: StubDnsProber(),
            ui_xml_parser=parse_ui_nodes,
            evidence_renderer=PillowEvidenceRenderer(),
            sleep_fn=lambda _: None,
        )
        with tempfile.TemporaryDirectory() as tmp:
            cfg = AuditConfig(
                dns_servers=("8.8.8.8",),
                block_ips=("198.51.100.10",),
                target_msisdn="11999998888",
                output_dir=Path(tmp),
            )
            rc, report = orchestrator.run_with_backend(backend=backend, config=cfg)
            self.assertEqual(rc, 0)
            self.assertIsNotNone(report.sim_actions)
            assert report.sim_actions is not None
            self.assertEqual(report.sim_actions.target_slot, 2)
            self.assertTrue(report.sim_actions.sim1_changed)
            self.assertIn("svc data enable", backend.commands)
            self.assertIn("mobile_data_sim2", report.sim_actions.actions)

    def test_dns_connectivity_runs_dig_and_curl_in_termux_and_captures_screenshot(self) -> None:
        from whalebone_check.adapters.probing import OnDeviceDnsReachabilityProber

        backend = FakeBackend(apn_registered=True)
        backend.installed_packages.add("com.termux")
        prober = OnDeviceDnsReachabilityProber(
            backend=backend,
            evidence_renderer=PillowEvidenceRenderer(),
            sleep_fn=lambda _: None,
        )
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            results = prober.check_servers(["10.36.41.115"], output_dir=out_dir)
            self.assertEqual(len(results), 1)
            dig_shot = out_dir / "screenshots" / "04_dns_connectivity_01_10.36.41.115_dig.png"
            curl_shot = out_dir / "screenshots" / "04_dns_connectivity_01_10.36.41.115_curl.png"
            self.assertTrue(dig_shot.exists())
            self.assertTrue(curl_shot.exists())
            self.assertGreater(dig_shot.stat().st_size, 4096)
            self.assertGreater(curl_shot.stat().st_size, 4096)
            self.assertEqual(results[0].screenshot_path, str(dig_shot))
            self.assertEqual(results[0].curl_screenshot_path, str(curl_shot))
            self.assertIn("am start -n com.termux/.app.TermuxActivity", backend.commands)
            input_cmds = [c for c in backend.commands if c.startswith("input text ")]
            self.assertEqual(input_cmds.count("input text clear"), 2)
            reconstructed = "".join(c[len("input text ") :].replace("%s", " ") for c in input_cmds)
            self.assertIn("dig @10.36.41.115 malware.test.attacker.online", reconstructed)
            self.assertIn("curl -sS -k -m 6 -o /dev/null --write-out", reconstructed)
            self.assertIn("HTTP_Status:%{http_code}", reconstructed)
            self.assertIn("DNS_Lookup:%{time_namelookup}s", reconstructed)
            self.assertIn("Total_Time:%{time_total}s", reconstructed)
            self.assertIn("https://malware.test.attacker.online", reconstructed)
            self.assertFalse(any(e.startswith("input_text:") for e in backend.events))

    def test_repro_termux_probing_uses_shell_input_text_chunks_without_wd_element_value(self) -> None:
        """Reproducao BUG-20261126-T4X8: Termux nao deve chamar POST /element/{id}/value (HTTP 400)."""
        import base64
        import json
        from whalebone_check.adapters.consolelab import ConsoleLabClient
        from whalebone_check.adapters.consolelab.backend import ConsoleLabBackend
        from whalebone_check.adapters.probing import OnDeviceDnsReachabilityProber
        from whalebone_check.domain.models import ConsoleLabConfig

        wd_value_calls: List[str] = []
        shell_commands: List[str] = []

        def fake_requester(method, url, headers, payload, timeout):
            if method == "GET" and url.endswith("/element/active"):
                return 200, json.dumps({"value": {"ELEMENT": "elem-termux-53"}}).encode("utf-8")
            if method == "POST" and "/element/" in url and url.endswith("/value"):
                wd_value_calls.append(url)
                return 400, json.dumps(
                    {
                        "value": {
                            "error": "invalid element state",
                            "message": "Cannot set the element to 'clear'. Did you interact with the correct element?",
                        }
                    }
                ).encode("utf-8")
            if method == "POST" and url.endswith("/api/v1/android/42/adb/shell"):
                cmd = str((payload or {}).get("command") or "")
                shell_commands.append(cmd)
                if cmd == "pm list packages":
                    return 200, json.dumps({"returncode": 0, "stdout": "package:com.termux\n", "stderr": ""}).encode("utf-8")
                return 200, json.dumps({"returncode": 0, "stdout": "", "stderr": ""}).encode("utf-8")
            if method == "GET" and url.endswith("/screenshot"):
                png_b64 = base64.b64encode(b"\x89PNG" + b"0" * 5000).decode("ascii")
                return 200, json.dumps({"value": png_b64}).encode("utf-8")
            return 200, json.dumps({"value": None}).encode("utf-8")

        client = ConsoleLabClient(
            config=ConsoleLabConfig(base_url="https://consolelab.test", api_key="tok"),
            requester=fake_requester,
        )
        backend = ConsoleLabBackend(
            client=client,
            appium_session_id="sess-termux",
            udid="RZCX105159D",
            device_id=42,
        )
        prober = OnDeviceDnsReachabilityProber(
            backend=backend,
            evidence_renderer=PillowEvidenceRenderer(),
            sleep_fn=lambda _: None,
        )
        with tempfile.TemporaryDirectory() as tmp:
            prober.check_servers(["10.36.41.115"], output_dir=Path(tmp))

        self.assertEqual(wd_value_calls, [])
        self.assertIn("input text clear", shell_commands)
        self.assertIn("input keyevent 66", shell_commands)


if __name__ == "__main__":
    unittest.main()
