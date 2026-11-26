"""Testes de paridade PARITY-04: Navegacao em Apps e Chrome com aviso SSL."""

import tempfile
import unittest
from pathlib import Path
from typing import List, Sequence, Set, Tuple

from whalebone_check.adapters.android import PillowEvidenceRenderer, parse_ui_nodes
from whalebone_check.application.navigation import CHROME_PACKAGE, AppAndChromeAuditService
from whalebone_check.domain.classification import BlockingClassifier
from whalebone_check.domain.models import AppSpec, DeviceInfo, EndpointProbeResult


class SslFakeBackend:
    def __init__(self) -> None:
        self.execution_mode = "consolelab"
        self.shell_supported = True
        self.commands: List[str] = []
        self.taps: List[Tuple[int, int]] = []
        self.installed: Set[str] = set()
        self.ui_xml = (
            '<hierarchy>'
            '<node text="Your connection is not private" bounds="[0,0][500,100]" />'
            '<node resource-id="com.android.chrome:id/location_bar_status_icon" bounds="[10,10][50,50]" />'
            '</hierarchy>'
        )

    def shell(self, command: str, timeout: int = 30) -> Tuple[int, str, str]:
        self.commands.append(command)
        return 0, "", ""

    def screencap(self, dest_path: Path) -> bool:
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        dest_path.write_bytes(b"\x89PNG" + b"1" * 5000)
        return True

    def get_device_info(self) -> DeviceInfo:
        return DeviceInfo(serial="UDID-SSL")

    def get_installed_packages(self) -> Set[str]:
        return set(self.installed)

    def dump_ui_xml(self) -> str:
        return self.ui_xml

    def tap(self, x: int, y: int) -> None:
        self.taps.append((x, y))

    def swipe(self, x1: int, y1: int, x2: int, y2: int, duration_ms: int = 300) -> None:
        pass

    def keyevent(self, keycode: str) -> None:
        pass

    def input_text(self, text: str) -> None:
        pass


class DummyProber:
    def probe(self, url: str, block_ips: Sequence[str] = (), timeout_seconds: int = 15) -> EndpointProbeResult:
        return EndpointProbeResult(url=url, resolved_ips=["198.51.100.10"], status="BLOCKED")


class TestParityNavigationAndSsl(unittest.TestCase):
    def test_uninstalled_app_generates_card_without_launching(self) -> None:
        backend = SslFakeBackend()
        service = AppAndChromeAuditService(
            backend=backend,
            endpoint_prober=DummyProber(),
            classifier=BlockingClassifier(),
            ui_xml_parser=parse_ui_nodes,
            evidence_renderer=PillowEvidenceRenderer(),
            sleep_fn=lambda _: None,
        )
        with tempfile.TemporaryDirectory() as tmp:
            results = service.audit_apps(
                apps=[AppSpec(name="WhatsApp", package="com.whatsapp")],
                output_dir=Path(tmp),
            )
            self.assertEqual(len(results), 1)
            self.assertFalse(results[0].installed)
            self.assertEqual(results[0].status, "NOT_INSTALLED")
            self.assertEqual(results[0].screenshot_path, "")
            self.assertEqual(backend.commands, [])

    def test_ssl_warning_captures_warning_and_cert_viewer_and_force_stops_chrome(self) -> None:
        backend = SslFakeBackend()
        service = AppAndChromeAuditService(
            backend=backend,
            endpoint_prober=DummyProber(),
            classifier=BlockingClassifier(),
            ui_xml_parser=parse_ui_nodes,
            evidence_renderer=PillowEvidenceRenderer(),
            sleep_fn=lambda _: None,
            chrome_milestones=(1,),
        )
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            results = service.audit_chrome_urls(
                urls=["https://blocked.test"],
                output_dir=out_dir,
                block_ips=["198.51.100.10"],
            )
            self.assertEqual(len(results), 1)
            self.assertTrue(results[0].ssl_warning_detected)
            self.assertEqual(results[0].status, "BLOCKED")
            self.assertTrue(Path(results[0].cert_screenshot_path).exists())
            self.assertIn((30, 30), backend.taps)
            self.assertIn(f"am force-stop {CHROME_PACKAGE}", backend.commands)

    def test_chrome_account_continue_prompt_is_tapped(self) -> None:
        class OnboardingBackend(SslFakeBackend):
            def __init__(self) -> None:
                super().__init__()
                self.step = 0

            def dump_ui_xml(self) -> str:
                if self.step == 0:
                    return (
                        "<hierarchy>"
                        '<node text="Continuar como QA Lab" resource-id="com.android.chrome:id/signin_fre_continue_button" bounds="[100,1600][900,1720]" />'
                        "</hierarchy>"
                    )
                return '<hierarchy><node text="Example Domain" bounds="[40,200][500,300]" /></hierarchy>'

            def tap(self, x: int, y: int) -> None:
                super().tap(x, y)
                self.step += 1

        backend = OnboardingBackend()
        service = AppAndChromeAuditService(
            backend=backend,
            endpoint_prober=DummyProber(),
            classifier=BlockingClassifier(),
            ui_xml_parser=parse_ui_nodes,
            evidence_renderer=PillowEvidenceRenderer(),
            sleep_fn=lambda _: None,
            chrome_milestones=(1,),
        )
        with tempfile.TemporaryDirectory() as tmp:
            service.audit_chrome_urls(urls=["https://example.com"], output_dir=Path(tmp))
            self.assertIn((500, 1660), backend.taps)

    def test_chrome_cleanup_closes_all_tabs_and_clears_cache(self) -> None:
        class TabCleanupBackend(SslFakeBackend):
            def __init__(self) -> None:
                super().__init__()
                self.ui_stage = "page"

            def dump_ui_xml(self) -> str:
                if self.ui_stage == "page":
                    return (
                        "<hierarchy>"
                        '<node text="Example Domain" bounds="[40,200][500,300]" />'
                        '<node content-desc="Trocar ou fechar separadores" resource-id="com.android.chrome:id/tab_switcher_button" bounds="[800,100][900,180]" />'
                        "</hierarchy>"
                    )
                if self.ui_stage == "switcher":
                    return (
                        "<hierarchy>"
                        '<node content-desc="Mais opções" resource-id="com.android.chrome:id/menu_button" bounds="[920,100][1000,180]" />'
                        "</hierarchy>"
                    )
                if self.ui_stage == "menu":
                    return (
                        "<hierarchy>"
                        '<node text="Fechar todos os separadores" bounds="[500,300][950,380]" />'
                        "</hierarchy>"
                    )
                return (
                    "<hierarchy>"
                    '<node text="Fechar tudo" clickable="true" bounds="[600,1000][900,1080]" />'
                    "</hierarchy>"
                )

            def tap(self, x: int, y: int) -> None:
                super().tap(x, y)
                if (x, y) == (850, 140):
                    self.ui_stage = "switcher"
                elif (x, y) == (960, 140):
                    self.ui_stage = "menu"
                elif (x, y) == (725, 340):
                    self.ui_stage = "confirm"

        backend = TabCleanupBackend()
        service = AppAndChromeAuditService(
            backend=backend,
            endpoint_prober=DummyProber(),
            classifier=BlockingClassifier(),
            ui_xml_parser=parse_ui_nodes,
            evidence_renderer=PillowEvidenceRenderer(),
            sleep_fn=lambda _: None,
            chrome_milestones=(1,),
        )
        with tempfile.TemporaryDirectory() as tmp:
            service.audit_chrome_urls(urls=["https://example.com"], output_dir=Path(tmp))
            self.assertIn((850, 140), backend.taps)
            self.assertIn((960, 140), backend.taps)
            self.assertIn((725, 340), backend.taps)
            self.assertIn((750, 1040), backend.taps)
            self.assertIn(f"am force-stop {CHROME_PACKAGE}", backend.commands)
            self.assertIn(f"rm -rf /sdcard/Android/data/{CHROME_PACKAGE}/cache", backend.commands)
            self.assertIn("pm trim-caches 100G", backend.commands)


if __name__ == "__main__":
    unittest.main()
