"""Caso de uso unificado de navegacao em Apps e Google Chrome (BR-MIGRAR-005 / 006 / 008)."""

from __future__ import annotations

import logging
import re
import time
from pathlib import Path
from typing import Callable, List, Optional, Sequence

from ..domain.classification import (
    BlockingClassifier,
    CHROME_CONTINUE_PREFIXES,
    CHROME_CONTINUE_RESOURCE_IDS,
    DISMISS_POPUP_LABELS,
)
from ..domain.models import AppSpec, AppTestResult, ChromeURLResult, UINode
from ..ports.device import DeviceBackend
from ..ports.probing import EndpointProber
from ..ports.reporting import EvidenceRenderer

CHROME_PACKAGE = "com.android.chrome"
CHROME_WAIT_MILESTONES: Tuple[int, ...] = (5, 15, 30, 60, 120)


def _slugify(value: str) -> str:
    slug = re.sub(r"[^a-zA-Z0-9._-]+", "_", value or "item").strip("_")
    return slug[:60] or "item"


def _is_png_mostly_blank(path: Path) -> bool:
    """Heuristica leve: arquivo inexistente ou muito pequeno (< 4 KB) indica tela em branco/carregando."""
    if not path.exists():
        return True
    try:
        return path.stat().st_size < 4096
    except OSError:
        return True


class AppAndChromeAuditService:
    """Fluxo unico de auditoria em Apps e Chrome operando sobre portas injetadas (sem monkey-patch)."""

    def __init__(
        self,
        backend: DeviceBackend,
        endpoint_prober: EndpointProber,
        classifier: BlockingClassifier,
        ui_xml_parser: Callable[[str], List[UINode]],
        evidence_renderer: Optional[EvidenceRenderer] = None,
        sleep_fn: Callable[[float], None] = time.sleep,
        chrome_milestones: Sequence[int] = CHROME_WAIT_MILESTONES,
        logger: Optional[logging.Logger] = None,
    ) -> None:
        self._backend = backend
        self._endpoint_prober = endpoint_prober
        self._classifier = classifier
        self._parse_ui_xml = ui_xml_parser
        self._evidence_renderer = evidence_renderer
        self._sleep = sleep_fn
        self._chrome_milestones = tuple(chrome_milestones)
        self._log = logger or logging.getLogger(__name__)

    def audit_apps(
        self,
        apps: Sequence[AppSpec],
        output_dir: Path,
        app_wait_seconds: int = 5,
        add_banner: bool = True,
    ) -> List[AppTestResult]:
        if not apps:
            return []

        installed_packages = self._backend.get_installed_packages()
        screenshots_dir = output_dir / "screenshots"
        screenshots_dir.mkdir(parents=True, exist_ok=True)
        results: List[AppTestResult] = []

        for idx, app in enumerate(apps, start=1):
            t0 = time.monotonic()
            shot_path = screenshots_dir / f"app_{idx:02d}_{_slugify(app.name)}.png"

            if app.package not in installed_packages:
                self._log.warning(
                    "Aplicativo '%s' (%s) nao instalado no dispositivo; pulando screenshot.",
                    app.name,
                    app.package,
                )
                duration_ms = int((time.monotonic() - t0) * 1000)
                results.append(
                    AppTestResult(
                        name=app.name,
                        package=app.package,
                        installed=False,
                        status="NOT_INSTALLED",
                        duration_ms=duration_ms,
                        screenshot_path="",
                        details=f"Pacote {app.package} nao encontrado no dispositivo",
                    )
                )
                continue

            if app.activity:
                self._backend.shell(f"am start -n {app.package}/{app.activity}", timeout=20)
            else:
                self._backend.shell(
                    f"monkey -p {app.package} -c android.intent.category.LAUNCHER 1",
                    timeout=20,
                )
            self._sleep(max(1, app_wait_seconds))
            self._dismiss_popups_if_present()
            captured = self._backend.screencap(shot_path)
            if captured and add_banner and self._evidence_renderer is not None:
                self._evidence_renderer.annotate_banner(shot_path, status="LOADED", label=app.name)

            duration_ms = int((time.monotonic() - t0) * 1000)
            results.append(
                AppTestResult(
                    name=app.name,
                    package=app.package,
                    installed=True,
                    status="LOADED" if captured else "UNKNOWN",
                    duration_ms=duration_ms,
                    screenshot_path=str(shot_path) if captured else "",
                    details=f"App {app.package} aberto com sucesso" if captured else "Falha ao capturar screenshot",
                )
            )

        return results

    def audit_chrome_urls(
        self,
        urls: Sequence[str],
        output_dir: Path,
        block_ips: Sequence[str] = (),
        page_wait_seconds: int = 6,
        add_banner: bool = True,
        save_ui_dumps: bool = True,
    ) -> List[ChromeURLResult]:
        if not urls:
            return []

        screenshots_dir = output_dir / "screenshots"
        screenshots_dir.mkdir(parents=True, exist_ok=True)
        dumps_dir = output_dir / "ui_dumps"
        if save_ui_dumps:
            dumps_dir.mkdir(parents=True, exist_ok=True)

        results: List[ChromeURLResult] = []

        try:
            for idx, url in enumerate(urls, start=1):
                results.append(
                    self._audit_single_url(
                        index=idx,
                        url=url,
                        screenshots_dir=screenshots_dir,
                        dumps_dir=dumps_dir,
                        block_ips=block_ips,
                        page_wait_seconds=page_wait_seconds,
                        add_banner=add_banner,
                        save_ui_dumps=save_ui_dumps,
                    )
                )
        finally:
            self._cleanup_chrome()

        return results

    def _audit_single_url(
        self,
        index: int,
        url: str,
        screenshots_dir: Path,
        dumps_dir: Path,
        block_ips: Sequence[str],
        page_wait_seconds: int,
        add_banner: bool,
        save_ui_dumps: bool,
    ) -> ChromeURLResult:
        t0 = time.monotonic()
        clean_url = re.sub(r"^https?://", "", url or "", flags=re.IGNORECASE).rstrip("/")
        slug = _slugify(clean_url)
        shot_path = screenshots_dir / f"chrome_{index:02d}_{slug}.png"
        cert_shot_path = ""
        ssl_warning_detected = False

        # 1. Abrir URL no Chrome via intent
        self._log.info("Chrome [%d]: abrindo URL %s...", index, url)
        self._backend.shell(
            f'am start -a android.intent.action.VIEW -d "{url}" {CHROME_PACKAGE}',
            timeout=20,
        )

        # 2. Espera progressiva (5..120s) com parada antecipada quando UI pronta e tela nao em branco
        xml_content = ""
        nodes: List[UINode] = []
        elapsed = 0
        milestones = self._chrome_milestones or (max(1, page_wait_seconds),)
        for milestone in milestones:
            delta = max(0, milestone - elapsed)
            if delta > 0:
                self._sleep(delta)
                elapsed = milestone

            self._dismiss_popups_if_present()
            xml_content = self._backend.dump_ui_xml()
            nodes = self._parse_ui_xml(xml_content)
            self._backend.screencap(shot_path)
            ui_ready = any(node.label for node in nodes)
            if ui_ready and not _is_png_mostly_blank(shot_path):
                break

        if save_ui_dumps and xml_content:
            (dumps_dir / f"chrome_{index:02d}_{slug}.xml").write_text(xml_content, encoding="utf-8")

        from urllib.parse import urlparse

        host = urlparse(url if "://" in url else f"https://{url}").hostname or ""
        ui_status, ui_keywords, snippet = self._classifier.classify_screen_text(nodes, exclude_host=host)

        # 3. Tratamento de aviso SSL + Visualizador de Certificados (PARITY-04)
        if self._classifier.is_security_error_text(snippet):
            ssl_warning_detected = True
            ssl_warning_shot = screenshots_dir / f"chrome_{index:02d}_{slug}_ssl_warning.png"
            self._backend.screencap(ssl_warning_shot)
            cert_path = screenshots_dir / f"chrome_{index:02d}_{slug}_cert_viewer.png"
            if self._try_capture_certificate_viewer(nodes, cert_path):
                cert_shot_path = str(cert_path)

        # 4. Sondagem on-device executada APOS o Chrome (RN-05 / PARITY-03)
        self._log.info("Chrome [%d]: UI=%s | executando sonda on-device para %s...", index, ui_status, url)
        probe_result = self._endpoint_prober.probe(url, block_ips=block_ips)

        # 5. Consolidar status final (precedencia sinkhole/block_ips)
        final_status, final_keywords = self._classifier.consolidate_url_result(
            ui_status=ui_status,
            ui_keywords=ui_keywords,
            probe_result=probe_result,
            block_ips=block_ips,
        )
        self._log.info(
            "Chrome [%d]: concluido %s -> status=%s ips=%s",
            index,
            url,
            final_status,
            probe_result.resolved_ips if probe_result else [],
        )

        if add_banner and self._evidence_renderer is not None and shot_path.exists():
            self._evidence_renderer.annotate_banner(shot_path, status=final_status, label=url)

        duration_ms = int((time.monotonic() - t0) * 1000)
        return ChromeURLResult(
            url=url,
            status=final_status,
            ui_classification=ui_status,
            matched_keywords=final_keywords,
            probe_result=probe_result,
            ssl_warning_detected=ssl_warning_detected,
            cert_screenshot_path=cert_shot_path,
            duration_ms=duration_ms,
            screenshot_path=str(shot_path) if shot_path.exists() else "",
            details=snippet,
        )

    def _dismiss_popups_if_present(self, max_attempts: int = 4) -> bool:
        dismissed = False
        for _ in range(max_attempts):
            nodes = self._parse_ui_xml(self._backend.dump_ui_xml())
            target = next(
                (
                    n
                    for n in nodes
                    if (
                        n.label.lower().rstrip(".!") in DISMISS_POPUP_LABELS
                        or any(n.label.lower().startswith(p) for p in CHROME_CONTINUE_PREFIXES)
                        or any(rid in (n.resource_id or "").lower() for rid in CHROME_CONTINUE_RESOURCE_IDS)
                    )
                ),
                None,
            )
            if target is None:
                break
            self._log.info("Dispensando popup/onboarding na tela: '%s' em %s", target.label, target.center)
            self._backend.tap(*target.center)
            self._sleep(1)
            dismissed = True
        return dismissed

    def _try_capture_certificate_viewer(self, nodes: Sequence[UINode], dest_path: Path) -> bool:
        status_icon = next(
            (
                n
                for n in nodes
                if any(
                    rid in n.resource_id
                    for rid in ("location_bar_status_icon", "location_bar_status", "security_button")
                )
            ),
            None,
        )
        if status_icon is not None:
            self._backend.tap(*status_icon.center)
            self._sleep(1)
        return self._backend.screencap(dest_path)

    def _cleanup_chrome(self) -> None:
        """Fecha todas as abas no Chrome, executa force-stop e limpa o cache no bloco finally (BR-MIGRAR-008 / 010)."""
        try:
            self._close_all_chrome_tabs()
        finally:
            try:
                if self._backend.shell_supported:
                    self._backend.shell(f"am force-stop {CHROME_PACKAGE}", timeout=15)
                    self._backend.shell(f"rm -rf /sdcard/Android/data/{CHROME_PACKAGE}/cache", timeout=10)
                    self._backend.shell("pm trim-caches 100G", timeout=10)
                self._log.info("Abas fechadas, Chrome encerrado e cache limpo ao termino dos testes.")
            except Exception as exc:  # pragma: no cover - defensive
                self._log.warning("Erro ao encerrar Chrome e limpar cache: %s", exc)

    def _close_all_chrome_tabs(self) -> None:
        nodes = self._parse_ui_xml(self._backend.dump_ui_xml())
        tab_btn = next(
            (
                n
                for n in nodes
                if "tab_switcher" in (n.resource_id or "").lower()
                or any(
                    k in n.label.lower()
                    for k in ("switch or close tabs", "trocar ou fechar separadores", "alternar ou fechar guias", "separadores", "tabs")
                )
            ),
            None,
        )
        if tab_btn is None:
            return
        self._backend.tap(*tab_btn.center)
        self._sleep(1.2)

        nodes = self._parse_ui_xml(self._backend.dump_ui_xml())
        menu_btn = next(
            (
                n
                for n in nodes
                if n.label.lower() in ("more options", "mais opções", "mais opcoes")
                or "menu_button" in (n.resource_id or "").lower()
            ),
            None,
        )
        if menu_btn is None:
            return
        self._backend.tap(*menu_btn.center)
        self._sleep(1.0)

        nodes = self._parse_ui_xml(self._backend.dump_ui_xml())
        close_all = next(
            (
                n
                for n in nodes
                if n.label.lower() in ("close all tabs", "fechar todos os separadores", "fechar todas as guias")
            ),
            None,
        )
        if close_all is None:
            return
        self._backend.tap(*close_all.center)
        self._sleep(1.0)

        nodes = self._parse_ui_xml(self._backend.dump_ui_xml())
        confirm = next(
            (
                n
                for n in nodes
                if n.label.lower() in ("close all", "fechar tudo", "fechar todos", "ok") and n.clickable
            ),
            None,
        )
        if confirm is not None:
            self._backend.tap(*confirm.center)
            self._sleep(1.0)
