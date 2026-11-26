"""Adaptador de captura de screenshot via navegador headless desktop (sem ADB/Termux)."""

from __future__ import annotations

import json
import os
import platform
import re
import shutil
import subprocess
import time
import urllib.parse
from pathlib import Path
from typing import List, Optional

from dns_whalebone_check.application.ports import LoggerPort
from dns_whalebone_check.domain.models import (
    AuditSession,
    ExecutionMode,
    HttpProbeResult,
    UrlProbeExecution,
)

from .pillow_renderer import PillowFallbackRenderer, build_final_screenshot_with_banner

SCREEN_W = 1920
SCREEN_H = 1200
PAGE_LOAD_WAIT = 6


def find_local_browser() -> Optional[str]:
    """Localiza binário do Chrome, Edge, Chromium ou Brave no Windows, macOS ou Linux."""
    env_browser = os.environ.get("BROWSER_PATH")
    if env_browser and os.path.isfile(env_browser):
        return env_browser

    sys_name = platform.system().lower()
    candidates: List[str] = []

    if sys_name == "darwin":
        candidates = [
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
            "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
            "/Applications/Chromium.app/Contents/MacOS/Chromium",
        ]
    elif sys_name == "windows":
        prog_files = [
            os.environ.get("PROGRAMFILES", "C:\\Program Files"),
            os.environ.get("PROGRAMFILES(X86)", "C:\\Program Files (x86)"),
            os.environ.get("LOCALAPPDATA", ""),
        ]
        for base in prog_files:
            if not base:
                continue
            candidates.extend(
                [
                    os.path.join(base, "Google", "Chrome", "Application", "chrome.exe"),
                    os.path.join(base, "Microsoft", "Edge", "Application", "msedge.exe"),
                    os.path.join(base, "BraveSoftware", "Brave-Browser", "Application", "brave.exe"),
                ]
            )
    else:
        for cmd in (
            "chromium",
            "chromium-browser",
            "google-chrome",
            "google-chrome-stable",
            "microsoft-edge",
            "brave-browser",
        ):
            found = shutil.which(cmd)
            if found:
                candidates.append(found)

    for path in candidates:
        if path and os.path.isfile(path):
            return path
    return None


def is_screenshot_blank(png_path: Path) -> bool:
    """Verifica se o screenshot está praticamente todo em branco ou de uma única cor sólida."""
    if not png_path.is_file() or png_path.stat().st_size == 0:
        return True
    try:
        from PIL import Image

        with Image.open(png_path) as im:
            gray = im.convert("L")
            extrema = gray.getextrema()
            if not extrema:
                return True
            min_v, max_v = extrema
            if max_v - min_v < 8:
                return True
            hist = gray.histogram()
            total_pixels = gray.width * gray.height
            if total_pixels == 0:
                return True
            dominant_count = max(hist)
            non_dominant_ratio = (total_pixels - dominant_count) / float(total_pixels)
            return non_dominant_ratio < 0.004
    except Exception:
        return True


def _inject_base_href(raw_html: str, base_url: str) -> str:
    if not base_url:
        return raw_html
    base_tag = f'<base href="{base_url}">'
    if re.search(r"<head[^>]*>", raw_html, re.IGNORECASE):
        return re.sub(
            r"(<head[^>]*>)",
            r"\1" + base_tag,
            raw_html,
            count=1,
            flags=re.IGNORECASE,
        )
    return base_tag + raw_html


def capture_browser_screenshot(
    browser_bin: str,
    url: str,
    domain: str,
    resolved_ips: List[str],
    http_res: HttpProbeResult,
    output_png: Path,
    temp_dir: Path,
) -> bool:
    """
    Executa navegador desktop headless isolado com `--host-resolver-rules`
    para garantir resolução DNS sem alterar configurações do host.
    """
    rules: List[str] = []
    if resolved_ips:
        rules.append(f"MAP {domain} {resolved_ips[0]}")
        for h, ip_val in (http_res.extra_host_ips or {}).items():
            if h and ip_val and h != domain:
                rules.append(f"MAP {h} {ip_val}")
    else:
        rules.append(f"MAP {domain} ~NOTFOUND")

    resolver_rule = ", ".join(rules)

    def _run_browser_target(target_url_or_file: str, budget_ms: int) -> bool:
        profile_dir = temp_dir / f"chrome_profile_{int(time.time() * 1000)}"
        default_dir = profile_dir / "Default"
        default_dir.mkdir(parents=True, exist_ok=True)

        prefs = {
            "browser": {"has_seen_welcome_page": True},
            "https_only_mode_enabled": False,
            "https_first_balanced_mode_enabled": False,
            "https_first_mode_incognito_enabled": False,
            "https_upgrades_enabled": False,
            "dns_over_https": {"mode": "off"},
            "profile": {"default_content_setting_values": {"insecure_content": 1}},
        }
        (default_dir / "Preferences").write_text(json.dumps(prefs), encoding="utf-8")
        (profile_dir / "First Run").touch()

        for headless_flag in ("--headless=new", "--headless"):
            if output_png.exists():
                try:
                    output_png.unlink()
                except OSError:
                    pass

            cmd = [
                browser_bin,
                headless_flag,
                f"--user-data-dir={profile_dir}",
                "--incognito",
                "--no-sandbox",
                "--disable-setuid-sandbox",
                "--disable-gpu",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-features=TranslateUI,InfobarUIPromos,HttpsFirstModeIncognito,HttpsFirstModeV2,HttpsUpgrades,HttpsFirstBalancedMode,HttpsFirstModeForTypicallySecureUsers,InsecureFormSubmissionInterstitial,HttpsUpgradesForEngagedSites,HttpsFirstModeForAdvancedProtectionUsers,DnsOverHttps",
                "--disable-https-upgrades",
                "--disable-infobars",
                "--disable-dev-shm-usage",
                "--disable-application-cache",
                "--disable-cache",
                f"--window-size={SCREEN_W},{SCREEN_H}",
                "--ignore-certificate-errors",
                "--ignore-certificate-errors-spki-list",
                "--ignore-ssl-errors",
                "--allow-insecure-localhost",
                "--allow-running-insecure-content",
                "--disable-web-security",
                "--hide-scrollbars",
                f"--host-resolver-rules={resolver_rule}",
                f"--virtual-time-budget={budget_ms}",
                f"--screenshot={output_png}",
                target_url_or_file,
            ]

            proc = None
            try:
                proc = subprocess.run(
                    cmd,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=(budget_ms // 1000) + 15,
                    check=False,
                )
            except Exception:
                pass

            if not is_screenshot_blank(output_png):
                shutil.rmtree(profile_dir, ignore_errors=True)
                return True

            if headless_flag == "--headless=new" and proc is not None and getattr(proc, "returncode", 1) == 0:
                break

        shutil.rmtree(profile_dir, ignore_errors=True)
        return not is_screenshot_blank(output_png)

    html_body = http_res.final_body or http_res.body_preview or ""
    has_captured_block_html = (
        bool(http_res.redirect_url)
        and len(html_body.strip()) > 40
        and any(tag in html_body.lower() for tag in ("<html", "<main", "<body", "<div", "<h1"))
    )

    if has_captured_block_html:
        base_for_assets = http_res.final_url or http_res.redirect_url or url
        enriched_html = _inject_base_href(html_body, base_for_assets)
        local_html = temp_dir / f"rendered_block_page_{int(time.time() * 1000)}.html"
        local_html.write_text(enriched_html, encoding="utf-8")
        try:
            if _run_browser_target(local_html.as_uri(), 4000):
                return True
        finally:
            try:
                local_html.unlink()
            except OSError:
                pass

    targets_to_try: List[str] = []
    for cand in (http_res.final_url, http_res.redirect_url, url):
        if not cand or cand in targets_to_try:
            continue
        cand_host = (urllib.parse.urlsplit(cand).hostname or "").lower()
        if cand_host in ("localhost", "127.0.0.1", "::1"):
            continue
        targets_to_try.append(cand)

    for target in targets_to_try:
        if _run_browser_target(target, PAGE_LOAD_WAIT * 1000):
            return True

    if not has_captured_block_html and "<" in html_body and ">" in html_body and len(html_body.strip()) > 40:
        base_for_assets = http_res.final_url or http_res.redirect_url or url
        enriched_html = _inject_base_href(html_body, base_for_assets)
        local_html = temp_dir / f"rendered_block_page_{int(time.time() * 1000)}.html"
        local_html.write_text(enriched_html, encoding="utf-8")
        try:
            if _run_browser_target(local_html.as_uri(), 5000):
                return True
        finally:
            try:
                local_html.unlink()
            except OSError:
                pass

    return False


class BrowserScreenshotAdapter:
    """Adaptador desktop que executa navegador headless (quando aplicável) e fallback Pillow."""

    def __init__(
        self,
        capture_mode: str = "auto",
        browser_bin: Optional[str] = None,
        logger: Optional[LoggerPort] = None,
    ) -> None:
        self._capture_mode = capture_mode
        self._browser_bin = browser_bin if browser_bin is not None else find_local_browser()
        self._logger = logger
        self._pillow = PillowFallbackRenderer()

    def _log(self, msg: str) -> None:
        if self._logger is not None:
            self._logger.log(msg)

    def capture_and_compose(
        self,
        session: AuditSession,
        execution: UrlProbeExecution,
        temp_dir: Path,
        final_shot: Path,
        sandbox_proxy_port: Optional[int] = None,
    ) -> str:
        assert execution.dns_result is not None
        assert execution.tls_result is not None
        assert execution.http_result is not None
        assert execution.verdict is not None

        safe_name = final_shot.stem
        temp_shot = temp_dir / f"{safe_name}.png"
        captured = False
        method = "pillow_fallback"

        if self._capture_mode in ("auto", "desktop") and self._browser_bin:
            captured = capture_browser_screenshot(
                browser_bin=self._browser_bin,
                url=execution.target_url.normalized_url,
                domain=execution.target_url.host,
                resolved_ips=execution.dns_result.ips,
                http_res=execution.http_result,
                output_png=temp_shot,
                temp_dir=temp_dir,
            )
            if captured:
                method = (
                    "browser_sandbox"
                    if session.execution_mode == ExecutionMode.SANDBOX_PROXY
                    else "browser_system"
                )
                self._log(f"  Screenshot: capturado via navegador ({method})")

        if not captured:
            self._log("  Screenshot: renderizando view da página via Pillow fallback")
            self._pillow.render_viewport(
                url=execution.target_url.normalized_url,
                dns_server=execution.dns_server.ip,
                dns_res=execution.dns_result,
                tls_res=execution.tls_result,
                http_res=execution.http_result,
                output_png=temp_shot,
            )

        build_final_screenshot_with_banner(
            temp_shot=temp_shot,
            final_shot=final_shot,
            url=execution.target_url.normalized_url,
            dns_server=execution.dns_server.ip,
            dns_res=execution.dns_result,
            tls_res=execution.tls_result,
            http_res=execution.http_result,
            verdict=execution.verdict,
        )
        return method
