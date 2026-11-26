"""Organizacao de screenshots sob screenshots/<MSISDN>/ com atualizacao de caminhos (BR-MIGRAR-007)."""

from __future__ import annotations

import re
import shutil
from pathlib import Path
from typing import Dict

from ...domain.models import AuditReport


def sanitize_msisdn_dirname(msisdn: str) -> str:
    """Preserva '+' e digitos/letras seguras, removendo separadores de caminho."""
    cleaned = re.sub(r"[^0-9A-Za-z+_.-]+", "_", (msisdn or "").strip())
    cleaned = cleaned.strip("._")
    return cleaned or "unknown_msisdn"


class ScreenshotOrganizer:
    """Move screenshots gerados para screenshots/<MSISDN>/ e atualiza os caminhos no AuditReport."""

    def organize(self, report: AuditReport, output_dir: Path, active_msisdn: str) -> Path:
        screenshots_root = output_dir / "screenshots"
        if not active_msisdn or not active_msisdn.strip():
            return screenshots_root

        target_dir = screenshots_root / sanitize_msisdn_dirname(active_msisdn)
        target_dir.mkdir(parents=True, exist_ok=True)

        moved_map: Dict[str, str] = {}
        if screenshots_root.exists():
            for item in list(screenshots_root.iterdir()):
                if item.is_file() and item.suffix.lower() in (".png", ".jpg", ".jpeg"):
                    dest = target_dir / item.name
                    shutil.move(str(item), str(dest))
                    moved_map[str(item)] = str(dest)

        def _remap(path_str: str) -> str:
            if not path_str:
                return path_str
            if path_str in moved_map:
                return moved_map[path_str]
            p = Path(path_str)
            candidate = target_dir / p.name
            if candidate.exists():
                return str(candidate)
            return path_str

        if report.private_dns:
            report.private_dns.screenshot_path = _remap(report.private_dns.screenshot_path)
        if report.sim_initial:
            report.sim_initial.screenshot_path = _remap(report.sim_initial.screenshot_path)
        for dns_item in report.dns_connectivity:
            dns_item.screenshot_path = _remap(dns_item.screenshot_path)
        for app_item in report.apps:
            app_item.screenshot_path = _remap(app_item.screenshot_path)
        for url_item in report.chrome_urls:
            url_item.screenshot_path = _remap(url_item.screenshot_path)
            url_item.cert_screenshot_path = _remap(url_item.cert_screenshot_path)

        return target_dir
