"""Adaptador de relatorios JSON/CSV sem waterfall.html (BR-MIGRAR-011 / BR-DESCARTAR-005)."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from ...domain.models import AuditReport
from .screenshot_organizer import ScreenshotOrganizer

CSV_COLUMNS: Tuple[str, ...] = (
    "category",
    "target",
    "status",
    "bypass_risk",
    "duration_ms",
    "screenshot_path",
    "details",
)


class JsonCsvReportWriter:
    """Grava report.json e report.csv com paridade de schema e organizacao de evidencias."""

    def __init__(self, organizer: Optional[ScreenshotOrganizer] = None) -> None:
        self._organizer = organizer or ScreenshotOrganizer()

    def write(
        self,
        report: AuditReport,
        output_dir: Path,
        active_msisdn: str = "",
    ) -> Tuple[Path, Path]:
        output_dir.mkdir(parents=True, exist_ok=True)

        json_path = output_dir / "report.json"
        csv_path = output_dir / "report.csv"

        json_path.write_text(
            json.dumps(report.to_dict(), indent=2, ensure_ascii=False),
            encoding="utf-8",
        )

        rows = self._build_csv_rows(report)
        with csv_path.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=list(CSV_COLUMNS))
            writer.writeheader()
            writer.writerows(rows)

        return json_path, csv_path

    def _build_csv_rows(self, report: AuditReport) -> List[Dict[str, object]]:
        rows: List[Dict[str, object]] = []
        bypass_risk = report.private_dns.bypass_risk if report.private_dns else ""

        if report.private_dns is not None:
            rows.append(
                {
                    "category": "private_dns",
                    "target": report.private_dns.android_mode,
                    "status": report.private_dns.bypass_risk,
                    "bypass_risk": report.private_dns.bypass_risk,
                    "duration_ms": 0,
                    "screenshot_path": report.private_dns.screenshot_path,
                    "details": report.private_dns.reason,
                }
            )

        if report.sim_actions is not None:
            rows.append(
                {
                    "category": "sim_management",
                    "target": f"SIM{report.sim_actions.target_slot}",
                    "status": "RESTORED" if report.sim_actions.restored_successfully else "RESTORE_FAILED",
                    "bypass_risk": bypass_risk,
                    "duration_ms": 0,
                    "screenshot_path": report.sim_initial.screenshot_path if report.sim_initial else "",
                    "details": "; ".join(report.sim_actions.actions),
                }
            )

        if report.cellular_apn is not None:
            rows.append(
                {
                    "category": "cellular_apn",
                    "target": report.cellular_apn.apn_name or "unknown",
                    "status": "REGISTERED" if report.cellular_apn.is_registered else "UNREGISTERED",
                    "bypass_risk": bypass_risk,
                    "duration_ms": 0,
                    "screenshot_path": "",
                    "details": (
                        f"iface={report.cellular_apn.interface}, "
                        f"ipv4={','.join(report.cellular_apn.ipv4_addresses)}, "
                        f"dns={','.join(report.cellular_apn.dns_addresses)}"
                    ),
                }
            )

        for dns_res in report.dns_connectivity:
            shots = "; ".join(
                s for s in (dns_res.screenshot_path, dns_res.curl_screenshot_path) if s
            )
            rows.append(
                {
                    "category": "dns_connectivity",
                    "target": dns_res.server,
                    "status": dns_res.status,
                    "bypass_risk": bypass_risk,
                    "duration_ms": int(dns_res.latency_ms or 0),
                    "screenshot_path": shots,
                    "details": dns_res.details,
                }
            )

        for app_res in report.apps:
            rows.append(
                {
                    "category": "app",
                    "target": app_res.package or app_res.name,
                    "status": app_res.status,
                    "bypass_risk": bypass_risk,
                    "duration_ms": app_res.duration_ms,
                    "screenshot_path": app_res.screenshot_path,
                    "details": app_res.details,
                }
            )

        for url_res in report.chrome_urls:
            rows.append(
                {
                    "category": "chrome_url",
                    "target": url_res.url,
                    "status": url_res.status,
                    "bypass_risk": bypass_risk,
                    "duration_ms": url_res.duration_ms,
                    "screenshot_path": url_res.screenshot_path,
                    "details": url_res.details,
                }
            )

        if not rows and report.status:
            rows.append(
                {
                    "category": "session",
                    "target": report.device.serial,
                    "status": report.status,
                    "bypass_risk": bypass_risk,
                    "duration_ms": 0,
                    "screenshot_path": "",
                    "details": report.error or "",
                }
            )

        return rows
