"""Adaptadores de persistência incremental: CSV (21 colunas) e Logger com sigilo."""

from __future__ import annotations

import csv
import datetime
from pathlib import Path
from typing import IO, List, Optional

from dns_whalebone_check.domain.models import AuditSession, UrlProbeExecution

CSV_HEADERS: List[str] = [
    "timestamp",
    "use_case",
    "dns_server",
    "url",
    "scheme",
    "domain",
    "resolved_ips",
    "dns_query_ms",
    "tls_version",
    "tls_cipher",
    "tls_verify",
    "tls_cn",
    "tls_expires",
    "tls_log",
    "http_status",
    "http_time_ms",
    "ssl_verify",
    "redirect_url",
    "final_url",
    "screenshot",
    "is_blocked",
]


class LoggerAdapter:
    """Grava logs em arquivo run.log e stdout, mascarando senhas sensíveis."""

    def __init__(self, log_file: Path, secrets: Optional[List[str]] = None) -> None:
        self._log_file = log_file
        self._secrets = [s for s in (secrets or []) if s]

    def _mask(self, msg: str) -> str:
        masked = msg
        for secret in self._secrets:
            masked = masked.replace(secret, "***")
        return masked

    def log(self, msg: str) -> None:
        ts = datetime.datetime.now().strftime("%H:%M:%S")
        line = f"[{ts}] {self._mask(msg)}"
        print(line, flush=True)
        try:
            self._log_file.parent.mkdir(parents=True, exist_ok=True)
            with self._log_file.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        except Exception:
            pass


class CsvReportAdapter:
    """Persiste report.csv incrementalmente (UTF-8, QUOTE_ALL, flush por linha)."""

    def __init__(self) -> None:
        self._fh: Optional[IO[str]] = None
        self._writer: Optional[csv._writer] = None  # type: ignore[name-defined]

    def open_session(self, session: AuditSession) -> None:
        report_csv = session.output_dir / "report.csv"
        self._fh = report_csv.open("w", newline="", encoding="utf-8")
        self._writer = csv.writer(self._fh, quoting=csv.QUOTE_ALL)
        self._writer.writerow(CSV_HEADERS)
        self._fh.flush()

    def write_execution(self, session: AuditSession, execution: UrlProbeExecution) -> None:
        if self._writer is None or self._fh is None:
            raise RuntimeError("CsvReportAdapter não foi aberto com open_session().")

        assert execution.dns_result is not None
        assert execution.tls_result is not None
        assert execution.http_result is not None
        assert execution.verdict is not None

        tls_log_basename = Path(execution.tls_result.log_file).name if execution.tls_result.log_file else ""
        now_iso = datetime.datetime.now().astimezone().isoformat(timespec="seconds")
        is_blocked_str = "true" if execution.verdict.is_blocked else "false"

        self._writer.writerow(
            [
                now_iso,
                session.use_case_label,
                execution.dns_server.ip,
                execution.target_url.normalized_url,
                execution.target_url.scheme,
                execution.target_url.host,
                execution.dns_result.ips_str,
                execution.dns_result.query_ms,
                execution.tls_result.version,
                execution.tls_result.cipher,
                f"{execution.tls_result.verify_code} ({execution.tls_result.verify_text})",
                execution.tls_result.cert_cn,
                execution.tls_result.cert_expires,
                tls_log_basename,
                execution.http_result.status,
                execution.http_result.time_ms,
                execution.http_result.ssl_status,
                execution.http_result.redirect_url,
                execution.http_result.final_url,
                execution.screenshot_file,
                is_blocked_str,
            ]
        )
        self._fh.flush()

    def close_session(self) -> None:
        if self._fh is not None:
            try:
                self._fh.close()
            finally:
                self._fh = None
                self._writer = None
