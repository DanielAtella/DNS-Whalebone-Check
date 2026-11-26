"""Testes unitários dos Casos de Uso com mocks em memória das portas."""

from pathlib import Path
from typing import List, Optional, Sequence

from dns_whalebone_check.application.reexport import ReexportUseCase
from dns_whalebone_check.application.run_audit import RunAuditUseCase
from dns_whalebone_check.domain.models import (
    AuditSession,
    DnsResolutionResult,
    DnsServer,
    Edns0Option,
    ExecutionMode,
    ExportConfig,
    HttpProbeResult,
    TargetUrl,
    TlsInspectionResult,
    UrlProbeExecution,
)


class FakeDnsResolver:
    def __init__(self, fail_hosts: Optional[set] = None) -> None:
        self.fail_hosts = fail_hosts or set()
        self.calls: List[tuple] = []

    def resolve(
        self,
        domain: str,
        dns_server: str,
        edns0_options: Sequence[Edns0Option] = (),
        timeout: int = 5,
    ) -> DnsResolutionResult:
        self.calls.append((domain, dns_server, list(edns0_options)))
        if domain in self.fail_hosts:
            return DnsResolutionResult(ips=[], query_ms="N/A", raw_log="NXDOMAIN", used_edns0=bool(edns0_options))
        return DnsResolutionResult(ips=["1.2.3.4"], query_ms="10", raw_log="NOERROR", used_edns0=bool(edns0_options))


class FakeTlsInspector:
    def __init__(self) -> None:
        self.calls: List[str] = []

    def inspect(self, host: str, target_ip: str, tls_log_dir: Path, safe_name: str) -> TlsInspectionResult:
        self.calls.append(host)
        return TlsInspectionResult(version="TLSv1.3", cipher="AES256", verify_code="0", verify_text="ok", cert_cn=host)


class FakeHttpProbe:
    def __init__(self) -> None:
        self.calls: List[str] = []

    def probe(self, url: str, target_ip: str, dns_server: str, resolver, edns0_options=(), timeout: int = 15) -> HttpProbeResult:
        self.calls.append(url)
        return HttpProbeResult(status="200", time_ms="25", final_url=url, final_body="<html>OK</html>")


class FakeScreenshot:
    def capture_and_compose(self, session, execution, temp_dir, final_shot, sandbox_proxy_port=None) -> str:
        final_shot.write_bytes(b"PNG")
        return "pillow_fallback"


class FakeReportWriter:
    def __init__(self) -> None:
        self.rows: List[UrlProbeExecution] = []
        self.closed = False

    def open_session(self, session: AuditSession) -> None:
        pass

    def write_execution(self, session: AuditSession, execution: UrlProbeExecution) -> None:
        self.rows.append(execution)

    def close_session(self) -> None:
        self.closed = True


class FakeSandboxProxy:
    def __init__(self) -> None:
        self.started = False
        self.stopped = False
        self._port = 55353

    @property
    def port(self) -> int:
        return self._port

    def start(self, upstream_dns: str, edns0_options: Sequence[Edns0Option] = ()) -> int:
        self.started = True
        return self._port

    def set_upstream(self, upstream_dns: str) -> None:
        pass

    def stop(self) -> None:
        self.stopped = True


class FakeArchive:
    def __init__(self) -> None:
        self.archived: Optional[Path] = None

    def create_archive(self, output_dir: Path, archive_format: str) -> Optional[Path]:
        self.archived = output_dir.parent / f"{output_dir.name}.{archive_format}"
        return self.archived


class FakeRemoteExport:
    def __init__(self) -> None:
        self.sent: Optional[Path] = None

    def send(self, local_target: Path, export_config: ExportConfig) -> bool:
        self.sent = local_target
        return True


def test_run_audit_use_case_sandbox_and_dns_short_circuit(tmp_path: Path):
    dns_fake = FakeDnsResolver(fail_hosts={"invalido.exemplo"})
    tls_fake = FakeTlsInspector()
    http_fake = FakeHttpProbe()
    report_fake = FakeReportWriter()
    proxy_fake = FakeSandboxProxy()

    uc = RunAuditUseCase(
        dns_resolver=dns_fake,
        tls_inspector=tls_fake,
        http_probe=http_fake,
        screenshot=FakeScreenshot(),
        report_writer=report_fake,
        archive=FakeArchive(),
        remote_export=FakeRemoteExport(),
        sandbox_proxy=proxy_fake,
    )

    edns_opt = Edns0Option(code=65001, payload_id="11:22:33:44:55:66")
    session = AuditSession(
        session_id="test",
        use_case_label="Test",
        dns_servers=[DnsServer("10.36.41.114")],
        target_urls=[TargetUrl("https://www.google.com"), TargetUrl("https://invalido.exemplo")],
        execution_mode=ExecutionMode.SANDBOX_PROXY,
        edns0_options=[edns_opt],
        output_dir=tmp_path / "out",
    )

    results = uc.execute(session)
    assert len(results) == 2
    assert proxy_fake.started and proxy_fake.stopped
    assert report_fake.closed
    # Apenas www.google.com abriu TLS/HTTP; invalido.exemplo sofreu curto-circuito
    assert tls_fake.calls == ["www.google.com"]
    assert http_fake.calls == ["https://www.google.com"]
    assert dns_fake.calls[0][2] == [edns_opt]


def test_reexport_use_case_archives_without_running_probes(tmp_path: Path):
    existing = tmp_path / "test_results_20261125"
    existing.mkdir()
    (existing / "report.csv").write_text("col1\n", encoding="utf-8")

    arch = FakeArchive()
    rem = FakeRemoteExport()
    uc = ReexportUseCase(archive=arch, remote_export=rem)
    out = uc.execute(existing, ExportConfig(archive_format="zip", scp_enabled=False))

    assert arch.archived == existing.parent / f"{existing.name}.zip"
    assert out == arch.archived
    assert rem.sent is None
