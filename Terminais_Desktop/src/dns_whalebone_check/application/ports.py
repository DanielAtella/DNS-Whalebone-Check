"""Portas (Protocolos) da Arquitetura Hexagonal."""

from __future__ import annotations

from pathlib import Path
from typing import Optional, Protocol, Sequence

from dns_whalebone_check.domain.models import (
    AuditSession,
    DnsResolutionResult,
    Edns0Option,
    ExportConfig,
    HttpProbeResult,
    TlsInspectionResult,
    UrlProbeExecution,
)


class LoggerPort(Protocol):
    """Porta para registro de logs de execução."""

    def log(self, msg: str) -> None: ...


class DnsResolverPort(Protocol):
    """Porta para resolução DNS isolada (com suporte opcional a EDNS0)."""

    def resolve(
        self,
        domain: str,
        dns_server: str,
        edns0_options: Sequence[Edns0Option] = (),
        timeout: int = 5,
    ) -> DnsResolutionResult: ...


class SandboxProxyPort(Protocol):
    """Porta para o mini-proxy DNS local da Sandbox (127.0.0.1)."""

    @property
    def port(self) -> int: ...

    def start(self, upstream_dns: str, edns0_options: Sequence[Edns0Option] = ()) -> int: ...

    def set_upstream(self, upstream_dns: str) -> None: ...

    def stop(self) -> None: ...


class TlsInspectorPort(Protocol):
    """Porta para inspeção TLS em duas passadas."""

    def inspect(
        self,
        host: str,
        target_ip: str,
        tls_log_dir: Path,
        safe_name: str,
    ) -> TlsInspectionResult: ...


class HttpProbePort(Protocol):
    """Porta para sonda HTTP/HTTPS com connection pinning e retry ECMP."""

    def probe(
        self,
        url: str,
        target_ip: str,
        dns_server: str,
        resolver: DnsResolverPort,
        edns0_options: Sequence[Edns0Option] = (),
        timeout: int = 15,
    ) -> HttpProbeResult: ...


class ScreenshotPort(Protocol):
    """Porta para captura de screenshot e composição de banner."""

    def capture_and_compose(
        self,
        session: AuditSession,
        execution: UrlProbeExecution,
        temp_dir: Path,
        final_shot: Path,
        sandbox_proxy_port: Optional[int] = None,
    ) -> str: ...


class ReportWriterPort(Protocol):
    """Porta para persistência incremental do relatório CSV."""

    def open_session(self, session: AuditSession) -> None: ...

    def write_execution(self, session: AuditSession, execution: UrlProbeExecution) -> None: ...

    def close_session(self) -> None: ...


class ArchivePort(Protocol):
    """Porta para compactação de resultados em TAR.GZ ou ZIP."""

    def create_archive(self, output_dir: Path, archive_format: str) -> Optional[Path]: ...


class RemoteExportPort(Protocol):
    """Porta para envio seguro de evidências via SCP."""

    def send(self, local_target: Path, export_config: ExportConfig) -> bool: ...
