"""Modelos, Entidades e Value Objects do domínio DNS Whalebone Check."""

from __future__ import annotations

import ipaddress
import re
import urllib.parse
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Dict, List, Optional


class ExecutionMode(str, Enum):
    """Modo de execução da auditoria DNS."""

    SANDBOX_PROXY = "sandbox"
    SYSTEM_HOST = "system"


_SHELL_METACHARS_RE = re.compile(r"[\s;|&`$]")


@dataclass(frozen=True)
class DnsServer:
    """Value Object representando um servidor DNS validado (IPv4 ou IPv6)."""

    ip: str
    label: str = ""

    def __post_init__(self) -> None:
        cleaned = self.ip.strip()
        if not cleaned:
            raise ValueError("IP do servidor DNS não pode ser vazio.")
        try:
            ipaddress.ip_address(cleaned)
        except ValueError as exc:
            raise ValueError(f"Servidor DNS inválido: '{self.ip}'") from exc
        object.__setattr__(self, "ip", cleaned)
        if not self.label:
            object.__setattr__(self, "label", cleaned)


@dataclass(frozen=True)
class TargetUrl:
    """Value Object que normaliza domínios sem esquema para https:// e extrai componentes."""

    raw: str
    normalized_url: str = field(init=False)
    scheme: str = field(init=False)
    host: str = field(init=False)
    port: int = field(init=False)
    path: str = field(init=False)

    def __post_init__(self) -> None:
        val = self.raw.strip()
        if not val:
            raise ValueError("URL ou domínio não pode ser vazio.")
        if not re.match(r"^https?://", val, re.IGNORECASE):
            normalized = f"https://{val}"
        else:
            normalized = val

        parsed = urllib.parse.urlsplit(normalized)
        scheme = parsed.scheme.lower()
        host = (parsed.hostname or "").strip()
        if scheme not in ("http", "https") or not host:
            raise ValueError(f"URL ou domínio inválido: '{self.raw}'")

        port = parsed.port or (443 if scheme == "https" else 80)
        path = parsed.path or "/"
        if parsed.query:
            path += f"?{parsed.query}"

        object.__setattr__(self, "normalized_url", normalized)
        object.__setattr__(self, "scheme", scheme)
        object.__setattr__(self, "host", host)
        object.__setattr__(self, "port", port)
        object.__setattr__(self, "path", path)


@dataclass(frozen=True)
class Edns0Option:
    """Value Object para uma opção EDNS0 (RFC 6891) customizada via .env."""

    code: int
    payload_id: str

    def __post_init__(self) -> None:
        if isinstance(self.code, bool) or not isinstance(self.code, int):
            raise ValueError(f"EDNS0 code deve ser inteiro, recebido: {self.code!r}")
        if not (0 <= self.code <= 65535):
            raise ValueError(f"EDNS0 code fora do intervalo [0, 65535]: {self.code}")
        cleaned_id = self.payload_id.strip()
        if not cleaned_id:
            raise ValueError("EDNS0 payload_id não pode ser vazio.")
        object.__setattr__(self, "payload_id", cleaned_id)

    def payload_bytes(self) -> bytes:
        """Retorna os bytes UTF-8 do identificador EDNS0."""
        return self.payload_id.encode("utf-8")


@dataclass(frozen=True)
class ProbeVerdict:
    """Veredito de bloqueio derivado exclusivamente da página apresentada."""

    is_blocked: bool
    reason: str
    threat_category: Optional[str] = None


@dataclass(frozen=True)
class ScpTarget:
    """Value Object com validação estrita contra metacaracteres de shell."""

    host: str
    user: str
    port: int = 22
    remote_dir: str = "~/"
    password: str = field(default="", repr=False)

    def __post_init__(self) -> None:
        cleaned_host = self.host.strip()
        cleaned_user = self.user.strip()
        cleaned_dir = self.remote_dir.strip() or "~/"

        if not cleaned_host or _SHELL_METACHARS_RE.search(cleaned_host):
            raise ValueError(f"scp_host inválido ou contém caracteres proibidos: '{self.host}'")
        if not cleaned_user or _SHELL_METACHARS_RE.search(cleaned_user):
            raise ValueError(f"scp_user inválido ou contém caracteres proibidos: '{self.user}'")
        if isinstance(self.port, bool) or not isinstance(self.port, int) or not (1 <= self.port <= 65535):
            raise ValueError(f"scp_port inválida (deve estar entre 1 e 65535): {self.port!r}")

        object.__setattr__(self, "host", cleaned_host)
        object.__setattr__(self, "user", cleaned_user)
        object.__setattr__(self, "remote_dir", cleaned_dir)

    def __str__(self) -> str:
        return f"{self.user}@{self.host}:{self.remote_dir} (port {self.port})"


@dataclass(frozen=True)
class ExportConfig:
    """Configuração de arquivamento e exportação remota."""

    archive_format: str = "none"  # "none", "tar", "zip"
    scp_enabled: bool = False
    scp_target: Optional[ScpTarget] = None

    def __post_init__(self) -> None:
        fmt = self.archive_format.strip().lower()
        if fmt in ("tar.gz", "tgz"):
            fmt = "tar"
        if fmt not in ("none", "tar", "zip"):
            raise ValueError(f"Formato de arquivo inválido: '{self.archive_format}'")
        object.__setattr__(self, "archive_format", fmt)
        if self.scp_enabled and self.scp_target is None:
            raise ValueError("scp_target é obrigatório quando scp_enabled=True.")


@dataclass
class DnsResolutionResult:
    """Entidade com o resultado da resolução DNS."""

    ips: List[str]
    query_ms: str
    raw_log: str
    used_edns0: bool = False

    @property
    def is_failure(self) -> bool:
        return len(self.ips) == 0

    @property
    def ips_str(self) -> str:
        return ",".join(self.ips) if self.ips else "FALHA"

    @property
    def primary_ip(self) -> str:
        return self.ips[0] if self.ips else "FALHA"


@dataclass
class TlsInspectionResult:
    """Entidade com o resultado do handshake TLS em duas passadas."""

    version: str = "N/A"
    cipher: str = "N/A"
    verify_code: str = "?"
    verify_text: str = "sem dado"
    cert_cn: str = "N/A"
    cert_expires: str = "N/A"
    sha256: str = ""
    log_file: str = ""


@dataclass
class HttpProbeResult:
    """Entidade com o resultado da sondagem HTTP/HTTPS pinada."""

    status: str = "000"
    time_ms: str = "0"
    final_url: str = ""
    ssl_verify: str = "0"
    ssl_status: str = "OK"
    redirect_url: str = ""
    body_preview: str = ""
    final_body: str = ""
    extra_host_ips: Dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.final_body and self.body_preview:
            self.final_body = self.body_preview


@dataclass
class UrlProbeExecution:
    """Aggregate Root para a execução completa de uma URL contra um servidor DNS."""

    dns_server: DnsServer
    target_url: TargetUrl
    dns_result: Optional[DnsResolutionResult] = None
    tls_result: Optional[TlsInspectionResult] = None
    http_result: Optional[HttpProbeResult] = None
    verdict: Optional[ProbeVerdict] = None
    screenshot_method: str = ""
    screenshot_file: str = ""

    def record_dns(self, result: DnsResolutionResult) -> None:
        self.dns_result = result
        if result.is_failure:
            # Invariante AGG-UrlProbeExecution: curto-circuito imediato quando DNS falha
            if self.target_url.scheme == "http":
                self.tls_result = TlsInspectionResult(
                    version="N/A (http)",
                    cipher="N/A",
                    verify_code="N/A",
                    verify_text="HTTP puro",
                )
                ssl_status = "N/A (http)"
            else:
                self.tls_result = TlsInspectionResult(
                    version="N/A",
                    cipher="N/A",
                    verify_code="?",
                    verify_text="DNS FALHOU",
                )
                ssl_status = "DNS FALHOU"

            self.http_result = HttpProbeResult(
                status="000",
                time_ms="0",
                final_url=self.target_url.normalized_url,
                ssl_verify="0",
                ssl_status=ssl_status,
                redirect_url="",
                body_preview="Falha na resolucao DNS (NXDOMAIN / Timeout)",
                final_body="Falha na resolucao DNS (NXDOMAIN / Timeout)",
            )

    def record_tls(self, result: TlsInspectionResult) -> None:
        self.tls_result = result

    def record_http(self, result: HttpProbeResult) -> None:
        self.http_result = result

    def attach_evidence(self, method: str, file_name: str) -> None:
        self.screenshot_method = method
        self.screenshot_file = file_name


@dataclass
class AuditSession:
    """Aggregate Root da sessão de auditoria."""

    session_id: str
    use_case_label: str
    dns_servers: List[DnsServer]
    target_urls: List[TargetUrl]
    execution_mode: ExecutionMode
    edns0_options: List[Edns0Option] = field(default_factory=list)
    output_dir: Path = field(default_factory=lambda: Path("./test_results"))
    export_config: ExportConfig = field(default_factory=ExportConfig)

    def __post_init__(self) -> None:
        if not self.dns_servers:
            raise ValueError("AuditSession requer ao menos 1 servidor DNS.")
        if not self.target_urls:
            raise ValueError("AuditSession requer ao menos 1 TargetUrl.")
        if not isinstance(self.execution_mode, ExecutionMode):
            raise ValueError(f"ExecutionMode inválido: {self.execution_mode!r}")
