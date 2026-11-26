"""Entidades de domínio, dataclasses e constantes base (sem Android/ADB)."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

DEFAULT_URLS: List[str] = [
    "https://www.google.com",
    "https://malware.test.attacker.online",
    "https://c2server.test.attacker.online",
    "https://spam.test.attacker.online",
    "https://phishing.test.attacker.online",
    "https://coinminer.test.attacker.online",
    "https://www.lovehoney.com",
    "https://www.erowid.org",
]

# Use Cases sem IPs hardcoded: preenchidos exclusivamente via .env (USE_CASE_*_DNS) ou CLI.
USE_CASES: Dict[str, Dict[str, object]] = {
    "1": {
        "name": "Use Case 1 - Whalebone / DNS Segurança (Padrão)",
        "description": "Compara DNS com filtragem Whalebone vs DNS Público (configurado via .env/CLI)",
        "dns_servers": [],
    },
    "2": {
        "name": "Use Case 2 - Whalebone / DNS Segurança",
        "description": "Validação de servidores DNS do Use Case 2 (configurado via .env/CLI)",
        "dns_servers": [],
    },
    "3": {
        "name": "Use Case 3 - Whalebone / DNS Segurança",
        "description": "Validação de servidores DNS do Use Case 3 (configurado via .env/CLI)",
        "dns_servers": [],
    },
}

SCREEN_W = 1920
SCREEN_H = 1200

PAGE_LOAD_WAIT = 6
HTTP_TIMEOUT = 15
DNS_TIMEOUT = 5
TLS_TIMEOUT = 10

REPORT_CSV_COLUMNS: List[str] = [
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
    "is_blocked",
    "screenshot",
]


@dataclass
class DNSResult:
    """Resultado de uma consulta DNS isolada."""

    ips: List[str]
    query_ms: str
    raw_log: str

    @property
    def ips_str(self) -> str:
        return ", ".join(self.ips) if self.ips else "FALHA"


@dataclass
class TLSResult:
    """Resultado de handshake TLS e extração de certificado X.509."""

    version: str = "N/A"
    cipher: str = "N/A"
    verify_code: str = "?"
    verify_text: str = "sem dado"
    cert_cn: str = "N/A"
    cert_expires: str = "N/A"
    log_file: str = ""


@dataclass
class HTTPResult:
    """Resultado de sondagem HTTP/HTTPS pinada e seguimento de redirects."""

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
class ExportConfig:
    """Configuração de compactação e envio remoto via SCP."""

    archive_format: str = "none"  # "none" | "tar" | "zip"
    scp_enabled: bool = False
    scp_host: str = ""
    scp_port: int = 22
    scp_user: str = ""
    scp_password: str = ""
    scp_remote_path: str = "~/"


@dataclass
class EnvConfig:
    """Configuração carregada a partir de arquivo .env."""

    env_file_path: Optional[Path] = None
    dns_servers: List[str] = field(default_factory=list)
    domains: List[str] = field(default_factory=list)
    archive_format: Optional[str] = None
    scp_enabled: Optional[bool] = None
    scp_host: str = ""
    scp_port: int = 22
    scp_user: str = ""
    scp_password: str = ""
    scp_remote_path: str = "~/"
    auto_run: bool = False


def is_page_blocked(http_res: HTTPResult) -> bool:
    """Determina se o acesso foi bloqueado com base na página apresentada."""
    final_url_lower = (http_res.final_url or "").lower()
    redirect_lower = (http_res.redirect_url or "").lower()
    body_lower = (http_res.final_body or http_res.body_preview or "").lower()

    if "/passthrough" in final_url_lower or "/passthrough" in redirect_lower:
        return True
    if "redirect.nos-security.pt" in final_url_lower or "redirect.nos-security.pt" in body_lower:
        return True
    if "detected_threats_text" in body_lower:
        return True
    return False
