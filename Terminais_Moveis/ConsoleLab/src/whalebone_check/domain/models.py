"""Entidades, Value Objects e excecoes do dominio de auditoria DNS/Whalebone."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


class ApnRegistrationError(RuntimeError):
    """Dispositivo nao concluiu registro na APN ou conectividade internet dentro do prazo."""


class ConfigError(ValueError):
    """Configuracao ausente ou invalida (ex.: DNS_SERVERS/BLOCK_IPS nao informados)."""


class DeviceUnavailableError(RuntimeError):
    """Dispositivo indisponivel no provedor remoto (ex.: em uso no ConsoleLab)."""


class MsisdnMismatchSkip(ValueError):
    """Dispositivo nao possui o TARGET_MSISDN configurado e deve ser saltado."""


@dataclass(frozen=True)
class UINode:
    """Representacao imutavel de um no da arvore UI XML do Android."""

    text: str = ""
    content_desc: str = ""
    resource_id: str = ""
    class_name: str = ""
    package: str = ""
    checked: Optional[bool] = None
    enabled: bool = True
    clickable: bool = False
    bounds: Tuple[int, int, int, int] = (0, 0, 0, 0)

    @property
    def label(self) -> str:
        return (self.text or self.content_desc or "").strip()

    @property
    def center(self) -> Tuple[int, int]:
        x1, y1, x2, y2 = self.bounds
        return ((x1 + x2) // 2, (y1 + y2) // 2)


@dataclass(frozen=True)
class DeviceInfo:
    """Metadados do dispositivo Android auditado."""

    serial: str
    model: str = ""
    android_version: str = ""
    sdk: str = ""
    execution_mode: str = "consolelab"
    imei: str = ""


@dataclass(frozen=True)
class ConsoleLabDevice:
    """Dispositivo retornado pela API do ConsoleLab."""

    udid: str
    device_id: Optional[int] = None
    name: str = ""
    platform_version: str = ""
    status: str = ""
    extra: Dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class AppSpec:
    """Especificacao de aplicativo Android a auditar."""

    name: str
    package: str
    activity: str = ""


@dataclass(frozen=True)
class ConsoleLabConfig:
    """Configuracao imutavel do adaptador ConsoleLab (BR-MIGRAR-012 / OpenAPI v0.3.0)."""

    base_url: str
    api_key: str = ""
    username: str = ""
    password: str = ""
    udids: Tuple[str, ...] = ()
    device_name: str = ""
    platform_version: str = ""
    reservation_duration_seconds: int = 3600
    timeout_seconds: int = 60


@dataclass(frozen=True)
class AuditConfig:
    """Configuracao imutavel da auditoria DNS/Whalebone (sem IPs privados hardcoded)."""

    dns_servers: Tuple[str, ...]
    block_ips: Tuple[str, ...]
    target_msisdn: str = ""
    apps: Tuple[AppSpec, ...] = ()
    urls: Tuple[str, ...] = ()
    output_dir: Path = Path("output")
    page_wait_seconds: int = 6
    app_wait_seconds: int = 5
    execution_mode: str = "consolelab"
    add_banner: bool = True
    save_ui_dumps: bool = True
    disable_private_dns: bool = True
    keep_wifi: bool = False
    allow_missing_apn: bool = False
    max_workers: int = 4


@dataclass
class SimInitialState:
    """Estado inicial de SIM1, SIM2 e Modo Aviao capturado antes das alteracoes."""

    sim1_enabled: Optional[bool] = None
    sim2_enabled: Optional[bool] = None
    sim1_msisdn: str = ""
    sim2_msisdn: str = ""
    sim1_iccid: str = ""
    sim2_iccid: str = ""
    airplane_mode_enabled: Optional[bool] = None
    detection_method: str = "unknown"
    details: str = ""
    screenshot_path: str = ""


@dataclass
class SimActionResult:
    """Registro transacional das alteracoes aplicadas ao aparelho e sua restauracao."""

    target_slot: int = 1
    sim1_changed: bool = False
    sim2_changed: bool = False
    airplane_enabled: bool = False
    wifi_changed: bool = False
    dns_changed: bool = False
    restored_successfully: bool = True
    actions: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)


@dataclass
class CellularApnTelemetry:
    """Telemetria de APN, interfaces celulares e DNS ativo."""

    apn_name: str = ""
    interface: str = ""
    ipv4_addresses: List[str] = field(default_factory=list)
    ipv6_addresses: List[str] = field(default_factory=list)
    dns_addresses: List[str] = field(default_factory=list)
    dns_match_state: str = "UNKNOWN"
    internet_connected: bool = False
    wifi_restored: Optional[bool] = None
    raw_details: str = ""

    @property
    def is_registered(self) -> bool:
        return bool(self.apn_name and (self.ipv4_addresses or self.ipv6_addresses))


@dataclass
class PrivateDNSStatus:
    """Estado do Private DNS do Android e Secure DNS do Chrome."""

    android_mode: str = "unknown"
    android_specifier: str = ""
    chrome_secure_dns_state: str = "unknown"
    bypass_risk: str = "UNKNOWN"
    reason: str = ""
    screenshot_path: str = ""


@dataclass
class DnsConnectivityResult:
    """Resultado de alcancabilidade de um servidor DNS alvo."""

    server: str
    status: str = "UNREACHABLE"
    ping_ok: bool = False
    tcp53_ok: bool = False
    dns_query_ok: bool = False
    latency_ms: Optional[float] = None
    details: str = ""
    screenshot_path: str = ""
    curl_screenshot_path: str = ""


@dataclass
class EndpointProbeResult:
    """Resultado da sondagem DNS/TCP/TLS/HTTP executada on-device (RN-05)."""

    url: str
    resolved_ips: List[str] = field(default_factory=list)
    http_status: Optional[int] = None
    status: str = "UNKNOWN"
    matched_keywords: List[str] = field(default_factory=list)
    timings: Dict[str, float] = field(default_factory=dict)
    tls_certificate: Dict[str, Any] = field(default_factory=dict)
    error: str = ""


@dataclass
class AppTestResult:
    """Resultado da auditoria de um aplicativo Android."""

    name: str
    package: str
    installed: bool = True
    status: str = "UNKNOWN"
    duration_ms: int = 0
    screenshot_path: str = ""
    details: str = ""


@dataclass
class ChromeURLResult:
    """Resultado consolidado da auditoria de uma URL no Google Chrome."""

    url: str
    status: str = "UNKNOWN"
    ui_classification: str = "UNKNOWN"
    matched_keywords: List[str] = field(default_factory=list)
    probe_result: Optional[EndpointProbeResult] = None
    ssl_warning_detected: bool = False
    cert_screenshot_path: str = ""
    duration_ms: int = 0
    screenshot_path: str = ""
    details: str = ""


@dataclass
class AuditReport:
    """Aggregate root de saida da sessao de auditoria (BR-MIGRAR-011)."""

    generated_at: str
    device: DeviceInfo
    private_dns: Optional[PrivateDNSStatus] = None
    sim_initial: Optional[SimInitialState] = None
    sim_actions: Optional[SimActionResult] = None
    dns_connectivity: List[DnsConnectivityResult] = field(default_factory=list)
    apps: List[AppTestResult] = field(default_factory=list)
    chrome_urls: List[ChromeURLResult] = field(default_factory=list)
    cellular_apn: Optional[CellularApnTelemetry] = None
    status: Optional[str] = None
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "generated_at": self.generated_at,
            "device": asdict(self.device),
            "private_dns": asdict(self.private_dns) if self.private_dns else None,
            "sim_initial": asdict(self.sim_initial) if self.sim_initial else None,
            "sim_actions": asdict(self.sim_actions) if self.sim_actions else None,
            "dns_connectivity": [asdict(item) for item in self.dns_connectivity],
            "apps": [asdict(item) for item in self.apps],
            "chrome_urls": [asdict(item) for item in self.chrome_urls],
            "telemetry": {
                "cellular_apn": asdict(self.cellular_apn) if self.cellular_apn else None,
            },
        }
        if self.status is not None:
            payload["status"] = self.status
        if self.error is not None:
            payload["error"] = self.error
        return payload
