"""Camada de Domínio do DNS Whalebone Check."""

from .models import (
    AuditSession,
    DnsResolutionResult,
    DnsServer,
    Edns0Option,
    ExecutionMode,
    ExportConfig,
    HttpProbeResult,
    ProbeVerdict,
    ScpTarget,
    TargetUrl,
    TlsInspectionResult,
    UrlProbeExecution,
)
from .services import (
    DEFAULT_URLS,
    DEFAULT_USE_CASES,
    build_safe_name,
    classify_probe_verdict,
    extract_whalebone_block_data,
)

__all__ = [
    "AuditSession",
    "DEFAULT_URLS",
    "DEFAULT_USE_CASES",
    "DnsResolutionResult",
    "DnsServer",
    "Edns0Option",
    "ExecutionMode",
    "ExportConfig",
    "HttpProbeResult",
    "ProbeVerdict",
    "ScpTarget",
    "TargetUrl",
    "TlsInspectionResult",
    "UrlProbeExecution",
    "build_safe_name",
    "classify_probe_verdict",
    "extract_whalebone_block_data",
]
