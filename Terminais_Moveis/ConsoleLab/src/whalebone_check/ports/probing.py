"""Portas de sondagem de rede on-device e alcancabilidade DNS (BR-MIGRAR-005 / BR-MIGRAR-010)."""

from __future__ import annotations

from pathlib import Path
from typing import List, Optional, Protocol, Sequence, runtime_checkable

from ..domain.models import DnsConnectivityResult, EndpointProbeResult


@runtime_checkable
class EndpointProber(Protocol):
    """Porta de sondagem DNS/TCP/TLS/HTTP executada on-device (substitui monkey-patch DT-03)."""

    def probe(
        self,
        url: str,
        block_ips: Sequence[str] = (),
        timeout_seconds: int = 15,
    ) -> EndpointProbeResult:
        """Sonda a URL exclusivamente a partir do dispositivo alvo."""
        ...


@runtime_checkable
class DnsReachabilityProber(Protocol):
    """Porta de verificacao de alcancabilidade dos servidores DNS configurados."""

    def check_servers(
        self,
        dns_servers: Sequence[str],
        output_dir: Optional[Path] = None,
    ) -> List[DnsConnectivityResult]:
        """Valida conectividade (ping, TCP/53, nslookup/dig) para cada servidor DNS."""
        ...
