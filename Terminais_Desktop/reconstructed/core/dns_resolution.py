"""Resolução DNS isolada via UDP/TCP sem usar o resolver do sistema operacional."""

from __future__ import annotations

import time
from typing import List

import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdatatype
import dns.resolver

from reconstructed.core.models import DNS_TIMEOUT, DNSResult


def resolve_dns(domain: str, dns_server: str, timeout: int = DNS_TIMEOUT) -> DNSResult:
    """Consulta registro A diretamente no dns_server informado com fallback TCP e CNAME."""
    try:
        resolver = dns.resolver.Resolver(configure=False)
        resolver.nameservers = [dns_server]
        resolver.timeout = timeout
        resolver.lifetime = timeout

        query_msg = dns.message.make_query(dns.name.from_text(domain), dns.rdatatype.A)
        t0 = time.perf_counter()

        try:
            response = dns.query.udp(query_msg, dns_server, timeout=timeout)
            if response.flags & dns.flags.TC:
                response = dns.query.tcp(query_msg, dns_server, timeout=timeout)
        except Exception:
            response = dns.query.tcp(query_msg, dns_server, timeout=timeout)

        ips: List[str] = []
        for rrset in response.answer:
            if rrset.rdtype == dns.rdatatype.A:
                for rdata in rrset:
                    ips.append(rdata.address)

        if not ips and response.rcode() == dns.rcode.NOERROR:
            try:
                ans = resolver.resolve(domain, "A")
                ips = [rdata.address for rdata in ans]
            except Exception:
                pass

        elapsed_ms = str(int((time.perf_counter() - t0) * 1000))
        return DNSResult(ips=ips, query_ms=elapsed_ms, raw_log=response.to_text())
    except Exception as exc:
        return DNSResult(ips=[], query_ms="N/A", raw_log=f"ERRO DNS: {exc}")
