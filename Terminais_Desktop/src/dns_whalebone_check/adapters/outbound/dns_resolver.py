"""Adaptador de resolução DNS isolada usando dnspython (sem ler /etc/resolv.conf)."""

from __future__ import annotations

import time
from typing import List, Sequence

import dns.edns
import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdatatype
import dns.resolver

from dns_whalebone_check.domain.models import DnsResolutionResult, Edns0Option

DNS_TIMEOUT = 5


def build_dns_query(domain: str, edns0_options: Sequence[Edns0Option] = ()) -> dns.message.QueryMessage:
    """
    Constrói mensagem DNS tipo A.
    Inclui seção OPT/EDNS0 exclusivamente quando edns0_options não está vazia.
    """
    qname = dns.name.from_text(domain)
    query_msg = dns.message.make_query(qname, dns.rdatatype.A)
    if edns0_options:
        opts = [dns.edns.GenericOption(opt.code, opt.payload_bytes()) for opt in edns0_options]
        query_msg.use_edns(edns=0, payload=4096, options=opts)
    return query_msg


class DnspythonAdapter:
    """Resolve consultas DNS diretamente contra o servidor especificado (UDP -> fallback TCP)."""

    def __init__(self, target_port: int = 53) -> None:
        self._target_port = target_port

    def resolve(
        self,
        domain: str,
        dns_server: str,
        edns0_options: Sequence[Edns0Option] = (),
        timeout: int = DNS_TIMEOUT,
    ) -> DnsResolutionResult:
        resolver = dns.resolver.Resolver(configure=False)
        resolver.nameservers = [dns_server]
        resolver.port = self._target_port
        resolver.timeout = timeout
        resolver.lifetime = timeout

        start = time.perf_counter()
        try:
            query_msg = build_dns_query(domain, edns0_options=edns0_options)
            try:
                response = dns.query.udp(
                    query_msg, dns_server, port=self._target_port, timeout=timeout
                )
                if response.flags & dns.flags.TC:
                    response = dns.query.tcp(
                        query_msg, dns_server, port=self._target_port, timeout=timeout
                    )
            except Exception:
                response = dns.query.tcp(
                    query_msg, dns_server, port=self._target_port, timeout=timeout
                )

            elapsed_ms = int(round((time.perf_counter() - start) * 1000))
            ips: List[str] = []
            for rrset in response.answer:
                if rrset.rdtype == dns.rdatatype.A:
                    for rdata in rrset:
                        ips.append(rdata.address)

            if not ips and response.rcode() == dns.rcode.NOERROR:
                try:
                    ans = resolver.resolve(domain, "A")
                    ips = [r.address for r in ans]
                except Exception:
                    pass

            return DnsResolutionResult(
                ips=ips,
                query_ms=str(elapsed_ms),
                raw_log=response.to_text(),
                used_edns0=bool(edns0_options),
            )
        except Exception as exc:
            elapsed_ms = int(round((time.perf_counter() - start) * 1000))
            return DnsResolutionResult(
                ips=[],
                query_ms="N/A",
                raw_log=f"Erro na consulta DNS ({elapsed_ms} ms): {exc}",
                used_edns0=bool(edns0_options),
            )
