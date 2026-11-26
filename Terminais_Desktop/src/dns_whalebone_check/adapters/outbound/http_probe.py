"""Adaptador de sonda HTTP/HTTPS pinada com redirects e retry ECMP."""

from __future__ import annotations

import http.client
import re
import socket
import ssl
import time
import urllib.parse
from typing import Dict, Optional, Sequence, Tuple

from dns_whalebone_check.application.ports import DnsResolverPort
from dns_whalebone_check.domain.models import Edns0Option, HttpProbeResult

HTTP_TIMEOUT = 15
ECMP_MAX_RETRIES = 6
ECMP_RETRY_SLEEP_SEC = 0.25
_LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host: str, target_ip: str, port: int = 80, timeout: int = HTTP_TIMEOUT):
        super().__init__(host, port=port, timeout=timeout)
        self._target_ip = target_ip

    def connect(self) -> None:
        self.sock = socket.create_connection((self._target_ip, self.port), self.timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(
        self,
        host: str,
        target_ip: str,
        port: int = 443,
        context: Optional[ssl.SSLContext] = None,
        timeout: int = HTTP_TIMEOUT,
    ):
        super().__init__(host, port=port, context=context, timeout=timeout)
        self._target_ip = target_ip

    def connect(self) -> None:
        raw_sock = socket.create_connection((self._target_ip, self.port), self.timeout)
        server_hostname = self.host.split(":")[0]
        self.sock = self._context.wrap_socket(raw_sock, server_hostname=server_hostname)


def extract_meta_or_js_redirect(raw_html: str, base_url: str) -> str:
    """Detecta redirecionamentos via <meta http-equiv='refresh'> ou window.location."""
    if not raw_html:
        return ""
    m_meta = re.search(
        r'<meta[^>]*http-equiv=["\']?refresh["\']?[^>]*content=["\']?\s*\d+\s*;\s*url=([^"\'>\s]+)',
        raw_html,
        re.IGNORECASE,
    )
    if m_meta:
        return urllib.parse.urljoin(base_url, m_meta.group(1).strip("'\""))

    m_js = re.search(
        r'(?:window\.location(?:\.href|\.replace)?|location\.href)\s*(?:=|\()\s*["\'](https?://[^"\']+)["\']',
        raw_html,
        re.IGNORECASE,
    )
    if m_js:
        return urllib.parse.urljoin(base_url, m_js.group(1).strip())
    return ""


class HttpProbeAdapter:
    """Executa sondagem HTTP/HTTPS pinada no IP resolvido, com redirects e retry ECMP."""

    def __init__(
        self,
        ecmp_retries: int = ECMP_MAX_RETRIES,
        ecmp_delay_sec: float = ECMP_RETRY_SLEEP_SEC,
    ) -> None:
        self._ecmp_retries = ecmp_retries
        self._ecmp_delay_sec = ecmp_delay_sec
        self._subresource_cache: Dict[Tuple[str, str], Optional[str]] = {}

    def _single_request(
        self,
        url: str,
        target_ip: str,
        timeout: int = HTTP_TIMEOUT,
    ) -> Tuple[int, Dict[str, str], bytes]:
        parsed = urllib.parse.urlsplit(url)
        scheme = parsed.scheme.lower()
        host = parsed.hostname or ""
        port = parsed.port or (443 if scheme == "https" else 80)
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query

        headers = {
            "Host": host if port in (80, 443) else f"{host}:{port}",
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"
            ),
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Encoding": "identity",
            "Connection": "close",
        }

        if scheme == "https":
            ctx_k = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx_k.check_hostname = False
            ctx_k.verify_mode = ssl.CERT_NONE
            conn: http.client.HTTPConnection = _PinnedHTTPSConnection(
                host, target_ip, port=port, context=ctx_k, timeout=timeout
            )
        else:
            conn = _PinnedHTTPConnection(host, target_ip, port=port, timeout=timeout)

        conn.request("GET", path, headers=headers)
        resp = conn.getresponse()
        body_bytes = resp.read(262144)
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        status = resp.status
        conn.close()
        return status, resp_headers, body_bytes

    def _resolve_subresource_hosts(
        self,
        raw_html: str,
        dns_server: str,
        extra_host_ips: Dict[str, str],
        resolver: DnsResolverPort,
        edns0_options: Sequence[Edns0Option],
    ) -> None:
        if not raw_html:
            return
        hosts = set(
            re.findall(
                r'(?:src|href)\s*=\s*["\']https?://([a-zA-Z0-9.-]+)(?::\d+)?/',
                raw_html,
                flags=re.IGNORECASE,
            )
        )
        for h in list(hosts)[:10]:
            h_low = h.lower()
            if h_low in _LOOPBACK_HOSTS:
                continue
            if h_low not in extra_host_ips:
                cache_key = (dns_server, h_low)
                if cache_key in self._subresource_cache:
                    cached_ip = self._subresource_cache[cache_key]
                    if cached_ip:
                        extra_host_ips[h_low] = cached_ip
                    continue
                r_dns = resolver.resolve(h_low, dns_server, edns0_options=edns0_options, timeout=2)
                resolved_ip = r_dns.ips[0] if r_dns.ips else None
                self._subresource_cache[cache_key] = resolved_ip
                if resolved_ip:
                    extra_host_ips[h_low] = resolved_ip

    def probe(
        self,
        url: str,
        target_ip: str,
        dns_server: str,
        resolver: DnsResolverPort,
        edns0_options: Sequence[Edns0Option] = (),
        timeout: int = HTTP_TIMEOUT,
    ) -> HttpProbeResult:
        parsed = urllib.parse.urlsplit(url)
        scheme = parsed.scheme.lower()
        host = parsed.hostname or ""
        port = parsed.port or (443 if scheme == "https" else 80)

        if not target_ip or target_ip == "FALHA":
            return HttpProbeResult(
                status="000",
                time_ms="0",
                final_url=url,
                ssl_verify="0",
                ssl_status="N/A (http)" if scheme == "http" else "DNS FALHOU",
                redirect_url="",
                body_preview="Falha na resolucao DNS (NXDOMAIN / Timeout)",
            )

        ssl_verify = "0"
        if scheme == "https":
            try:
                ctx_strict = ssl.create_default_context()
                with socket.create_connection((target_ip, port), timeout=min(timeout, 6)) as sock:
                    with ctx_strict.wrap_socket(sock, server_hostname=host):
                        ssl_verify = "0"
            except ssl.SSLCertVerificationError as exc:
                ssl_verify = str(getattr(exc, "verify_code", 1))
            except Exception:
                ssl_verify = "1"

        extra_host_ips: Dict[str, str] = {host: target_ip}
        start = time.perf_counter()
        try:
            status, resp_headers, body_bytes = self._single_request(url, target_ip, timeout=timeout)
            elapsed_ms = int(round((time.perf_counter() - start) * 1000))
            status_code = str(status)
            location = resp_headers.get("location", "")
            redirect_url = urllib.parse.urljoin(url, location) if location else ""

            if scheme == "http":
                ssl_status = "N/A (http)"
            elif ssl_verify != "0":
                ssl_status = f"CERT INVALIDO (codigo {ssl_verify})"
            else:
                ssl_status = "OK"

            body_text = body_bytes.decode("utf-8", errors="replace")
            if not redirect_url:
                redirect_url = extract_meta_or_js_redirect(body_text, url)

            final_body = body_text
            final_url = url

            curr_url = redirect_url
            hops = 0
            while curr_url and hops < 4:
                hops += 1
                r_parsed = urllib.parse.urlsplit(curr_url)
                r_host = r_parsed.hostname or ""
                if not r_host:
                    break
                if r_host.lower() in _LOOPBACK_HOSTS:
                    extra_host_ips[r_host] = target_ip
                elif r_host not in extra_host_ips:
                    r_dns = resolver.resolve(r_host, dns_server, edns0_options=edns0_options)
                    if r_dns.ips:
                        extra_host_ips[r_host] = r_dns.ips[0]
                        resolver.resolve(host, dns_server, edns0_options=edns0_options)
                    else:
                        extra_host_ips[r_host] = target_ip
                r_ip = extra_host_ips.get(r_host) or target_ip
                if not r_ip:
                    break
                try:
                    r_status, r_headers, r_body_bytes = self._single_request(curr_url, r_ip, timeout=timeout)
                    retry_count = 0
                    while len(r_body_bytes) < 64 and retry_count < self._ecmp_retries:
                        retry_count += 1
                        time.sleep(self._ecmp_delay_sec)
                        resolver.resolve(host, dns_server, edns0_options=edns0_options)
                        r_status, r_headers, r_body_bytes = self._single_request(curr_url, r_ip, timeout=timeout)

                    if r_body_bytes:
                        final_body = r_body_bytes.decode("utf-8", errors="replace")
                    final_url = curr_url
                    next_loc = r_headers.get("location", "")
                    if next_loc and r_status in (301, 302, 303, 307, 308):
                        curr_url = urllib.parse.urljoin(curr_url, next_loc)
                    else:
                        js_next = extract_meta_or_js_redirect(final_body, curr_url)
                        curr_url = js_next if js_next and js_next != curr_url else ""
                except Exception:
                    break

            self._resolve_subresource_hosts(
                final_body, dns_server, extra_host_ips, resolver, edns0_options
            )

            return HttpProbeResult(
                status=status_code,
                time_ms=str(elapsed_ms),
                final_url=final_url,
                ssl_verify=ssl_verify,
                ssl_status=ssl_status,
                redirect_url=redirect_url,
                body_preview=body_text,
                final_body=final_body,
                extra_host_ips=extra_host_ips,
            )
        except Exception as exc:
            elapsed_ms = int(round((time.perf_counter() - start) * 1000))
            if scheme == "http":
                ssl_status = "N/A (http)"
            elif ssl_verify != "0":
                ssl_status = f"CERT INVALIDO (codigo {ssl_verify})"
            else:
                ssl_status = "OK"
            err_msg = f"Erro HTTP/Conexao: {type(exc).__name__}: {exc}"
            return HttpProbeResult(
                status="000",
                time_ms=str(elapsed_ms),
                final_url=url,
                ssl_verify=ssl_verify,
                ssl_status=ssl_status,
                redirect_url="",
                body_preview=err_msg,
                final_body=err_msg,
                extra_host_ips=extra_host_ips,
            )
