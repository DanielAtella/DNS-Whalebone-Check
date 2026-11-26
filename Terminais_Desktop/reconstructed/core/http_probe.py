"""Sondagem HTTP/HTTPS pinada no IP resolvido, com redirects e retry ECMP."""

from __future__ import annotations

import http.client
import re
import socket
import ssl
import time
import urllib.parse
from typing import Dict, Tuple

from reconstructed.core.dns_resolution import resolve_dns
from reconstructed.core.models import HTTP_TIMEOUT, HTTPResult

MAX_BODY_BYTES = 256 * 1024
MAX_REDIRECT_HOPS = 4
MAX_ECMP_RETRIES = 6
MAX_SUBRESOURCE_HOSTS = 10


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """Conexão HTTP que abre TCP diretamente no target_ip mantendo Host original."""

    def __init__(self, host: str, target_ip: str, port: int = 80, timeout: float = HTTP_TIMEOUT) -> None:
        super().__init__(host=host, port=port, timeout=timeout)
        self._target_ip = target_ip

    def connect(self) -> None:
        self.sock = socket.create_connection((self._target_ip, self.port), self.timeout, self.source_address)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Conexão HTTPS que abre TCP diretamente no target_ip mantendo Host e SNI originais."""

    def __init__(
        self,
        host: str,
        target_ip: str,
        port: int = 443,
        timeout: float = HTTP_TIMEOUT,
        context: ssl.SSLContext | None = None,
    ) -> None:
        super().__init__(host=host, port=port, timeout=timeout, context=context)
        self._target_ip = target_ip

    def connect(self) -> None:
        raw_sock = socket.create_connection((self._target_ip, self.port), self.timeout, self.source_address)
        server_name = self._tunnel_host if self._tunnel_host else self.host
        self.sock = self._context.wrap_socket(raw_sock, server_hostname=server_name)


def _single_http_request(
    url: str,
    target_ip: str,
    timeout: int = HTTP_TIMEOUT,
) -> Tuple[int, Dict[str, str], bytes]:
    """Executa uma requisição HTTP/HTTPS única pinada em target_ip."""
    parsed = urllib.parse.urlparse(url)
    scheme = parsed.scheme.lower()
    host = parsed.hostname or ""
    port = parsed.port or (443 if scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    headers = {
        "Host": parsed.netloc or host,
        "User-Agent": "Mozilla/5.0 (compatible; DNS-Whalebone-Check/2.0)",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Connection": "close",
    }

    if scheme == "https":
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        conn: http.client.HTTPConnection = _PinnedHTTPSConnection(
            host=host, target_ip=target_ip, port=port, timeout=timeout, context=ctx
        )
    else:
        conn = _PinnedHTTPConnection(host=host, target_ip=target_ip, port=port, timeout=timeout)

    try:
        conn.request("GET", path, headers=headers)
        resp = conn.getresponse()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        body = resp.read(MAX_BODY_BYTES)
        return resp.status, resp_headers, body
    finally:
        conn.close()


def _extract_meta_or_js_redirect(raw_html: str, base_url: str) -> str:
    """Extrai URL de redirecionamento via <meta http-equiv='refresh'> ou window.location."""
    if not raw_html:
        return ""

    meta_match = re.search(
        r'<meta[^>]+http-equiv=["\']?refresh["\']?[^>]+content=["\'][^"\']*url\s*=\s*([^"\'\s>]+)',
        raw_html,
        flags=re.IGNORECASE,
    )
    if meta_match:
        return urllib.parse.urljoin(base_url, meta_match.group(1).strip())

    js_match = re.search(
        r'window\.location(?:\.href)?\s*=\s*["\']([^"\']+)["\']',
        raw_html,
        flags=re.IGNORECASE,
    )
    if js_match:
        return urllib.parse.urljoin(base_url, js_match.group(1).strip())

    return ""


def _resolve_subresource_hosts(
    raw_html: str,
    dns_server: str,
    extra_host_ips: Dict[str, str],
) -> None:
    """Extrai até 10 hostnames de src=/href= no HTML final e os resolve no dns_server."""
    if not raw_html:
        return

    matches = re.findall(r'(?:src|href)\s*=\s*["\'](https?://[^"\'\s>]+)["\']', raw_html, flags=re.IGNORECASE)
    for asset_url in matches:
        if len(extra_host_ips) >= MAX_SUBRESOURCE_HOSTS:
            break
        host = urllib.parse.urlparse(asset_url).hostname
        if not host or host in extra_host_ips:
            continue
        res = resolve_dns(host, dns_server)
        if res.ips:
            extra_host_ips[host] = res.ips[0]


def _check_ssl_strict(host: str, target_ip: str, port: int, timeout: int) -> Tuple[str, str]:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((target_ip, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host):
                return "0", "OK"
    except ssl.SSLCertVerificationError as exc:
        code = str(getattr(exc, "verify_code", "1"))
        return code, f"CERT INVALIDO (codigo {code})"
    except Exception as exc:
        return "ERR", f"ERRO SSL ({exc})"


def http_probe(
    url: str,
    target_ip: str,
    dns_server: str,
    timeout: int = HTTP_TIMEOUT,
) -> HTTPResult:
    """Executa sonda HTTP/HTTPS pinada, seguindo até 4 redirects com retry ECMP."""
    if not target_ip or target_ip == "FALHA":
        return HTTPResult(status="000", ssl_status="DNS FALHOU")

    parsed = urllib.parse.urlparse(url)
    scheme = parsed.scheme.lower()
    host = parsed.hostname or ""
    port = parsed.port or (443 if scheme == "https" else 80)

    if scheme == "https":
        ssl_verify, ssl_status = _check_ssl_strict(host, target_ip, port, timeout)
    else:
        ssl_verify, ssl_status = "0", "N/A (http)"

    extra_host_ips: Dict[str, str] = {}
    if host:
        extra_host_ips[host] = target_ip

    t0 = time.perf_counter()
    try:
        status_code, resp_headers, body_bytes = _single_http_request(url, target_ip, timeout=timeout)
    except Exception:
        elapsed_ms = str(int((time.perf_counter() - t0) * 1000))
        return HTTPResult(
            status="000",
            time_ms=elapsed_ms,
            final_url=url,
            ssl_verify=ssl_verify,
            ssl_status=ssl_status,
            extra_host_ips=extra_host_ips,
        )

    elapsed_ms = str(int((time.perf_counter() - t0) * 1000))
    body_preview = body_bytes.decode("utf-8", errors="replace")
    final_url = url
    final_body = body_preview

    next_url = ""
    if "location" in resp_headers:
        next_url = urllib.parse.urljoin(url, resp_headers["location"].strip())
    if not next_url:
        next_url = _extract_meta_or_js_redirect(body_preview, url)

    redirect_url = next_url
    curr_url = next_url
    hops = 0

    while curr_url and hops < MAX_REDIRECT_HOPS:
        hops += 1
        r_parsed = urllib.parse.urlparse(curr_url)
        r_host = r_parsed.hostname or ""
        if not r_host:
            break

        if r_host not in extra_host_ips:
            r_dns = resolve_dns(r_host, dns_server)
            if r_dns.ips:
                extra_host_ips[r_host] = r_dns.ips[0]

        r_ip = extra_host_ips.get(r_host, "")
        if not r_ip:
            break

        # Re-consulta o domínio original para manter correlação de ameaça no sinkhole Whalebone
        if host:
            resolve_dns(host, dns_server)

        r_body_bytes = b""
        r_headers: Dict[str, str] = {}
        for retry_idx in range(MAX_ECMP_RETRIES + 1):
            try:
                _, r_headers, r_body_bytes = _single_http_request(curr_url, r_ip, timeout=timeout)
            except Exception:
                r_body_bytes = b""
                r_headers = {}
                break

            if len(r_body_bytes) >= 64 or retry_idx >= MAX_ECMP_RETRIES:
                break

            time.sleep(0.25)
            if host:
                resolve_dns(host, dns_server)

        final_url = curr_url
        if r_body_bytes:
            final_body = r_body_bytes.decode("utf-8", errors="replace")

        if "location" in r_headers:
            curr_url = urllib.parse.urljoin(curr_url, r_headers["location"].strip())
        else:
            curr_url = _extract_meta_or_js_redirect(final_body, curr_url)

    _resolve_subresource_hosts(final_body, dns_server, extra_host_ips)

    return HTTPResult(
        status=str(status_code),
        time_ms=elapsed_ms,
        final_url=final_url,
        ssl_verify=ssl_verify,
        ssl_status=ssl_status,
        redirect_url=redirect_url,
        body_preview=body_preview,
        final_body=final_body,
        extra_host_ips=extra_host_ips,
    )
