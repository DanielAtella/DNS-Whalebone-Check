"""Adaptador de sondagem DNS/TCP/TLS/HTTP executada exclusivamente on-device (RN-05)."""

from __future__ import annotations

import re
from typing import List, Sequence
from urllib.parse import urlparse

from ...domain.classification import BLOCK_KEYWORDS, BlockingClassifier
from ...domain.models import EndpointProbeResult
from ...ports.device import DeviceBackend

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


class OnDeviceEndpointProber:
    """Executa sondagem de endpoint dentro do dispositivo Android via DeviceBackend.shell."""

    def __init__(
        self,
        backend: DeviceBackend,
        classifier: BlockingClassifier | None = None,
    ) -> None:
        self._backend = backend
        self._classifier = classifier or BlockingClassifier()

    def probe(
        self,
        url: str,
        block_ips: Sequence[str] = (),
        timeout_seconds: int = 15,
    ) -> EndpointProbeResult:
        result = EndpointProbeResult(url=url)
        if not self._backend.shell_supported:
            result.error = "shell_not_supported"
            return result

        parsed = urlparse(url if "://" in url else f"https://{url}")
        host = parsed.hostname or url

        # 1. Resolucao DNS exclusivamente no dispositivo (inner timeout < worker timeout evita HTTP 502)
        resolved_ips = self._resolve_host_on_device(host, timeout=max(10, timeout_seconds))
        result.resolved_ips = resolved_ips

        if self._classifier.is_sinkhole_ip(resolved_ips, block_ips):
            result.status = "BLOCKED"
            result.matched_keywords = ["sinkhole_ip"]
            return result

        # 2. Sondagem HTTP/TLS via curl no dispositivo (apenas se curl estiver instalado)
        inner_curl_timeout = max(3, min(8, timeout_seconds))
        rc, out, err = self._backend.shell(
            f'if command -v curl >/dev/null 2>&1; then '
            f'(toybox timeout {inner_curl_timeout + 2} curl -k -s -S -L --max-time {inner_curl_timeout} '
            f'-w "\\n__HTTP_CODE__:%{{http_code}}\\n__TIME_DNS__:%{{time_namelookup}}\\n__TIME_TOTAL__:%{{time_total}}" '
            f'"{url}" 2>/dev/null | tr -cd \'\\11\\12\\15\\40-\\176\'); '
            f'else echo "__NO_CURL__"; fi',
            timeout=max(12, inner_curl_timeout + 6),
        )
        if "__NO_CURL__" in (out or ""):
            result.status = "UNKNOWN"
            return result
        if rc != 0 and not out:
            result.error = (err or "curl_failed").strip()[:200]
            return result

        http_code_match = re.search(r"__HTTP_CODE__:(\d+)", out)
        if http_code_match:
            result.http_status = int(http_code_match.group(1))
        dns_time_match = re.search(r"__TIME_DNS__:([0-9.]+)", out)
        total_time_match = re.search(r"__TIME_TOTAL__:([0-9.]+)", out)
        if dns_time_match:
            result.timings["dns_s"] = float(dns_time_match.group(1))
        if total_time_match:
            result.timings["total_s"] = float(total_time_match.group(1))

        body_lower = out.lower()
        matched = [kw for kw in BLOCK_KEYWORDS if kw in body_lower]
        if matched and "this site is not blocked" not in body_lower:
            result.status = "BLOCKED"
            result.matched_keywords = matched
        elif result.http_status and 200 <= result.http_status < 500:
            result.status = "LOADED"
        else:
            result.status = "UNKNOWN"

        return result

    def _resolve_host_on_device(self, host: str, timeout: int = 10) -> List[str]:
        ips: List[str] = []
        # Executa apenas comandos disponiveis e com inner timeout (3s) para nunca estourar timeout do worker ADB (502)
        probe_cmd = (
            f"if command -v getent >/dev/null 2>&1; then toybox timeout 3 getent hosts {host}; "
            f"elif command -v nslookup >/dev/null 2>&1; then toybox timeout 3 nslookup {host}; "
            f"else toybox timeout 3 ping -c 1 -W 2 {host}; fi"
        )
        _, out, _ = self._backend.shell(probe_cmd, timeout=max(10, timeout))
        if out:
            for ip in _IPV4_RE.findall(out):
                if ip not in ips:
                    ips.append(ip)
        return ips
