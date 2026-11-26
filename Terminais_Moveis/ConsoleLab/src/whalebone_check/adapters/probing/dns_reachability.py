"""Adaptador de verificacao de alcancabilidade de servidores DNS (BR-MIGRAR-010)."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Callable, List, Optional, Sequence, Tuple
from urllib.parse import urlparse

from ...domain.models import DnsConnectivityResult
from ...ports.device import DeviceBackend
from ...ports.reporting import EvidenceRenderer
from ..android.adb import escape_android_input_text

_DEFAULT_PROBE_URL = "https://malware.test.attacker.online"
_TERMUX_INPUT_CHUNK_SIZE = 16


class OnDeviceDnsReachabilityProber:
    """Testa conectividade aos servidores DNS via ping, TCP/53 ou nslookup/dig no dispositivo."""

    def __init__(
        self,
        backend: DeviceBackend,
        evidence_renderer: Optional[EvidenceRenderer] = None,
        sleep_fn: Optional[Callable[[float], None]] = None,
        probe_url: str = _DEFAULT_PROBE_URL,
    ) -> None:
        self._backend = backend
        self._evidence_renderer = evidence_renderer
        self._sleep_fn = sleep_fn or time.sleep
        self._probe_url = (probe_url or _DEFAULT_PROBE_URL).strip() or _DEFAULT_PROBE_URL

    def check_servers(
        self,
        dns_servers: Sequence[str],
        output_dir: Optional[Path] = None,
    ) -> List[DnsConnectivityResult]:
        results: List[DnsConnectivityResult] = []
        has_termux = False
        if output_dir is not None:
            has_termux = "com.termux" in self._backend.get_installed_packages()

        idx = 0
        for server in dns_servers:
            srv = server.strip()
            if not srv:
                continue
            idx += 1
            res = self._check_single(srv)
            if output_dir is not None:
                shot_path = output_dir / "screenshots" / f"04_dns_connectivity_{idx:02d}_{srv}.png"
                dig_shot_path = output_dir / "screenshots" / f"04_dns_connectivity_{idx:02d}_{srv}_dig.png"
                curl_shot_path = output_dir / "screenshots" / f"04_dns_connectivity_{idx:02d}_{srv}_curl.png"
                captured_termux = False
                if has_termux:
                    captured_dig, captured_curl = self._capture_termux_dig_and_curl(
                        srv, dig_shot_path, curl_shot_path
                    )
                    if captured_dig:
                        res.screenshot_path = str(dig_shot_path)
                    if captured_curl:
                        res.curl_screenshot_path = str(curl_shot_path)
                    captured_termux = captured_dig or captured_curl

                if not captured_termux and self._evidence_renderer is not None:
                    self._evidence_renderer.render_evidence_card(
                        dest_path=shot_path,
                        title=f"DNS Connectivity: {srv}",
                        status="ALLOWED" if res.status == "REACHABLE" else "ERROR",
                        lines=[
                            f"Servidor DNS: {srv}",
                            f"Status: {res.status}",
                            f"Ping: {res.ping_ok} | TCP/53: {res.tcp53_ok} | Query: {res.dns_query_ok}",
                            f"Latencia: {res.latency_ms} ms",
                        ],
                        subtitle=f"04_dns_connectivity_{idx:02d}_{srv}",
                    )
                    res.screenshot_path = str(shot_path)
            results.append(res)
        return results

    def _capture_termux_dig_and_curl(
        self,
        server: str,
        dig_shot_path: Path,
        curl_shot_path: Path,
    ) -> Tuple[bool, bool]:
        """Abre o Termux, captura 1 screenshot para o dig e 1 screenshot separado para o curl (--write-out)."""
        rc, _, _ = self._backend.shell("am start -n com.termux/.app.TermuxActivity", timeout=15)
        if rc != 0:
            self._backend.shell("monkey -p com.termux -c android.intent.category.LAUNCHER 1", timeout=15)
        self._sleep_fn(2.0)

        # Garante foco no terminal do Termux antes de enviar comandos
        self._backend.tap(540, 500)
        self._sleep_fn(0.3)

        parsed = urlparse(self._probe_url if "://" in self._probe_url else f"https://{self._probe_url}")
        probe_domain = parsed.hostname or "malware.test.attacker.online"

        # 1. Screenshot exclusivo do DIG
        self._run_termux_command("clear", wait_seconds=0.5)
        dig_cmd = (
            f"dig @{server} {probe_domain} +noall +comments +question +answer +stats +time=4 +tries=1"
        )
        self._run_termux_command(dig_cmd, wait_seconds=3.5)
        captured_dig = self._backend.screencap(dig_shot_path)

        # 2. Screenshot exclusivo do CURL (--write-out sem HTML, ignorando certificado)
        self._run_termux_command("clear", wait_seconds=0.5)
        curl_cmd = (
            'curl -sS -k -m 6 -o /dev/null --write-out "'
            "HTTP_Status:%{http_code}\\n"
            "Remote_IP:%{remote_ip}:%{remote_port}\\n"
            "DNS_Lookup:%{time_namelookup}s\\n"
            "TCP_Connect:%{time_connect}s\\n"
            "TLS_Handshake:%{time_appconnect}s\\n"
            "TTFB:%{time_starttransfer}s\\n"
            "Total_Time:%{time_total}s\\n"
            'Size_Bytes:%{size_download}B\\n" '
            f"{self._probe_url}"
        )
        self._run_termux_command(curl_cmd, wait_seconds=4.5)
        captured_curl = self._backend.screencap(curl_shot_path)

        self._backend.keyevent("KEYCODE_HOME")
        return captured_dig, captured_curl

    def _run_termux_command(self, command: str, wait_seconds: float) -> None:
        # TerminalView do Termux nao e EditText; enviar setText via Appium (/element/{id}/value)
        # gera HTTP 400 InvalidElementStateException. Digitamos via shell `input text` em blocos curtos.
        for idx in range(0, len(command), _TERMUX_INPUT_CHUNK_SIZE):
            piece = command[idx : idx + _TERMUX_INPUT_CHUNK_SIZE]
            self._backend.shell(f"input text {escape_android_input_text(piece)}", timeout=10)
            self._sleep_fn(0.18)
        rc, _, _ = self._backend.shell("input keyevent 66", timeout=10)
        if rc != 0:
            self._backend.keyevent("KEYCODE_ENTER")
        self._sleep_fn(wait_seconds)

    def _check_single(self, server: str) -> DnsConnectivityResult:
        res = DnsConnectivityResult(server=server)
        if not self._backend.shell_supported:
            res.details = "shell_not_supported"
            return res

        t0 = time.monotonic()
        rc_ping, _, _ = self._backend.shell(f"toybox timeout 3 ping -c 1 -W 2 {server}", timeout=10)
        res.ping_ok = rc_ping == 0

        rc_tcp, _, _ = self._backend.shell(
            f"toybox timeout 3 toybox nc -z -w 2 {server} 53 || toybox timeout 3 nc -z -w 2 {server} 53",
            timeout=10,
        )
        res.tcp53_ok = rc_tcp == 0

        rc_dns, _, _ = self._backend.shell(
            f"if command -v nslookup >/dev/null 2>&1; then toybox timeout 3 nslookup example.com {server}; "
            f"elif command -v dig >/dev/null 2>&1; then toybox timeout 3 dig @{server} example.com +time=2 +tries=1; "
            f"else exit 1; fi",
            timeout=10,
        )
        res.dns_query_ok = rc_dns == 0
        res.latency_ms = round((time.monotonic() - t0) * 1000.0, 2)

        if res.ping_ok or res.tcp53_ok or res.dns_query_ok:
            res.status = "REACHABLE"
        else:
            res.status = "UNREACHABLE"

        res.details = f"ping={res.ping_ok}, tcp53={res.tcp53_ok}, query={res.dns_query_ok}"
        return res
