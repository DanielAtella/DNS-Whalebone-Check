"""Testes de reprodução e regressão para BUG-20261126-L0C4 (redirect localhost:80/passthrough)."""

from pathlib import Path
from unittest.mock import patch

from dns_whalebone_check.adapters.outbound import browser_capture
from dns_whalebone_check.adapters.outbound.http_probe import HttpProbeAdapter
from dns_whalebone_check.domain.models import DnsResolutionResult, HttpProbeResult


class _LoopbackReturningResolver:
    def __init__(self) -> None:
        self.queried: list = []

    def resolve(self, domain: str, dns_server: str, edns0_options=(), timeout: int = 5):
        self.queried.append(domain)
        if domain.lower() == "localhost":
            return DnsResolutionResult(ips=["127.0.0.1"], query_ms="1", raw_log="LOCAL")
        return DnsResolutionResult(ips=["212.113.177.247"], query_ms="10", raw_log="NOERROR")


def test_reproduction_http_probe_pins_localhost_redirect_to_sinkhole_ip():
    """Redirect para http://localhost:80/passthrough não deve consultar DNS para localhost nem usar 127.0.0.1."""
    probe = HttpProbeAdapter(ecmp_retries=0)
    resolver = _LoopbackReturningResolver()
    used_ips: list = []

    def _fake_request(url: str, target_ip: str, timeout: int = 15):
        used_ips.append((url, target_ip))
        if "passthrough" not in url:
            return 307, {"location": "http://localhost:80/passthrough?data=abc"}, b""
        return 200, {}, b"<html><h1 class='title'>Bloqueado</h1><span id='detected_threats_text'></span></html>"

    with patch.object(probe, "_single_request", side_effect=_fake_request), patch.object(
        probe, "probe", wraps=probe.probe
    ):
        # Evita handshake TLS real no teste unitário usando http:// na origem
        res = probe.probe(
            url="http://coinminer.test.attacker.online",
            target_ip="212.113.177.247",
            dns_server="10.36.41.114",
            resolver=resolver,
        )

    assert "localhost" not in resolver.queried
    assert all(ip == "212.113.177.247" for _, ip in used_ips)
    assert res.extra_host_ips.get("localhost") != "127.0.0.1"


def test_reproduction_browser_capture_skips_direct_localhost_url(tmp_path: Path):
    """Browser headless não deve tentar abrir http://localhost:80/passthrough diretamente."""
    invoked_targets: list = []

    def _fake_run(cmd, **kwargs):
        invoked_targets.append(cmd[-1])

    http_res = HttpProbeResult(
        status="307",
        time_ms="50",
        redirect_url="http://localhost:80/passthrough?data=abc",
        final_url="http://localhost:80/passthrough?data=abc",
        final_body="",
    )

    with patch.object(browser_capture.subprocess, "run", side_effect=_fake_run), patch.object(
        browser_capture, "is_screenshot_blank", return_value=True
    ):
        browser_capture.capture_browser_screenshot(
            browser_bin="/usr/bin/chromium",
            url="https://coinminer.test.attacker.online",
            domain="coinminer.test.attacker.online",
            resolved_ips=["212.113.177.247"],
            http_res=http_res,
            output_png=tmp_path / "shot.png",
            temp_dir=tmp_path,
        )

    assert not any("localhost" in t for t in invoked_targets)
