"""Testes de reprodução e regressão para BUG-20261126-S4ND (performance Sandbox e routing)."""

from collections import deque
from pathlib import Path
from unittest.mock import patch

from dns_whalebone_check.adapters.outbound import browser_capture
from dns_whalebone_check.adapters.outbound.http_probe import HttpProbeAdapter
from dns_whalebone_check.adapters.outbound.sandbox_dns_proxy import SandboxDnsProxyAdapter
from dns_whalebone_check.domain.models import DnsResolutionResult, HttpProbeResult


class _CountingResolver:
    def __init__(self) -> None:
        self.calls: list = []

    def resolve(self, domain: str, dns_server: str, edns0_options=(), timeout: int = 5):
        self.calls.append((domain, dns_server, timeout))
        return DnsResolutionResult(ips=["1.2.3.4"], query_ms="5", raw_log="NOERROR")


def test_reproduction_subresource_dns_cache_and_short_timeout():
    """Subrecursos repetidos entre URLs devem usar cache e timeout curto (<= 2s)."""
    probe = HttpProbeAdapter()
    resolver = _CountingResolver()
    html = '<img src="https://cdn.example.com/a.png"><script src="https://cdn.example.com/b.js"></script>'

    extra1: dict = {}
    probe._resolve_subresource_hosts(html, "10.36.41.114", extra1, resolver, ())
    extra2: dict = {}
    probe._resolve_subresource_hosts(html, "10.36.41.114", extra2, resolver, ())

    # Com cache por sessão, cdn.example.com só deve ser consultado 1 vez e com timeout <= 2
    assert len(resolver.calls) == 1
    assert resolver.calls[0][2] <= 2
    assert extra2["cdn.example.com"] == "1.2.3.4"


def test_reproduction_browser_does_not_repeat_legacy_headless_when_new_ran_ok(tmp_path: Path):
    """Se --headless=new executou com returncode=0, não deve repetir --headless legado."""
    calls: list = []

    class _Proc:
        returncode = 0

    def _fake_run(cmd, **kwargs):
        calls.append(cmd)
        return _Proc()

    http_res = HttpProbeResult(status="200", time_ms="20", final_url="https://example.com", final_body="OK")
    out_png = tmp_path / "shot.png"

    with patch.object(browser_capture.subprocess, "run", side_effect=_fake_run), patch.object(
        browser_capture, "is_screenshot_blank", return_value=True
    ):
        browser_capture.capture_browser_screenshot(
            browser_bin="/usr/bin/chromium",
            url="https://example.com",
            domain="example.com",
            resolved_ips=["1.2.3.4"],
            http_res=http_res,
            output_png=out_png,
            temp_dir=tmp_path,
        )

    assert len(calls) == 1
    assert "--headless=new" in calls[0]


def test_reproduction_sandbox_proxy_bounds_packet_history_and_timeout():
    proxy = SandboxDnsProxyAdapter()
    assert proxy._timeout <= 2.5
    assert isinstance(proxy.forwarded_packets, deque)
    assert proxy.forwarded_packets.maxlen == 100
