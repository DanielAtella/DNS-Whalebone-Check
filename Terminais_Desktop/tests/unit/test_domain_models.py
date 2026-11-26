"""Testes unitários dos Value Objects, Entidades e Regras de Domínio."""

import pytest

from dns_whalebone_check.domain.models import (
    DnsResolutionResult,
    DnsServer,
    Edns0Option,
    ExportConfig,
    HttpProbeResult,
    ScpTarget,
    TargetUrl,
    TlsInspectionResult,
    UrlProbeExecution,
)
from dns_whalebone_check.domain.services import classify_probe_verdict, extract_whalebone_block_data


def test_target_url_normalizes_bare_domain_to_https():
    t = TargetUrl("example.com")
    assert t.normalized_url == "https://example.com"
    assert t.scheme == "https"
    assert t.host == "example.com"
    assert t.port == 443


def test_target_url_preserves_http_and_port():
    t = TargetUrl("http://test.local:8080/check?a=1")
    assert t.scheme == "http"
    assert t.host == "test.local"
    assert t.port == 8080
    assert t.path == "/check?a=1"


def test_dns_server_validates_ipv4_and_ipv6():
    assert DnsServer("8.8.8.8").ip == "8.8.8.8"
    assert DnsServer("2001:4860:4860::8888").ip == "2001:4860:4860::8888"
    with pytest.raises(ValueError):
        DnsServer("not-an-ip")


def test_edns0_option_validation():
    opt = Edns0Option(code=65001, payload_id="11:22:33:44:55:66@aa:bb:cc:dd:ee:ff")
    assert opt.payload_bytes() == b"11:22:33:44:55:66@aa:bb:cc:dd:ee:ff"

    with pytest.raises(ValueError):
        Edns0Option(code=-1, payload_id="abc")
    with pytest.raises(ValueError):
        Edns0Option(code=70000, payload_id="abc")
    with pytest.raises(ValueError):
        Edns0Option(code=65001, payload_id="   ")


def test_scp_target_rejects_shell_metacharacters_and_masks_password():
    with pytest.raises(ValueError):
        ScpTarget(host="10.0.0.1; rm -rf /", user="root")
    with pytest.raises(ValueError):
        ScpTarget(host="10.0.0.1", user="root | cat")
    with pytest.raises(ValueError):
        ScpTarget(host="10.0.0.1", user="root", port=99999)

    target = ScpTarget(host="192.168.1.50", user="audit", port=2222, password="super-secret-value")
    assert "super-secret-value" not in repr(target)
    assert "super-secret-value" not in str(target)


def test_export_config_requires_scp_target_when_enabled():
    with pytest.raises(ValueError):
        ExportConfig(archive_format="zip", scp_enabled=True, scp_target=None)


def test_url_probe_execution_short_circuits_on_dns_failure():
    exec_https = UrlProbeExecution(dns_server=DnsServer("8.8.8.8"), target_url=TargetUrl("invalido.exemplo"))
    exec_https.record_dns(DnsResolutionResult(ips=[], query_ms="N/A", raw_log="NXDOMAIN"))

    assert exec_https.tls_result is not None
    assert exec_https.tls_result.version == "N/A"
    assert exec_https.http_result is not None
    assert exec_https.http_result.status == "000"
    assert exec_https.http_result.ssl_status == "DNS FALHOU"


def test_classify_probe_verdict_distinguishes_allowed_vs_blocked():
    dns_ok = DnsResolutionResult(ips=["142.250.1.1"], query_ms="12", raw_log="NOERROR")
    tls_ok = TlsInspectionResult(version="TLSv1.3", cipher="TLS_AES_256_GCM_SHA384", verify_code="0")
    http_allowed = HttpProbeResult(
        status="200",
        time_ms="45",
        final_url="https://www.google.com",
        final_body="<html><title>Google</title><body>OK</body></html>",
    )
    verdict_allowed = classify_probe_verdict("https://www.google.com", dns_ok, tls_ok, http_allowed)
    assert verdict_allowed.is_blocked is False

    http_passthrough = HttpProbeResult(
        status="302",
        time_ms="30",
        redirect_url="https://redirect.nos-security.pt/passthrough?token=123",
        final_url="https://redirect.nos-security.pt/passthrough?token=123",
        final_body='<html><h1 class="title">A ligação não é segura</h1><span id="detected_threats_text"></span></html>',
    )
    verdict_blocked = classify_probe_verdict(
        "https://malware.test.attacker.online", dns_ok, tls_ok, http_passthrough
    )
    assert verdict_blocked.is_blocked is True
    assert verdict_blocked.threat_category == "Malware"
    assert extract_whalebone_block_data(http_passthrough.final_body, redirect_url=http_passthrough.redirect_url) is not None
