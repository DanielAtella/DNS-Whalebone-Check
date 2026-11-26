"""Testes de reprodução e regressão para BUG-20261126-C7K2 (redirect 307 com erro de certificado)."""

from pathlib import Path
from typing import List
from unittest.mock import patch

from dns_whalebone_check.adapters.outbound import browser_capture, pillow_renderer
from dns_whalebone_check.domain.models import (
    DnsResolutionResult,
    HttpProbeResult,
    TlsInspectionResult,
)


class _FakeDraw:
    def __init__(self, recorded_texts: List[str]) -> None:
        self._texts = recorded_texts

    def rectangle(self, *args, **kwargs) -> None:
        pass

    def rounded_rectangle(self, *args, **kwargs) -> None:
        pass

    def ellipse(self, *args, **kwargs) -> None:
        pass

    def polygon(self, *args, **kwargs) -> None:
        pass

    def line(self, *args, **kwargs) -> None:
        pass

    def text(self, xy, text, **kwargs) -> None:
        self._texts.append(str(text))

    def textbbox(self, xy, text, **kwargs):
        return (0, 0, len(str(text)) * 8, 16)


class _FakeImageObj:
    def save(self, path, fmt=None) -> None:
        Path(path).write_bytes(b"FAKEPNG")


class _FakePilModule:
    def __init__(self, recorded_texts: List[str]) -> None:
        self._texts = recorded_texts

    def new(self, mode, size, color=None):
        return _FakeImageObj()

    def Draw(self, img):
        return _FakeDraw(self._texts)

    def load_default(self):
        return object()

    def truetype(self, path, size):
        return object()


def test_reproduction_pillow_fallback_must_not_show_cert_error_when_redirect_exists(tmp_path: Path):
    """Quando há redirect 307 para página de bloqueio, não exibir erro de certificado no print."""
    recorded_texts: List[str] = []
    fake_pil = _FakePilModule(recorded_texts)

    dns_res = DnsResolutionResult(ips=["212.113.177.247"], query_ms="133", raw_log="NOERROR")
    tls_res = TlsInspectionResult(
        version="TLSv1.3",
        cipher="TLS_AES_128_GCM_SHA256",
        verify_code="20",
        verify_text="unable to get local issuer certificate",
        cert_cn="coinminer.test.attacker.online",
    )
    http_res = HttpProbeResult(
        status="307",
        time_ms="101",
        ssl_verify="20",
        ssl_status="CERT INVALIDO (codigo 20)",
        redirect_url="https://block.example.local/blocked",
        final_url="https://block.example.local/blocked",
        final_body="",
    )

    out_png = tmp_path / "shot.png"
    with patch.object(pillow_renderer, "_load_pil", return_value=(fake_pil, fake_pil, fake_pil)), patch.object(
        pillow_renderer, "load_font", return_value=object()
    ):
        pillow_renderer.PillowFallbackRenderer().render_viewport(
            url="https://coinminer.test.attacker.online",
            dns_server="10.36.41.114",
            dns_res=dns_res,
            tls_res=tls_res,
            http_res=http_res,
            output_png=out_png,
        )

    joined = " | ".join(recorded_texts)
    assert "NET::ERR_CERT_COMMON_NAME_INVALID" not in joined
    assert "Sua conexão não é particular" not in joined


def test_reproduction_browser_capture_tries_redirect_url_ignoring_cert_errors(tmp_path: Path):
    """Browser headless deve tentar abrir a URL do redirect com flags de ignorar certificado."""
    invoked_cmds: List[List[str]] = []

    def _fake_run(cmd, **kwargs):
        invoked_cmds.append(cmd)
        # Simula sucesso apenas quando o target for explicitamente a redirect_url
        target = cmd[-1]
        if target == "https://block.example.local/blocked":
            shot_arg = [a for a in cmd if a.startswith("--screenshot=")][0]
            Path(shot_arg.split("=", 1)[1]).write_bytes(b"VALID_SHOT")

    http_res = HttpProbeResult(
        status="307",
        time_ms="101",
        ssl_verify="20",
        ssl_status="CERT INVALIDO (codigo 20)",
        redirect_url="https://block.example.local/blocked",
        final_url="https://coinminer.test.attacker.online",
        final_body="",
    )

    out_png = tmp_path / "out.png"
    with patch.object(browser_capture.subprocess, "run", side_effect=_fake_run), patch.object(
        browser_capture, "is_screenshot_blank", side_effect=lambda p: not p.exists() or p.read_bytes() != b"VALID_SHOT"
    ):
        ok = browser_capture.capture_browser_screenshot(
            browser_bin="/usr/bin/chromium",
            url="https://coinminer.test.attacker.online",
            domain="coinminer.test.attacker.online",
            resolved_ips=["212.113.177.247"],
            http_res=http_res,
            output_png=out_png,
            temp_dir=tmp_path,
        )

    assert ok is True
    assert any(cmd[-1] == "https://block.example.local/blocked" for cmd in invoked_cmds)
    assert all("--ignore-certificate-errors" in cmd for cmd in invoked_cmds)


def test_regression_pillow_shows_cert_error_only_when_no_redirect_exists(tmp_path: Path):
    """Regressão: sem redirect_url e com erro de certificado, mantém card de erro de certificado."""
    recorded_texts: List[str] = []
    fake_pil = _FakePilModule(recorded_texts)

    dns_res = DnsResolutionResult(ips=["212.113.177.247"], query_ms="133", raw_log="NOERROR")
    tls_res = TlsInspectionResult(
        version="TLSv1.3",
        cipher="TLS_AES_128_GCM_SHA256",
        verify_code="20",
        verify_text="unable to get local issuer certificate",
        cert_cn="bad.example",
    )
    http_res = HttpProbeResult(
        status="000",
        time_ms="50",
        ssl_verify="20",
        ssl_status="CERT INVALIDO (codigo 20)",
        redirect_url="",
        final_url="https://bad.example",
        final_body="",
    )

    out_png = tmp_path / "shot_err.png"
    with patch.object(pillow_renderer, "_load_pil", return_value=(fake_pil, fake_pil, fake_pil)), patch.object(
        pillow_renderer, "load_font", return_value=object()
    ):
        pillow_renderer.PillowFallbackRenderer().render_viewport(
            url="https://bad.example",
            dns_server="10.36.41.114",
            dns_res=dns_res,
            tls_res=tls_res,
            http_res=http_res,
            output_png=out_png,
        )

    joined = " | ".join(recorded_texts)
    assert "NET::ERR_CERT_COMMON_NAME_INVALID" in joined
