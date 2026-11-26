"""Testes de paridade comparando constantes e regras do sistema novo contra dns_whalebone_check.py."""

import importlib.util
import sys
import types
from pathlib import Path

from dns_whalebone_check.adapters.outbound.report_writer import CSV_HEADERS
from dns_whalebone_check.domain.services import (
    DEFAULT_URLS,
    DEFAULT_USE_CASES,
    build_safe_name,
    extract_whalebone_block_data,
)


def _load_legacy_module():
    if "PIL" not in sys.modules:
        pil_mod = types.ModuleType("PIL")
        for sub in ("Image", "ImageDraw", "ImageFont"):
            sub_mod = types.ModuleType(f"PIL.{sub}")
            setattr(sub_mod, sub, object)
            setattr(sub_mod, "FreeTypeFont", object)
            setattr(sub_mod, "ImageFont", object)
            setattr(pil_mod, sub, sub_mod)
            sys.modules[f"PIL.{sub}"] = sub_mod
        sys.modules["PIL"] = pil_mod

    legacy_path = Path(__file__).resolve().parents[2] / "dns_whalebone_check.py"
    spec = importlib.util.spec_from_file_location("legacy_dns_whalebone_check", legacy_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["legacy_dns_whalebone_check"] = mod
    spec.loader.exec_module(mod)
    return mod


def test_parity_default_urls_and_use_cases():
    legacy = _load_legacy_module()
    assert DEFAULT_URLS == legacy.DEFAULT_URLS
    assert DEFAULT_USE_CASES == legacy.USE_CASES


def test_parity_csv_first_20_columns():
    expected_20 = [
        "timestamp",
        "use_case",
        "dns_server",
        "url",
        "scheme",
        "domain",
        "resolved_ips",
        "dns_query_ms",
        "tls_version",
        "tls_cipher",
        "tls_verify",
        "tls_cn",
        "tls_expires",
        "tls_log",
        "http_status",
        "http_time_ms",
        "ssl_verify",
        "redirect_url",
        "final_url",
        "screenshot",
    ]
    assert CSV_HEADERS[:20] == expected_20
    assert CSV_HEADERS[20] == "is_blocked"


def test_parity_whalebone_block_extraction():
    legacy = _load_legacy_module()
    sample_html = """
    <html>
      <h1 class="title">A ligação não é segura</h1>
      <p class="description">Tentou aceder a um site perigoso.<br></p>
      <b>Ameaças detetadas: <span id="detected_threats_text"></span></b>
      <script>normalizeCategory("PHISHING");</script>
    </html>
    """
    new_data = extract_whalebone_block_data(sample_html, url="https://phishing.test.attacker.online")
    old_data = legacy._extract_whalebone_block_page_data(sample_html, url="https://phishing.test.attacker.online")

    assert new_data is not None and old_data is not None
    assert new_data["heading"] == old_data["heading"]
    assert new_data["threat_line"] == old_data["threat_line"]
    assert build_safe_name("8.8.8.8", "https", "www.google.com") == "8_8_8_8_https_www_google_com"
