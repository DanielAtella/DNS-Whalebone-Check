"""Serviços e regras puras de domínio do DNS Whalebone Check."""

from __future__ import annotations

import html
import re
from typing import Dict, List, Optional

from .models import (
    DnsResolutionResult,
    HttpProbeResult,
    ProbeVerdict,
    TlsInspectionResult,
)

DEFAULT_URLS: List[str] = [
    "https://www.google.com",
    "https://malware.test.attacker.online",
    "https://c2server.test.attacker.online",
    "https://spam.test.attacker.online",
    "https://phishing.test.attacker.online",
    "https://coinminer.test.attacker.online",
    "https://www.lovehoney.com",
    "https://www.erowid.org",
]

DEFAULT_USE_CASES: Dict[str, Dict[str, object]] = {
    "1": {
        "name": "Use Case 1 - Whalebone / DNS Segurança (Padrão)",
        "description": "Compara DNS com filtragem Whalebone vs DNS Público (Google)",
        "dns_servers": ["10.36.41.114", "8.8.8.8"],
    },
    "2": {
        "name": "Use Case 2 - Whalebone / DNS Segurança",
        "description": "Validação de servidores DNS do Use Case 2",
        "dns_servers": ["10.36.41.115", "8.8.8.8"],
    },
    "3": {
        "name": "Use Case 3 - Whalebone / DNS Segurança",
        "description": "Validação de servidores DNS do Use Case 3",
        "dns_servers": ["10.36.41.116", "8.8.8.8"],
    },
}

_THREAT_TRANSLATIONS: Dict[str, str] = {
    "MALWARE": "Malware",
    "C_AND_C": "Botnets",
    "PHISHING": "Phishing",
    "SPAM": "Sites de Spam",
    "COMPROMISED": "Comprometido",
    "COINMINER": "Criptomineração",
    "BLACKLIST": "Malware",
}


def build_safe_name(dns_ip: str, scheme: str, domain: str) -> str:
    """Gera identificador seguro de arquivo para logs e screenshots."""
    return re.sub(r"[^a-zA-Z0-9]", "_", f"{dns_ip}_{scheme}_{domain}")


def extract_whalebone_block_data(
    raw_html: str,
    url: str = "",
    redirect_url: str = "",
) -> Optional[Dict[str, str]]:
    """
    Detecta se o HTML ou redirect corresponde à página de bloqueio NOS/Whalebone
    e extrai textos estruturados e categoria da ameaça.
    """
    low_html = (raw_html or "").lower()
    low_redir = (redirect_url or "").lower()
    is_wb_nos = (
        "detected_threats_text" in low_html
        or "nos - ligação não segura" in low_html
        or "wb-hide-on-loading" in low_html
        or "redirect.nos-security.pt" in low_redir
    )
    if not is_wb_nos:
        return None

    def _clean_tag_text(pattern: str, default: str) -> str:
        match = re.search(pattern, raw_html, re.IGNORECASE | re.DOTALL)
        if not match:
            return default
        txt = re.sub(r"<[^>]+>", " ", match.group(1))
        txt = html.unescape(re.sub(r"\s+", " ", txt).strip())
        return txt or default

    heading = _clean_tag_text(
        r'<h1[^>]*class=["\'][^"\']*title[^"\']*["\'][^>]*>(.*?)</h1>',
        "A ligação não é segura",
    )

    desc_text = "Tentou aceder a um site que a NOS considera perigoso."
    m_desc = re.search(
        r'<p[^>]*class=["\'][^"\']*description[^"\']*["\'][^>]*>(.*?)(?:<br|<b>|</p>)',
        raw_html,
        re.IGNORECASE | re.DOTALL,
    )
    if m_desc:
        cand = html.unescape(re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", m_desc.group(1))).strip())
        if cand:
            desc_text = cand

    trans_pt = dict(_THREAT_TRANSLATIONS)
    for m_tr in re.finditer(r"['\"]([A-Z_]+)['\"]\s*:\s*['\"]([^'\"]+)['\"]", raw_html):
        k_tr, v_tr = m_tr.group(1), m_tr.group(2)
        if k_tr in trans_pt:
            trans_pt[k_tr] = v_tr

    raw_cat = ""
    for m_cat in re.finditer(r'normalizeCategory\(\s*["\']([^"\']*)["\']\s*\)', raw_html):
        if m_cat.group(1).strip():
            raw_cat = m_cat.group(1).strip()
            break

    if not raw_cat:
        u_low = url.lower()
        if "phishing" in u_low:
            raw_cat = "PHISHING"
        elif "c2server" in u_low or "botnet" in u_low:
            raw_cat = "C_AND_C"
        elif "spam" in u_low:
            raw_cat = "SPAM"
        elif "coinminer" in u_low or "miner" in u_low:
            raw_cat = "COINMINER"
        else:
            raw_cat = "MALWARE"

    norm_cat = raw_cat.upper().replace("-", "_")
    detected_list: List[str] = []
    for k_key, k_label in trans_pt.items():
        if k_key in norm_cat and k_label not in detected_list:
            detected_list.append(k_label)
    if not detected_list:
        detected_list.append(trans_pt["MALWARE"])
    threat_val = ", ".join(detected_list)

    threat_prefix = "Ameaças detetadas:"
    m_b = re.search(r"<b>\s*([^<]+?)\s*<span[^>]*id=[\"']detected_threats_text[\"']", raw_html, re.IGNORECASE)
    if m_b:
        p_cand = html.unescape(re.sub(r"\s+", " ", m_b.group(1)).strip())
        if p_cand:
            threat_prefix = p_cand

    return {
        "heading": heading,
        "description": desc_text,
        "threat_category": threat_val,
        "threat_line": f"{threat_prefix} {threat_val}",
        "contact_trigger": _clean_tag_text(
            r'<p[^>]*id=["\']contact_details_button["\'][^>]*>(.*?)</p>',
            "Ver contactos de suporte",
        ),
        "btn_back": _clean_tag_text(
            r'<button[^>]*id=["\']back_button["\'][^>]*>(.*?)</button>',
            "Sair da página",
        ),
        "btn_bypass": _clean_tag_text(
            r'<a[^>]*id=["\']bypass_button["\'][^>]*>(.*?)</a>',
            "Continuar mesmo assim",
        ),
        "footer_text": _clean_tag_text(
            r'<span[^>]*class=["\'][^"\']*footer-text[^"\']*["\'][^>]*>(.*?)</span>',
            "Saiba mais sobre a segurança digital da NOS:",
        ),
        "footer_link_1": "Particulares",
        "footer_link_2": "Empresas",
    }


def classify_probe_verdict(
    url: str,
    dns_result: DnsResolutionResult,
    tls_result: TlsInspectionResult,
    http_result: HttpProbeResult,
) -> ProbeVerdict:
    """
    Deriva ProbeVerdict exclusivamente a partir da página apresentada / resultado da sonda.
    Nunca assume bloqueio por padrão para respostas normais (ex.: 200 OK).
    """
    if dns_result.is_failure:
        return ProbeVerdict(is_blocked=False, reason="Falha na resolução DNS (NXDOMAIN / Timeout)")

    final_url_low = (http_result.final_url or "").lower()
    redirect_low = (http_result.redirect_url or "").lower()
    body_low = (http_result.final_body or http_result.body_preview or "").lower()

    wb_data = extract_whalebone_block_data(
        http_result.final_body or http_result.body_preview or "",
        url=url,
        redirect_url=http_result.redirect_url,
    )
    if wb_data is not None:
        return ProbeVerdict(
            is_blocked=True,
            reason="Página de bloqueio Whalebone/NOS detectada",
            threat_category=wb_data.get("threat_category"),
        )

    if "/passthrough" in final_url_low or "/passthrough" in redirect_low:
        return ProbeVerdict(
            is_blocked=True,
            reason="Redirecionamento para endpoint /passthrough de bloqueio",
        )

    if "redirect.nos-security.pt" in final_url_low or "redirect.nos-security.pt" in redirect_low:
        return ProbeVerdict(
            is_blocked=True,
            reason="Redirecionamento para redirect.nos-security.pt",
        )

    block_markers = (
        "acesso bloqueado",
        "site bloqueado",
        "ligação não segura",
        "whalebone",
    )
    if any(marker in body_low for marker in block_markers) and (
        bool(http_result.redirect_url) or tls_result.verify_code not in ("0", "N/A", "?")
    ):
        return ProbeVerdict(
            is_blocked=True,
            reason="Marcador de página de bloqueio detectado no conteúdo",
        )

    return ProbeVerdict(
        is_blocked=False,
        reason=f"Acesso permitido (HTTP {http_result.status})",
    )
