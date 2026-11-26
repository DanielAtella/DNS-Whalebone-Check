"""Captura de evidência visual (Browser headless isolado -> Pillow fallback) e banner 1200px."""

from __future__ import annotations

import base64
import html
import io
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from PIL import Image, ImageDraw, ImageFont, ImageOps

from reconstructed.core.models import (
    PAGE_LOAD_WAIT,
    SCREEN_H,
    SCREEN_W,
    DNSResult,
    HTTPResult,
    TLSResult,
    is_page_blocked,
)

THREAT_TRANSLATIONS: Dict[str, str] = {
    "MALWARE": "Malware",
    "C_AND_C": "Comando e Controle (C&C)",
    "PHISHING": "Phishing",
    "SPAM": "Spam",
    "COMPROMISED": "Site Comprometido",
    "COINMINER": "Minerador de Criptomoedas",
    "BLACKLIST": "Lista de Bloqueio",
}


def load_font(size: int, font_candidates: Optional[Sequence[str]] = None) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    """Carrega a primeira fonte TrueType disponível na lista ou usa fonte padrão Pillow."""
    for path_str in font_candidates or ():
        p = Path(path_str)
        if p.is_file():
            try:
                return ImageFont.truetype(str(p), size=size)
            except Exception:
                continue
    return ImageFont.load_default()


def find_local_browser(
    bin_names: Sequence[str],
    extra_paths: Sequence[str] = (),
) -> Optional[str]:
    """Localiza binário de navegador compatível no PATH ou caminhos específicos do SO."""
    for name in bin_names:
        found = shutil.which(name)
        if found:
            return found
    for raw_path in extra_paths:
        p = Path(raw_path).expanduser()
        if p.is_file() and os.access(p, os.X_OK):
            return str(p)
    return None


def is_screenshot_blank(png_path: Path) -> bool:
    """Retorna True se a imagem não existir, falhar ao abrir ou for praticamente sólida/branca."""
    if not png_path.is_file() or png_path.stat().st_size == 0:
        return True
    try:
        with Image.open(png_path) as img:
            gray = img.convert("L")
            extrema = gray.getextrema()
            if extrema[1] - extrema[0] < 8:
                return True
            hist = gray.histogram()
            total = sum(hist)
            if total == 0:
                return True
            if max(hist) / total > 0.996:
                return True
        return False
    except Exception:
        return True


def _build_host_resolver_rules(
    domain: str,
    resolved_ips: Sequence[str],
    extra_host_ips: Dict[str, str],
) -> str:
    rules: List[str] = []
    if domain and resolved_ips:
        rules.append(f"MAP {domain} {resolved_ips[0]}")
    for h, ip in extra_host_ips.items():
        if h and ip and h != domain:
            rules.append(f"MAP {h} {ip}")
    return ", ".join(rules)


def capture_browser_screenshot(
    browser_bin: str,
    url: str,
    domain: str,
    resolved_ips: Sequence[str],
    http_res: HTTPResult,
    output_png: Path,
    temp_dir: Path,
    wait_sec: int = PAGE_LOAD_WAIT,
) -> bool:
    """Captura screenshot via navegador headless isolando DNS com --host-resolver-rules."""
    target_url = http_res.final_url or url
    rules = _build_host_resolver_rules(domain, resolved_ips, http_res.extra_host_ips)

    html_file = temp_dir / "fallback_render.html"
    if http_res.final_body:
        html_file.write_text(http_res.final_body, encoding="utf-8", errors="replace")

    approaches: List[Tuple[str, str]] = [("url", target_url)]
    if html_file.is_file():
        approaches.append(("html", html_file.resolve().as_uri()))

    headless_flags = ["--headless=new", "--headless"]
    virtual_ms = max(2000, wait_sec * 1000)

    for _, target in approaches:
        for h_flag in headless_flags:
            if output_png.exists():
                output_png.unlink()
            cmd = [
                browser_bin,
                h_flag,
                "--disable-gpu",
                "--no-sandbox",
                "--disable-dev-shm-usage",
                "--ignore-certificate-errors",
                "--hide-scrollbars",
                f"--window-size={SCREEN_W},{SCREEN_H}",
                f"--virtual-time-budget={virtual_ms}",
                f"--screenshot={output_png}",
            ]
            if rules:
                cmd.append(f"--host-resolver-rules={rules}")
            cmd.append(target)

            try:
                subprocess.run(cmd, capture_output=True, timeout=max(20, wait_sec + 15))
            except Exception:
                continue

            if not is_screenshot_blank(output_png):
                return True

    return False


def _load_embedded_screenshot(output_png: Path) -> bool:
    """Permite override de imagem via BLOCK_SCREENSHOT_BASE64 ou BLOCK_SCREENSHOT_PATH."""
    b64_val = os.environ.get("BLOCK_SCREENSHOT_BASE64", "").strip()
    if b64_val:
        try:
            raw = base64.b64decode(b64_val)
            with Image.open(io.BytesIO(raw)) as img:
                img.convert("RGB").save(output_png, format="PNG")
            return True
        except Exception:
            pass

    path_val = os.environ.get("BLOCK_SCREENSHOT_PATH", "").strip()
    if path_val:
        src = Path(path_val).expanduser()
        if src.is_file():
            try:
                with Image.open(src) as img:
                    img.convert("RGB").save(output_png, format="PNG")
                return True
            except Exception:
                pass
    return False


def _extract_whalebone_block_page_data(raw_html: str) -> Optional[Dict[str, str]]:
    if not raw_html:
        return None
    lower = raw_html.lower()
    if "detected_threats_text" not in lower and "redirect.nos-security.pt" not in lower:
        return None

    threats: List[str] = []
    for key, pt_label in THREAT_TRANSLATIONS.items():
        if key.lower() in lower:
            threats.append(pt_label)

    domain_match = re.search(r"<strong[^>]*>([^<]+)</strong>", raw_html, flags=re.IGNORECASE)
    return {
        "threats": ", ".join(threats) if threats else "Ameaça / Conteúdo Bloqueado",
        "domain_hint": html.unescape(domain_match.group(1).strip()) if domain_match else "",
    }


def _render_nos_whalebone_block_page(
    url: str,
    block_data: Dict[str, str],
    output_png: Path,
    font_candidates: Optional[Sequence[str]] = None,
) -> None:
    img = Image.new("RGB", (SCREEN_W, SCREEN_H), "#f4f6f9")
    draw = ImageDraw.Draw(img)

    font_title = load_font(48, font_candidates)
    font_sub = load_font(28, font_candidates)
    font_body = load_font(24, font_candidates)

    draw.rectangle([(0, 0), (SCREEN_W, 130)], fill="#0d1b2a")
    draw.text((80, 40), "NOS | DNS Segurança (Whalebone)", fill="#ffffff", font=font_title)

    draw.rounded_rectangle([(180, 220), (SCREEN_W - 180, 880)], radius=18, fill="#ffffff", outline="#d0d7de", width=2)
    draw.rectangle([(180, 220), (SCREEN_W - 180, 236)], fill="#d92d20")

    draw.text((240, 290), "Acesso Bloqueado por Política de Segurança", fill="#b42318", font=font_title)
    draw.text((240, 380), f"URL solicitada: {url}", fill="#1f2937", font=font_sub)
    draw.text((240, 445), f"Categoria / Ameaça detectada: {block_data['threats']}", fill="#374151", font=font_sub)
    draw.text(
        (240, 530),
        "Este domínio foi interceptado pelo serviço de proteção DNS antes do carregamento.",
        fill="#4b5563",
        font=font_body,
    )
    img.save(output_png, format="PNG")


def render_block_page_viewport(
    url: str,
    dns_server: str,
    dns_res: DNSResult,
    tls_res: TLSResult,
    http_res: HTTPResult,
    output_png: Path,
    font_candidates: Optional[Sequence[str]] = None,
) -> None:
    """Fallback vetorial Pillow (1920x1200) para página NOS/Whalebone, HTML ou card de erro."""
    if _load_embedded_screenshot(output_png):
        return

    body = http_res.final_body or http_res.body_preview or ""
    wb_data = _extract_whalebone_block_page_data(body)
    if wb_data is not None:
        _render_nos_whalebone_block_page(url, wb_data, output_png, font_candidates)
        return

    img = Image.new("RGB", (SCREEN_W, SCREEN_H), "#111827")
    draw = ImageDraw.Draw(img)
    font_h = load_font(42, font_candidates)
    font_p = load_font(24, font_candidates)

    if body.strip():
        clean_text = re.sub(r"<[^>]+>", " ", body)
        clean_text = html.unescape(re.sub(r"\s+", " ", clean_text)).strip()
        title = f"Resposta HTTP {http_res.status} — {url}"
        subtitle = clean_text[:320] + ("..." if len(clean_text) > 320 else "")
        accent = "#2563eb"
    else:
        title = f"Falha de Conexão / Sem Conteúdo (HTTP {http_res.status})"
        subtitle = f"DNS {dns_server} -> {dns_res.ips_str} | TLS: {tls_res.verify_text} | SSL: {http_res.ssl_status}"
        accent = "#dc2626"

    draw.rounded_rectangle([(140, 180), (SCREEN_W - 140, SCREEN_H - 180)], radius=16, fill="#1f2937", outline="#374151", width=2)
    draw.rectangle([(140, 180), (SCREEN_W - 140, 194)], fill=accent)
    draw.text((200, 260), title[:85], fill="#f9fafb", font=font_h)

    y = 360
    for i in range(0, len(subtitle), 85):
        draw.text((200, y), subtitle[i : i + 85], fill="#d1d5db", font=font_p)
        y += 42
        if y > SCREEN_H - 240:
            break

    img.save(output_png, format="PNG")


def build_final_screenshot_with_banner(
    temp_shot: Path,
    final_shot: Path,
    url: str,
    scheme: str,
    dns_server: str,
    dns_res: DNSResult,
    tls_res: TLSResult,
    http_res: HTTPResult,
    font_candidates: Optional[Sequence[str]] = None,
    os_env: str = "Desktop",
) -> None:
    """Compõe o PNG final (1200px) com cabeçalho técnico, alerta condicionado e card de 9 propriedades."""
    container_w = 1200
    header_h = 156
    addr_bar_h = 46
    section_gap = 12
    alert_h = 52
    card_padding = 16
    row_h = 26
    card_margin_x = 18

    blocked = is_page_blocked(http_res)
    header_bg = "#8b0000" if blocked else "#14532d"
    alert_bg = "#dc3535" if blocked else "#198754"
    alert_text = (
        "ACESSO BLOQUEADO / INTERCEPTADO PELO DNS"
        if blocked
        else "ACESSO PERMITIDO / SEM BLOQUEIO DNS"
    )

    rows = [
        ("Ambiente de Execução", os_env),
        ("Servidor DNS Testado", dns_server),
        ("IPs Resolvidos (A)", f"{dns_res.ips_str} ({dns_res.query_ms} ms)"),
        ("TLS Negociado", f"{tls_res.version} | {tls_res.cipher}"),
        ("Validação Certificado", f"{tls_res.verify_code} ({tls_res.verify_text})"),
        ("CN / Expiração", f"{tls_res.cert_cn} | {tls_res.cert_expires}"),
        ("Status HTTP / Latência", f"HTTP {http_res.status} ({http_res.time_ms} ms) | {http_res.ssl_status}"),
        ("Redirect Inicial", http_res.redirect_url or "Nenhum"),
        ("URL Final", http_res.final_url or url),
    ]

    card_h = card_padding * 2 + len(rows) * row_h

    with Image.open(temp_shot) as src_img:
        rgb_shot = src_img.convert("RGB")
        ratio = container_w / float(rgb_shot.width)
        shot_h = max(200, int(rgb_shot.height * ratio))
        resized_shot = rgb_shot.resize((container_w, shot_h), Image.Resampling.LANCZOS)

    mask = Image.new("L", (container_w, shot_h), 0)
    mask_draw = ImageDraw.Draw(mask)
    mask_draw.rounded_rectangle([(0, 0), (container_w, shot_h)], radius=10, fill=255)
    rounded_shot = ImageOps.fit(resized_shot, (container_w, shot_h))
    rounded_shot.putalpha(mask)

    addr_y1 = header_h
    addr_y2 = addr_y1 + addr_bar_h
    alert_y1 = addr_y2 + section_gap
    alert_y2 = alert_y1 + alert_h
    card_y1 = alert_y2 + section_gap
    card_y2 = card_y1 + card_h
    shot_y1 = card_y2 + section_gap
    total_h = shot_y1 + shot_h + 18

    canvas = Image.new("RGB", (container_w, total_h), "#181820")
    draw = ImageDraw.Draw(canvas)

    font_hdr_title = load_font(22, font_candidates)
    font_hdr_line = load_font(15, font_candidates)
    font_url_bar = load_font(15, font_candidates)
    font_alert = load_font(18, font_candidates)
    font_card = load_font(15, font_candidates)

    # Cabeçalho de 5 linhas
    draw.rectangle([(0, 0), (container_w, header_h)], fill=header_bg)
    draw.text((20, 14), "DNS WHALEBONE CHECK — EVIDÊNCIA TÉCNICA", fill="#ffffff", font=font_hdr_title)
    draw.text((20, 48), f"Alvo: {url} ({scheme.upper()})", fill="#f3f4f6", font=font_hdr_line)
    draw.text((20, 72), f"DNS Testado: {dns_server} -> {dns_res.ips_str}", fill="#f3f4f6", font=font_hdr_line)
    draw.text((20, 96), f"TLS: {tls_res.version} | Verify: {tls_res.verify_code}", fill="#f3f4f6", font=font_hdr_line)
    draw.text((20, 120), f"HTTP: {http_res.status} | Ambiente: {os_env}", fill="#f3f4f6", font=font_hdr_line)

    # Barra de URL
    draw.rectangle([(0, addr_y1), (container_w, addr_y2)], fill="#23232e")
    draw.rounded_rectangle([(18, addr_y1 + 7), (container_w - 18, addr_y2 - 7)], radius=4, fill="#121217")
    draw.text((30, addr_y1 + 13), f"URL: {url}", fill="#a0a0ab", font=font_url_bar)

    # Alerta condicionado
    draw.rounded_rectangle([(card_margin_x, alert_y1), (container_w - card_margin_x, alert_y2)], radius=6, fill=alert_bg)
    draw.text((card_margin_x + 20, alert_y1 + 14), alert_text, fill="#ffffff", font=font_alert)

    # Card de 9 propriedades
    draw.rounded_rectangle(
        [(card_margin_x, card_y1), (container_w - card_margin_x, card_y2)],
        radius=6,
        fill="#22222c",
        outline="#343442",
        width=1,
    )
    px = card_margin_x + card_padding
    py = card_y1 + card_padding
    colon_x = px + 210
    val_x = colon_x + 14
    for idx, (label, val) in enumerate(rows):
        ry = py + idx * row_h
        draw.text((px, ry), label, fill="#9ca3af", font=font_card)
        draw.text((colon_x, ry), ":", fill="#9ca3af", font=font_card)
        draw.text((val_x, ry), str(val)[:105], fill="#f3f4f6", font=font_card)

    canvas.paste(rounded_shot, (0, shot_y1), rounded_shot)
    final_shot.parent.mkdir(parents=True, exist_ok=True)
    canvas.save(final_shot, format="PNG")
