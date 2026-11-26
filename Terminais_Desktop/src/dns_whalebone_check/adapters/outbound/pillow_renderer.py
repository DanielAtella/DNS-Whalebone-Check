"""Renderizador fallback Pillow e compositor de banner condicionado ao veredito."""

from __future__ import annotations

import base64
import html
import io
import math
import os
import platform
import re
import urllib.parse
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from dns_whalebone_check.domain.models import (
    DnsResolutionResult,
    HttpProbeResult,
    ProbeVerdict,
    TlsInspectionResult,
)
from dns_whalebone_check.domain.services import extract_whalebone_block_data

SCREEN_W = 1920
SCREEN_H = 1200


def _load_pil():
    from PIL import Image, ImageDraw, ImageFont

    return Image, ImageDraw, ImageFont


def load_font(size: int, bold: bool = True, mono: bool = False):
    _, _, ImageFont = _load_pil()
    if mono:
        candidates = [
            "/System/Library/Fonts/Menlo.ttc",
            "/System/Library/Fonts/Monaco.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf",
            "C:\\Windows\\Fonts\\consolab.ttf" if bold else "C:\\Windows\\Fonts\\consola.ttf",
        ]
    elif bold:
        candidates = [
            "/System/Library/Fonts/Supplemental/Arial Bold.ttf",
            "/System/Library/Fonts/Helvetica.ttc",
            "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
            "C:\\Windows\\Fonts\\arialbd.ttf",
        ]
    else:
        candidates = [
            "/System/Library/Fonts/Supplemental/Arial.ttf",
            "/System/Library/Fonts/Helvetica.ttc",
            "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
            "C:\\Windows\\Fonts\\arial.ttf",
        ]
    for path in candidates:
        if os.path.isfile(path):
            try:
                return ImageFont.truetype(path, size)
            except Exception:
                continue
    return ImageFont.load_default()


def _wrap_text_lines(text: str, max_chars: int) -> List[str]:
    words = text.split()
    if not words:
        return []
    lines: List[str] = []
    curr = words[0]
    for word in words[1:]:
        if len(curr) + 1 + len(word) <= max_chars:
            curr += " " + word
        else:
            lines.append(curr)
            curr = word
    lines.append(curr)
    return lines


def _extract_structured_html_blocks(raw_html: str) -> Tuple[str, str, List[Tuple[str, str]]]:
    if not raw_html:
        return "Sem resposta HTML", "#ffffff", []

    title = ""
    m_title = re.search(r"<title[^>]*>(.*?)</title>", raw_html, re.IGNORECASE | re.DOTALL)
    if m_title:
        title = html.unescape(re.sub(r"\s+", " ", m_title.group(1)).strip())

    bg_color = "#ffffff"
    m_bg = re.search(r"body\s*\{[^}]*background(?:-color)?\s*:\s*(#[0-9a-fA-F]{3,6})", raw_html, re.IGNORECASE)
    if m_bg:
        bg_color = m_bg.group(1)

    cleaned = re.sub(r"<!--.*?-->", " ", raw_html, flags=re.DOTALL)
    cleaned = re.sub(r"<(script|style|noscript|head|svg)[^>]*>.*?</\1>", " ", cleaned, flags=re.IGNORECASE | re.DOTALL)

    blocks: List[Tuple[str, str]] = []
    token_pattern = re.compile(
        r"<(h1|h2|h3|p|li|button|a|div|span)[^>]*>(.*?)</\1>",
        re.IGNORECASE | re.DOTALL,
    )
    seen_texts = set()
    for m in token_pattern.finditer(cleaned):
        tag_name = m.group(1).lower()
        inner = re.sub(r"<[^>]+>", " ", m.group(2))
        inner = html.unescape(re.sub(r"\s+", " ", inner).strip())
        if not inner or len(inner) < 2 or inner in seen_texts:
            continue
        seen_texts.add(inner)
        if tag_name == "h1":
            blocks.append(("h1", inner))
        elif tag_name in ("h2", "h3"):
            blocks.append(("h2", inner))
        elif tag_name == "button":
            blocks.append(("button", inner))
        elif tag_name == "li":
            blocks.append(("li", f"• {inner}"))
        else:
            blocks.append(("p", inner))

    return title or "Página Carregada", bg_color, blocks


class PillowFallbackRenderer:
    """Renderiza viewport fallback (NOS/Whalebone oficial ou card estruturado) via Pillow."""

    def render_nos_whalebone_block_page(self, wb_data: Dict[str, str], output_png: Path) -> None:
        Image, ImageDraw, _ = _load_pil()
        canvas = Image.new("RGB", (SCREEN_W, SCREEN_H), "#dddee3")
        draw = ImageDraw.Draw(canvas)

        card_w, card_h = 1104, 680
        card_x1 = (SCREEN_W - card_w) // 2
        card_y1 = (SCREEN_H - card_h) // 2
        card_x2 = card_x1 + card_w
        card_y2 = card_y1 + card_h

        for offset, shade in ((12, "#cfd0d6"), (8, "#c7c8ce"), (4, "#bec0c6")):
            draw.rounded_rectangle(
                [(card_x1 + offset // 2, card_y1 + offset), (card_x2 + offset // 2, card_y2 + offset)],
                radius=18,
                fill=shade,
            )

        draw.rounded_rectangle([(card_x1, card_y1), (card_x2, card_y2)], radius=16, fill="#ffffff")

        logo_x = card_x1 + 48
        logo_y = card_y1 + 48
        font_logo = load_font(30, bold=True)
        draw.text((logo_x, logo_y + 6), "N", fill="#000000", font=font_logo)
        ox, oy = logo_x + 45, logo_y + 24
        for deg in range(0, 360, 15):
            rad = math.radians(deg)
            draw.line(
                [(ox + math.cos(rad) * 11, oy + math.sin(rad) * 11), (ox + math.cos(rad) * 20, oy + math.sin(rad) * 20)],
                fill="#000000",
                width=2,
            )
        draw.text((logo_x + 70, logo_y + 6), "S", fill="#000000", font=font_logo)

        cx = SCREEN_W // 2
        icon_cy = card_y1 + 172
        icon_r = 52
        draw.ellipse([(cx - icon_r, icon_cy - icon_r), (cx + icon_r, icon_cy + icon_r)], fill="#e04232")
        shield_outer = [(cx, icon_cy - 25), (cx + 21, icon_cy - 18), (cx + 18, icon_cy + 6), (cx, icon_cy + 25), (cx - 18, icon_cy + 6), (cx - 21, icon_cy - 18)]
        shield_inner = [(cx, icon_cy - 19), (cx + 15, icon_cy - 13), (cx + 13, icon_cy + 4), (cx, icon_cy + 19), (cx - 13, icon_cy + 4), (cx - 15, icon_cy - 13)]
        draw.polygon(shield_outer, fill="#ffffff")
        draw.polygon(shield_inner, fill="#e04232")

        font_title = load_font(34, bold=True)
        font_desc = load_font(17, bold=False)
        font_threat = load_font(17, bold=True)
        font_link = load_font(14, bold=True)
        font_btn = load_font(15, bold=True)

        def _draw_centered(y_pos: int, text: str, font_obj, color: str) -> None:
            bbox = draw.textbbox((0, 0), text, font=font_obj)
            tw = bbox[2] - bbox[0]
            draw.text((cx - (tw // 2), y_pos), text, fill=color, font=font_obj)

        y_cur = icon_cy + icon_r + 32
        _draw_centered(y_cur, wb_data["heading"], font_title, "#000000")
        y_cur += 54
        _draw_centered(y_cur, wb_data["description"], font_desc, "#202124")
        y_cur += 44
        _draw_centered(y_cur, wb_data["threat_line"], font_threat, "#000000")
        y_cur += 36
        _draw_centered(y_cur, wb_data["contact_trigger"], font_link, "#000000")

        btn_y1 = y_cur + 68
        btn_w, btn_h, btn_gap = 240, 48, 16
        b1_x1 = cx - btn_w - (btn_gap // 2)
        draw.rounded_rectangle([(b1_x1, btn_y1), (b1_x1 + btn_w, btn_y1 + btn_h)], radius=24, fill="#ffffff", outline="#202124", width=1)
        draw.text((b1_x1 + 40, btn_y1 + 14), wb_data["btn_back"], fill="#000000", font=font_btn)

        b2_x1 = cx + (btn_gap // 2)
        draw.rounded_rectangle([(b2_x1, btn_y1), (b2_x1 + btn_w, btn_y1 + btn_h)], radius=24, fill="#e04232")
        draw.text((b2_x1 + 30, btn_y1 + 14), wb_data["btn_bypass"], fill="#ffffff", font=font_btn)

        canvas.save(output_png, "PNG")

    def render_viewport(
        self,
        url: str,
        dns_server: str,
        dns_res: DnsResolutionResult,
        tls_res: TlsInspectionResult,
        http_res: HttpProbeResult,
        output_png: Path,
    ) -> None:
        html_content = http_res.final_body or http_res.body_preview or ""
        wb_data = extract_whalebone_block_data(html_content, url=url, redirect_url=http_res.redirect_url)
        if wb_data is not None:
            self.render_nos_whalebone_block_page(wb_data, output_png)
            return

        Image, ImageDraw, _ = _load_pil()
        target_w, est_h = 1104, 420
        page_title, page_bg, blocks = _extract_structured_html_blocks(html_content)
        try:
            img = Image.new("RGB", (target_w, est_h), page_bg)
        except Exception:
            img = Image.new("RGB", (target_w, est_h), "#ffffff")
        draw = ImageDraw.Draw(img)

        font_h1 = load_font(28, bold=True)
        font_body = load_font(16, bold=False)
        font_bold = load_font(16, bold=True)

        if blocks:
            draw.rectangle([(0, 0), (target_w, 10)], fill="#1a73e8")
            y_cursor = 32
            draw.text((40, y_cursor), page_title, fill="#5f6368", font=font_bold)
            y_cursor += 36
            for _, btext in blocks[:8]:
                for ln in _wrap_text_lines(btext, 88):
                    draw.text((40, y_cursor), ln, fill="#202124", font=font_body)
                    y_cursor += 24
        else:
            draw.rectangle([(0, 0), (target_w, est_h)], fill="#ffffff")
            draw.rectangle([(0, 0), (target_w, 10)], fill="#dc3535")
            if dns_res.is_failure:
                err_title = "Não é possível acessar esse site"
                err_code = "DNS_PROBE_FINISHED_NXDOMAIN"
            elif http_res.redirect_url:
                err_title = "Página de Bloqueio / Redirecionamento"
                err_code = f"Redirect: {http_res.redirect_url}"
            elif tls_res.verify_code not in ("0", "N/A") or http_res.ssl_verify != "0":
                err_title = "Sua conexão não é particular / Site Bloqueado"
                err_code = f"NET::ERR_CERT_COMMON_NAME_INVALID (CN={tls_res.cert_cn})"
            else:
                err_title = "Resposta da Sonda HTTP"
                err_code = f"HTTP Status: {http_res.status} (DNS: {dns_server})"
            draw.text((60, 120), err_title, fill="#202124", font=font_h1)
            draw.text((60, 180), err_code, fill="#d93025", font=font_bold)

        img.save(output_png, "PNG")


def _load_embedded_screenshot(
    temp_shot: Path,
    url: str,
    dns_server: str,
    dns_res: DnsResolutionResult,
    tls_res: TlsInspectionResult,
    http_res: HttpProbeResult,
):
    Image, _, _ = _load_pil()
    env_b64 = os.environ.get("BLOCK_SCREENSHOT_BASE64", "").strip()
    env_path = os.environ.get("BLOCK_SCREENSHOT_PATH", "").strip()

    if env_b64:
        try:
            raw_bytes = base64.b64decode(env_b64)
            with Image.open(io.BytesIO(raw_bytes)) as im:
                return im.convert("RGB")
        except Exception:
            pass

    if env_path and os.path.isfile(env_path):
        try:
            with Image.open(env_path) as im:
                return im.convert("RGB")
        except Exception:
            pass

    if not temp_shot.is_file() or temp_shot.stat().st_size == 0:
        PillowFallbackRenderer().render_viewport(url, dns_server, dns_res, tls_res, http_res, temp_shot)

    with Image.open(temp_shot) as im:
        return im.convert("RGB")


def build_final_screenshot_with_banner(
    temp_shot: Path,
    final_shot: Path,
    url: str,
    dns_server: str,
    dns_res: DnsResolutionResult,
    tls_res: TlsInspectionResult,
    http_res: HttpProbeResult,
    verdict: ProbeVerdict,
) -> None:
    """
    Compõe a imagem final de 1200px com cabeçalho técnico, card de 9 propriedades
    e banner de alerta CONDICIONADO a `verdict.is_blocked` (BR-MIGRAR-011).
    """
    Image, ImageDraw, _ = _load_pil()
    container_w = 1200

    shot_img = _load_embedded_screenshot(temp_shot, url, dns_server, dns_res, tls_res, http_res)
    card_margin_x, card_padding = 32, 24
    inner_w = container_w - (card_margin_x * 2) - (card_padding * 2)
    scale = inner_w / float(shot_img.width)
    target_shot_h = max(1, int(round(shot_img.height * scale)))
    resized_shot = shot_img.resize((inner_w, target_shot_h), Image.Resampling.LANCZOS)

    font_header_mono = load_font(12, bold=True, mono=True)
    font_url_bar = load_font(12, bold=False, mono=False)
    font_alert = load_font(16, bold=True, mono=False)
    font_prop_key = load_font(13, bold=False, mono=False)
    font_prop_val = load_font(13, bold=True, mono=False)
    font_secondary = load_font(11, bold=False, mono=False)
    font_shot_label = load_font(12, bold=False, mono=False)

    header_h = 16 + (17 * 5)
    addr_bar_h = 42
    section_gap = 20
    alert_h = 46
    props_total_h = (8 * 26) + 22
    card_h = (card_padding * 2) + props_total_h + 20 + 16 + 10 + target_shot_h
    total_h = header_h + addr_bar_h + section_gap + alert_h + section_gap + card_h + 32

    canvas = Image.new("RGB", (container_w, total_h), "#181820")
    draw = ImageDraw.Draw(canvas)

    header_bg = "#8b0000" if verdict.is_blocked else "#1b4332"
    draw.rectangle([(0, 0), (container_w, header_h)], fill=header_bg)
    redirect_url = http_res.redirect_url or "Nenhum"
    header_lines = [
        f"URL: {url}",
        f"DNS: {dns_server} | Resolveu: {dns_res.ips_str} | Query: {dns_res.query_ms} ms",
        f"TLS: {tls_res.version} | Cipher: {tls_res.cipher} | Verify: {tls_res.verify_code} ({tls_res.verify_text})",
        f"HTTP: {http_res.status} | Tempo: {http_res.time_ms} ms | SSL(probe): {http_res.ssl_status}",
        f"Redirect: {redirect_url}",
    ]
    hy = 8
    for hline in header_lines:
        draw.text((12, hy), hline, fill="#ffffff", font=font_header_mono)
        hy += 17

    addr_y1, addr_y2 = header_h, header_h + addr_bar_h
    draw.rectangle([(0, addr_y1), (container_w, addr_y2)], fill="#23232e")
    draw.rounded_rectangle([(16, addr_y1 + 8), (container_w - 16, addr_y1 + 34)], radius=4, fill="#121217")
    draw.text((28, addr_y1 + 14), f"URL: {url}", fill="#a0a0ab", font=font_url_bar)

    alert_y1, alert_y2 = addr_y2 + section_gap, addr_y2 + section_gap + alert_h
    if verdict.is_blocked:
        alert_bg = "#dc3535"
        alert_text = "ACESSO BLOQUEADO / INTERCEPTADO PELO DNS"
    else:
        alert_bg = "#198754"
        alert_text = f"ACESSO PERMITIDO / SEM BLOQUEIO DNS ({verdict.reason})"
    draw.rounded_rectangle([(card_margin_x, alert_y1), (container_w - card_margin_x, alert_y2)], radius=6, fill=alert_bg)
    draw.text((card_margin_x + 20, alert_y1 + 14), alert_text, fill="#ffffff", font=font_alert)

    card_y1 = alert_y2 + section_gap
    draw.rounded_rectangle(
        [(card_margin_x, card_y1), (container_w - card_margin_x, card_y1 + card_h)],
        radius=6,
        fill="#22222c",
        outline="#343442",
        width=1,
    )

    os_env = f"{platform.system()} ({platform.machine()})"
    html_content = http_res.final_body or http_res.body_preview or ""
    page_title = "Sem título HTML"
    m_title = re.search(r"<title[^>]*>(.*?)</title>", html_content, re.IGNORECASE | re.DOTALL)
    if m_title:
        extracted = html.unescape(re.sub(r"\s+", " ", m_title.group(1)).strip())
        if extracted:
            page_title = extracted[:100]

    px, py = card_margin_x + card_padding, card_y1 + card_padding
    colon_x = px + 168
    val_x = colon_x + 14
    rows = [
        ("primary", "Ambiente de Execução", os_env),
        ("primary", "Servidor DNS Testado", dns_server),
        ("primary", "IP(s) Resolvido(s)", f"{dns_res.ips_str} (Tempo: {dns_res.query_ms} ms)"),
        ("primary", "Handshake TLS", f"{tls_res.version} | Cipher: {tls_res.cipher}"),
        ("secondary", "", f"Validação Certificado: Código {tls_res.verify_code} ({tls_res.verify_text}) | CN: {tls_res.cert_cn}"),
        ("primary", "Validade Certificado", tls_res.cert_expires),
        ("primary", "Status HTTP", f"{http_res.status} (Tempo: {http_res.time_ms} ms) | SSL: {http_res.ssl_status}"),
        ("primary", "Redirecionamento", redirect_url),
        ("primary", "Título da Página", page_title),
    ]
    for rtype, k_label, v_label in rows:
        if rtype == "secondary":
            draw.text((px, py), v_label, fill="#b0b0bc", font=font_secondary)
            py += 22
        else:
            draw.text((px, py), k_label, fill="#e2e2e9", font=font_prop_key)
            draw.text((colon_x, py), ":", fill="#e2e2e9", font=font_prop_key)
            draw.text((val_x, py), v_label, fill="#e2e2e9", font=font_prop_val)
            py += 26

    py += 20
    draw.text((px, py), "Trecho da Resposta / Detalhe:", fill="#b0b0bc", font=font_shot_label)
    py += 26
    canvas.paste(resized_shot, (px, py))
    canvas.save(final_shot, "PNG")
