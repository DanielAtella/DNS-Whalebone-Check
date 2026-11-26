"""Renderizador de cards PNG 1080x960 e banners coloridos de evidencia (BR-MIGRAR-009)."""

from __future__ import annotations

from pathlib import Path
from typing import Dict, Optional, Sequence, Tuple

_STATUS_COLOR_MAP: Dict[str, Tuple[int, int, int]] = {
    "BLOCKED": (180, 35, 35),
    "ERROR": (190, 90, 20),
    "ALLOWED": (28, 125, 55),
    "LOADED": (28, 125, 55),
    "NOT_INSTALLED": (95, 95, 110),
    "UNKNOWN": (70, 80, 95),
}

# PNG minimo valido 1x1 para fallback caso Pillow nao esteja instalado
_FALLBACK_PNG_BYTES = (
    b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
    b"\x08\x02\x00\x00\x00\x90wS\xde\x00\x00\x00\x0cIDATx\x9cc\xf8\xcf\xc0"
    b"\x00\x00\x03\x01\x01\x00\x18\xdd\x8d\xb0\x00\x00\x00\x00IEND\xaeB`\x82"
)


class PillowEvidenceRenderer:
    """Implementacao de EvidenceRenderer usando Pillow com fallback seguro."""

    def render_evidence_card(
        self,
        dest_path: Path,
        title: str,
        status: str,
        lines: Sequence[str],
        subtitle: str = "",
    ) -> Path:
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        color = _STATUS_COLOR_MAP.get(status.upper(), _STATUS_COLOR_MAP["UNKNOWN"])
        try:
            from PIL import Image, ImageDraw  # type: ignore[import-not-found]

            img = Image.new("RGB", (1080, 960), (24, 28, 36))
            draw = ImageDraw.Draw(img)
            draw.rectangle([(0, 0), (1080, 120)], fill=color)
            draw.text((40, 35), f"[{status.upper()}] {title}", fill=(255, 255, 255))
            if subtitle:
                draw.text((40, 78), subtitle, fill=(235, 235, 235))
            y = 160
            for line in lines:
                draw.text((40, y), line, fill=(225, 230, 240))
                y += 40
            img.save(dest_path, format="PNG")
        except ImportError:
            dest_path.write_bytes(_FALLBACK_PNG_BYTES)
        return dest_path

    def annotate_banner(
        self,
        image_path: Path,
        status: str,
        label: str,
        extra: Optional[str] = None,
    ) -> bool:
        if not image_path.exists():
            return False
        color = _STATUS_COLOR_MAP.get(status.upper(), _STATUS_COLOR_MAP["UNKNOWN"])
        try:
            from PIL import Image, ImageDraw  # type: ignore[import-not-found]

            with Image.open(image_path) as base_img:
                base = base_img.convert("RGB")
                banner_h = 80
                out = Image.new("RGB", (base.width, base.height + banner_h), color)
                draw = ImageDraw.Draw(out)
                text = f"[{status.upper()}] {label}" + (f" | {extra}" if extra else "")
                draw.text((24, 28), text, fill=(255, 255, 255))
                out.paste(base, (0, banner_h))
                out.save(image_path, format="PNG")
            return True
        except Exception:
            return False
