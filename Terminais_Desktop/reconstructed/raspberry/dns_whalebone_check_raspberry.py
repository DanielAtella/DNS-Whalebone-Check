#!/usr/bin/env python3
# /// script
# requires-python = ">=3.9"
# dependencies = [
#   "dnspython>=2.6.1",
#   "Pillow>=10.3.0",
# ]
# ///
"""DNS Whalebone Check — Versão dedicada para Raspberry Pi OS / Linux ARM (sem Android/ADB)."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from reconstructed.core.pipeline import run_os_pipeline

RASPBERRY_BROWSER_BINS = [
    "chromium-browser",
    "chromium",
]

RASPBERRY_BROWSER_PATHS = [
    "/usr/bin/chromium-browser",
    "/usr/bin/chromium",
    "/usr/lib/chromium-browser/chromium-browser",
    "/usr/lib/chromium/chromium",
]

RASPBERRY_FONT_PATHS = [
    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    "/usr/share/fonts/truetype/freefont/FreeSans.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
    "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
]


def main() -> int:
    return run_os_pipeline(
        os_label="Raspberry Pi OS",
        browser_bins=RASPBERRY_BROWSER_BINS,
        browser_paths=RASPBERRY_BROWSER_PATHS,
        font_paths=RASPBERRY_FONT_PATHS,
        allow_pty_fallback=True,
        script_dir=Path(__file__).resolve().parent,
    )


if __name__ == "__main__":
    raise SystemExit(main())
