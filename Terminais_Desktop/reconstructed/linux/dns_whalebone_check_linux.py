#!/usr/bin/env python3
# /// script
# requires-python = ">=3.9"
# dependencies = [
#   "dnspython>=2.6.1",
#   "Pillow>=10.3.0",
# ]
# ///
"""DNS Whalebone Check — Versão dedicada para Linux Desktop/Server (sem Android/ADB)."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from reconstructed.core.pipeline import run_os_pipeline

LINUX_BROWSER_BINS = [
    "google-chrome",
    "google-chrome-stable",
    "chromium",
    "chromium-browser",
    "microsoft-edge",
    "brave-browser",
]

LINUX_BROWSER_PATHS = [
    "/usr/bin/google-chrome",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
    "/snap/bin/chromium",
    "/usr/bin/microsoft-edge",
    "/usr/bin/brave-browser",
]

LINUX_FONT_PATHS = [
    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
    "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
    "/usr/share/fonts/TTF/DejaVuSans.ttf",
]


def main() -> int:
    return run_os_pipeline(
        os_label="Linux",
        browser_bins=LINUX_BROWSER_BINS,
        browser_paths=LINUX_BROWSER_PATHS,
        font_paths=LINUX_FONT_PATHS,
        allow_pty_fallback=True,
        script_dir=Path(__file__).resolve().parent,
    )


if __name__ == "__main__":
    raise SystemExit(main())
