#!/usr/bin/env python3
# /// script
# requires-python = ">=3.9"
# dependencies = [
#   "dnspython>=2.6.1",
#   "Pillow>=10.3.0",
# ]
# ///
"""DNS Whalebone Check — Versão dedicada para macOS (sem Android/ADB)."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from reconstructed.core.pipeline import run_os_pipeline

MACOS_BROWSER_BINS = [
    "google-chrome",
    "chromium",
    "microsoft-edge",
    "brave-browser",
]

MACOS_BROWSER_PATHS = [
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
    "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
]

MACOS_FONT_PATHS = [
    "/System/Library/Fonts/Supplemental/Arial.ttf",
    "/System/Library/Fonts/Supplemental/Verdana.ttf",
    "/System/Library/Fonts/Helvetica.ttc",
    "/Library/Fonts/Arial.ttf",
]


def main() -> int:
    return run_os_pipeline(
        os_label="macOS",
        browser_bins=MACOS_BROWSER_BINS,
        browser_paths=MACOS_BROWSER_PATHS,
        font_paths=MACOS_FONT_PATHS,
        allow_pty_fallback=True,
        script_dir=Path(__file__).resolve().parent,
    )


if __name__ == "__main__":
    raise SystemExit(main())
