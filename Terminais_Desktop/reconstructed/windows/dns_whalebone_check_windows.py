#!/usr/bin/env python3
# /// script
# requires-python = ">=3.9"
# dependencies = [
#   "dnspython>=2.6.1",
#   "Pillow>=10.3.0",
# ]
# ///
"""DNS Whalebone Check — Versão dedicada para Windows (sem Android/ADB)."""

from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from reconstructed.core.pipeline import run_os_pipeline

WINDOWS_BROWSER_BINS = [
    "chrome.exe",
    "msedge.exe",
    "brave.exe",
    "chromium.exe",
]

_LOCAL_APP = os.environ.get("LOCALAPPDATA", r"C:\Users\Public\AppData\Local")
_PROG_FILES = os.environ.get("PROGRAMFILES", r"C:\Program Files")
_PROG_FILES_X86 = os.environ.get("PROGRAMFILES(X86)", r"C:\Program Files (x86)")

WINDOWS_BROWSER_PATHS = [
    rf"{_PROG_FILES}\Google\Chrome\Application\chrome.exe",
    rf"{_PROG_FILES_X86}\Google\Chrome\Application\chrome.exe",
    rf"{_LOCAL_APP}\Google\Chrome\Application\chrome.exe",
    rf"{_PROG_FILES_X86}\Microsoft\Edge\Application\msedge.exe",
    rf"{_PROG_FILES}\Microsoft\Edge\Application\msedge.exe",
    rf"{_PROG_FILES}\BraveSoftware\Brave-Browser\Application\brave.exe",
]

WINDOWS_FONT_PATHS = [
    r"C:\Windows\Fonts\segoeui.ttf",
    r"C:\Windows\Fonts\arial.ttf",
    r"C:\Windows\Fonts\consola.ttf",
]


def main() -> int:
    return run_os_pipeline(
        os_label="Windows",
        browser_bins=WINDOWS_BROWSER_BINS,
        browser_paths=WINDOWS_BROWSER_PATHS,
        font_paths=WINDOWS_FONT_PATHS,
        allow_pty_fallback=False,
        script_dir=Path(__file__).resolve().parent,
    )


if __name__ == "__main__":
    raise SystemExit(main())
