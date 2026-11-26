"""Adaptadores locais Android (ADB, Termux, parser UI XML e renderizador de evidencias)."""

from .adb import ADBBackend, escape_android_input_text
from .evidence_card import PillowEvidenceRenderer
from .termux import TermuxBackend
from .ui_xml import parse_ui_nodes

__all__ = [
    "ADBBackend",
    "PillowEvidenceRenderer",
    "TermuxBackend",
    "escape_android_input_text",
    "parse_ui_nodes",
]
