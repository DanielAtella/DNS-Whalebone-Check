"""Adaptador ConsoleLab (AMB-001) implementando DeviceFarmClient e DeviceBackend."""

from .backend import ConsoleLabBackend
from .client import ConsoleLabClient, ConsoleLabEndpoints

__all__ = [
    "ConsoleLabBackend",
    "ConsoleLabClient",
    "ConsoleLabEndpoints",
]
