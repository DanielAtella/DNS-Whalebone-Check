"""Adaptadores de saída (Outbound Adapters)."""

from .browser_capture import BrowserScreenshotAdapter, find_local_browser, is_screenshot_blank
from .dns_resolver import DnspythonAdapter, build_dns_query
from .exporter import ArchiveAdapter, ScpExportAdapter
from .http_probe import HttpProbeAdapter
from .pillow_renderer import PillowFallbackRenderer, build_final_screenshot_with_banner
from .report_writer import CsvReportAdapter, LoggerAdapter
from .sandbox_dns_proxy import SandboxDnsProxyAdapter
from .tls_inspector import TlsInspectorAdapter

__all__ = [
    "ArchiveAdapter",
    "BrowserScreenshotAdapter",
    "CsvReportAdapter",
    "DnspythonAdapter",
    "HttpProbeAdapter",
    "LoggerAdapter",
    "PillowFallbackRenderer",
    "SandboxDnsProxyAdapter",
    "ScpExportAdapter",
    "TlsInspectorAdapter",
    "build_dns_query",
    "build_final_screenshot_with_banner",
    "find_local_browser",
    "is_screenshot_blank",
]
