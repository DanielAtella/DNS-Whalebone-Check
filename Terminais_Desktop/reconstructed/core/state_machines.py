"""Máquinas de estado operacionais (sem Android/ADB)."""

from __future__ import annotations

from enum import Enum
from typing import List


class ValidationStage(str, Enum):
    """Estados do ciclo de validação de uma URL para um servidor DNS."""

    DNS_RESOLUTION = "resolucao_dns"
    DNS_FAILED = "dns_falhou"
    HTTP_PURE = "http_puro"
    TLS_13 = "handshake_tls13"
    TLS_12 = "handshake_tls12"
    HTTP_PROBE = "probe_http"
    FOLLOWING_REDIRECT = "seguindo_redirect"
    RETRY_ECMP = "retry_ecmp"
    CAPTURE_EVIDENCE = "captura_evidencia"
    COMPOSE_BANNER = "composicao_banner"
    WRITE_CSV = "gravacao_csv"
    DONE = "concluido"


class CaptureMode(str, Enum):
    """Modos suportados de captura de evidência visual (sem ADB)."""

    AUTO = "auto"
    DESKTOP = "desktop"
    HEADLESS_CARD = "headless-card"


class CaptureStrategy(str, Enum):
    """Estratégias da cascata de captura de screenshot."""

    BROWSER_HEADLESS = "captura_browser"
    PILLOW_NOS_WHALEBONE = "render_nos_whalebone"
    PILLOW_HTML = "render_html_estruturado"
    PILLOW_ERROR_CARD = "render_card_erro"


class ExportStage(str, Enum):
    """Estados do fluxo de compactação e envio SCP."""

    CHECK_ARCHIVE = "verifica_arquivo"
    ARCHIVE_TAR = "compacta_tar"
    ARCHIVE_ZIP = "compacta_zip"
    TARGET_DIR = "alvo_diretorio"
    CHECK_SCP = "verifica_scp"
    SCP_ASKPASS = "envio_askpass"
    SCP_PTY = "envio_pty"
    SCP_AUTH_FAILED = "falha_auth"
    SCP_FAILED = "falha_scp"
    DONE = "concluido"


def resolve_capture_cascade(mode: str, has_browser: bool) -> List[CaptureStrategy]:
    """Determina a ordem de tentativas de captura para Desktop/Raspberry (sem ADB)."""
    cascade: List[CaptureStrategy] = []
    if mode in (CaptureMode.AUTO.value, CaptureMode.DESKTOP.value) and has_browser:
        cascade.append(CaptureStrategy.BROWSER_HEADLESS)
    cascade.extend(
        [
            CaptureStrategy.PILLOW_NOS_WHALEBONE,
            CaptureStrategy.PILLOW_HTML,
            CaptureStrategy.PILLOW_ERROR_CARD,
        ]
    )
    return cascade


def resolve_scp_next_stage(is_posix: bool, returncode: int, output_text: str) -> ExportStage:
    """Resolve a transição após tentativa via SSH_ASKPASS no fluxo de exportação."""
    if returncode == 0:
        return ExportStage.DONE
    if "permission denied" in output_text.lower():
        return ExportStage.SCP_AUTH_FAILED
    if is_posix:
        return ExportStage.SCP_PTY
    return ExportStage.SCP_FAILED
