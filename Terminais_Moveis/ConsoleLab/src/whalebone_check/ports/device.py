"""Portas de execucao em dispositivo Android e provedor remoto (BR-MIGRAR-009 / AMB-001)."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Protocol, Sequence, Set, Tuple, runtime_checkable

from ..domain.models import ConsoleLabDevice, DeviceInfo


@runtime_checkable
class DeviceBackend(Protocol):
    """Contrato unificado de execucao Android (ConsoleLab, ADB, Termux)."""

    @property
    def execution_mode(self) -> str:
        """Retorna 'consolelab', 'adb' ou 'termux'."""
        ...

    @property
    def shell_supported(self) -> bool:
        """Indica se o backend suporta execucao de comandos shell."""
        ...

    def shell(self, command: str, timeout: int = 30) -> Tuple[int, str, str]:
        """Executa comando shell no dispositivo e retorna (rc, stdout, stderr)."""
        ...

    def screencap(self, dest_path: Path) -> bool:
        """Captura screenshot da tela atual e salva em dest_path."""
        ...

    def get_device_info(self) -> DeviceInfo:
        """Retorna metadados do dispositivo conectado."""
        ...

    def get_installed_packages(self) -> Set[str]:
        """Retorna o conjunto de pacotes instalados no dispositivo."""
        ...

    def dump_ui_xml(self) -> str:
        """Retorna o XML da hierarquia UI atual da tela."""
        ...

    def tap(self, x: int, y: int) -> None:
        """Executa toque nas coordenadas (x, y)."""
        ...

    def swipe(self, x1: int, y1: int, x2: int, y2: int, duration_ms: int = 300) -> None:
        """Executa gesto de arrastar entre duas coordenadas."""
        ...

    def keyevent(self, keycode: str) -> None:
        """Envia evento de tecla Android (ex.: KEYCODE_HOME, KEYCODE_ENTER)."""
        ...

    def input_text(self, text: str) -> None:
        """Insere texto na tela (com escape adequado de espacos e caracteres especiais)."""
        ...


@runtime_checkable
class DeviceFarmClient(Protocol):
    """Contrato de integracao com provedor de dispositivos remotos (ConsoleLab)."""

    def list_devices(
        self,
        device_name: str = "",
        platform_version: str = "",
    ) -> List[ConsoleLabDevice]:
        """Lista dispositivos disponiveis na plataforma remota."""
        ...

    def create_session(
        self,
        udid: str,
        capabilities: Optional[Dict[str, Any]] = None,
    ) -> Tuple[str, DeviceBackend]:
        """
        Abre uma sessao remota para o UDID informado e retorna (session_id, DeviceBackend).
        Lanca DeviceUnavailableError caso o dispositivo esteja indisponivel/em uso.
        """
        ...

    def close_session(self, session_id: str) -> None:
        """Encerra a sessao remota garantindo liberacao do dispositivo."""
        ...
