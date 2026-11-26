"""Caso de Uso de re-exportação de diretórios test_results_* existentes."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from dns_whalebone_check.domain.models import ExportConfig

from .ports import ArchivePort, LoggerPort, RemoteExportPort


class ReexportUseCase:
    """Compacta e envia via SCP um diretório de resultados já existente sem rodar testes."""

    def __init__(
        self,
        archive: ArchivePort,
        remote_export: RemoteExportPort,
        logger: Optional[LoggerPort] = None,
    ) -> None:
        self._archive = archive
        self._remote_export = remote_export
        self._logger = logger

    def _log(self, msg: str) -> None:
        if self._logger is not None:
            self._logger.log(msg)

    def execute(self, existing_dir: Path, export_config: ExportConfig) -> Optional[Path]:
        """Executa arquivamento e/ou envio SCP do diretório existente."""
        resolved = existing_dir.expanduser().resolve()
        if not resolved.exists() or not resolved.is_dir():
            raise FileNotFoundError(f"Diretório de resultados não encontrado: {existing_dir}")

        self._log("============================================================")
        self._log(f"Re-exportando diretório existente: {resolved}")

        target_to_send = resolved
        archive_path: Optional[Path] = None

        if export_config.archive_format in ("tar", "zip"):
            archive_path = self._archive.create_archive(resolved, export_config.archive_format)
            if archive_path is not None:
                target_to_send = archive_path

        if export_config.scp_enabled:
            self._remote_export.send(target_to_send, export_config)

        self._log("============================================================")
        return archive_path
