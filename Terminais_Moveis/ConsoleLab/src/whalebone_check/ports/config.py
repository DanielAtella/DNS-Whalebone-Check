"""Porta de carregamento de configuracao tipada e imutavel (BR-MIGRAR-012)."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Mapping, Optional, Protocol, Tuple, runtime_checkable

from ..domain.models import AuditConfig, ConsoleLabConfig


@runtime_checkable
class ConfigLoader(Protocol):
    """Carrega configuracao em cascata (.env -> os.environ -> CLI) sem IPs privados hardcoded."""

    def load(
        self,
        cli_overrides: Optional[Mapping[str, Any]] = None,
        env_file: Optional[Path] = None,
        require_audit_targets: bool = True,
    ) -> Tuple[ConsoleLabConfig, AuditConfig]:
        """Retorna (ConsoleLabConfig, AuditConfig) ou lanca ConfigError se obrigatorios faltarem."""
        ...
