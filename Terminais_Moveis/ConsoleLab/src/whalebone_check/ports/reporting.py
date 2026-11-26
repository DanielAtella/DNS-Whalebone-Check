"""Portas de relatorios (JSON/CSV) e renderizacao de evidencias visuais (BR-MIGRAR-009 / 011)."""

from __future__ import annotations

from pathlib import Path
from typing import Optional, Protocol, Sequence, Tuple, runtime_checkable

from ..domain.models import AuditReport


@runtime_checkable
class ReportWriter(Protocol):
    """Porta de escrita de relatorios finais (report.json e report.csv, sem waterfall.html)."""

    def write(
        self,
        report: AuditReport,
        output_dir: Path,
        active_msisdn: str = "",
    ) -> Tuple[Path, Path]:
        """Reorganiza evidencias (quando aplicavel) e grava (report_json_path, report_csv_path)."""
        ...


@runtime_checkable
class EvidenceRenderer(Protocol):
    """Porta de geracao de cards PNG de fallback e anotacao de banners em screenshots."""

    def render_evidence_card(
        self,
        dest_path: Path,
        title: str,
        status: str,
        lines: Sequence[str],
        subtitle: str = "",
    ) -> Path:
        """Gera um card visual PNG (1080x960) de evidencia quando nao ha screenshot de tela."""
        ...

    def annotate_banner(
        self,
        image_path: Path,
        status: str,
        label: str,
        extra: Optional[str] = None,
    ) -> bool:
        """Adiciona banner colorido de status no topo do screenshot."""
        ...
