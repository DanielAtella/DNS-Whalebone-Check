"""Composition Root (DI explícita) do DNS Whalebone Check."""

from __future__ import annotations

import datetime
import re
import sys
from pathlib import Path
from typing import List, Optional, Sequence

from dns_whalebone_check.adapters.inbound.cli import (
    build_cli_export_config,
    parse_args,
    parse_cli_edns0,
    resolve_execution_mode,
    resolve_output_dir,
)
from dns_whalebone_check.adapters.inbound.env_loader import load_env_config
from dns_whalebone_check.adapters.inbound.menu import InteractiveMenuAdapter
from dns_whalebone_check.adapters.outbound.browser_capture import BrowserScreenshotAdapter
from dns_whalebone_check.adapters.outbound.dns_resolver import DnspythonAdapter
from dns_whalebone_check.adapters.outbound.exporter import ArchiveAdapter, ScpExportAdapter
from dns_whalebone_check.adapters.outbound.http_probe import HttpProbeAdapter
from dns_whalebone_check.adapters.outbound.report_writer import CsvReportAdapter, LoggerAdapter
from dns_whalebone_check.adapters.outbound.sandbox_dns_proxy import SandboxDnsProxyAdapter
from dns_whalebone_check.adapters.outbound.tls_inspector import TlsInspectorAdapter
from dns_whalebone_check.application.reexport import ReexportUseCase
from dns_whalebone_check.application.run_audit import RunAuditUseCase
from dns_whalebone_check.domain.models import (
    AuditSession,
    DnsServer,
    ExecutionMode,
    TargetUrl,
)
from dns_whalebone_check.domain.services import DEFAULT_URLS


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Ponto de entrada principal da aplicação hexagonal."""
    args = parse_args(argv)
    env_cfg = load_env_config(args.env_file)
    existing_dir: Optional[Path] = None

    if args.dns:
        raw_dns: List[str] = []
        for item in args.dns:
            raw_dns.extend([s.strip() for s in re.split(r"[,;\s]+", item) if s.strip()])
        use_case_label = f"CLI Custom DNS ({', '.join(raw_dns)})"
        exec_mode = resolve_execution_mode(args, env_cfg)
        export_cfg = build_cli_export_config(args, env_cfg=env_cfg)
    elif args.use_case:
        uc = env_cfg.use_cases[args.use_case]
        use_case_label = str(uc["name"])
        raw_dns = list(uc["dns_servers"])  # type: ignore[arg-type]
        exec_mode = resolve_execution_mode(args, env_cfg)
        export_cfg = build_cli_export_config(args, env_cfg=env_cfg)
    elif (args.from_env or env_cfg.auto_run) and env_cfg.dns_servers:
        raw_dns = list(env_cfg.dns_servers)
        use_case_label = f"Configuração .env ({', '.join(raw_dns)})"
        exec_mode = resolve_execution_mode(args, env_cfg)
        export_cfg = build_cli_export_config(args, env_cfg=env_cfg)
    else:
        menu = InteractiveMenuAdapter()
        use_case_label, raw_dns, exec_mode, export_cfg, existing_dir = menu.run_interactive_menu(env_cfg)
        if args.execution_mode or args.sandbox or args.system:
            exec_mode = resolve_execution_mode(args, env_cfg)
        if args.archive is not None or args.scp_host:
            cli_export = build_cli_export_config(args, env_cfg=env_cfg)
            export_cfg = cli_export

    if existing_dir is not None:
        log_file = existing_dir / "run.log"
        secrets = [export_cfg.scp_target.password] if export_cfg.scp_target else []
        logger = LoggerAdapter(log_file, secrets=secrets)
        reexport = ReexportUseCase(
            archive=ArchiveAdapter(logger=logger),
            remote_export=ScpExportAdapter(logger=logger),
            logger=logger,
        )
        reexport.execute(existing_dir, export_cfg)
        return 0

    if not raw_dns:
        return 1

    if args.urls:
        raw_urls = [
            u.strip()
            for item in args.urls
            for u in re.split(r"[,;\s]+", item)
            if u.strip()
        ]
    elif env_cfg.domains:
        raw_urls = list(env_cfg.domains)
    else:
        raw_urls = list(DEFAULT_URLS)

    edns0_options = list(env_cfg.edns0_options)
    if args.edns0:
        edns0_options = parse_cli_edns0(args.edns0)

    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    output_dir = resolve_output_dir(args.output_dir, timestamp)
    output_dir.mkdir(parents=True, exist_ok=True)

    secrets = [export_cfg.scp_target.password] if export_cfg.scp_target else []
    logger = LoggerAdapter(output_dir / "run.log", secrets=secrets)

    session = AuditSession(
        session_id=timestamp,
        use_case_label=use_case_label,
        dns_servers=[DnsServer(ip=ip) for ip in raw_dns],
        target_urls=[TargetUrl(u) for u in raw_urls],
        execution_mode=exec_mode,
        edns0_options=edns0_options,
        output_dir=output_dir,
        export_config=export_cfg,
    )

    sandbox_proxy = SandboxDnsProxyAdapter() if exec_mode == ExecutionMode.SANDBOX_PROXY else None
    use_case = RunAuditUseCase(
        dns_resolver=DnspythonAdapter(),
        tls_inspector=TlsInspectorAdapter(),
        http_probe=HttpProbeAdapter(),
        screenshot=BrowserScreenshotAdapter(capture_mode=args.mode, logger=logger),
        report_writer=CsvReportAdapter(),
        archive=ArchiveAdapter(logger=logger),
        remote_export=ScpExportAdapter(logger=logger),
        logger=logger,
        sandbox_proxy=sandbox_proxy,
    )
    use_case.execute(session)
    return 0


if __name__ == "__main__":
    sys.exit(main())
