"""CLI e Composition Root da Arquitetura Hexagonal (injecao explicita de dependencias)."""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path
from typing import List, Optional, Sequence

from ..adapters.android import ADBBackend, PillowEvidenceRenderer, TermuxBackend, parse_ui_nodes
from ..adapters.config import EnvConfigLoader
from ..adapters.consolelab import ConsoleLabClient
from ..adapters.probing import OnDeviceDnsReachabilityProber, OnDeviceEndpointProber
from ..adapters.reporting import JsonCsvReportWriter
from ..application.orchestrator import AuditSessionOrchestrator
from ..domain.models import ConfigError


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="whalebone-check",
        description="Auditoria DNS/Whalebone em terminais Android (ConsoleLab / ADB / Termux).",
    )
    parser.add_argument("--mode", choices=["consolelab", "adb", "termux"], default=None)
    parser.add_argument("--env-file", type=Path, default=None)
    parser.add_argument("--base-url", dest="consolelab_base_url", default=None)
    parser.add_argument("--api-key", dest="consolelab_api_key", default=None)
    parser.add_argument("--udids", default=None, help="Lista de UDIDs separados por virgula")
    parser.add_argument("--serial", default=None, help="Serial ADB para modo local")
    parser.add_argument("--dns-servers", dest="dns_servers", default=None)
    parser.add_argument("--block-ips", dest="block_ips", default=None)
    parser.add_argument("--target-msisdn", dest="target_msisdn", default=None)
    parser.add_argument("--apps", default=None)
    parser.add_argument("--urls", default=None)
    parser.add_argument("--output-dir", dest="output_dir", default=None)
    parser.add_argument("--page-wait", dest="page_wait", type=int, default=None)
    parser.add_argument("--app-wait", dest="app_wait", type=int, default=None)
    parser.add_argument("--keep-wifi", dest="keep_wifi", action="store_true", default=None)
    parser.add_argument(
        "--allow-missing-apn",
        dest="allow_missing_apn",
        action="store_true",
        default=None,
        help="Prossegue mesmo sem nome de APN retornado, desde que haja IPv4 e internet ativos.",
    )
    parser.add_argument(
        "--max-workers",
        dest="max_workers",
        type=int,
        default=None,
        help="Limite de dispositivos executados em paralelo quando multiplos UDIDs sao informados (padrao: 4).",
    )
    parser.add_argument("--list-devices", action="store_true", default=False)
    parser.add_argument("--verbose", action="store_true", default=False)
    return parser.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        stream=sys.stdout,
        force=True,
    )

    loader = EnvConfigLoader()
    cli_overrides = {
        "mode": args.mode,
        "consolelab_base_url": args.consolelab_base_url,
        "consolelab_api_key": args.consolelab_api_key,
        "udids": args.udids,
        "dns_servers": args.dns_servers,
        "block_ips": args.block_ips,
        "target_msisdn": args.target_msisdn,
        "apps": args.apps,
        "urls": args.urls,
        "output_dir": args.output_dir,
        "page_wait": args.page_wait,
        "app_wait": args.app_wait,
        "keep_wifi": args.keep_wifi,
        "allow_missing_apn": args.allow_missing_apn,
        "max_workers": args.max_workers,
    }

    try:
        consolelab_cfg, audit_cfg = loader.load(
            cli_overrides=cli_overrides,
            env_file=args.env_file,
            require_audit_targets=not args.list_devices,
        )
    except ConfigError as exc:
        print(f"Erro de configuracao: {exc}", file=sys.stderr)
        return 2

    evidence_renderer = PillowEvidenceRenderer()
    report_writer = JsonCsvReportWriter()

    if audit_cfg.execution_mode == "consolelab":
        client = ConsoleLabClient(config=consolelab_cfg)
        if args.list_devices:
            for dev in client.list_devices(
                device_name=consolelab_cfg.device_name,
                platform_version=consolelab_cfg.platform_version,
            ):
                print(f"{dev.udid}\t{dev.name}\t{dev.platform_version}\t{dev.status}")
            return 0

        udids: List[str] = list(consolelab_cfg.udids)
        if not udids:
            devices = client.list_devices(
                device_name=consolelab_cfg.device_name,
                platform_version=consolelab_cfg.platform_version,
            )
            udids = [d.udid for d in devices[:1]]
        if not udids:
            print("Nenhum dispositivo encontrado no ConsoleLab.", file=sys.stderr)
            return 2

        orchestrator = AuditSessionOrchestrator(
            report_writer=report_writer,
            prober_factory=OnDeviceEndpointProber,
            dns_prober_factory=lambda b: OnDeviceDnsReachabilityProber(b, evidence_renderer=evidence_renderer),
            ui_xml_parser=parse_ui_nodes,
            evidence_renderer=evidence_renderer,
            device_farm_client=client,
        )
        rc, _ = orchestrator.run_remote_devices(udids=udids, config=audit_cfg)
        return rc

    backend = TermuxBackend() if audit_cfg.execution_mode == "termux" else ADBBackend(serial=args.serial)
    orchestrator = AuditSessionOrchestrator(
        report_writer=report_writer,
        prober_factory=OnDeviceEndpointProber,
        dns_prober_factory=lambda b: OnDeviceDnsReachabilityProber(b, evidence_renderer=evidence_renderer),
        ui_xml_parser=parse_ui_nodes,
        evidence_renderer=evidence_renderer,
    )
    rc, _ = orchestrator.run_with_backend(backend=backend, config=audit_cfg)
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
