"""Pipeline compartilhado de orquestração para os documentos por SO (sem Android/ADB)."""

from __future__ import annotations

import csv
import datetime
import re
import tempfile
import urllib.parse
from pathlib import Path
from typing import List, Optional, Sequence

from reconstructed.core.config_cli import (
    _build_cli_export_config,
    _normalize_domain_or_url,
    load_env_config,
    parse_args,
    select_dns_servers_interactive,
)
from reconstructed.core.dns_resolution import resolve_dns
from reconstructed.core.http_probe import http_probe
from reconstructed.core.models import (
    DEFAULT_URLS,
    REPORT_CSV_COLUMNS,
    TLSResult,
    is_page_blocked,
)
from reconstructed.core.reporting_export import Logger, finalize_export, resolve_output_dir
from reconstructed.core.screenshot_capture import (
    build_final_screenshot_with_banner,
    capture_browser_screenshot,
    find_local_browser,
    render_block_page_viewport,
)
from reconstructed.core.tls_handshake import tls_handshake_test


def _safe_filename(text: str) -> str:
    return re.sub(r"[^a-zA-Z0-9._-]+", "_", text).strip("_")[:90]


def run_os_pipeline(
    os_label: str,
    browser_bins: Sequence[str],
    browser_paths: Sequence[str],
    font_paths: Sequence[str],
    allow_pty_fallback: bool,
    script_dir: Path,
    argv: Optional[Sequence[str]] = None,
) -> int:
    """Executa o pipeline completo de diagnóstico para o SO especificado."""
    args = parse_args(argv)
    env_cfg, use_cases = load_env_config(args.env_file, script_dir=script_dir)
    existing_dir: Optional[Path] = None

    # Precedência DNS: --dns > --use-case > .env (AUTO_RUN/--from-env) > Menu interativo
    if args.dns:
        flat_dns: List[str] = []
        for item in args.dns:
            flat_dns.extend([x.strip() for x in item.split(",") if x.strip()])
        dns_servers = flat_dns
        use_case_label = f"CLI --dns ({', '.join(dns_servers)})"
        export_cfg = _build_cli_export_config(args, env_cfg)
    elif args.use_case:
        uc = use_cases[args.use_case]
        dns_servers = list(uc["dns_servers"])  # type: ignore[arg-type]
        if not dns_servers:
            print(f"Use Case {args.use_case} não possui IPs configurados no .env (USE_CASE_{args.use_case}_DNS).")
            return 1
        use_case_label = str(uc["name"])
        export_cfg = _build_cli_export_config(args, env_cfg)
    elif (args.from_env or env_cfg.auto_run) and env_cfg.dns_servers:
        dns_servers = list(env_cfg.dns_servers)
        use_case_label = f".env ({', '.join(dns_servers)})"
        export_cfg = _build_cli_export_config(args, env_cfg)
    else:
        use_case_label, dns_servers, export_cfg, existing_dir = select_dns_servers_interactive(env_cfg, use_cases)

    if existing_dir is not None:
        log_f = existing_dir / "run.log"
        logger = Logger(log_f)
        try:
            finalize_export(existing_dir, export_cfg, logger=logger, allow_pty_fallback=allow_pty_fallback)
        finally:
            logger.close()
        return 0

    if not dns_servers:
        print("Nenhum servidor DNS informado. Encerrando.")
        return 1

    # Precedência URLs: --urls > .env > DEFAULT_URLS
    if args.urls:
        raw_urls: List[str] = []
        for item in args.urls:
            raw_urls.extend([x.strip() for x in item.split(",") if x.strip()])
        urls = [u for u in (_normalize_domain_or_url(x) for x in raw_urls) if u]
    elif env_cfg.domains:
        urls = list(env_cfg.domains)
    else:
        urls = list(DEFAULT_URLS)

    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    output_dir = resolve_output_dir(args.output_dir, timestamp)
    tls_log_dir = output_dir / "tls_logs"
    logger = Logger(output_dir / "run.log")

    browser_bin = find_local_browser(browser_bins, browser_paths)
    logger.log(f"[{os_label}] Iniciando diagnóstico | Use Case: {use_case_label}")
    logger.log(f"Servidores DNS: {', '.join(dns_servers)} | URLs: {len(urls)} | Modo: {args.mode}")
    logger.log(f"Navegador headless detectado: {browser_bin or 'Nenhum (fallback Pillow)'}")

    csv_path = output_dir / "report.csv"
    try:
        with csv_path.open("w", newline="", encoding="utf-8") as csv_f, tempfile.TemporaryDirectory() as tmp_str:
            temp_dir = Path(tmp_str)
            writer = csv.writer(csv_f, quoting=csv.QUOTE_ALL)
            writer.writerow(REPORT_CSV_COLUMNS)
            csv_f.flush()

            for dns_srv in dns_servers:
                for url in urls:
                    parsed = urllib.parse.urlparse(url)
                    scheme = parsed.scheme.lower()
                    domain = parsed.hostname or ""
                    safe_name = _safe_filename(f"{dns_srv}_{domain}_{scheme}")

                    logger.log(f"\n--- Testando {url} via DNS {dns_srv} ---")
                    dns_res = resolve_dns(domain, dns_srv)
                    primary_ip = dns_res.ips[0] if dns_res.ips else "FALHA"
                    logger.log(f"DNS: {dns_res.ips_str} ({dns_res.query_ms} ms)")

                    if scheme == "https":
                        tls_res = tls_handshake_test(domain, primary_ip, tls_log_dir, safe_name)
                    else:
                        tls_res = TLSResult(version="N/A (http)", verify_code="N/A", verify_text="HTTP simples")

                    http_res = http_probe(url, primary_ip, dns_srv)
                    blocked = is_page_blocked(http_res)
                    logger.log(
                        f"HTTP: {http_res.status} ({http_res.time_ms} ms) | Final: {http_res.final_url} | Bloqueado: {blocked}"
                    )

                    temp_shot = temp_dir / f"{safe_name}.png"
                    final_shot = output_dir / f"{safe_name}.png"

                    captured = False
                    if args.mode in ("auto", "desktop") and browser_bin:
                        captured = capture_browser_screenshot(
                            browser_bin, url, domain, dns_res.ips, http_res, temp_shot, temp_dir
                        )
                    if not captured:
                        render_block_page_viewport(
                            url, dns_srv, dns_res, tls_res, http_res, temp_shot, font_candidates=font_paths
                        )

                    build_final_screenshot_with_banner(
                        temp_shot=temp_shot,
                        final_shot=final_shot,
                        url=url,
                        scheme=scheme,
                        dns_server=dns_srv,
                        dns_res=dns_res,
                        tls_res=tls_res,
                        http_res=http_res,
                        font_candidates=font_paths,
                        os_env=os_label,
                    )

                    tls_log_basename = Path(tls_res.log_file).name if tls_res.log_file else ""
                    now_iso = datetime.datetime.now().astimezone().isoformat(timespec="seconds")
                    writer.writerow(
                        [
                            now_iso,
                            use_case_label,
                            dns_srv,
                            url,
                            scheme,
                            domain,
                            dns_res.ips_str,
                            dns_res.query_ms,
                            tls_res.version,
                            tls_res.cipher,
                            f"{tls_res.verify_code} ({tls_res.verify_text})",
                            tls_res.cert_cn,
                            tls_res.cert_expires,
                            tls_log_basename,
                            http_res.status,
                            http_res.time_ms,
                            http_res.ssl_status,
                            http_res.redirect_url,
                            http_res.final_url,
                            str(blocked).lower(),
                            final_shot.name,
                        ]
                    )
                    csv_f.flush()

        finalize_export(output_dir, export_cfg, logger=logger, allow_pty_fallback=allow_pty_fallback)
        logger.log(f"\nConcluído! Resultados salvos em: {output_dir}")
        return 0
    finally:
        logger.close()
