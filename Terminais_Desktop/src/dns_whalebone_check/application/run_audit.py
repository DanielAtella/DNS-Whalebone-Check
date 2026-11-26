"""Caso de Uso principal: execução da auditoria DNS/TLS/HTTP/Evidência."""

from __future__ import annotations

import tempfile
from pathlib import Path
from typing import List, Optional

from dns_whalebone_check.domain.models import (
    AuditSession,
    ExecutionMode,
    UrlProbeExecution,
)
from dns_whalebone_check.domain.services import build_safe_name, classify_probe_verdict

from .ports import (
    ArchivePort,
    DnsResolverPort,
    HttpProbePort,
    LoggerPort,
    RemoteExportPort,
    ReportWriterPort,
    SandboxProxyPort,
    ScreenshotPort,
    TlsInspectorPort,
)


class RunAuditUseCase:
    """Orquestra o pipeline de auditoria para todos os servidores DNS e URLs da sessão."""

    def __init__(
        self,
        dns_resolver: DnsResolverPort,
        tls_inspector: TlsInspectorPort,
        http_probe: HttpProbePort,
        screenshot: ScreenshotPort,
        report_writer: ReportWriterPort,
        archive: ArchivePort,
        remote_export: RemoteExportPort,
        logger: Optional[LoggerPort] = None,
        sandbox_proxy: Optional[SandboxProxyPort] = None,
    ) -> None:
        self._dns_resolver = dns_resolver
        self._tls_inspector = tls_inspector
        self._http_probe = http_probe
        self._screenshot = screenshot
        self._report_writer = report_writer
        self._archive = archive
        self._remote_export = remote_export
        self._logger = logger
        self._sandbox_proxy = sandbox_proxy

    def _log(self, msg: str) -> None:
        if self._logger is not None:
            self._logger.log(msg)

    def execute(self, session: AuditSession) -> List[UrlProbeExecution]:
        """Executa a auditoria completa da sessão e retorna todas as execuções registradas."""
        session.output_dir.mkdir(parents=True, exist_ok=True)
        tls_log_dir = session.output_dir / "tls_logs"
        tls_log_dir.mkdir(parents=True, exist_ok=True)

        executions: List[UrlProbeExecution] = []
        proxy_port: Optional[int] = None

        self._log("============================================================")
        self._log("Iniciando DNS Whalebone Check")
        self._log(f"Modo de Execução    : {session.execution_mode.value.upper()}")
        self._log(f"Cenário Selecionado : {session.use_case_label}")
        self._log(f"Servidores DNS      : {', '.join(d.ip for d in session.dns_servers)}")
        if session.execution_mode == ExecutionMode.SANDBOX_PROXY:
            if session.edns0_options:
                opts_desc = ", ".join(f"{o.code}={o.payload_id}" for o in session.edns0_options)
                self._log(f"EDNS0 Configurado   : {opts_desc}")
            else:
                self._log("EDNS0 Configurado   : Nenhum (pacote DNS sem seção EDNS0)")
        self._log("============================================================")

        if session.execution_mode == ExecutionMode.SANDBOX_PROXY and self._sandbox_proxy is not None:
            proxy_port = self._sandbox_proxy.start(
                upstream_dns=session.dns_servers[0].ip,
                edns0_options=session.edns0_options,
            )
            self._log(f"Sandbox Proxy DNS   : ativo em 127.0.0.1:{proxy_port} (sem alterar host)")

        self._report_writer.open_session(session)
        try:
            with tempfile.TemporaryDirectory(prefix="dns_whalebone_") as tmp_str:
                temp_dir = Path(tmp_str)

                for dns_srv in session.dns_servers:
                    if session.execution_mode == ExecutionMode.SANDBOX_PROXY and self._sandbox_proxy is not None:
                        self._sandbox_proxy.set_upstream(dns_srv.ip)

                    self._log("============================================================")
                    self._log(f"Testando Servidor DNS: {dns_srv.ip}")
                    self._log("============================================================")

                    for target_url in session.target_urls:
                        safe_name = build_safe_name(dns_srv.ip, target_url.scheme, target_url.host)
                        self._log(f"--- {target_url.normalized_url} (DNS: {dns_srv.ip}) ---")

                        probe_exec = UrlProbeExecution(dns_server=dns_srv, target_url=target_url)

                        # 1. Resolução DNS (com EDNS0 apenas no modo Sandbox e se configurado)
                        edns0_for_query = (
                            session.edns0_options
                            if session.execution_mode == ExecutionMode.SANDBOX_PROXY
                            else ()
                        )
                        dns_res = self._dns_resolver.resolve(
                            target_url.host,
                            dns_srv.ip,
                            edns0_options=edns0_for_query,
                        )
                        probe_exec.record_dns(dns_res)
                        self._log(f"  DNS: {dns_res.ips_str}  ({dns_res.query_ms} ms)")

                        if not dns_res.is_failure:
                            primary_ip = dns_res.primary_ip

                            # 2. Handshake TLS (apenas HTTPS)
                            if target_url.scheme == "https":
                                tls_res = self._tls_inspector.inspect(
                                    target_url.host,
                                    primary_ip,
                                    tls_log_dir,
                                    safe_name,
                                )
                                probe_exec.record_tls(tls_res)
                                self._log(f"  TLS: {tls_res.version}  ({tls_res.cipher})")
                                self._log(
                                    f"       Verify: {tls_res.verify_code} ({tls_res.verify_text})  CN: {tls_res.cert_cn}"
                                )
                            else:
                                # Mantém TLS neutro para HTTP puro
                                from dns_whalebone_check.domain.models import TlsInspectionResult

                                probe_exec.record_tls(
                                    TlsInspectionResult(
                                        version="N/A (http)",
                                        cipher="N/A",
                                        verify_code="N/A",
                                        verify_text="HTTP puro",
                                    )
                                )
                                self._log("  TLS: pulado (esquema HTTP)")

                            # 3. Sonda HTTP/HTTPS pinada com redirects e retry ECMP
                            http_res = self._http_probe.probe(
                                target_url.normalized_url,
                                primary_ip,
                                dns_srv.ip,
                                resolver=self._dns_resolver,
                                edns0_options=edns0_for_query,
                            )
                            probe_exec.record_http(http_res)
                            self._log(
                                f"  HTTP: {http_res.status}  ({http_res.time_ms} ms)  SSL: {http_res.ssl_status}"
                            )
                        else:
                            self._log("  TLS/HTTP: curto-circuito por falha DNS")

                        # 4. Classificação de veredito (página apresentada)
                        assert probe_exec.tls_result is not None
                        assert probe_exec.http_result is not None
                        probe_exec.verdict = classify_probe_verdict(
                            target_url.normalized_url,
                            dns_res,
                            probe_exec.tls_result,
                            probe_exec.http_result,
                        )

                        # 5. Captura de evidência + Banner condicionado
                        final_shot = session.output_dir / f"{safe_name}.png"
                        method = self._screenshot.capture_and_compose(
                            session=session,
                            execution=probe_exec,
                            temp_dir=temp_dir,
                            final_shot=final_shot,
                            sandbox_proxy_port=proxy_port,
                        )
                        probe_exec.attach_evidence(method=method, file_name=final_shot.name)

                        # 6. Persistência incremental
                        self._report_writer.write_execution(session, probe_exec)
                        executions.append(probe_exec)
        finally:
            self._report_writer.close_session()
            if self._sandbox_proxy is not None:
                self._sandbox_proxy.stop()

        # 7. Arquivamento e Exportação SCP
        self._finalize_export(session)
        return executions

    def _finalize_export(self, session: AuditSession) -> None:
        cfg = session.export_config
        target_to_send = session.output_dir
        if cfg.archive_format in ("tar", "zip"):
            archive_path = self._archive.create_archive(session.output_dir, cfg.archive_format)
            if archive_path is not None:
                target_to_send = archive_path
        if cfg.scp_enabled:
            self._remote_export.send(target_to_send, cfg)
