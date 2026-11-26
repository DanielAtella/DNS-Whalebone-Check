"""Orquestrador de sessoes de auditoria (single-device e multi-device paralelo)."""

from __future__ import annotations

import logging
import re
import shutil
import threading
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from ..domain.bypass import BypassRiskEvaluator
from ..domain.classification import BlockingClassifier
from ..domain.models import (
    ApnRegistrationError,
    AuditConfig,
    AuditReport,
    DeviceInfo,
    DeviceUnavailableError,
    MsisdnMismatchSkip,
    UINode,
)
from ..domain.sim import SimSlotSelector
from ..ports.device import DeviceBackend, DeviceFarmClient
from ..ports.probing import DnsReachabilityProber, EndpointProber
from ..ports.reporting import EvidenceRenderer, ReportWriter
from .navigation import AppAndChromeAuditService
from .preparation import ApnRegistrationWaiter, DevicePreparationService, PreparationContext


class _ThreadIdFilter(logging.Filter):
    """Garante que o FileHandler de run.log grave apenas registros da thread da sessao."""

    def __init__(self, thread_id: int) -> None:
        super().__init__()
        self._thread_id = thread_id

    def filter(self, record: logging.LogRecord) -> bool:
        return record.thread == self._thread_id


class _UdidPrefixAdapter(logging.LoggerAdapter):
    """Prefixa mensagens de log com [UDID] durante execucoes paralelas."""

    def process(self, msg: Any, kwargs: Any) -> Tuple[Any, Any]:
        udid = self.extra.get("udid", "") if self.extra else ""
        if udid:
            return f"[{udid}] {msg}", kwargs
        return msg, kwargs


class AuditSessionOrchestrator:
    """Coordena o ciclo completo de uma ou mais sessoes de auditoria com restauracao garantida."""

    def __init__(
        self,
        report_writer: ReportWriter,
        prober_factory: Callable[[DeviceBackend], EndpointProber],
        dns_prober_factory: Callable[[DeviceBackend], DnsReachabilityProber],
        ui_xml_parser: Callable[[str], List[UINode]],
        evidence_renderer: Optional[EvidenceRenderer] = None,
        device_farm_client: Optional[DeviceFarmClient] = None,
        sleep_fn: Optional[Callable[[float], None]] = None,
        logger: Optional[logging.Logger] = None,
    ) -> None:
        self._report_writer = report_writer
        self._prober_factory = prober_factory
        self._dns_prober_factory = dns_prober_factory
        self._ui_xml_parser = ui_xml_parser
        self._evidence_renderer = evidence_renderer
        self._device_farm_client = device_farm_client
        self._sleep_fn = sleep_fn
        self._log = logger or logging.getLogger(__name__)

    def run_remote_devices(
        self,
        udids: Sequence[str],
        config: AuditConfig,
    ) -> Tuple[int, Dict[str, AuditReport]]:
        """Executa auditoria em paralelo para multiplos UDIDs (teto em config.max_workers, minimo 1)."""
        if self._device_farm_client is None:
            raise RuntimeError("DeviceFarmClient nao configurado para execucao remota.")
        if not udids:
            return 0, {}

        reports: Dict[str, AuditReport] = {}
        overall_rc = 0
        multi_device = len(udids) > 1

        if not multi_device:
            rc, report = self.run_remote_session(
                udid=udids[0],
                config=config,
                output_dir=config.output_dir,
                include_udid_in_dir=False,
            )
            reports[udids[0]] = report
            return rc, reports

        workers = min(max(1, config.max_workers), len(udids))
        self._log.info(
            "Iniciando execucao paralela para %d dispositivo(s) com max_workers=%d: %s",
            len(udids),
            workers,
            list(udids),
        )

        executor = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="udid-worker")
        future_to_udid: Dict[Future[Tuple[int, AuditReport]], str] = {
            executor.submit(
                self.run_remote_session,
                udid=udid,
                config=config,
                output_dir=config.output_dir,
                include_udid_in_dir=True,
            ): udid
            for udid in udids
        }
        pending = set(future_to_udid.keys())

        try:
            while pending:
                done, pending = wait(pending, return_when=FIRST_COMPLETED)
                for fut in done:
                    udid = future_to_udid[fut]
                    try:
                        rc, report = fut.result()
                    except Exception as exc:  # pragma: no cover - defensive
                        self._log.error("[%s] Erro inesperado no worker: %s", udid, exc)
                        rc = 1
                        report = AuditReport(
                            generated_at=_utc_now_iso(),
                            device=DeviceInfo(serial=udid, execution_mode="consolelab"),
                            status="ABORTED",
                            error=str(exc),
                        )
                    reports[udid] = report
                    if rc == 130:
                        overall_rc = 130
                    elif rc != 0 and overall_rc != 130:
                        overall_rc = rc
        except KeyboardInterrupt:
            self._log.warning(
                "Interrupcao (Ctrl+C) recebida: cancelando %d dispositivo(s) na fila e aguardando sessoes ativas...",
                len(pending),
            )
            for fut in pending:
                fut.cancel()
            for fut in list(pending):
                if not fut.cancelled():
                    udid = future_to_udid[fut]
                    try:
                        _, report = fut.result()
                        reports[udid] = report
                    except Exception:
                        pass
            overall_rc = 130
        finally:
            executor.shutdown(wait=True)

        return overall_rc, reports

    def run_remote_session(
        self,
        udid: str,
        config: AuditConfig,
        output_dir: Optional[Path] = None,
        include_udid_in_dir: bool = False,
    ) -> Tuple[int, AuditReport]:
        """Abre sessao no ConsoleLab, executa auditoria e garante encerramento da sessao em finally."""
        if self._device_farm_client is None:
            raise RuntimeError("DeviceFarmClient nao configurado.")

        base_out_dir = output_dir or config.output_dir
        base_out_dir.mkdir(parents=True, exist_ok=True)
        session_id: Optional[str] = None
        session_log: Any = _UdidPrefixAdapter(self._log, {"udid": udid}) if include_udid_in_dir else self._log

        try:
            session_id, backend = self._device_farm_client.create_session(udid=udid)
        except DeviceUnavailableError as exc:
            msisdn_prefix = _sanitize_dirname(config.target_msisdn) if config.target_msisdn else "unknown_msisdn"
            timestamp_tag = datetime.now().strftime("%Y%m%d_%H%M%S")
            folder_name = (
                f"{msisdn_prefix}_{_sanitize_dirname(udid)}_results_{timestamp_tag}"
                if include_udid_in_dir
                else f"{msisdn_prefix}_results_{timestamp_tag}"
            )
            out_dir = base_out_dir / folder_name
            out_dir.mkdir(parents=True, exist_ok=True)
            report = AuditReport(
                generated_at=_utc_now_iso(),
                device=DeviceInfo(serial=udid, execution_mode="consolelab"),
                status="DEVICE_UNAVAILABLE",
                error=str(exc),
            )
            self._report_writer.write(report, out_dir, active_msisdn=config.target_msisdn)
            session_log.warning("Dispositivo indisponivel: %s", exc)
            return 2, report

        try:
            return self.run_with_backend(
                backend=backend,
                config=config,
                output_dir=base_out_dir,
                include_udid_in_dir=include_udid_in_dir,
                udid_label=udid if include_udid_in_dir else "",
            )
        finally:
            if session_id:
                try:
                    self._device_farm_client.close_session(session_id)
                except Exception as exc:  # pragma: no cover - defensive
                    session_log.warning("Erro ao encerrar sessao remota %s: %s", session_id, exc)

    def run_with_backend(
        self,
        backend: DeviceBackend,
        config: AuditConfig,
        output_dir: Optional[Path] = None,
        include_udid_in_dir: bool = False,
        udid_label: str = "",
    ) -> Tuple[int, AuditReport]:
        """Executa o pipeline completo de auditoria sobre qualquer DeviceBackend (ConsoleLab/ADB/Termux)."""
        base_out_dir = output_dir or config.output_dir
        device_info = backend.get_device_info()
        udid_for_dir = udid_label or device_info.serial or "device"
        session_log: Any = _UdidPrefixAdapter(self._log, {"udid": udid_for_dir}) if include_udid_in_dir else self._log

        msisdn_prefix = _sanitize_dirname(config.target_msisdn) if config.target_msisdn else "unknown_msisdn"
        timestamp_tag = datetime.now().strftime("%Y%m%d_%H%M%S")
        out_dir = base_out_dir / _build_results_dirname(
            msisdn_prefix=msisdn_prefix,
            udid=udid_for_dir,
            timestamp_tag=timestamp_tag,
            include_udid=include_udid_in_dir,
        )
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "screenshots").mkdir(parents=True, exist_ok=True)
        if config.save_ui_dumps:
            (out_dir / "ui_dumps").mkdir(parents=True, exist_ok=True)

        current_tid = threading.get_ident()
        run_log_handler = logging.FileHandler(out_dir / "run.log", encoding="utf-8")
        run_log_handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s"))
        run_log_handler.addFilter(_ThreadIdFilter(current_tid))
        pkg_logger = logging.getLogger("whalebone_check")
        if pkg_logger.level == logging.NOTSET:
            pkg_logger.setLevel(logging.INFO)
        pkg_logger.addHandler(run_log_handler)

        if not config.target_msisdn:
            session_log.warning(
                "TARGET_MSISDN nao informado; caso o SO oculte o MSISDN do SIM, a pasta usara 'unknown_msisdn'."
            )

        session_log.info(
            "Iniciando auditoria no dispositivo serial=%s model=%s android=%s mode=%s | saida=%s",
            device_info.serial,
            device_info.model or "-",
            device_info.android_version or "-",
            device_info.execution_mode,
            out_dir,
        )
        report = AuditReport(generated_at=_utc_now_iso(), device=device_info)

        sleep_kwargs = {"sleep_fn": self._sleep_fn} if self._sleep_fn is not None else {}
        apn_waiter = ApnRegistrationWaiter(
            backend=backend,
            evidence_renderer=self._evidence_renderer,
            logger=session_log,
            **sleep_kwargs,
        )
        prep_service = DevicePreparationService(
            backend=backend,
            sim_selector=SimSlotSelector(),
            bypass_evaluator=BypassRiskEvaluator(),
            apn_waiter=apn_waiter,
            ui_xml_parser=self._ui_xml_parser,
            logger=session_log,
            **sleep_kwargs,
        )
        prober = self._prober_factory(backend)
        dns_prober = self._dns_prober_factory(backend)
        nav_service = AppAndChromeAuditService(
            backend=backend,
            endpoint_prober=prober,
            classifier=BlockingClassifier(),
            ui_xml_parser=self._ui_xml_parser,
            evidence_renderer=self._evidence_renderer,
            logger=session_log,
            **sleep_kwargs,
        )

        prep_ctx: Optional[PreparationContext] = None
        rc = 0
        active_msisdn = config.target_msisdn

        try:
            session_log.info("[1/4] Preparando dispositivo (Wi-Fi, Private DNS, Dual SIM, Modo Aviao, APN)...")
            prep_ctx = prep_service.prepare(config=config, output_dir=out_dir)
            report.sim_initial = prep_ctx.sim_initial
            report.sim_actions = prep_ctx.sim_actions
            report.private_dns = prep_ctx.private_dns
            report.cellular_apn = prep_ctx.cellular_apn
            if prep_ctx.device_imei and not report.device.imei:
                report.device = replace(report.device, imei=prep_ctx.device_imei)

            if not active_msisdn:
                active_msisdn = (
                    prep_ctx.sim_initial.sim1_msisdn
                    if prep_ctx.sim_actions.target_slot == 1
                    else prep_ctx.sim_initial.sim2_msisdn
                )
                if active_msisdn:
                    new_out_dir = base_out_dir / _build_results_dirname(
                        msisdn_prefix=_sanitize_dirname(active_msisdn),
                        udid=udid_for_dir,
                        timestamp_tag=timestamp_tag,
                        include_udid=include_udid_in_dir,
                    )
                    if new_out_dir != out_dir and not new_out_dir.exists():
                        pkg_logger.removeHandler(run_log_handler)
                        run_log_handler.close()
                        out_dir.rename(new_out_dir)
                        out_dir = new_out_dir
                        run_log_handler = logging.FileHandler(out_dir / "run.log", encoding="utf-8")
                        run_log_handler.setFormatter(
                            logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")
                        )
                        run_log_handler.addFilter(_ThreadIdFilter(current_tid))
                        pkg_logger.addHandler(run_log_handler)
                        session_log.info("Pasta de resultados renomeada com MSISDN detectado: %s", out_dir)

            session_log.info("[2/4] Testando alcancabilidade dos servidores DNS: %s", list(config.dns_servers))
            report.dns_connectivity = dns_prober.check_servers(config.dns_servers, output_dir=out_dir)
            session_log.info("[3/4] Auditando %d aplicativo(s)...", len(config.apps))
            report.apps = nav_service.audit_apps(
                apps=config.apps,
                output_dir=out_dir,
                app_wait_seconds=config.app_wait_seconds,
                add_banner=config.add_banner,
            )
            session_log.info("[4/4] Auditando %d URL(s) no Google Chrome...", len(config.urls))
            report.chrome_urls = nav_service.audit_chrome_urls(
                urls=config.urls,
                output_dir=out_dir,
                block_ips=config.block_ips,
                page_wait_seconds=config.page_wait_seconds,
                add_banner=config.add_banner,
                save_ui_dumps=config.save_ui_dumps,
            )
        except MsisdnMismatchSkip as exc:
            session_log.warning("Saltando dispositivo: %s", exc)
            report.status = "SKIPPED"
            report.error = str(exc)
            rc = 0
        except (ApnRegistrationError, ValueError) as exc:
            session_log.error("Auditoria abortada: %s", exc)
            report.status = "ABORTED"
            report.error = str(exc)
            rc = 1
        except KeyboardInterrupt:
            session_log.warning("Auditoria interrompida pelo usuario (KeyboardInterrupt).")
            report.status = "INTERRUPTED"
            report.error = "Execucao interrompida pelo usuario (KeyboardInterrupt)"
            rc = 130
        finally:
            ctx_to_restore = prep_ctx or prep_service.last_context
            if ctx_to_restore is not None:
                session_log.info("Restaurando configuracoes originais do dispositivo...")
                prep_service.restore(ctx_to_restore)
                report.sim_initial = report.sim_initial or ctx_to_restore.sim_initial
                report.sim_actions = ctx_to_restore.sim_actions
                report.private_dns = report.private_dns or ctx_to_restore.private_dns
            if report.status != "SKIPPED":
                json_path, csv_path = self._report_writer.write(report, out_dir, active_msisdn=active_msisdn)
                session_log.info("Relatorios gravados: %s e %s", json_path, csv_path)
            pkg_logger.removeHandler(run_log_handler)
            run_log_handler.close()
            if report.status == "SKIPPED" and out_dir.exists():
                shutil.rmtree(out_dir, ignore_errors=True)

        return rc, report


def _sanitize_dirname(raw: str) -> str:
    cleaned = re.sub(r"[^0-9A-Za-z+_.-]+", "_", (raw or "").strip()).strip("._")
    return cleaned or "device"


def _build_results_dirname(
    msisdn_prefix: str,
    udid: str,
    timestamp_tag: str,
    include_udid: bool,
) -> str:
    if include_udid:
        return f"{msisdn_prefix}_{_sanitize_dirname(udid)}_results_{timestamp_tag}"
    return f"{msisdn_prefix}_results_{timestamp_tag}"


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()
