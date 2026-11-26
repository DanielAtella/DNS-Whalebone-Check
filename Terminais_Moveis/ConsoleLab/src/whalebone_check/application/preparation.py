"""Casos de uso de preparacao de dispositivo: Wi-Fi, Private DNS, Dual SIM, Aviao e APN."""

from __future__ import annotations

import logging
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from ..domain.bypass import BypassRiskEvaluator
from ..domain.models import (
    ApnRegistrationError,
    AuditConfig,
    CellularApnTelemetry,
    MsisdnMismatchSkip,
    PrivateDNSStatus,
    SimActionResult,
    SimInitialState,
    UINode,
)
from ..domain.sim import SimSlotSelector
from ..ports.device import DeviceBackend
from ..ports.reporting import EvidenceRenderer

APN_WAIT_MILESTONES: Tuple[int, ...] = (5, 15, 45, 120, 300)

SIM_SETTINGS_COMPONENTS: Tuple[str, ...] = (
    "com.samsung.android.app.telephonyui/.netsettings.ui.simcardmanager.SimCardMgrActivity",
)

SIM_SETTINGS_ACTIONS: Tuple[str, ...] = (
    "android.settings.WIRELESS_SETTINGS",
    "android.settings.NETWORK_OPERATOR_SETTINGS",
    "android.settings.SETTINGS",
)

SIM_MENU_LABELS: Tuple[str, ...] = (
    "gestor sim",
    "gestor de sim",
    "gestor de cartões sim",
    "gestor de cartoes sim",
    "gerenciador de sim",
    "sim manager",
    "sim card manager",
    "sim cards",
    "cartões sim",
    "cartoes sim",
    "redes móveis",
    "redes moveis",
    "mobile networks",
    "connections",
    "ligaçoes",
    "ligações",
    "conexões",
)


@dataclass
class PreparationContext:
    """Snapshot do estado alterado para restauracao seletiva em finally (BR-MIGRAR-003)."""

    sim_initial: SimInitialState
    sim_actions: SimActionResult
    private_dns: PrivateDNSStatus
    cellular_apn: Optional[CellularApnTelemetry] = None
    previous_wifi_enabled: Optional[bool] = None
    previous_dns_mode: Optional[str] = None
    previous_dns_specifier: Optional[str] = None
    device_imei: str = ""


class ApnRegistrationWaiter:
    """Espera escalonada de registro na APN e conectividade internet (BR-MIGRAR-004 / BR-MIGRAR-013)."""

    def __init__(
        self,
        backend: DeviceBackend,
        evidence_renderer: Optional[EvidenceRenderer] = None,
        sleep_fn: Callable[[float], None] = time.sleep,
        milestones: Sequence[int] = APN_WAIT_MILESTONES,
        logger: Optional[logging.Logger] = None,
    ) -> None:
        self._backend = backend
        self._evidence_renderer = evidence_renderer
        self._sleep = sleep_fn
        self._milestones = tuple(milestones)
        self._log = logger or logging.getLogger(__name__)

    def read_apn_telemetry(self, expected_dns_servers: Sequence[str] = ()) -> CellularApnTelemetry:
        telemetry = CellularApnTelemetry()
        if not self._backend.shell_supported:
            telemetry.internet_connected = True
            return telemetry

        rc_conn, out_conn, _ = self._backend.shell("dumpsys connectivity", timeout=20)
        if rc_conn == 0 and out_conn:
            apn_match = re.search(r"extra:\s*([^\s,}\]]+)", out_conn, flags=re.IGNORECASE)
            if apn_match:
                telemetry.apn_name = apn_match.group(1).strip()
            iface_match = re.search(r"InterfaceName:\s*([^\s,}\]]+)", out_conn)
            if iface_match:
                telemetry.interface = iface_match.group(1).strip()

            link_match = re.search(r"LinkAddresses:\s*\[([^\]]+)\]", out_conn)
            if link_match:
                ipv4s = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", link_match.group(1))
            else:
                ipv4s = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", out_conn)
            telemetry.ipv4_addresses = list(
                dict.fromkeys(ip for ip in ipv4s if not ip.startswith("127.") and ip != "0.0.0.0")
            )

            dns_block = re.search(r"DnsAddresses:\s*\[([^\]]+)\]", out_conn)
            if dns_block:
                dns_from_conn = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", dns_block.group(1))
                telemetry.dns_addresses = list(dict.fromkeys(dns_from_conn))

            telemetry.raw_details = out_conn[:400]

        dns_addrs: List[str] = list(telemetry.dns_addresses)
        for prop in ("net.dns1", "net.dns2", "net.dns3", "net.dns4"):
            rc_p, out_p, _ = self._backend.shell(f"getprop {prop}", timeout=10)
            val = (out_p or "").strip()
            if rc_p == 0 and val and val not in dns_addrs:
                dns_addrs.append(val)
        telemetry.dns_addresses = dns_addrs

        if expected_dns_servers and dns_addrs:
            expected = set(expected_dns_servers)
            telemetry.dns_match_state = "MATCH" if any(d in expected for d in dns_addrs) else "MISMATCH"
        elif dns_addrs:
            telemetry.dns_match_state = "DETECTED"

        telemetry.internet_connected = self.check_internet_connectivity()
        return telemetry

    def check_internet_connectivity(self) -> bool:
        """Verifica conectividade internet no dispositivo; fallback otimista se shell indisponivel (BR-MIGRAR-013)."""
        if not self._backend.shell_supported:
            return True
        rc, _, _ = self._backend.shell("toybox timeout 3 ping -c 1 -W 2 8.8.8.8", timeout=10)
        return rc == 0

    def wait(
        self,
        output_dir: Path,
        expected_dns_servers: Sequence[str] = (),
        allow_missing_apn: bool = False,
    ) -> CellularApnTelemetry:
        elapsed = 0
        last_telemetry = CellularApnTelemetry()

        for milestone in self._milestones:
            wait_delta = max(0, milestone - elapsed)
            if wait_delta > 0:
                self._log.info(
                    "Aguardando registro na APN (marco %ss de %ss; pausa de %ss)...",
                    milestone,
                    self._milestones[-1],
                    wait_delta,
                )
                self._sleep(wait_delta)
                elapsed = milestone

            last_telemetry = self.read_apn_telemetry(expected_dns_servers)
            self._log.info(
                "APN marco %ss: apn=%s iface=%s ipv4=%s dns=%s internet=%s",
                elapsed,
                last_telemetry.apn_name or "-",
                last_telemetry.interface or "-",
                last_telemetry.ipv4_addresses or [],
                last_telemetry.dns_addresses or [],
                last_telemetry.internet_connected,
            )
            if last_telemetry.is_registered and last_telemetry.internet_connected:
                self._log.info("APN registrada com sucesso em %ss.", elapsed)
                return last_telemetry
            if allow_missing_apn:
                self._log.warning(
                    "Prosseguindo em %ss devido a --allow-missing-apn (apn=%s, ipv4=%s, internet=%s).",
                    elapsed,
                    last_telemetry.apn_name or "-",
                    last_telemetry.ipv4_addresses or [],
                    last_telemetry.internet_connected,
                )
                return last_telemetry

        card_path = output_dir / "screenshots" / "03c_apn_registration_failed.png"
        if self._evidence_renderer is not None:
            self._evidence_renderer.render_evidence_card(
                dest_path=card_path,
                title="Falha no Registro da APN",
                status="ERROR",
                lines=[
                    f"Tempo esgotado apos {self._milestones[-1] if self._milestones else 0}s",
                    f"APN detectada: {last_telemetry.apn_name or 'nenhuma'}",
                    f"IPv4: {', '.join(last_telemetry.ipv4_addresses) or 'nenhum'}",
                    f"Internet conectada: {last_telemetry.internet_connected}",
                ],
                subtitle="03c_apn_registration_failed",
            )
        else:
            card_path.parent.mkdir(parents=True, exist_ok=True)
            card_path.write_bytes(b"")

        raise ApnRegistrationError(
            f"Dispositivo nao concluiu registro na APN/internet apos {self._milestones[-1] if self._milestones else 0}s."
        )


class DevicePreparationService:
    """Orquestra isolamento celular, Dual SIM, Private DNS, Modo Aviao e restauracao segura."""

    def __init__(
        self,
        backend: DeviceBackend,
        sim_selector: SimSlotSelector,
        bypass_evaluator: BypassRiskEvaluator,
        apn_waiter: ApnRegistrationWaiter,
        ui_xml_parser: Optional[Callable[[str], List[UINode]]] = None,
        sleep_fn: Callable[[float], None] = time.sleep,
        logger: Optional[logging.Logger] = None,
    ) -> None:
        self._backend = backend
        self._sim_selector = sim_selector
        self._bypass_evaluator = bypass_evaluator
        self._apn_waiter = apn_waiter
        self._parse_ui_xml = ui_xml_parser
        self._sleep = sleep_fn
        self._log = logger or logging.getLogger(__name__)
        self.last_context: Optional[PreparationContext] = None

    def read_private_dns_settings(self) -> Tuple[str, str]:
        if not self._backend.shell_supported:
            return "unknown", ""
        _, mode_out, _ = self._backend.shell("settings get global private_dns_mode", timeout=10)
        _, spec_out, _ = self._backend.shell("settings get global private_dns_specifier", timeout=10)
        mode = (mode_out or "").strip()
        spec = (spec_out or "").strip()
        if spec.lower() == "null":
            spec = ""
        return mode or "null", spec

    def read_wifi_enabled(self) -> Optional[bool]:
        if not self._backend.shell_supported:
            return None
        rc, out, _ = self._backend.shell("settings get global wifi_on", timeout=10)
        if rc != 0:
            return None
        val = (out or "").strip()
        if val in ("1", "true", "True"):
            return True
        if val in ("0", "false", "False"):
            return False
        return None

    def inspect_sim_state(self) -> SimInitialState:
        state = SimInitialState(detection_method="shell" if self._backend.shell_supported else "unknown")
        if not self._backend.shell_supported:
            return state

        _, airplane_out, _ = self._backend.shell("settings get global airplane_mode_on", timeout=10)
        if airplane_out.strip() in ("0", "1"):
            state.airplane_mode_enabled = airplane_out.strip() == "1"

        _, siminfo_out, _ = self._backend.shell("content query --uri content://telephony/siminfo", timeout=15)
        if siminfo_out:
            for line in siminfo_out.splitlines():
                slot_match = re.search(r"sim_id=(\d+)", line)
                num_match = re.search(r"number=([^,\s]+)", line)
                iccid_match = re.search(r"icc_id=([^,\s]+)", line)
                if not slot_match:
                    continue
                slot_idx = int(slot_match.group(1))
                num = num_match.group(1).strip() if num_match else ""
                iccid = iccid_match.group(1).strip() if iccid_match else ""
                if slot_idx == 0:
                    state.sim1_enabled = True
                    if self._sim_selector.is_valid_unmasked_msisdn(num):
                        state.sim1_msisdn = num
                    state.sim1_iccid = iccid
                elif slot_idx == 1:
                    state.sim2_enabled = True
                    if self._sim_selector.is_valid_unmasked_msisdn(num):
                        state.sim2_msisdn = num
                    state.sim2_iccid = iccid

        if not state.sim1_enabled and not state.sim2_enabled:
            _, isub_out, _ = self._backend.shell("dumpsys isub", timeout=15)
            for line in (isub_out or "").splitlines():
                slot_m = re.search(r"simSlotIndex=(\d+)", line)
                if not slot_m:
                    continue
                slot_idx = int(slot_m.group(1))
                num_m = re.search(r"number=([^\s,\]]+)", line)
                iccid_m = re.search(r"iccId=([^\s,\]]+)", line)
                num = num_m.group(1).strip() if num_m else ""
                iccid = iccid_m.group(1).strip() if iccid_m else ""
                if slot_idx == 0:
                    state.sim1_enabled = True
                    if not state.sim1_msisdn and self._sim_selector.is_valid_unmasked_msisdn(num):
                        state.sim1_msisdn = num
                    state.sim1_iccid = state.sim1_iccid or iccid
                elif slot_idx == 1:
                    state.sim2_enabled = True
                    if not state.sim2_msisdn and self._sim_selector.is_valid_unmasked_msisdn(num):
                        state.sim2_msisdn = num
                    state.sim2_iccid = state.sim2_iccid or iccid

        if (not state.sim1_msisdn and not state.sim2_msisdn) and self._parse_ui_xml is not None:
            ui_s1, ui_s2 = self._read_sim_msisdns_from_ui()
            state.sim1_msisdn = state.sim1_msisdn or ui_s1
            state.sim2_msisdn = state.sim2_msisdn or ui_s2
            if (ui_s1 or ui_s2) and state.detection_method == "unknown":
                state.detection_method = "ui"

        return state

    def _read_sim_msisdns_from_ui(self) -> Tuple[str, str]:
        if self._parse_ui_xml is None:
            return "", ""
        try:
            launch_cmds = [f"am start -n {comp}" for comp in SIM_SETTINGS_COMPONENTS] + [
                f"am start -a {action}" for action in SIM_SETTINGS_ACTIONS
            ]
            for launch_cmd in launch_cmds:
                if self._backend.shell_supported:
                    rc, out, _ = self._backend.shell(launch_cmd, timeout=10)
                    if rc != 0 or "Error type" in (out or ""):
                        continue
                    self._sleep(1.5)
                nodes = self._parse_ui_xml(self._backend.dump_ui_xml())
                s1, s2 = self._parse_sim_msisdns_from_nodes(nodes)
                if s1 or s2:
                    return s1, s2
                menu = next((n for n in nodes if n.label.lower() in SIM_MENU_LABELS), None)
                if menu is not None:
                    self._backend.tap(*menu.center)
                    self._sleep(1.5)
                    nodes = self._parse_ui_xml(self._backend.dump_ui_xml())
                    s1, s2 = self._parse_sim_msisdns_from_nodes(nodes)
                    if s1 or s2:
                        return s1, s2
        except Exception as exc:  # pragma: no cover - defensive
            self._log.debug("Fallback UI para MSISDN falhou: %s", exc)
        return "", ""

    def _parse_sim_msisdns_from_nodes(self, nodes: Sequence[UINode]) -> Tuple[str, str]:
        phone_re = re.compile(r"(\+?\d[\d\s\-\.\(\)]{6,25}\d)")
        anchor1 = next((n for n in nodes if n.label.lower() in ("sim 1", "sim1")), None)
        anchor2 = next((n for n in nodes if n.label.lower() in ("sim 2", "sim2")), None)
        anchors = [(s, a) for s, a in ((1, anchor1), (2, anchor2)) if a is not None]
        if not anchors:
            return "", ""

        sim1_msisdn = ""
        sim2_msisdn = ""
        best_score: Dict[int, Tuple[int, float]] = {1: (0, float("inf")), 2: (0, float("inf"))}

        for node in nodes:
            if not node.label:
                continue
            for match in phone_re.finditer(node.label):
                num = re.sub(r"[\s\-\.\(\)]+", "", match.group(1))
                digits = self._sim_selector.normalize_msisdn(num)
                if len(digits) < 9 or self._sim_selector.looks_like_iccid(num):
                    continue
                nx, ny = node.center
                best_slot: Optional[int] = None
                min_dist = float("inf")
                for slot, anch in anchors:
                    ax, ay = anch.center
                    _, ay1, _, ay2 = anch.bounds
                    if ny < ay1 - 100 or ny > ay2 + 450:
                        continue
                    dist = ((nx - ax) ** 2 + (ny - ay) ** 2) ** 0.5
                    if dist < min_dist:
                        min_dist = dist
                        best_slot = slot
                if best_slot is not None:
                    prev_len, prev_dist = best_score[best_slot]
                    if len(digits) > prev_len or (len(digits) == prev_len and min_dist < prev_dist):
                        best_score[best_slot] = (len(digits), min_dist)
                        if best_slot == 1:
                            sim1_msisdn = num
                        else:
                            sim2_msisdn = num
        return sim1_msisdn, sim2_msisdn

    def read_device_imei(self) -> str:
        """Coleta o IMEI do aparelho via shell (iphonesubinfo) com fallback via UI de Sobre o telefone."""
        if self._backend.shell_supported:
            _, parcel_out, _ = self._backend.shell("service call iphonesubinfo 1", timeout=10)
            imei = self._parse_imei_from_parcel(parcel_out)
            if imei:
                return imei

            _, iph_out, _ = self._backend.shell("dumpsys iphonesubinfo", timeout=10)
            m = re.search(r"Device ID\s*=\s*(\d{14,17})", iph_out or "", re.IGNORECASE)
            if m:
                return m.group(1)

        if self._parse_ui_xml is not None:
            try:
                if self._backend.shell_supported:
                    self._backend.shell("am start -a android.settings.DEVICE_INFO_SETTINGS", timeout=10)
                    self._sleep(1.5)
                nodes = self._parse_ui_xml(self._backend.dump_ui_xml())
                imei_re = re.compile(r"\b(\d{14,17})\b")
                for node in nodes:
                    if not node.label:
                        continue
                    m = imei_re.search(node.label)
                    if m and not self._sim_selector.looks_like_iccid(m.group(1)):
                        return m.group(1)
            except Exception as exc:  # pragma: no cover - defensive
                self._log.debug("Fallback UI para IMEI falhou: %s", exc)
        return ""

    @staticmethod
    def _parse_imei_from_parcel(parcel_output: str) -> str:
        if not parcel_output or "Parcel(" not in parcel_output:
            return ""
        ascii_parts = re.findall(r"'([^']*)'", parcel_output)
        if not ascii_parts:
            return ""
        joined = "".join(ascii_parts).replace(".", "")
        m = re.search(r"\b(\d{14,17})\b", joined)
        return m.group(1) if m else ""

    def prepare(
        self,
        config: AuditConfig,
        output_dir: Path,
        sim_initial_override: Optional[SimInitialState] = None,
    ) -> PreparationContext:
        sim_initial = sim_initial_override or self.inspect_sim_state()
        device_imei = self.read_device_imei()
        sim_actions = SimActionResult()

        prev_wifi = self.read_wifi_enabled()
        prev_dns_mode, prev_dns_spec = self.read_private_dns_settings()
        risk, reason = self._bypass_evaluator.evaluate(
            android_mode=prev_dns_mode,
            android_specifier=prev_dns_spec,
            chrome_secure_dns_state="unknown",
        )
        private_dns = PrivateDNSStatus(
            android_mode=prev_dns_mode,
            android_specifier=prev_dns_spec,
            chrome_secure_dns_state="unknown",
            bypass_risk=risk,
            reason=reason,
        )

        ctx = PreparationContext(
            sim_initial=sim_initial,
            sim_actions=sim_actions,
            private_dns=private_dns,
            previous_wifi_enabled=prev_wifi,
            previous_dns_mode=prev_dns_mode,
            previous_dns_specifier=prev_dns_spec,
            device_imei=device_imei,
        )
        self.last_context = ctx

        # 1. Selecionar slot SIM alvo (lanca ValueError se MSISDN nao corresponder)
        self._log.info(
            "Estado inicial: Wi-Fi=%s | PrivateDNS=%s (%s) | Risco=%s | IMEI=%s | "
            "SIM1=%s (MSISDN=%s, ICCID=%s) | SIM2=%s (MSISDN=%s, ICCID=%s)",
            prev_wifi,
            prev_dns_mode,
            prev_dns_spec or "-",
            risk,
            device_imei or "-",
            sim_initial.sim1_enabled,
            sim_initial.sim1_msisdn or "-",
            sim_initial.sim1_iccid or "-",
            sim_initial.sim2_enabled,
            sim_initial.sim2_msisdn or "-",
            sim_initial.sim2_iccid or "-",
        )
        target_msisdn = (config.target_msisdn or "").strip()
        if target_msisdn and not sim_initial.sim1_msisdn and not sim_initial.sim2_msisdn:
            raise MsisdnMismatchSkip(
                f"Nenhum MSISDN coletado no dispositivo para validar TARGET_MSISDN='{target_msisdn}'."
            )
        try:
            target_slot = self._sim_selector.select_slot(
                sim_initial,
                target_msisdn=target_msisdn,
                logger=self._log,
            )
        except ValueError as exc:
            if target_msisdn:
                raise MsisdnMismatchSkip(str(exc)) from exc
            raise
        sim_actions.target_slot = target_slot
        self._log.info("Slot SIM alvo selecionado: SIM%d", target_slot)

        # 2. Desabilitar Wi-Fi condicionalmente
        if not config.keep_wifi and prev_wifi is True and self._backend.shell_supported:
            self._log.info("Desabilitando Wi-Fi para isolar rede celular...")
            self._backend.shell("svc wifi disable", timeout=15)
            sim_actions.wifi_changed = True
            sim_actions.actions.append("wifi_disabled")

        # 3. Desabilitar Private DNS temporariamente (BR-MIGRAR-010)
        if config.disable_private_dns and prev_dns_mode.lower() != "off" and self._backend.shell_supported:
            self._log.info("Desabilitando Private DNS temporariamente (modo anterior=%s)...", prev_dns_mode)
            self._backend.shell("settings put global private_dns_mode off", timeout=15)
            sim_actions.dns_changed = True
            sim_actions.actions.append("private_dns_off")

        # 4. Isolar SIM alvo e forcar dados moveis nele
        want_sim1 = target_slot == 1
        want_sim2 = target_slot == 2
        if self._backend.shell_supported:
            if sim_initial.sim1_enabled is not None and sim_initial.sim1_enabled != want_sim1:
                self._log.info("Alterando SIM1 -> %s...", "ON" if want_sim1 else "OFF")
                self._set_sim_slot(slot=1, enabled=want_sim1)
                sim_actions.sim1_changed = True
                sim_actions.actions.append(f"sim1_{'on' if want_sim1 else 'off'}")
            if sim_initial.sim2_enabled is not None and sim_initial.sim2_enabled != want_sim2:
                self._log.info("Alterando SIM2 -> %s...", "ON" if want_sim2 else "OFF")
                self._set_sim_slot(slot=2, enabled=want_sim2)
                sim_actions.sim2_changed = True
                sim_actions.actions.append(f"sim2_{'on' if want_sim2 else 'off'}")

            self._force_mobile_data_on_target_sim(target_slot=target_slot, sim_actions=sim_actions)

        # 5. Ciclo Modo Aviao (4s ON / 10s OFF - BR-MIGRAR-003)
        if self._backend.shell_supported:
            self._log.info("Executando ciclo Modo Aviao (4s ON / 10s OFF)...")
            self._set_airplane_mode(True)
            sim_actions.airplane_enabled = True
            sim_actions.actions.append("airplane_on")
            self._sleep(4)
            self._set_airplane_mode(False)
            sim_actions.airplane_enabled = False
            sim_actions.actions.append("airplane_off")
            self._sleep(10)

        # 6. Aguardar registro na APN e conectividade internet (BR-MIGRAR-004)
        ctx.cellular_apn = self._apn_waiter.wait(
            output_dir=output_dir,
            expected_dns_servers=config.dns_servers,
            allow_missing_apn=config.allow_missing_apn,
        )
        return ctx

    def restore(self, ctx: PreparationContext) -> None:
        """Restaura exclusivamente os recursos alterados na preparacao (BR-MIGRAR-003 / PARITY-02)."""
        actions = ctx.sim_actions
        if not self._backend.shell_supported:
            return

        restored = True
        try:
            if actions.airplane_enabled:
                self._set_airplane_mode(False)
                actions.airplane_enabled = False
                actions.actions.append("airplane_restored_off")
        except Exception as exc:  # pragma: no cover - defensive
            restored = False
            actions.errors.append(f"airplane_restore_error: {exc}")

        try:
            if actions.sim1_changed and ctx.sim_initial.sim1_enabled is not None:
                self._set_sim_slot(slot=1, enabled=ctx.sim_initial.sim1_enabled)
                actions.actions.append("sim1_restored")
            if actions.sim2_changed and ctx.sim_initial.sim2_enabled is not None:
                self._set_sim_slot(slot=2, enabled=ctx.sim_initial.sim2_enabled)
                actions.actions.append("sim2_restored")
        except Exception as exc:
            restored = False
            actions.errors.append(f"sim_restore_error: {exc}")

        try:
            if actions.dns_changed:
                prev_mode = (ctx.previous_dns_mode or "").strip()
                if prev_mode and prev_mode.lower() != "null":
                    self._backend.shell(f"settings put global private_dns_mode {prev_mode}", timeout=15)
                else:
                    self._backend.shell("settings delete global private_dns_mode", timeout=15)
                if ctx.previous_dns_specifier:
                    self._backend.shell(
                        f"settings put global private_dns_specifier {ctx.previous_dns_specifier}",
                        timeout=15,
                    )
                actions.actions.append("private_dns_restored")
        except Exception as exc:
            restored = False
            actions.errors.append(f"dns_restore_error: {exc}")

        try:
            if actions.wifi_changed and ctx.previous_wifi_enabled is True:
                self._backend.shell("svc wifi enable", timeout=15)
                actions.actions.append("wifi_restored")
                if ctx.cellular_apn is not None:
                    ctx.cellular_apn.wifi_restored = True
        except Exception as exc:
            restored = False
            actions.errors.append(f"wifi_restore_error: {exc}")

        actions.restored_successfully = restored

    def _set_sim_slot(self, slot: int, enabled: bool) -> None:
        state_val = "1" if enabled else "0"
        rc, _, _ = self._backend.shell(
            f"cmd phone set-sim-power-state-for-slot {slot - 1} {state_val}",
            timeout=15,
        )
        self._backend.shell(f"settings put global phone{slot}_on {state_val}", timeout=10)
        if rc != 0 and self._parse_ui_xml is not None:
            self._set_sim_slot_via_ui(slot=slot, enabled=enabled)

    def _set_sim_slot_via_ui(self, slot: int, enabled: bool) -> None:
        if self._parse_ui_xml is None:
            return
        nodes = self._open_sim_settings_nodes()
        labels = ("sim 1", "sim1") if slot == 1 else ("sim 2", "sim2")
        anchor = next((n for n in nodes if n.label.lower() in labels), None)
        if anchor is None:
            return
        _, ay1, _, ay2 = anchor.bounds
        ay_center = (ay1 + ay2) // 2
        switch_node = min(
            (
                n
                for n in nodes
                if ("switch" in (n.class_name or "").lower() or "switch" in (n.resource_id or "").lower())
                and abs(((n.bounds[1] + n.bounds[3]) // 2) - ay_center) <= 180
            ),
            key=lambda n: abs(((n.bounds[1] + n.bounds[3]) // 2) - ay_center),
            default=None,
        )
        if switch_node is not None and switch_node.checked is not None and switch_node.checked != enabled:
            self._backend.tap(*switch_node.center)
            self._sleep(1.0)
            confirm_nodes = self._parse_ui_xml(self._backend.dump_ui_xml())
            confirm_btn = next(
                (
                    n
                    for n in confirm_nodes
                    if n.label.lower() in ("desativar", "ativar", "disable", "enable", "ok", "sim", "yes")
                    and n.clickable
                ),
                None,
            )
            if confirm_btn is not None:
                self._backend.tap(*confirm_btn.center)
                self._sleep(1.5)

    def _force_mobile_data_on_target_sim(self, target_slot: int, sim_actions: SimActionResult) -> None:
        self._log.info("Forcando dados moveis ativos no SIM%d...", target_slot)
        self._backend.shell("svc data enable", timeout=15)
        sim_actions.actions.append(f"mobile_data_sim{target_slot}")
        if self._parse_ui_xml is None:
            return
        try:
            nodes = self._open_sim_settings_nodes()
            data_row = next(
                (n for n in nodes if n.label.lower() in ("dados móveis", "dados moveis", "mobile data")),
                None,
            )
            if data_row is None:
                return
            _, dy1, _, dy2 = data_row.bounds
            target_label = f"sim {target_slot}"
            already_set = any(
                n.label.lower() == target_label
                and dy1 - 40 <= ((n.bounds[1] + n.bounds[3]) // 2) <= dy2 + 120
                for n in nodes
            )
            if already_set:
                return
            self._backend.tap(*data_row.center)
            self._sleep(1.0)
            choice_nodes = self._parse_ui_xml(self._backend.dump_ui_xml())
            sim_choice = next(
                (n for n in choice_nodes if n.label.lower() in (target_label, f"sim{target_slot}")),
                None,
            )
            if sim_choice is not None:
                self._backend.tap(*sim_choice.center)
                self._sleep(1.0)
        except Exception as exc:  # pragma: no cover - defensive
            self._log.debug("Ajuste de dados moveis via UI falhou: %s", exc)

    def _open_sim_settings_nodes(self) -> List[UINode]:
        if self._parse_ui_xml is None:
            return []
        launch_cmds = [f"am start -n {comp}" for comp in SIM_SETTINGS_COMPONENTS] + [
            f"am start -a {action}" for action in SIM_SETTINGS_ACTIONS
        ]
        for cmd in launch_cmds:
            rc, out, _ = self._backend.shell(cmd, timeout=10)
            if rc != 0 or "Error type" in (out or ""):
                continue
            self._sleep(1.0)
            nodes = self._parse_ui_xml(self._backend.dump_ui_xml())
            if any(n.label.lower() in ("sim 1", "sim1", "sim 2", "sim2") for n in nodes):
                return nodes
            menu = next((n for n in nodes if n.label.lower() in SIM_MENU_LABELS), None)
            if menu is not None:
                self._backend.tap(*menu.center)
                self._sleep(1.0)
                return self._parse_ui_xml(self._backend.dump_ui_xml())
        return []

    def _set_airplane_mode(self, enabled: bool) -> None:
        action = "enable" if enabled else "disable"
        rc, _, _ = self._backend.shell(f"cmd connectivity airplane-mode {action}", timeout=15)
        if rc != 0:
            val = "1" if enabled else "0"
            self._backend.shell(f"settings put global airplane_mode_on {val}", timeout=15)
            self._backend.shell(
                f"am broadcast -a android.intent.action.AIRPLANE_MODE --ez state {'true' if enabled else 'false'}",
                timeout=15,
            )
