"""Servico de dominio para classificacao de risco de bypass DNS (BR-MIGRAR-001 / RN-01)."""

from __future__ import annotations

from typing import List, Tuple


class BypassRiskEvaluator:
    """Avalia o risco de bypass das politicas DNS/Whalebone a partir do Android e Chrome."""

    def evaluate(
        self,
        android_mode: str,
        android_specifier: str = "",
        chrome_secure_dns_state: str = "unknown",
    ) -> Tuple[str, str]:
        mode = (android_mode or "").strip().lower()
        spec = (android_specifier or "").strip()
        chrome_state = (chrome_secure_dns_state or "unknown").strip().lower()

        reasons: List[str] = []
        risk = "SAFE"

        if mode == "hostname":
            risk = "BYPASS_DETECTED"
            reasons.append(
                f"Android Private DNS ativo em modo estrito ('hostname': {spec or 'nao especificado'})"
            )
        elif mode in ("opportunistic", "null", ""):
            risk = "WARNING"
            reasons.append(
                f"Android Private DNS em modo '{mode or 'null'}' (Automatico - pode usar DoT se suportado)"
            )
        elif mode == "off":
            reasons.append("Android Private DNS desativado ('off')")
        else:
            risk = "UNKNOWN"
            reasons.append(f"Android Private DNS em estado desconhecido ('{mode}')")

        if chrome_state == "custom_provider":
            risk = "BYPASS_DETECTED"
            reasons.append("Chrome Secure DNS (DoH) configurado com provedor personalizado")
        elif chrome_state == "current_provider":
            if risk == "SAFE":
                risk = "WARNING"
            reasons.append("Chrome Secure DNS ativado com provedor atual (pode usar DoH)")
        elif chrome_state == "off":
            reasons.append("Chrome Secure DNS desativado")
        else:
            if risk == "SAFE":
                risk = "UNKNOWN"
            reasons.append("Chrome Secure DNS nao confirmado")

        return risk, "; ".join(reasons)
