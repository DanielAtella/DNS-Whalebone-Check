"""Servico de dominio para selecao de slot Dual SIM por MSISDN/ICCID (BR-MIGRAR-002 / RN-02)."""

from __future__ import annotations

import logging
import re
from typing import Optional

from .models import SimInitialState


class SimSlotSelector:
    """Seleciona o slot SIM alvo (1 ou 2) com validacao de MSISDN e rejeicao de ICCID."""

    @staticmethod
    def normalize_msisdn(raw: str) -> str:
        return re.sub(r"\D+", "", raw or "")

    @classmethod
    def looks_like_iccid(cls, value: str) -> bool:
        digits = cls.normalize_msisdn(value)
        return len(digits) >= 15 and digits.startswith("89")

    @classmethod
    def is_valid_unmasked_msisdn(cls, value: str) -> bool:
        if not value:
            return False
        low = value.strip().lower()
        if low in ("null", "none", "unknown", '""', "''") or "*" in value or "[" in value:
            return False
        return len(cls.normalize_msisdn(value)) >= 7 and not cls.looks_like_iccid(value)

    @classmethod
    def msisdn_matches(cls, candidate: str, target: str) -> bool:
        """Compara MSISDNs ignorando formato; aceita match exato ou ultimos 9 digitos."""
        c_digits = cls.normalize_msisdn(candidate)
        t_digits = cls.normalize_msisdn(target)
        if not c_digits or not t_digits:
            return False
        if cls.looks_like_iccid(candidate) and not cls.looks_like_iccid(target):
            return False
        if c_digits == t_digits:
            return True
        if len(c_digits) >= 9 and len(t_digits) >= 9:
            return c_digits[-9:] == t_digits[-9:]
        return False

    def select_slot(
        self,
        initial: SimInitialState,
        target_msisdn: str = "",
        logger: Optional[logging.Logger] = None,
    ) -> int:
        target = (target_msisdn or "").strip()
        if not target:
            return 1

        sim1_msisdn = initial.sim1_msisdn if self.is_valid_unmasked_msisdn(initial.sim1_msisdn) else ""
        sim2_msisdn = initial.sim2_msisdn if self.is_valid_unmasked_msisdn(initial.sim2_msisdn) else ""

        if self.msisdn_matches(sim1_msisdn, target) or (
            self.looks_like_iccid(target) and self.msisdn_matches(initial.sim1_iccid, target)
        ):
            return 1

        if self.msisdn_matches(sim2_msisdn, target) or (
            self.looks_like_iccid(target) and self.msisdn_matches(initial.sim2_iccid, target)
        ):
            return 2

        if not sim1_msisdn and not sim2_msisdn:
            if logger is not None:
                logger.warning(
                    "Nao foi possivel ler MSISDN de SIM1/SIM2 (ocultado pelo SO/operadora). "
                    "Prosseguindo com SIM1 como padrao."
                )
            return 1

        raise ValueError(
            f"MSISDN alvo '{target}' nao corresponde ao SIM1 ({sim1_msisdn or '-'}) "
            f"nem ao SIM2 ({sim2_msisdn or '-'})."
        )
