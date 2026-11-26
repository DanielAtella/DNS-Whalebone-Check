"""Testes unitarios e de paridade (PARITY-01 / BR-MIGRAR-001) para BypassRiskEvaluator."""

import unittest

from whalebone_check.domain.bypass import BypassRiskEvaluator


class TestBypassRiskEvaluator(unittest.TestCase):
    def setUp(self) -> None:
        self.evaluator = BypassRiskEvaluator()

    def test_bypass_detected_when_android_mode_is_hostname(self) -> None:
        risk, reason = self.evaluator.evaluate(
            android_mode="hostname",
            android_specifier="dns.google",
            chrome_secure_dns_state="off",
        )
        self.assertEqual(risk, "BYPASS_DETECTED")
        self.assertIn("dns.google", reason)

    def test_bypass_detected_when_chrome_uses_custom_provider(self) -> None:
        risk, _ = self.evaluator.evaluate(
            android_mode="off",
            android_specifier="",
            chrome_secure_dns_state="custom_provider",
        )
        self.assertEqual(risk, "BYPASS_DETECTED")

    def test_safe_only_when_both_android_and_chrome_are_off(self) -> None:
        risk, _ = self.evaluator.evaluate(
            android_mode="off",
            android_specifier="",
            chrome_secure_dns_state="off",
        )
        self.assertEqual(risk, "SAFE")

    def test_warning_when_android_is_opportunistic_or_null(self) -> None:
        for mode in ("opportunistic", "null", ""):
            risk, _ = self.evaluator.evaluate(
                android_mode=mode,
                android_specifier="",
                chrome_secure_dns_state="off",
            )
            self.assertEqual(risk, "WARNING", f"Expected WARNING for mode={mode!r}")

    def test_warning_when_chrome_is_current_provider(self) -> None:
        risk, _ = self.evaluator.evaluate(
            android_mode="off",
            android_specifier="",
            chrome_secure_dns_state="current_provider",
        )
        self.assertEqual(risk, "WARNING")

    def test_unknown_when_android_mode_is_unknown(self) -> None:
        risk, _ = self.evaluator.evaluate(
            android_mode="unknown",
            android_specifier="",
            chrome_secure_dns_state="off",
        )
        self.assertEqual(risk, "UNKNOWN")


if __name__ == "__main__":
    unittest.main()
