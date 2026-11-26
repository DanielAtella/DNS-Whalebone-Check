"""Testes unitarios e de paridade (PARITY-02 / BR-MIGRAR-002) para SimSlotSelector."""

import unittest

from whalebone_check.domain.models import SimInitialState
from whalebone_check.domain.sim import SimSlotSelector


class TestSimSlotSelector(unittest.TestCase):
    def setUp(self) -> None:
        self.selector = SimSlotSelector()

    def test_matching_by_last_9_digits_selects_sim2(self) -> None:
        initial = SimInitialState(
            sim1_msisdn="11988887777",
            sim2_msisdn="+5511999998888",
        )
        slot = self.selector.select_slot(initial, target_msisdn="11999998888")
        self.assertEqual(slot, 2)

    def test_iccid_is_rejected_as_msisdn(self) -> None:
        iccid = "8955010000000000001"
        self.assertTrue(self.selector.looks_like_iccid(iccid))
        self.assertFalse(self.selector.is_valid_unmasked_msisdn(iccid))

    def test_masked_msisdn_is_rejected(self) -> None:
        self.assertFalse(self.selector.is_valid_unmasked_msisdn("+3519[****"))
        self.assertFalse(self.selector.is_valid_unmasked_msisdn("unknown"))

    def test_aborts_with_value_error_when_target_does_not_match_any_sim(self) -> None:
        initial = SimInitialState(
            sim1_msisdn="11911112222",
            sim2_msisdn="11933334444",
        )
        with self.assertRaises(ValueError):
            self.selector.select_slot(initial, target_msisdn="11999998888")

    def test_falls_back_to_slot_1_when_os_hides_both_msisdns(self) -> None:
        initial = SimInitialState(sim1_msisdn="", sim2_msisdn="")
        slot = self.selector.select_slot(initial, target_msisdn="11999998888")
        self.assertEqual(slot, 1)


if __name__ == "__main__":
    unittest.main()
