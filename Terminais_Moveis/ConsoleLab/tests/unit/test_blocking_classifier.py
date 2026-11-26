"""Testes unitarios e de paridade (PARITY-01 / BR-MIGRAR-006) para BlockingClassifier."""

import unittest

from whalebone_check.domain.classification import BlockingClassifier
from whalebone_check.domain.models import EndpointProbeResult, UINode


class TestBlockingClassifier(unittest.TestCase):
    def setUp(self) -> None:
        self.classifier = BlockingClassifier()

    def test_sinkhole_not_blocked_message_does_not_generate_false_positive(self) -> None:
        nodes = [UINode(text="Whalebone info: This site is not blocked for you.")]
        status, keywords, _ = self.classifier.classify_screen_text(nodes)
        self.assertEqual(status, "ALLOWED")
        self.assertIn("sinkhole_unblocked_msg", keywords)

    def test_block_keywords_take_precedence_over_error_keywords(self) -> None:
        nodes = [
            UINode(text="ERR_CONNECTION_REFUSED"),
            UINode(text="Acesso negado - Site bloqueado por politica"),
        ]
        status, keywords, _ = self.classifier.classify_screen_text(nodes)
        self.assertEqual(status, "BLOCKED")
        self.assertIn("acesso negado", keywords)

    def test_error_keywords_classified_as_error(self) -> None:
        nodes = [UINode(text="This site can't be reached - DNS_PROBE_FINISHED_NXDOMAIN")]
        status, keywords, _ = self.classifier.classify_screen_text(nodes)
        self.assertEqual(status, "ERROR")
        self.assertTrue(keywords)

    def test_sinkhole_ip_from_probe_overrides_allowed_ui(self) -> None:
        probe = EndpointProbeResult(
            url="https://malware.test",
            resolved_ips=["0.0.0.0"],
            status="BLOCKED",
        )
        final_status, keywords = self.classifier.consolidate_url_result(
            ui_status="ALLOWED",
            ui_keywords=[],
            probe_result=probe,
            block_ips=["198.51.100.10"],
        )
        self.assertEqual(final_status, "BLOCKED")
        self.assertIn("sinkhole_ip", keywords)

    def test_custom_block_ip_from_probe_overrides_allowed_ui(self) -> None:
        probe = EndpointProbeResult(
            url="https://phishing.test",
            resolved_ips=["198.51.100.10"],
            status="LOADED",
        )
        final_status, keywords = self.classifier.consolidate_url_result(
            ui_status="ALLOWED",
            ui_keywords=[],
            probe_result=probe,
            block_ips=["198.51.100.10"],
        )
        self.assertEqual(final_status, "BLOCKED")
        self.assertIn("sinkhole_ip", keywords)

    def test_hostname_containing_block_keyword_does_not_cause_false_positive_on_disconnect(self) -> None:
        nodes = [
            UINode(text="malware.test.attacker.online", resource_id="com.android.chrome:id/url_bar"),
            UINode(text="malware.test.attacker.online"),
            UINode(text="ERR_INTERNET_DISCONNECTED"),
            UINode(text="Sem ligação à Internet"),
        ]
        status, keywords, _ = self.classifier.classify_screen_text(
            nodes,
            exclude_host="malware.test.attacker.online",
        )
        self.assertEqual(status, "ERROR")
        self.assertIn("err_internet_disconnected", keywords)

    def test_security_error_detection(self) -> None:
        self.assertTrue(self.classifier.is_security_error_text("Your connection is not private"))
        self.assertTrue(self.classifier.is_security_error_text("A sua ligação não é privada"))
        self.assertFalse(self.classifier.is_security_error_text("Welcome to Example Domain"))


if __name__ == "__main__":
    unittest.main()
