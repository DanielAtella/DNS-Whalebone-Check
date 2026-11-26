"""Servico de dominio para classificacao de bloqueio Whalebone (BR-MIGRAR-006 / RN-06)."""

from __future__ import annotations

from typing import Iterable, List, Optional, Sequence, Tuple

from .models import EndpointProbeResult, UINode

SINKHOLE_IPS = frozenset({"0.0.0.0", "127.0.0.1", "::", "::1"})

BLOCK_KEYWORDS: Tuple[str, ...] = (
    "whalebone",
    "blocked",
    "bloqueado",
    "bloqueada",
    "access denied",
    "acesso negado",
    "site bloqueado",
    "malware",
    "phishing",
    "spam",
    "coinminer",
    "c2server",
    "policy",
    "política",
    "security",
    "segurança",
)

ERROR_KEYWORDS: Tuple[str, ...] = (
    "err_name_not_resolved",
    "err_connection_refused",
    "err_connection_timed_out",
    "err_internet_disconnected",
    "err_network_changed",
    "err_ssl",
    "err_cert_",
    "this site can't be reached",
    "não é possível aceder a este site",
    "não foi possível acessar esse site",
    "dns_probe_finished",
    "your connection is not private",
    "a sua ligação não é privada",
    "no internet",
    "sem ligação",
    "sem conexão",
    "can't connect",
    "try again",
    "tente novamente",
)

SECURITY_ERROR_HINTS: Tuple[str, ...] = (
    "your connection is not private",
    "a sua ligação não é privada",
    "sua conexão não é particular",
    "err_cert_",
    "err_ssl",
    "avançadas",
    "advanced",
    "back to safety",
    "voltar à segurança",
)

SINKHOLE_NOT_BLOCKED_PHRASES: Tuple[str, ...] = (
    "this site is not blocked",
    "nothing is blocked for you",
)

CHROME_SECURE_DNS_LABELS: Tuple[str, ...] = (
    "use secure dns",
    "usar dns seguro",
    "dns seguro",
    "secure dns",
)

CHROME_PRIVACY_LABELS: Tuple[str, ...] = (
    "privacy and security",
    "privacidade e segurança",
    "privacidade e seguranca",
)

DISMISS_POPUP_LABELS: Tuple[str, ...] = (
    "agora não",
    "agora nao",
    "not now",
    "no thanks",
    "no, thanks",
    "não, obrigado",
    "nao, obrigado",
    "não obrigado",
    "nao obrigado",
    "bloquear",
    "block",
    "dispensar",
    "dismiss",
    "entendi",
    "got it",
    "seguir",
    "continuar",
    "continue",
    "aceitar e continuar",
    "accept & continue",
    "sim, aceito",
    "yes, i'm in",
    "usar sem conta",
    "utilizar sem conta",
    "use without an account",
)

CHROME_CONTINUE_PREFIXES: Tuple[str, ...] = (
    "continuar como ",
    "continue as ",
    "prosseguir como ",
)

CHROME_CONTINUE_RESOURCE_IDS: Tuple[str, ...] = (
    "signin_fre_continue_button",
    "fre_bottom_group_primary_button",
)


class BlockingClassifier:
    """Classifica bloqueio Whalebone por texto de tela e telemetria de sonda on-device."""

    def is_sinkhole_ip(
        self,
        resolved_ips: Iterable[str],
        block_ips: Iterable[str] = (),
    ) -> bool:
        target_ips = set(SINKHOLE_IPS) | {ip.strip() for ip in block_ips if ip and ip.strip()}
        return any(ip.strip() in target_ips for ip in resolved_ips if ip)

    def is_security_error_text(self, text: str) -> bool:
        lower = (text or "").lower()
        return any(hint in lower for hint in SECURITY_ERROR_HINTS)

    def classify_screen_text(
        self,
        nodes: Sequence[UINode],
        exclude_host: str = "",
    ) -> Tuple[str, List[str], str]:
        """Classifica os textos visiveis na tela ignorando a barra de URL (evita falso positivo no dominio)."""
        texts = [
            node.label
            for node in nodes
            if node.label and "url_bar" not in (node.resource_id or "").lower()
        ]
        if not texts:
            return "UNKNOWN", [], ""
        return self.classify_raw_text(" | ".join(texts), exclude_host=exclude_host)

    def classify_raw_text(self, text: str, exclude_host: str = "") -> Tuple[str, List[str], str]:
        """Classifica texto bruto da tela, prevenindo falso positivo de pagina informativa ou hostname."""
        cleaned = (text or "").strip()
        if not cleaned:
            return "UNKNOWN", [], ""

        lower = cleaned.lower()
        snippet = cleaned[:240]

        if any(phrase in lower for phrase in SINKHOLE_NOT_BLOCKED_PHRASES):
            return "ALLOWED", ["sinkhole_unblocked_msg"], snippet

        # Remove o proprio hostname/URL antes de buscar palavras de bloqueio (ex: malware.test.attacker.online)
        match_target = lower
        if exclude_host:
            match_target = match_target.replace(exclude_host.lower(), "")

        matched_block = [kw for kw in BLOCK_KEYWORDS if kw in match_target]
        if matched_block:
            return "BLOCKED", matched_block, snippet

        matched_err = [kw for kw in ERROR_KEYWORDS if kw in lower]
        if matched_err:
            return "ERROR", matched_err, snippet

        return "ALLOWED", [], snippet

    def consolidate_url_result(
        self,
        ui_status: str,
        ui_keywords: Sequence[str],
        probe_result: Optional[EndpointProbeResult],
        block_ips: Iterable[str] = (),
    ) -> Tuple[str, List[str]]:
        """
        Consolida status final de URL no Chrome dando precedencia a sonda on-device
        quando resolve para sinkhole/block IP ou identifica bloqueio na resposta.
        """
        keywords = list(ui_keywords)

        if probe_result is not None:
            if self.is_sinkhole_ip(probe_result.resolved_ips, block_ips):
                if "sinkhole_ip" not in keywords:
                    keywords.append("sinkhole_ip")
                return "BLOCKED", keywords
            if probe_result.status == "BLOCKED":
                for kw in probe_result.matched_keywords:
                    if kw not in keywords:
                        keywords.append(kw)
                return "BLOCKED", keywords

        normalized_ui = (ui_status or "UNKNOWN").upper()
        if normalized_ui == "SINKHOLE_NOT_BLOCKED_MSG":
            return "ALLOWED", keywords
        return normalized_ui, keywords
