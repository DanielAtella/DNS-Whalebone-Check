"""Adaptador de inspeção TLS em duas passadas (TLSv1.3 -> fallback TLSv1.2)."""

from __future__ import annotations

import datetime
import hashlib
import os
import re
import shutil
import socket
import ssl
import subprocess
import tempfile
from pathlib import Path
from typing import Tuple

from dns_whalebone_check.domain.models import TlsInspectionResult

TLS_TIMEOUT = 10


def _extract_cert_info(der_cert: bytes) -> Tuple[str, str, str]:
    """Extrai (Subject CN, Issuer CN, Data de Expiração) via _ssl ou openssl."""
    cert_cn = "N/A"
    issuer_cn = "N/A"
    cert_expires = "N/A"

    pem_data = ssl.DER_cert_to_PEM_cert(der_cert)
    try:
        decode_fn = getattr(ssl._ssl, "_test_decode_cert", None)  # type: ignore[attr-defined]
        if decode_fn is not None:
            with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False, encoding="utf-8") as tf:
                tf.write(pem_data)
                tmp_pem_path = tf.name
            try:
                decoded = decode_fn(tmp_pem_path)
                if isinstance(decoded, dict):
                    for rdn in decoded.get("subject", ()):
                        for k, v in rdn:
                            if k == "commonName":
                                cert_cn = str(v)
                    for rdn in decoded.get("issuer", ()):
                        for k, v in rdn:
                            if k == "commonName":
                                issuer_cn = str(v)
                    if decoded.get("notAfter"):
                        cert_expires = str(decoded["notAfter"])
            finally:
                try:
                    os.remove(tmp_pem_path)
                except OSError:
                    pass
    except Exception:
        pass

    if cert_cn != "N/A" and cert_expires != "N/A":
        return cert_cn, issuer_cn, cert_expires

    openssl_bin = shutil.which("openssl")
    if openssl_bin:
        try:
            proc = subprocess.run(
                [openssl_bin, "x509", "-noout", "-subject", "-issuer", "-enddate"],
                input=pem_data,
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            for line in proc.stdout.splitlines():
                if line.startswith("subject="):
                    m = re.search(r"CN\s*=\s*([^,/]+)", line)
                    if m and cert_cn == "N/A":
                        cert_cn = m.group(1).strip()
                elif line.startswith("issuer="):
                    m = re.search(r"CN\s*=\s*([^,/]+)", line)
                    if m and issuer_cn == "N/A":
                        issuer_cn = m.group(1).strip()
                elif line.startswith("notAfter="):
                    if cert_expires == "N/A":
                        cert_expires = line.split("=", 1)[1].strip()
        except Exception:
            pass

    return cert_cn, issuer_cn, cert_expires


def _configure_tls_version(ctx: ssl.SSLContext, tls_version_flag: str) -> None:
    if hasattr(ssl, "TLSVersion"):
        if tls_version_flag == "TLSv1.3" and hasattr(ssl.TLSVersion, "TLSv1_3"):
            ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        elif tls_version_flag == "TLSv1.2" and hasattr(ssl.TLSVersion, "TLSv1_2"):
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.maximum_version = ssl.TLSVersion.TLSv1_2


class TlsInspectorAdapter:
    """Executa handshake TLS direto no IP resolvido com SNI e grava dump PEM."""

    def __init__(self, timeout: int = TLS_TIMEOUT) -> None:
        self._timeout = timeout

    def _perform_single(
        self,
        host: str,
        target_ip: str,
        logfile: Path,
        tls_version_flag: str,
    ) -> TlsInspectionResult:
        now_iso = datetime.datetime.now().astimezone().isoformat(timespec="seconds")
        log_lines = [
            f"===== Python TLS Handshake -> {host} ({target_ip}:443) [{tls_version_flag}] =====",
            f"===== Executado em {now_iso} =====",
            "",
        ]

        if not target_ip or target_ip == "FALHA":
            log_lines.append("ERRO: DNS não resolveu nenhum IP para realizar o handshake TLS.")
            logfile.write_text("\n".join(log_lines), encoding="utf-8")
            return TlsInspectionResult(log_file=str(logfile))

        # Passada 1: estrita para verify_code/verify_text
        verify_code = "0"
        verify_text = "ok"
        try:
            ctx_verify = ssl.create_default_context()
            _configure_tls_version(ctx_verify, tls_version_flag)
            with socket.create_connection((target_ip, 443), timeout=self._timeout) as sock:
                with ctx_verify.wrap_socket(sock, server_hostname=host):
                    pass
        except ssl.SSLCertVerificationError as exc:
            verify_code = str(getattr(exc, "verify_code", 1))
            verify_text = getattr(exc, "verify_message", str(exc)) or "certificate verify failed"
            log_lines.append(f"[Verify Warning] Codigo {verify_code}: {verify_text}")
        except Exception as exc:
            log_lines.append(f"[Verify Notice] {type(exc).__name__}: {exc}")

        # Passada 2: CERT_NONE para extrair detalhes X.509/PEM mesmo em sinkhole
        ctx_noverify = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx_noverify.check_hostname = False
        ctx_noverify.verify_mode = ssl.CERT_NONE
        _configure_tls_version(ctx_noverify, tls_version_flag)

        try:
            with socket.create_connection((target_ip, 443), timeout=self._timeout) as raw_sock:
                with ctx_noverify.wrap_socket(raw_sock, server_hostname=host) as ssock:
                    negotiated_version = ssock.version() or "N/A"
                    cipher_info = ssock.cipher()
                    cipher_name = cipher_info[0] if cipher_info else "N/A"
                    der_cert = ssock.getpeercert(binary_form=True)

                    cert_cn = "N/A"
                    cert_expires = "N/A"
                    fingerprint = ""
                    if der_cert:
                        cert_cn, issuer_cn, cert_expires = _extract_cert_info(der_cert)
                        pem_data = ssl.DER_cert_to_PEM_cert(der_cert)
                        raw_sha256 = hashlib.sha256(der_cert).hexdigest()
                        fingerprint = ":".join(raw_sha256[i : i + 2] for i in range(0, len(raw_sha256), 2))
                        log_lines.extend(
                            [
                                f"Connected to {target_ip}:443 (SNI: {host})",
                                f"Protocol  : {negotiated_version}",
                                f"Cipher    : {cipher_name}",
                                f"Subject CN: {cert_cn}",
                                f"Issuer CN : {issuer_cn}",
                                f"Not After : {cert_expires}",
                                f"SHA256 FP : {fingerprint}",
                                f"Verify    : {verify_code} ({verify_text})",
                                "",
                                pem_data,
                            ]
                        )

                    logfile.write_text("\n".join(log_lines), encoding="utf-8")
                    return TlsInspectionResult(
                        version=negotiated_version,
                        cipher=cipher_name,
                        verify_code=verify_code,
                        verify_text=verify_text,
                        cert_cn=cert_cn,
                        cert_expires=cert_expires,
                        sha256=fingerprint,
                        log_file=str(logfile),
                    )
        except Exception as exc:
            log_lines.append(f"Handshake falhou ({tls_version_flag}): {type(exc).__name__}: {exc}")
            logfile.write_text("\n".join(log_lines), encoding="utf-8")
            return TlsInspectionResult(
                version="N/A",
                cipher="N/A",
                verify_code="?",
                verify_text=str(exc)[:80] if str(exc) else "sem dado",
                cert_cn="N/A",
                cert_expires="N/A",
                log_file=str(logfile),
            )

    def inspect(
        self,
        host: str,
        target_ip: str,
        tls_log_dir: Path,
        safe_name: str,
    ) -> TlsInspectionResult:
        log_13 = tls_log_dir / f"{safe_name}_tls13.log"
        res_13 = self._perform_single(host, target_ip, log_13, "TLSv1.3")
        if "TLSv1.3" in res_13.version:
            return res_13

        log_12 = tls_log_dir / f"{safe_name}_tls12.log"
        res_12 = self._perform_single(host, target_ip, log_12, "TLSv1.2")
        if "TLS" in res_12.version:
            return res_12

        return res_13
