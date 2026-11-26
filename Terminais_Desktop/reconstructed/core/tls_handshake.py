"""Handshake TLS em dupla passada (estrita + CERT_NONE) com fallback TLSv1.3 -> TLSv1.2."""

from __future__ import annotations

import hashlib
import os
import re
import socket
import ssl
import subprocess
import tempfile
from pathlib import Path
from typing import Tuple

from reconstructed.core.models import TLS_TIMEOUT, TLSResult


def _extract_cert_info(der_cert: bytes) -> Tuple[str, str, str]:
    """Extrai (cert_cn, cert_expires, pem_text) de um certificado DER."""
    if not der_cert:
        return "N/A", "N/A", ""

    pem_text = ssl.DER_cert_to_PEM_cert(der_cert)
    cert_cn = "N/A"
    cert_expires = "N/A"

    tmp_path = ""
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False, encoding="utf-8") as tmp:
            tmp.write(pem_text)
            tmp_path = tmp.name

        try:
            decoded = ssl._ssl._test_decode_cert(tmp_path)  # type: ignore[attr-defined]
            for rdn in decoded.get("subject", ()):
                for key, val in rdn:
                    if key == "commonName":
                        cert_cn = str(val)
                        break
            if decoded.get("notAfter"):
                cert_expires = str(decoded["notAfter"])
            return cert_cn, cert_expires, pem_text
        except Exception:
            proc = subprocess.run(
                ["openssl", "x509", "-in", tmp_path, "-noout", "-subject", "-dates"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            if proc.returncode == 0:
                m_cn = re.search(r"CN\s*=\s*([^,\n/]+)", proc.stdout)
                if m_cn:
                    cert_cn = m_cn.group(1).strip()
                m_exp = re.search(r"notAfter=(.+)", proc.stdout)
                if m_exp:
                    cert_expires = m_exp.group(1).strip()
    except Exception:
        pass
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass

    return cert_cn, cert_expires, pem_text


def _apply_tls_version(ctx: ssl.SSLContext, tls_version_flag: str) -> None:
    if tls_version_flag == "TLSv1.3" and hasattr(ssl.TLSVersion, "TLSv1_3"):
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    elif tls_version_flag == "TLSv1.2" and hasattr(ssl.TLSVersion, "TLSv1_2"):
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2


def _perform_single_tls_handshake(
    host: str,
    target_ip: str,
    logfile: Path,
    tls_version_flag: str = "TLSv1.3",
    timeout: int = TLS_TIMEOUT,
) -> TLSResult:
    """Executa passada estrita (verify) + passada permissiva (CERT_NONE) contra target_ip:443."""
    if not target_ip or target_ip == "FALHA":
        logfile.write_text(
            f"=== TLS HANDSHAKE ({tls_version_flag}) ===\n"
            f"Host: {host}\nTarget IP: {target_ip}\nErro: IP alvo ausente ou FALHA DNS.\n",
            encoding="utf-8",
        )
        return TLSResult(log_file=str(logfile))

    verify_code = "?"
    verify_text = "sem dado"
    version = "N/A"
    cipher = "N/A"
    cert_cn = "N/A"
    cert_expires = "N/A"
    pem_text = ""
    sha256_hex = "N/A"

    # Passada 1: Validação estrita para capturar código real de erro SSL
    try:
        strict_ctx = ssl.create_default_context()
        _apply_tls_version(strict_ctx, tls_version_flag)
        with socket.create_connection((target_ip, 443), timeout=timeout) as sock:
            with strict_ctx.wrap_socket(sock, server_hostname=host):
                verify_code = "0"
                verify_text = "ok"
    except ssl.SSLCertVerificationError as exc:
        verify_code = str(getattr(exc, "verify_code", "1"))
        verify_text = str(getattr(exc, "verify_message", str(exc)))
    except Exception as exc:
        verify_code = "ERR"
        verify_text = str(exc)

    # Passada 2: Conexão permissiva para extrair versão, cifra e certificado
    try:
        permissive_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        permissive_ctx.check_hostname = False
        permissive_ctx.verify_mode = ssl.CERT_NONE
        _apply_tls_version(permissive_ctx, tls_version_flag)
        with socket.create_connection((target_ip, 443), timeout=timeout) as sock:
            with permissive_ctx.wrap_socket(sock, server_hostname=host) as ssock:
                version = ssock.version() or "N/A"
                cipher_info = ssock.cipher()
                cipher = cipher_info[0] if cipher_info else "N/A"
                der_cert = ssock.getpeercert(binary_form=True) or b""
                if der_cert:
                    sha256_hex = hashlib.sha256(der_cert).hexdigest()
                    cert_cn, cert_expires, pem_text = _extract_cert_info(der_cert)
    except Exception as exc:
        if verify_text == "sem dado":
            verify_text = str(exc)

    log_lines = [
        f"=== TLS HANDSHAKE ({tls_version_flag}) ===",
        f"Host (SNI): {host}",
        f"Target IP: {target_ip}:443",
        f"Version: {version}",
        f"Cipher: {cipher}",
        f"Verify Code: {verify_code}",
        f"Verify Text: {verify_text}",
        f"Cert CN: {cert_cn}",
        f"Cert Expires: {cert_expires}",
        f"SHA-256: {sha256_hex}",
    ]
    if pem_text:
        log_lines.append("")
        log_lines.append(pem_text.strip())

    logfile.write_text("\n".join(log_lines) + "\n", encoding="utf-8")

    return TLSResult(
        version=version,
        cipher=cipher,
        verify_code=verify_code,
        verify_text=verify_text,
        cert_cn=cert_cn,
        cert_expires=cert_expires,
        log_file=str(logfile),
    )


def tls_handshake_test(host: str, target_ip: str, tls_log_dir: Path, safe_name: str) -> TLSResult:
    """Orquestra tentativa TLSv1.3 com fallback automático para TLSv1.2."""
    tls_log_dir.mkdir(parents=True, exist_ok=True)
    logfile = tls_log_dir / f"{safe_name}.log"

    res_13 = _perform_single_tls_handshake(host, target_ip, logfile, tls_version_flag="TLSv1.3")
    if "TLSv1.3" in res_13.version:
        return res_13

    res_12 = _perform_single_tls_handshake(host, target_ip, logfile, tls_version_flag="TLSv1.2")
    if "TLS" in res_12.version:
        return res_12
    return res_13
