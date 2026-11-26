"""Adaptadores de arquivamento (TAR.GZ / ZIP) e envio remoto seguro via SCP."""

from __future__ import annotations

import os
import platform
import selectors
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile
from pathlib import Path
from typing import List, Optional, Tuple

from dns_whalebone_check.application.ports import LoggerPort
from dns_whalebone_check.domain.models import ExportConfig


def _log_or_print(logger: Optional[LoggerPort], msg: str) -> None:
    if logger is not None:
        logger.log(msg)
    else:
        print(msg, flush=True)


class ArchiveAdapter:
    """Compacta diretório de resultados em .tar.gz ou .zip."""

    def __init__(self, logger: Optional[LoggerPort] = None) -> None:
        self._logger = logger

    def create_archive(self, output_dir: Path, archive_format: str) -> Optional[Path]:
        fmt = archive_format.lower().strip()
        if fmt in ("none", "", "nao", "não"):
            return None

        resolved = output_dir.resolve()
        if not resolved.exists() or not resolved.is_dir():
            _log_or_print(self._logger, f"ERRO: Diretório não encontrado para arquivamento: {resolved}")
            return None

        try:
            if fmt in ("tar", "tar.gz", "tgz"):
                archive_path = resolved.parent / f"{resolved.name}.tar.gz"
                _log_or_print(self._logger, f"Compactando resultados em TAR.GZ: {archive_path.name} ...")
                with tarfile.open(archive_path, "w:gz") as tar:
                    tar.add(resolved, arcname=resolved.name)
            elif fmt == "zip":
                archive_path = resolved.parent / f"{resolved.name}.zip"
                _log_or_print(self._logger, f"Compactando resultados em ZIP: {archive_path.name} ...")
                with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                    for item in sorted(resolved.rglob("*")):
                        if item.is_file():
                            arcname = item.relative_to(resolved.parent)
                            zf.write(item, arcname=str(arcname))
            else:
                _log_or_print(self._logger, f"ERRO: Formato de arquivo desconhecido: {archive_format}")
                return None

            size_kb = archive_path.stat().st_size / 1024.0
            _log_or_print(self._logger, f"Arquivo gerado com sucesso: {archive_path} ({size_kb:.1f} KB)")
            return archive_path
        except Exception as exc:
            _log_or_print(self._logger, f"ERRO ao criar arquivo compactado ({fmt}): {type(exc).__name__}: {exc}")
            return None


def _run_scp_with_askpass(cmd: List[str], password: str, timeout: int = 120) -> Tuple[int, str]:
    with tempfile.TemporaryDirectory(prefix="scp_askpass_") as tmp_dir:
        tmp_path = Path(tmp_dir)
        env = os.environ.copy()
        env["_DNS_CHECK_SCP_SECRET"] = password
        env["DISPLAY"] = env.get("DISPLAY") or ":0"
        env["SSH_ASKPASS_REQUIRE"] = "force"

        if platform.system().lower() == "windows":
            askpass_script = tmp_path / "askpass.bat"
            askpass_script.write_text(
                '@echo off\r\n"%s" -c "import os, sys; arg = \' \'.join(sys.argv[1:]).lower(); '
                'print(\'yes\' if \'yes/no\' in arg else os.environ.get(\'_DNS_CHECK_SCP_SECRET\', \'\'))"\r\n'
                % sys.executable,
                encoding="utf-8",
            )
        else:
            askpass_script = tmp_path / "askpass.sh"
            askpass_script.write_text(
                '#!/bin/sh\n'
                'case "$*" in\n'
                '  *yes/no*|*fingerprint*) printf "yes\\n" ;;\n'
                '  *) printf "%s\\n" "$_DNS_CHECK_SCP_SECRET" ;;\n'
                'esac\n',
                encoding="utf-8",
            )
            os.chmod(askpass_script, stat.S_IRWXU)

        env["SSH_ASKPASS"] = str(askpass_script)
        try:
            proc = subprocess.run(
                cmd,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                env=env,
                timeout=timeout,
                start_new_session=True,
                check=False,
            )
            out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
            if password:
                out = out.replace(password, "***")
            return proc.returncode, out
        except subprocess.TimeoutExpired:
            return 124, "Timeout ao transferir arquivo via SCP."
        except Exception as exc:
            return 1, f"{type(exc).__name__}: {exc}"


def _run_scp_with_pty(cmd: List[str], password: str, timeout: int = 120) -> Tuple[int, str]:
    import fcntl
    import pty
    import termios

    master_fd, slave_fd = pty.openpty()

    def _setup_ctty() -> None:
        os.setsid()
        try:
            fcntl.ioctl(slave_fd, termios.TIOCSCTTY, 0)
        except OSError:
            pass

    proc = subprocess.Popen(
        cmd,
        stdin=slave_fd,
        stdout=slave_fd,
        stderr=slave_fd,
        close_fds=True,
        preexec_fn=_setup_ctty,
    )
    os.close(slave_fd)

    sel = selectors.DefaultSelector()
    sel.register(master_fd, selectors.EVENT_READ)
    output_chunks: List[str] = []
    recent_buffer = ""
    password_sent_count = 0
    hostkey_sent = False
    start_time = time.monotonic()

    try:
        while True:
            if time.monotonic() - start_time > timeout:
                proc.kill()
                return 124, "Timeout ao transferir arquivo via SCP."

            events = sel.select(timeout=0.25)
            if events:
                try:
                    data = os.read(master_fd, 4096)
                except OSError:
                    break
                if not data:
                    break
                text = data.decode("utf-8", errors="replace")
                output_chunks.append(text)
                recent_buffer = (recent_buffer + text)[-512:]
                low_buf = recent_buffer.lower()

                if ("are you sure you want to continue connecting" in low_buf or "(yes/no" in low_buf) and not hostkey_sent:
                    os.write(master_fd, b"yes\n")
                    hostkey_sent = True
                    recent_buffer = ""
                elif ("password:" in low_buf or "passphrase" in low_buf) and password:
                    if password_sent_count == 0:
                        os.write(master_fd, (password + "\n").encode("utf-8"))
                        password_sent_count += 1
                        recent_buffer = ""
                    else:
                        proc.terminate()
                        return 5, "Falha de autenticação SCP: usuário ou senha incorretos (Permission denied)."
            elif proc.poll() is not None:
                break
    finally:
        sel.close()
        try:
            os.close(master_fd)
        except OSError:
            pass

    proc.wait(timeout=5)
    combined_out = "".join(output_chunks)
    if password:
        combined_out = combined_out.replace(password, "***")
    return proc.returncode or 0, combined_out.strip()


class ScpExportAdapter:
    """Envia evidências via SCP usando SSH_ASKPASS com fallback para PTY em POSIX."""

    def __init__(self, logger: Optional[LoggerPort] = None) -> None:
        self._logger = logger

    def send(self, local_target: Path, export_config: ExportConfig) -> bool:
        if not export_config.scp_enabled or export_config.scp_target is None:
            return True

        target = export_config.scp_target
        scp_bin = shutil.which("scp")
        if not scp_bin:
            _log_or_print(self._logger, "ERRO SCP: Cliente 'scp' (OpenSSH) não encontrado no sistema.")
            return False

        resolved = local_target.resolve()
        if not resolved.exists():
            _log_or_print(self._logger, f"ERRO SCP: Arquivo/diretório local não encontrado: {resolved}")
            return False

        remote_target = f"{target.user}@{target.host}:{target.remote_dir}"
        _log_or_print(
            self._logger,
            f"Enviando '{resolved.name}' via SCP para {target.user}@{target.host}:{target.remote_dir} (porta {target.port})...",
        )

        cmd: List[str] = [
            scp_bin,
            "-P",
            str(target.port),
            "-o",
            "ConnectTimeout=15",
            "-o",
            "StrictHostKeyChecking=accept-new",
            "-o",
            "NumberOfPasswordPrompts=1",
        ]
        if target.password:
            cmd.extend(
                [
                    "-o",
                    "PreferredAuthentications=keyboard-interactive,password",
                    "-o",
                    "PubkeyAuthentication=no",
                ]
            )
        if resolved.is_dir():
            cmd.append("-r")
        cmd.extend([str(resolved), remote_target])

        rc, details = _run_scp_with_askpass(cmd, target.password)
        if rc != 0 and os.name == "posix" and "permission denied" not in details.lower():
            try:
                rc_pty, details_pty = _run_scp_with_pty(cmd, target.password)
                if rc_pty == 0 or details_pty:
                    rc, details = rc_pty, details_pty
            except Exception:
                pass

        if rc == 0:
            _log_or_print(
                self._logger,
                f"SCP concluído com sucesso! Arquivo enviado para {target.user}@{target.host}:{target.remote_dir}",
            )
            return True

        clean_lines = [
            ln.strip()
            for ln in details.splitlines()
            if ln.strip() and "password:" not in ln.lower()
        ]
        err_summary = " | ".join(clean_lines[-3:]) if clean_lines else f"código de saída {rc}"
        _log_or_print(self._logger, f"ERRO no envio SCP (código {rc}): {err_summary}")
        return False
