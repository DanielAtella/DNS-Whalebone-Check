"""Logging, resolução de diretório de saída, arquivamento (.tar.gz/.zip) e envio SCP (sem Termux)."""

from __future__ import annotations

import os
import select
import stat
import subprocess
import tarfile
import tempfile
import zipfile
from pathlib import Path
from typing import Optional

from reconstructed.core.models import ExportConfig


class Logger:
    """Espelha mensagens de execução no console e em run.log."""

    def __init__(self, log_file: Path) -> None:
        log_file.parent.mkdir(parents=True, exist_ok=True)
        self._fh = log_file.open("a", encoding="utf-8")

    def log(self, msg: str) -> None:
        print(msg)
        self._fh.write(msg + "\n")
        self._fh.flush()

    def close(self) -> None:
        try:
            self._fh.close()
        except Exception:
            pass


def resolve_output_dir(requested_dir: Optional[str], timestamp: str) -> Path:
    """Resolve e cria o diretório de resultados e subpasta tls_logs/."""
    out_dir = Path(requested_dir).expanduser() if requested_dir else Path(f"./test_results_{timestamp}")
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "tls_logs").mkdir(parents=True, exist_ok=True)
    return out_dir


def create_results_archive(
    output_dir: Path,
    archive_format: str,
    logger: Optional[Logger] = None,
) -> Optional[Path]:
    """Compacta output_dir em .tar.gz ou .zip ao lado do diretório."""
    fmt = (archive_format or "none").lower()
    if fmt not in ("tar", "zip"):
        return None

    try:
        if fmt == "tar":
            archive_path = output_dir.parent / f"{output_dir.name}.tar.gz"
            with tarfile.open(archive_path, "w:gz") as tf:
                tf.add(output_dir, arcname=output_dir.name)
        else:
            archive_path = output_dir.parent / f"{output_dir.name}.zip"
            with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                for item in output_dir.rglob("*"):
                    if item.is_file():
                        zf.write(item, arcname=str(Path(output_dir.name) / item.relative_to(output_dir)))
        if logger:
            logger.log(f"Arquivo compactado gerado: {archive_path}")
        return archive_path
    except Exception as exc:
        if logger:
            logger.log(f"Erro ao compactar resultados ({fmt}): {exc}")
        return None


def _run_scp_with_askpass(
    scp_cmd: list[str],
    password: str,
) -> tuple[int, str]:
    """Executa scp com SSH_ASKPASS_REQUIRE=force sem expor senha na linha de comando."""
    env = os.environ.copy()
    env["SSH_ASKPASS_REQUIRE"] = "force"
    env["_DNS_CHECK_SCP_SECRET"] = password

    is_win = os.name == "nt"
    suffix = ".bat" if is_win else ".sh"
    script_content = (
        "@echo off\necho %_DNS_CHECK_SCP_SECRET%\n"
        if is_win
        else '#!/bin/sh\nprintf "%s\\n" "$_DNS_CHECK_SCP_SECRET"\n'
    )

    tmp_script = ""
    try:
        with tempfile.NamedTemporaryFile("w", suffix=suffix, delete=False, encoding="utf-8") as tf:
            tf.write(script_content)
            tmp_script = tf.name
        if not is_win:
            os.chmod(tmp_script, stat.S_IRWXU)
        env["SSH_ASKPASS"] = tmp_script
        env.setdefault("DISPLAY", "none:0")

        proc = subprocess.run(scp_cmd, env=env, capture_output=True, text=True, timeout=120)
        combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
        return proc.returncode, combined
    except Exception as exc:
        return 1, str(exc)
    finally:
        if tmp_script and os.path.exists(tmp_script):
            try:
                os.unlink(tmp_script)
            except OSError:
                pass


def _run_scp_with_pty(scp_cmd: list[str], password: str) -> tuple[int, str]:
    """Fallback PTY controlador para sistemas POSIX quando SSH_ASKPASS não atende."""
    if os.name != "posix":
        return 1, "PTY indisponível fora de ambientes POSIX."

    import fcntl
    import pty
    import termios

    master_fd, slave_fd = pty.openpty()
    output_chunks: list[bytes] = []
    try:
        def _preexec() -> None:
            os.setsid()
            fcntl.ioctl(slave_fd, termios.TIOCSCTTY, 0)

        proc = subprocess.Popen(
            scp_cmd,
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            preexec_fn=_preexec,
            close_fds=True,
        )
        os.close(slave_fd)
        slave_fd = -1

        sent_password = False
        while True:
            rlist, _, _ = select.select([master_fd], [], [], 1.0)
            if master_fd in rlist:
                try:
                    data = os.read(master_fd, 4096)
                except OSError:
                    break
                if not data:
                    break
                output_chunks.append(data)
                text_tail = b"".join(output_chunks[-4:]).decode("utf-8", errors="replace").lower()
                if "continue connecting" in text_tail:
                    os.write(master_fd, b"yes\n")
                elif ("password:" in text_tail or "passphrase" in text_tail) and not sent_password:
                    os.write(master_fd, (password + "\n").encode("utf-8"))
                    sent_password = True
            elif proc.poll() is not None:
                break

        rc = proc.wait(timeout=30)
        return rc, b"".join(output_chunks).decode("utf-8", errors="replace")
    except Exception as exc:
        return 1, str(exc)
    finally:
        for fd in (master_fd, slave_fd):
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass


def send_via_scp(
    local_target: Path,
    export_cfg: ExportConfig,
    logger: Optional[Logger] = None,
    allow_pty_fallback: bool = True,
) -> bool:
    """Envia arquivo ou diretório via SCP mascarando credenciais nos logs."""
    if not export_cfg.scp_enabled:
        return True

    remote_dest = f"{export_cfg.scp_user}@{export_cfg.scp_host}:{export_cfg.scp_remote_path}"
    scp_cmd = ["scp", "-P", str(export_cfg.scp_port), "-o", "StrictHostKeyChecking=accept-new"]
    if local_target.is_dir():
        scp_cmd.append("-r")
    scp_cmd.extend([str(local_target), remote_dest])

    if logger:
        logger.log(f"Enviando via SCP para {export_cfg.scp_user}@{export_cfg.scp_host}:{export_cfg.scp_port} (senha: ***)")

    rc, output = _run_scp_with_askpass(scp_cmd, export_cfg.scp_password)
    if rc == 0:
        if logger:
            logger.log("Envio SCP concluído com sucesso (SSH_ASKPASS).")
        return True

    if allow_pty_fallback and os.name == "posix" and "permission denied" not in output.lower():
        rc_pty, out_pty = _run_scp_with_pty(scp_cmd, export_cfg.scp_password)
        if rc_pty == 0:
            if logger:
                logger.log("Envio SCP concluído com sucesso (PTY).")
            return True
        output = out_pty

    masked = output.replace(export_cfg.scp_password, "***") if export_cfg.scp_password else output
    if logger:
        logger.log(f"Falha no envio SCP: {masked.strip()}")
    return False


def finalize_export(
    output_dir: Path,
    export_cfg: ExportConfig,
    logger: Optional[Logger] = None,
    allow_pty_fallback: bool = True,
) -> Optional[Path]:
    """Orquestra compactação (.tar.gz/.zip) e envio remoto via SCP."""
    target_to_send = output_dir
    archive_path: Optional[Path] = None

    if export_cfg.archive_format in ("tar", "zip"):
        archive_path = create_results_archive(output_dir, export_cfg.archive_format, logger=logger)
        if archive_path is not None:
            target_to_send = archive_path

    if export_cfg.scp_enabled:
        send_via_scp(target_to_send, export_cfg, logger=logger, allow_pty_fallback=allow_pty_fallback)

    return archive_path
