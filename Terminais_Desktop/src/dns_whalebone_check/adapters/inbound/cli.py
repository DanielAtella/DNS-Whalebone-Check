"""Adaptador de entrada CLI (argparse) e resolução de precedência."""

from __future__ import annotations

import argparse
import getpass
from pathlib import Path
from typing import List, Optional, Sequence

from dns_whalebone_check.domain.models import (
    Edns0Option,
    ExecutionMode,
    ExportConfig,
    ScpTarget,
)

from .env_loader import EnvConfig


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Validador multiplataforma de bloqueio DNS (Whalebone) com Arquitetura Hexagonal."
    )
    parser.add_argument("--env-file", help="Caminho para arquivo .env de configuração (padrão: ./.env).")
    parser.add_argument(
        "--from-env",
        action="store_true",
        help="Executa diretamente usando as configurações do arquivo .env sem abrir o menu interativo.",
    )
    parser.add_argument("--use-case", choices=["1", "2", "3"], help="Seleciona Use Case pré-configurado (1, 2 ou 3).")
    parser.add_argument("--dns", nargs="+", help="Lista de servidores DNS para testar (ex: --dns 10.36.41.114 8.8.8.8).")
    parser.add_argument("--urls", nargs="+", help="Lista customizada de URLs para testar.")
    parser.add_argument(
        "--execution-mode",
        choices=["sandbox", "system"],
        default=None,
        help="Modo de execução: 'sandbox' (proxy DNS local + EDNS0 sem alterar host) ou 'system' (ferramentas do host).",
    )
    parser.add_argument(
        "--sandbox",
        action="store_true",
        help="Atalho para --execution-mode sandbox.",
    )
    parser.add_argument(
        "--system",
        action="store_true",
        help="Atalho para --execution-mode system.",
    )
    parser.add_argument(
        "--edns0",
        action="append",
        default=[],
        help="Par EDNS0 CODE=ID (ex: --edns0 65001=11:22:33:44:55:66). Pode ser repetido.",
    )
    parser.add_argument(
        "--mode",
        choices=["auto", "desktop", "headless-card"],
        default="auto",
        help="Modo de captura visual desktop: 'auto', 'desktop' ou 'headless-card'.",
    )
    parser.add_argument("--output-dir", help="Diretório de saída dos resultados.")
    parser.add_argument("--archive", choices=["none", "tar", "zip"], default=None)
    parser.add_argument("--scp-host", help="Endereço IP ou hostname do servidor remoto SCP.")
    parser.add_argument("--scp-port", type=int, default=None, help="Porta SSH/SCP (padrão: 22).")
    parser.add_argument("--scp-user", help="Usuário para autenticação SSH/SCP.")
    parser.add_argument("--scp-path", default=None, help="Caminho de destino remoto via SCP (padrão: ~/).")
    return parser.parse_args(argv)


def resolve_execution_mode(args: argparse.Namespace, env_cfg: EnvConfig) -> ExecutionMode:
    if getattr(args, "sandbox", False):
        return ExecutionMode.SANDBOX_PROXY
    if getattr(args, "system", False):
        return ExecutionMode.SYSTEM_HOST
    if getattr(args, "execution_mode", None) == "sandbox":
        return ExecutionMode.SANDBOX_PROXY
    if getattr(args, "execution_mode", None) == "system":
        return ExecutionMode.SYSTEM_HOST
    if env_cfg.execution_mode is not None:
        return env_cfg.execution_mode
    return ExecutionMode.SYSTEM_HOST


def parse_cli_edns0(raw_items: Sequence[str]) -> List[Edns0Option]:
    options: List[Edns0Option] = []
    for item in raw_items:
        if "=" not in item:
            raise ValueError(f"Formato inválido para --edns0 (esperado CODE=ID): '{item}'")
        code_str, payload_id = item.split("=", 1)
        if not code_str.strip().isdigit():
            raise ValueError(f"EDNS0 code inválido em --edns0: '{code_str}'")
        options.append(Edns0Option(code=int(code_str.strip()), payload_id=payload_id))
    return options


def resolve_output_dir(requested_dir: Optional[str], timestamp: str) -> Path:
    if requested_dir:
        return Path(requested_dir).expanduser()
    return Path(f"./test_results_{timestamp}")


def _prompt_password_secure(prompt_text: str) -> str:
    try:
        return getpass.getpass(prompt_text)
    except (EOFError, KeyboardInterrupt):
        print()
        return ""
    except Exception:
        return input(prompt_text)


def build_cli_export_config(args: argparse.Namespace, env_cfg: Optional[EnvConfig] = None) -> ExportConfig:
    env_cfg = env_cfg or EnvConfig()
    archive_format = args.archive if args.archive is not None else (env_cfg.archive_format or "none")
    scp_host = args.scp_host or env_cfg.scp_host or ""
    scp_port = args.scp_port if args.scp_port is not None else (env_cfg.scp_port or 22)
    scp_user = args.scp_user or env_cfg.scp_user or ""
    scp_remote_path = args.scp_path or env_cfg.scp_remote_path or "~/"
    scp_enabled = bool(args.scp_host) or bool(env_cfg.scp_enabled and scp_host)
    scp_password = env_cfg.scp_password or ""

    if scp_enabled:
        while not scp_host:
            scp_host = input("Servidor remoto (IP ou Hostname): ").strip()
        while not scp_user:
            scp_user = input(f"Usuário (User) para {scp_host}: ").strip()
        if not scp_password:
            scp_password = _prompt_password_secure(
                f"Senha (Password) para {scp_user}@{scp_host} (digitação oculta): "
            )
        scp_target = ScpTarget(
            host=scp_host,
            port=scp_port,
            user=scp_user,
            remote_dir=scp_remote_path,
            password=scp_password,
        )
        return ExportConfig(archive_format=archive_format, scp_enabled=True, scp_target=scp_target)

    return ExportConfig(archive_format=archive_format, scp_enabled=False, scp_target=None)
