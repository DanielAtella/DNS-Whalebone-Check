"""Parser .env, CLI argparse, menus interativos e precedência de configuração (sem Android/ADB)."""

from __future__ import annotations

import argparse
import getpass
import re
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

from reconstructed.core.models import USE_CASES, EnvConfig, ExportConfig

_FORBIDDEN_SCP_CHARS = re.compile(r"[\s;&|`$]")


def _normalize_domain_or_url(value: str) -> str:
    v = value.strip()
    if not v:
        return ""
    if not re.match(r"^https?://", v, flags=re.IGNORECASE):
        return f"https://{v}"
    return v


def _strip_inline_comment(raw: str) -> str:
    in_single = False
    in_double = False
    for i, ch in enumerate(raw):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            return raw[:i].strip()
    return raw.strip()


def _unquote(val: str) -> str:
    if len(val) >= 2 and ((val[0] == '"' and val[-1] == '"') or (val[0] == "'" and val[-1] == "'")):
        return val[1:-1]
    return val


def _split_list(raw: str) -> List[str]:
    return [item.strip() for item in re.split(r"[\s,;]+", raw.strip()) if item.strip()]


def load_env_config(
    custom_env_path: Optional[str] = None,
    script_dir: Optional[Path] = None,
) -> Tuple[EnvConfig, Dict[str, Dict[str, object]]]:
    """Lê arquivo .env sem dependências externas e retorna (EnvConfig, use_cases)."""
    use_cases: Dict[str, Dict[str, object]] = {
        k: {**v, "dns_servers": list(v["dns_servers"])}  # type: ignore[arg-type]
        for k, v in USE_CASES.items()
    }

    candidates: List[Path] = []
    if custom_env_path:
        candidates.append(Path(custom_env_path).expanduser())
    else:
        candidates.append(Path.cwd() / ".env")
        if script_dir is not None:
            candidates.append(script_dir / ".env")

    env_path = next((p for p in candidates if p.is_file()), None)
    if env_path is None:
        return EnvConfig(), use_cases

    raw_vars: Dict[str, str] = {}
    for line in env_path.read_text(encoding="utf-8", errors="replace").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("export "):
            stripped = stripped[len("export ") :].strip()
        if "=" not in stripped:
            continue
        key, val = stripped.split("=", 1)
        key = key.strip()
        val = _unquote(_strip_inline_comment(val))
        raw_vars[key] = val

    for idx in ("1", "2", "3"):
        uc_key = f"USE_CASE_{idx}_DNS"
        if uc_key in raw_vars and raw_vars[uc_key]:
            use_cases[idx]["dns_servers"] = _split_list(raw_vars[uc_key])

    dns_raw = raw_vars.get("DNS_SERVERS") or raw_vars.get("DNS_LIST") or raw_vars.get("DNS") or ""
    domains_raw = (
        raw_vars.get("DOMAINS")
        or raw_vars.get("TEST_URLS")
        or raw_vars.get("URLS")
        or raw_vars.get("DOMAIN_LIST")
        or ""
    )

    archive_fmt = raw_vars.get("ARCHIVE_FORMAT") or raw_vars.get("ARCHIVE") or None
    if archive_fmt:
        archive_fmt = archive_fmt.lower()
        if archive_fmt not in ("none", "tar", "zip"):
            archive_fmt = None

    scp_enabled: Optional[bool] = None
    for k in ("SCP_ENABLED", "SCP_TRANSFER", "TRANSFER_SCP"):
        if k in raw_vars:
            scp_enabled = raw_vars[k].lower() in ("1", "true", "yes", "sim", "on")
            break

    scp_port = 22
    if raw_vars.get("SCP_PORT"):
        try:
            port_val = int(raw_vars["SCP_PORT"])
            if 1 <= port_val <= 65535:
                scp_port = port_val
        except ValueError:
            pass

    auto_run = raw_vars.get("AUTO_RUN", "").lower() in ("1", "true", "yes", "sim", "on")

    cfg = EnvConfig(
        env_file_path=env_path,
        dns_servers=_split_list(dns_raw),
        domains=[u for u in (_normalize_domain_or_url(x) for x in _split_list(domains_raw)) if u],
        archive_format=archive_fmt,
        scp_enabled=scp_enabled,
        scp_host=raw_vars.get("SCP_HOST") or raw_vars.get("SCP_IP") or raw_vars.get("SCP_SERVER") or "",
        scp_port=scp_port,
        scp_user=raw_vars.get("SCP_USER") or raw_vars.get("SCP_USERNAME") or "",
        scp_password=raw_vars.get("SCP_PASSWORD") or "",
        scp_remote_path=raw_vars.get("SCP_PATH") or raw_vars.get("SCP_REMOTE_PATH") or "~/",
        auto_run=auto_run,
    )
    return cfg, use_cases


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    """Interpreta flags CLI para execução interativa ou automatizada (sem modo Android/ADB)."""
    parser = argparse.ArgumentParser(
        description="DNS Whalebone Check — Validação isolada de DNS, TLS, HTTP e evidência visual."
    )
    parser.add_argument("--dns", nargs="+", help="Servidores DNS alvo (separados por espaço ou vírgula).")
    parser.add_argument("--use-case", choices=["1", "2", "3"], help="Seleciona Use Case configurado no .env.")
    parser.add_argument("--urls", nargs="+", help="URLs ou domínios para testar.")
    parser.add_argument("--from-env", action="store_true", help="Executa usando configurações do arquivo .env.")
    parser.add_argument("--env-file", help="Caminho explícito para arquivo .env.")
    parser.add_argument(
        "--mode",
        choices=["auto", "desktop", "headless-card"],
        default="auto",
        help="Modo de captura: 'auto', 'desktop' (navegador local) ou 'headless-card' (fallback Pillow).",
    )
    parser.add_argument("--output-dir", help="Diretório de saída dos resultados.")
    parser.add_argument("--archive", choices=["none", "tar", "zip"], default=None, help="Formato de compactação.")
    parser.add_argument("--scp-host", help="Hostname ou IP do servidor remoto SCP.")
    parser.add_argument("--scp-port", type=int, default=None, help="Porta SSH/SCP (padrão: 22).")
    parser.add_argument("--scp-user", help="Usuário SSH/SCP.")
    parser.add_argument("--scp-path", default=None, help="Diretório destino no servidor SCP.")
    return parser.parse_args(argv)


def _prompt_valid_scp_token(prompt_text: str, default_val: str = "") -> str:
    while True:
        suffix = f" [{default_val}]" if default_val else ""
        val = input(f"{prompt_text}{suffix}: ").strip() or default_val
        if not val:
            print("Valor não pode ser vazio.")
            continue
        if _FORBIDDEN_SCP_CHARS.search(val):
            print("Entrada inválida: não use espaços ou metacaracteres (;, &, |, `, $).")
            continue
        return val


def configure_export_options_interactive(
    require_action: bool = False,
    env_cfg: Optional[EnvConfig] = None,
) -> ExportConfig:
    """Menu interativo para formato de arquivo (.tar.gz/.zip/none) e parâmetros SCP."""
    env_cfg = env_cfg or EnvConfig()
    default_arch = env_cfg.archive_format or "none"

    print("\nOpções de Exportação:")
    print("  [1] Sem compactação (none)")
    print("  [2] Compactar em .tar.gz (tar)")
    print("  [3] Compactar em .zip (zip)")
    arch_choice = input(f"Escolha o formato [1-3] (padrão: {default_arch}): ").strip()
    archive_map = {"1": "none", "2": "tar", "3": "zip"}
    archive_format = archive_map.get(arch_choice, default_arch if not arch_choice else "none")

    default_scp = "s" if env_cfg.scp_enabled else "n"
    send_ans = input(f"Enviar resultados via SCP? (s/n) [{default_scp}]: ").strip().lower() or default_scp
    scp_enabled = send_ans in ("s", "sim", "y", "yes")

    if require_action and archive_format == "none" and not scp_enabled:
        print("Nenhuma ação de compactação ou SCP selecionada.")

    if not scp_enabled:
        return ExportConfig(archive_format=archive_format, scp_enabled=False)

    scp_host = _prompt_valid_scp_token("Host/IP SCP", env_cfg.scp_host)
    while True:
        port_raw = input(f"Porta SSH/SCP [{env_cfg.scp_port}]: ").strip()
        if not port_raw:
            scp_port = env_cfg.scp_port
            break
        try:
            p = int(port_raw)
            if 1 <= p <= 65535:
                scp_port = p
                break
        except ValueError:
            pass
        print("Porta inválida. Informe um número entre 1 e 65535.")

    scp_user = _prompt_valid_scp_token("Usuário SCP", env_cfg.scp_user)
    scp_remote_path = input(f"Caminho remoto [{env_cfg.scp_remote_path}]: ").strip() or env_cfg.scp_remote_path
    scp_password = env_cfg.scp_password or getpass.getpass(f"Senha para {scp_user}@{scp_host}: ")

    return ExportConfig(
        archive_format=archive_format,
        scp_enabled=True,
        scp_host=scp_host,
        scp_port=scp_port,
        scp_user=scp_user,
        scp_password=scp_password,
        scp_remote_path=scp_remote_path,
    )


def _select_existing_result_dir_interactive() -> Optional[Path]:
    dirs = sorted(
        [p for p in Path.cwd().iterdir() if p.is_dir() and p.name.startswith("test_results_")],
        reverse=True,
    )
    if not dirs:
        print("Nenhum diretório 'test_results_*' encontrado no diretório atual.")
        return None
    print("\nDiretórios disponíveis:")
    for idx, d in enumerate(dirs, start=1):
        print(f"  [{idx}] {d.name}")
    raw = input("Escolha o número do diretório (ou Enter para cancelar): ").strip()
    if not raw:
        return None
    try:
        choice = int(raw)
        if 1 <= choice <= len(dirs):
            return dirs[choice - 1]
    except ValueError:
        pass
    print("Seleção inválida.")
    return None


def select_dns_servers_interactive(
    env_cfg: Optional[EnvConfig] = None,
    use_cases: Optional[Dict[str, Dict[str, object]]] = None,
) -> Tuple[str, List[str], ExportConfig, Optional[Path]]:
    """Menu interativo principal de seleção de DNS e exportação."""
    env_cfg = env_cfg or EnvConfig()
    cases = use_cases or USE_CASES

    print("=" * 68)
    print("   DNS WHALEBONE CHECK - MENU INICIAL")
    print("=" * 68)
    if env_cfg.dns_servers:
        print(f"  [0] Usar DNS do .env: {', '.join(env_cfg.dns_servers)}")
    for key, uc in cases.items():
        srv_list: List[str] = list(uc["dns_servers"])  # type: ignore[arg-type]
        srv_str = ", ".join(srv_list) if srv_list else "(não configurado no .env)"
        print(f"  [{key}] {uc['name']} — {srv_str}")
    print("  [4] Informar IPs de DNS manualmente")
    print("  [5] Arquivar/enviar via SCP um resultado existente (test_results_*)")
    print("=" * 68)

    default_opt = "0" if env_cfg.dns_servers else "4"
    choice = input(f"Escolha uma opção (Enter para {default_opt}): ").strip() or default_opt

    if choice == "5":
        existing_dir = _select_existing_result_dir_interactive()
        if existing_dir is None:
            return "Cancelado", [], ExportConfig(), None
        export_cfg = configure_export_options_interactive(require_action=True, env_cfg=env_cfg)
        return "Arquivar/Enviar Resultado Existente", [], export_cfg, existing_dir

    if choice == "0" and env_cfg.dns_servers:
        servers = list(env_cfg.dns_servers)
        label = f"Configuração .env ({', '.join(servers)})"
    elif choice in cases:
        uc = cases[choice]
        servers = list(uc["dns_servers"])  # type: ignore[arg-type]
        if not servers:
            raw_ips = input(f"Use Case {choice} sem IPs no .env. Digite os IPs separados por vírgula/espaço: ").strip()
            servers = _split_list(raw_ips)
        label = str(uc["name"])
    else:
        raw_ips = input("Digite os servidores DNS separados por vírgula/espaço: ").strip()
        servers = _split_list(raw_ips)
        label = f"Manual ({', '.join(servers)})"

    export_cfg = configure_export_options_interactive(require_action=False, env_cfg=env_cfg)
    return label, servers, export_cfg, None


def _build_cli_export_config(args: argparse.Namespace, env_cfg: Optional[EnvConfig] = None) -> ExportConfig:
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
            scp_host = input("Servidor remoto SCP (IP ou Hostname): ").strip()
        while not scp_user:
            scp_user = input(f"Usuário SCP para {scp_host}: ").strip()
        if not scp_password:
            scp_password = getpass.getpass(f"Senha SCP para {scp_user}@{scp_host}: ")

    return ExportConfig(
        archive_format=archive_format,
        scp_enabled=scp_enabled,
        scp_host=scp_host,
        scp_port=scp_port,
        scp_user=scp_user,
        scp_password=scp_password,
        scp_remote_path=scp_remote_path,
    )
