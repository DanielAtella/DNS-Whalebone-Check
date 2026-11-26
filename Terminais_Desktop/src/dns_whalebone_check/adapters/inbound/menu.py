"""Menu interativo claro com escolha explícita entre Modo Sandbox e Ferramentas do Sistema."""

from __future__ import annotations

import getpass
import re
from pathlib import Path
from typing import Callable, List, Optional, Tuple

from dns_whalebone_check.domain.models import ExecutionMode, ExportConfig, ScpTarget

from .env_loader import EnvConfig


def _default_password_prompt(prompt_text: str) -> str:
    try:
        return getpass.getpass(prompt_text)
    except (EOFError, KeyboardInterrupt):
        return ""
    except Exception:
        return input(prompt_text)


class InteractiveMenuAdapter:
    """Conduz seleção de modo de execução, servidores DNS e exportação."""

    def __init__(
        self,
        input_fn: Callable[[str], str] = input,
        password_fn: Callable[[str], str] = _default_password_prompt,
    ) -> None:
        self._input = input_fn
        self._password = password_fn

    def select_execution_mode(self, default_mode: Optional[ExecutionMode] = None) -> ExecutionMode:
        """Exibe escolha clara entre Modo Sandbox (Proxy DNS/EDNS0) e Modo Sistema (Host)."""
        print("\n------------------------------------------------------------")
        print("  MODO DE EXECUÇÃO (Isolamento DNS / Navegador)")
        print("------------------------------------------------------------")
        print("  [1] Modo Sandbox  - Proxy DNS local (127.0.0.1) + EDNS0 (.env),")
        print("                      navegador isolado sem alterar configurações do host")
        print("  [2] Modo Sistema  - Ferramentas e configurações do sistema/host")
        print("------------------------------------------------------------")
        default_choice = "1" if default_mode == ExecutionMode.SANDBOX_PROXY else "2"
        while True:
            raw = self._input(f"Escolha o modo de execução [1-2] (Enter = {default_choice}): ").strip()
            choice = raw or default_choice
            if choice == "1":
                return ExecutionMode.SANDBOX_PROXY
            if choice == "2":
                return ExecutionMode.SYSTEM_HOST
            print("Opção inválida. Escolha 1 (Sandbox) ou 2 (Sistema).")

    def configure_export_options(self, env_cfg: Optional[EnvConfig] = None) -> ExportConfig:
        env_cfg = env_cfg or EnvConfig()
        print("\n------------------------------------------------------------")
        print("  ARQUIVAMENTO E ENVIO REMOTO (OPCIONAL)")
        print("------------------------------------------------------------")

        default_arch = env_cfg.archive_format or "none"
        arch_map = {"none": "1", "tar": "2", "zip": "3"}
        print("  [1] Apenas salvar na pasta local (padrão)")
        print("  [2] Compactar resultados em TAR.GZ (.tar.gz)")
        print("  [3] Compactar resultados em ZIP (.zip)")
        raw_arch = self._input(f"Escolha [1-3] (Enter = {arch_map.get(default_arch, '1')}): ").strip()
        choice_arch = raw_arch or arch_map.get(default_arch, "1")
        archive_format = {"1": "none", "2": "tar", "3": "zip"}.get(choice_arch, "none")

        scp_default = "S" if env_cfg.scp_enabled else "N"
        raw_scp = self._input(f"Enviar resultados via SCP ao terminar? (S/N, Enter = {scp_default}): ").strip().lower()
        if not raw_scp:
            scp_enabled = bool(env_cfg.scp_enabled)
        else:
            scp_enabled = raw_scp in ("s", "sim", "y", "yes", "1")

        if not scp_enabled:
            return ExportConfig(archive_format=archive_format, scp_enabled=False, scp_target=None)

        while True:
            host = self._input(f"Servidor remoto SCP [{env_cfg.scp_host or 'ex: 192.168.1.50'}]: ").strip() or env_cfg.scp_host
            user = self._input(f"Usuário SCP [{env_cfg.scp_user or 'ex: root'}]: ").strip() or env_cfg.scp_user
            port_raw = self._input(f"Porta SSH/SCP [Enter = {env_cfg.scp_port}]: ").strip()
            port = int(port_raw) if port_raw.isdigit() else env_cfg.scp_port
            remote_dir = self._input(f"Diretório remoto [Enter = {env_cfg.scp_remote_path}]: ").strip() or env_cfg.scp_remote_path
            password = env_cfg.scp_password or self._password(f"Senha SCP para {user}@{host}: ")
            try:
                target = ScpTarget(
                    host=host,
                    user=user,
                    port=port,
                    remote_dir=remote_dir,
                    password=password,
                )
                return ExportConfig(archive_format=archive_format, scp_enabled=True, scp_target=target)
            except ValueError as exc:
                print(f"Dados SCP inválidos: {exc}. Tente novamente.")

    def select_existing_result_dir(self) -> Optional[Path]:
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
        while True:
            raw = self._input("Escolha o diretório (ou 0 para cancelar): ").strip()
            if raw == "0":
                return None
            if raw.isdigit() and 1 <= int(raw) <= len(dirs):
                return dirs[int(raw) - 1]
            print("Seleção inválida.")

    def run_interactive_menu(
        self, env_cfg: Optional[EnvConfig] = None
    ) -> Tuple[str, List[str], ExecutionMode, ExportConfig, Optional[Path]]:
        env_cfg = env_cfg or EnvConfig()
        print("============================================================")
        print("  DNS WHALEBONE CHECK - MENU INTERATIVO")
        print("============================================================")
        for key, uc in env_cfg.use_cases.items():
            ips = ", ".join(uc["dns_servers"])  # type: ignore[arg-type]
            print(f"  [{key}] {uc['name']} -> {ips}")
        print("  [4] Informar IPs DNS manualmente")
        print("  [5] Arquivar / Enviar resultado existente (re-exportação)")
        has_env_dns = bool(env_cfg.dns_servers)
        if has_env_dns:
            print(f"  [6] Usar DNS do .env -> {', '.join(env_cfg.dns_servers)}")

        while True:
            choice = self._input("Selecione uma opção: ").strip()
            if choice in ("1", "2", "3"):
                uc = env_cfg.use_cases[choice]
                label = str(uc["name"])
                dns_list = list(uc["dns_servers"])  # type: ignore[arg-type]
                mode = self.select_execution_mode(env_cfg.execution_mode)
                export_cfg = self.configure_export_options(env_cfg)
                return label, dns_list, mode, export_cfg, None
            if choice == "4":
                raw_ips = self._input("Informe os IPs DNS separados por espaço ou vírgula: ").strip()
                dns_list = [s.strip() for s in re.split(r"[,;\s]+", raw_ips) if s.strip()]
                if not dns_list:
                    print("Nenhum IP informado.")
                    continue
                mode = self.select_execution_mode(env_cfg.execution_mode)
                export_cfg = self.configure_export_options(env_cfg)
                return f"Custom DNS ({', '.join(dns_list)})", dns_list, mode, export_cfg, None
            if choice == "5":
                existing = self.select_existing_result_dir()
                if existing is None:
                    continue
                export_cfg = self.configure_export_options(env_cfg)
                return "Re-exportação", [], ExecutionMode.SYSTEM_HOST, export_cfg, existing
            if choice == "6" and has_env_dns:
                mode = self.select_execution_mode(env_cfg.execution_mode)
                export_cfg = self.configure_export_options(env_cfg)
                return f"Configuração .env ({', '.join(env_cfg.dns_servers)})", list(env_cfg.dns_servers), mode, export_cfg, None
            print("Opção inválida.")
