"""Parser de arquivo .env em Python puro, incluindo múltiplos pares EDNS0."""

from __future__ import annotations

import copy
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

from dns_whalebone_check.domain.models import Edns0Option, ExecutionMode, TargetUrl
from dns_whalebone_check.domain.services import DEFAULT_USE_CASES


@dataclass
class EnvConfig:
    """Configurações carregadas do arquivo .env."""

    env_file_path: Optional[Path] = None
    dns_servers: List[str] = field(default_factory=list)
    domains: List[str] = field(default_factory=list)
    use_cases: Dict[str, Dict[str, object]] = field(
        default_factory=lambda: copy.deepcopy(DEFAULT_USE_CASES)
    )
    execution_mode: Optional[ExecutionMode] = None
    edns0_options: List[Edns0Option] = field(default_factory=list)
    archive_format: Optional[str] = None
    scp_enabled: Optional[bool] = None
    scp_host: str = ""
    scp_port: int = 22
    scp_user: str = ""
    scp_password: str = ""
    scp_remote_path: str = "~/"
    auto_run: bool = False


def _parse_bool_env(val: str) -> Optional[bool]:
    v = val.strip().lower()
    if not v:
        return None
    if v in ("1", "true", "yes", "y", "sim", "s", "on"):
        return True
    if v in ("0", "false", "no", "n", "nao", "não", "off"):
        return False
    return None


def _parse_edns0_options(raw_vars: Dict[str, str]) -> List[Edns0Option]:
    """
    Lê zero, um ou múltiplos pares EDNS0_CODE / EDNS0_ID do .env.
    Suporta:
    - Par simples: EDNS0_CODE + EDNS0_ID
    - Pares indexados: EDNS0_CODE_1 + EDNS0_ID_1, EDNS0_CODE_2 + EDNS0_ID_2, ...
    - Lista opcional: EDNS0_OPTIONS=65001=id1,65002=id2
    Se nenhum par válido estiver configurado, retorna lista vazia (sem EDNS0).
    """
    options: List[Edns0Option] = []

    raw_code = raw_vars.get("EDNS0_CODE", "").strip()
    raw_id = raw_vars.get("EDNS0_ID", "").strip()
    if raw_code and raw_id and raw_code.isdigit():
        options.append(Edns0Option(code=int(raw_code), payload_id=raw_id))

    indexed_indices = sorted(
        {
            int(m.group(1))
            for key in raw_vars
            for m in [re.match(r"^EDNS0_CODE_(\d+)$", key)]
            if m
        }
    )
    for idx in indexed_indices:
        c_val = raw_vars.get(f"EDNS0_CODE_{idx}", "").strip()
        i_val = raw_vars.get(f"EDNS0_ID_{idx}", "").strip()
        if c_val and i_val and c_val.isdigit():
            options.append(Edns0Option(code=int(c_val), payload_id=i_val))

    raw_list = raw_vars.get("EDNS0_OPTIONS", "").strip()
    if raw_list:
        for item in re.split(r"[,;\s]+", raw_list):
            if "=" not in item:
                continue
            c_str, i_str = item.split("=", 1)
            c_str, i_str = c_str.strip(), i_str.strip()
            if c_str.isdigit() and i_str:
                options.append(Edns0Option(code=int(c_str), payload_id=i_str))

    return options


def load_env_config(custom_env_path: Optional[str] = None) -> EnvConfig:
    """Lê configurações de um arquivo .env sem dependências externas."""
    candidates: List[Path] = []
    if custom_env_path:
        candidates.append(Path(custom_env_path).expanduser())
    else:
        candidates.append(Path.cwd() / ".env")

    env_path: Optional[Path] = None
    for cand in candidates:
        if cand.is_file():
            env_path = cand
            break

    if env_path is None:
        return EnvConfig()

    raw_vars: Dict[str, str] = {}
    try:
        content = env_path.read_text(encoding="utf-8", errors="replace")
        for raw_line in content.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if line.lower().startswith("export "):
                line = line[7:].strip()
            if "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip().upper()
            val = val.strip()
            if len(val) >= 2 and ((val[0] == val[-1] == '"') or (val[0] == val[-1] == "'")):
                val = val[1:-1]
            else:
                val = re.sub(r"\s+#.*$", "", val).strip()
            raw_vars[key] = val
    except Exception:
        return EnvConfig()

    cfg = EnvConfig(env_file_path=env_path)

    raw_dns = raw_vars.get("DNS_SERVERS") or raw_vars.get("DNS_LIST") or raw_vars.get("DNS") or ""
    if raw_dns:
        cfg.dns_servers = [s.strip() for s in re.split(r"[,;\s]+", raw_dns) if s.strip()]

    for uc_num in ("1", "2", "3"):
        uc_dns_raw = raw_vars.get(f"USE_CASE_{uc_num}_DNS", "")
        if uc_dns_raw and uc_num in cfg.use_cases:
            uc_ips = [s.strip() for s in re.split(r"[,;\s]+", uc_dns_raw) if s.strip()]
            if uc_ips:
                cfg.use_cases[uc_num]["dns_servers"] = uc_ips

    raw_domains = (
        raw_vars.get("DOMAINS")
        or raw_vars.get("TEST_URLS")
        or raw_vars.get("URLS")
        or raw_vars.get("DOMAIN_LIST")
        or ""
    )
    if raw_domains:
        parsed_urls: List[str] = []
        for item in re.split(r"[,;\s]+", raw_domains):
            if item.strip():
                parsed_urls.append(TargetUrl(item).normalized_url)
        if parsed_urls:
            cfg.domains = parsed_urls

    raw_mode = (raw_vars.get("EXECUTION_MODE") or "").strip().lower()
    if raw_mode in ("sandbox", "sandbox_proxy"):
        cfg.execution_mode = ExecutionMode.SANDBOX_PROXY
    elif raw_mode in ("system", "system_host", "host"):
        cfg.execution_mode = ExecutionMode.SYSTEM_HOST

    cfg.edns0_options = _parse_edns0_options(raw_vars)

    raw_arch = (raw_vars.get("ARCHIVE_FORMAT") or raw_vars.get("ARCHIVE") or "").strip().lower()
    if raw_arch in ("tar", "tar.gz", "tgz"):
        cfg.archive_format = "tar"
    elif raw_arch == "zip":
        cfg.archive_format = "zip"
    elif raw_arch in ("none", "false", "0", "nao", "não"):
        cfg.archive_format = "none"

    raw_scp_en = (
        raw_vars.get("SCP_ENABLED")
        or raw_vars.get("SCP_TRANSFER")
        or raw_vars.get("TRANSFER_SCP")
        or ""
    )
    cfg.scp_enabled = _parse_bool_env(raw_scp_en)
    cfg.scp_host = (
        raw_vars.get("SCP_HOST")
        or raw_vars.get("SCP_IP")
        or raw_vars.get("SCP_SERVER")
        or ""
    ).strip()
    cfg.scp_user = (raw_vars.get("SCP_USER") or raw_vars.get("SCP_USERNAME") or "").strip()
    cfg.scp_password = raw_vars.get("SCP_PASSWORD") or ""
    cfg.scp_remote_path = (
        raw_vars.get("SCP_PATH")
        or raw_vars.get("SCP_REMOTE_PATH")
        or "~/"
    ).strip() or "~/"

    raw_port = (raw_vars.get("SCP_PORT") or "22").strip()
    if raw_port.isdigit() and 1 <= int(raw_port) <= 65535:
        cfg.scp_port = int(raw_port)

    auto_run_val = _parse_bool_env(raw_vars.get("AUTO_RUN", ""))
    if auto_run_val is not None:
        cfg.auto_run = auto_run_val

    return cfg
