"""Carregador de configuracao em cascata sem IPs privados hardcoded (BR-MIGRAR-012 / BR-HUMANA-002)."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple

from ...domain.models import AppSpec, AuditConfig, ConfigError, ConsoleLabConfig

DEFAULT_CONSOLELAB_BASE_URL = "https://consolelab.duckdns.org/consolelab"


def _parse_dotenv_file(path: Path) -> Dict[str, str]:
    values: Dict[str, str] = {}
    if not path.exists() or not path.is_file():
        return values
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip().strip('"').strip("'")
        if key:
            values[key] = val
    return values


def _split_csv(value: Any) -> Tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, (list, tuple)):
        return tuple(str(v).strip() for v in value if str(v).strip())
    return tuple(part.strip() for part in str(value).split(",") if part.strip())


def _safe_int(value: Any, default: int, minimum: int = 1) -> int:
    try:
        parsed = int(str(value).strip())
    except (TypeError, ValueError):
        return max(minimum, default)
    return max(minimum, parsed)


WELL_KNOWN_APP_PACKAGES: Dict[str, str] = {
    "reddit": "com.reddit.frontpage",
    "instagram": "com.instagram.android",
    "netflix": "com.netflix.mediaclient",
    "whatsapp": "com.whatsapp",
    "youtube": "com.google.android.youtube",
    "facebook": "com.facebook.katana",
    "tiktok": "com.zhiliaoapp.musically",
    "spotify": "com.spotify.music",
    "chrome": "com.android.chrome",
    "twitter": "com.twitter.android",
    "x": "com.twitter.android",
}


def _parse_apps(raw: Any) -> Tuple[AppSpec, ...]:
    items = _split_csv(raw)
    specs: List[AppSpec] = []
    for item in items:
        if ":" in item:
            name, pkg = item.split(":", 1)
            specs.append(AppSpec(name=name.strip() or pkg.strip(), package=pkg.strip()))
        else:
            pkg = WELL_KNOWN_APP_PACKAGES.get(item.lower(), item)
            specs.append(AppSpec(name=item, package=pkg))
    return tuple(specs)


class EnvConfigLoader:
    """
    Carrega configuracao em cascata:
    .env < .env.android < .env.consolelab < env_file < os.environ < cli_overrides.
    """

    def __init__(
        self,
        base_dir: Optional[Path] = None,
        environ: Optional[Mapping[str, str]] = None,
    ) -> None:
        self._base_dir = base_dir or Path.cwd()
        self._environ = environ if environ is not None else os.environ

    def load(
        self,
        cli_overrides: Optional[Mapping[str, Any]] = None,
        env_file: Optional[Path] = None,
        require_audit_targets: bool = True,
    ) -> Tuple[ConsoleLabConfig, AuditConfig]:
        merged: Dict[str, Any] = {}

        for candidate in (
            self._base_dir / ".env",
            self._base_dir / ".env.android",
            self._base_dir / ".env.consolelab",
        ):
            merged.update(_parse_dotenv_file(candidate))

        if env_file is not None:
            merged.update(_parse_dotenv_file(env_file))

        for k, v in self._environ.items():
            merged[k] = v

        if cli_overrides:
            for k, v in cli_overrides.items():
                if v is not None:
                    merged[k] = v

        def _get(*keys: str, default: Any = "") -> Any:
            for key in keys:
                val = merged.get(key)
                if val is not None and str(val).strip() != "":
                    return val
            return default

        dns_servers = _split_csv(
            _get("dns_servers", "DNS_SERVERS", "DNS_SERVER", "ANDROID_DNS_SERVERS", default="")
        )
        block_ips = _split_csv(
            _get("block_ips", "BLOCK_IPS", "BLOCK_IP", "ANDROID_BLOCK_IPS", default="")
        )

        if require_audit_targets:
            missing: List[str] = []
            if not dns_servers:
                missing.append("DNS_SERVERS (ou --dns-servers)")
            if not block_ips:
                missing.append("BLOCK_IPS (ou --block-ips)")
            if missing:
                raise ConfigError(
                    "Configuracao obrigatoria ausente (sem IPs privados hardcoded): "
                    + ", ".join(missing)
                )

        consolelab_cfg = ConsoleLabConfig(
            base_url=str(_get("consolelab_base_url", "CONSOLELAB_BASE_URL", default=DEFAULT_CONSOLELAB_BASE_URL)).rstrip("/"),
            api_key=str(_get("consolelab_api_key", "CONSOLELAB_API_KEY", "CONSOLELAB_TOKEN", default="")),
            username=str(_get("consolelab_username", "CONSOLELAB_USERNAME", "CONSOLELAB_LOGIN", default="")),
            password=str(_get("consolelab_password", "CONSOLELAB_PASSWORD", "CONSOLELAB_CREDENTIAL", default="")),
            udids=_split_csv(_get("udids", "CONSOLELAB_UDIDS", "CONSOLELAB_UDID", default="")),
            device_name=str(_get("device_name", "CONSOLELAB_DEVICE_NAME", default="")),
            platform_version=str(_get("platform_version", "CONSOLELAB_PLATFORM_VERSION", default="")),
            reservation_duration_seconds=_safe_int(
                _get("reservation_duration", "CONSOLELAB_RESERVATION_DURATION", default=3600),
                default=3600,
                minimum=3600,
            ),
            timeout_seconds=_safe_int(_get("consolelab_timeout", "CONSOLELAB_TIMEOUT", default=60), default=60, minimum=1),
        )

        audit_cfg = AuditConfig(
            dns_servers=dns_servers,
            block_ips=block_ips,
            target_msisdn=str(_get("target_msisdn", "TARGET_MSISDN", "MSISDN", "ANDROID_TARGET_MSISDN", default="")),
            apps=_parse_apps(_get("apps", "APPS", "ANDROID_APPS", default="")),
            urls=_split_csv(_get("urls", "URLS", "DOMAINS", "DOMAIN", "ANDROID_URLS", default="")),
            output_dir=Path(str(_get("output_dir", "OUTPUT_DIR", "ANDROID_OUTPUT_DIR", default="output"))),
            page_wait_seconds=_safe_int(_get("page_wait", "PAGE_WAIT", default=6), default=6, minimum=1),
            app_wait_seconds=_safe_int(_get("app_wait", "APP_WAIT", default=5), default=5, minimum=1),
            execution_mode=str(_get("mode", "EXECUTION_MODE", default="consolelab")).lower(),
            add_banner=str(_get("add_banner", "ADD_BANNER", default="true")).lower() not in ("0", "false", "no"),
            save_ui_dumps=str(_get("save_ui_dumps", "SAVE_UI_DUMPS", default="true")).lower() not in ("0", "false", "no"),
            disable_private_dns=str(_get("disable_private_dns", "DISABLE_PRIVATE_DNS", default="true")).lower() not in ("0", "false", "no"),
            keep_wifi=str(_get("keep_wifi", "KEEP_WIFI", default="false")).lower() in ("1", "true", "yes"),
            allow_missing_apn=str(_get("allow_missing_apn", "ALLOW_MISSING_APN", default="false")).lower() in ("1", "true", "yes"),
            max_workers=_safe_int(_get("max_workers", "MAX_PARALLEL_DEVICES", default=4), default=4, minimum=1),
        )

        return consolelab_cfg, audit_cfg
