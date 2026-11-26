"""Cliente HTTP do ConsoleLab integrado ao Appium Proxy W3C (/api/wd/hub) e ADB REST API (v0.3.0)."""

from __future__ import annotations

import base64
import json
import logging
import threading
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple

from ...domain.models import ConsoleLabConfig, ConsoleLabDevice, DeviceUnavailableError
from .backend import ConsoleLabBackend


@dataclass(frozen=True)
class ConsoleLabEndpoints:
    """Rotas oficiais do ConsoleLab OpenAPI v0.3.0 (Appium Proxy + Android ADB API)."""

    login: str = "/api/v1/auth/login"
    available_devices: str = "/api/v1/android/reservations/available-devices"
    inventory_devices: str = "/api/v1/devices/"
    create_reservation: str = "/api/v1/android/reservations"
    cancel_reservation: str = "/api/v1/android/reservations/{reservation_id}"
    adb_info: str = "/api/v1/android/{device_id}/adb/info"
    adb_shell: str = "/api/v1/android/{device_id}/adb/shell"
    adb_screenshot: str = "/api/v1/android/{device_id}/adb/screenshot"
    appium_status: str = "/api/wd/hub/status"
    appium_session: str = "/api/wd/hub/session"
    appium_session_cmd: str = "/api/wd/hub/session/{session_id}{command_path}"


HttpRequester = Callable[[str, str, Dict[str, str], Optional[Dict[str, Any]], int], Tuple[int, bytes]]


def _normalize_base_url(raw_url: str) -> str:
    url = (raw_url or "").strip().rstrip("/")
    for suffix in ("/api/wd/hub", "/wd/hub", "/api/v1/docs", "/api/v1", "/api"):
        if url.endswith(suffix):
            url = url[: -len(suffix)]
            break
    return url.rstrip("/")


def _default_http_requester(
    method: str,
    url: str,
    headers: Dict[str, str],
    payload: Optional[Dict[str, Any]],
    timeout: int,
) -> Tuple[int, bytes]:
    body = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url=url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


class ConsoleLabClient:
    """
    Implementacao de DeviceFarmClient para o ConsoleLab (OpenAPI v0.3.0):
    - Autenticacao: HTTPBearer (CONSOLELAB_API_KEY ou POST /api/v1/auth/login)
    - Descoberta: GET /api/v1/android/reservations/available-devices
    - Sessao Appium W3C: POST /api/wd/hub/session (alwaysMatch sem firstMatch duplicado)
      e DELETE /api/wd/hub/session/{session_id}
    - Comandos WebDriver: /screenshot, /source, /actions, /appium/device/press_keycode, /execute/sync
    - Execucao ADB direta no worker: POST /api/v1/android/{device_id}/adb/shell e /adb/screenshot
    """

    def __init__(
        self,
        config: ConsoleLabConfig,
        endpoints: Optional[ConsoleLabEndpoints] = None,
        requester: Optional[HttpRequester] = None,
        logger: Optional[logging.Logger] = None,
    ) -> None:
        self._config = config
        self._base_url = _normalize_base_url(config.base_url)
        self._endpoints = endpoints or ConsoleLabEndpoints()
        self._request = requester or _default_http_requester
        self._access_token: str = config.api_key
        self._auth_lock = threading.Lock()
        self._log = logger or logging.getLogger(__name__)

    def _ensure_authenticated(self) -> None:
        if self._access_token:
            return
        with self._auth_lock:
            if self._access_token:
                return
            if self._config.username and self._config.password:
                self._log.info("Autenticando no ConsoleLab via %s...", self._endpoints.login)
                status, data = self._call_json(
                    "POST",
                    self._endpoints.login,
                    payload={
                        "login_name": self._config.username,
                        "credential": self._config.password,
                    },
                    authenticated=False,
                )
                if status >= 400:
                    raise RuntimeError(f"ConsoleLab login falhou (HTTP {status}): {data}")
                token = str(data.get("access_token") or "")
                if not token:
                    raise RuntimeError(f"ConsoleLab login nao retornou access_token: {data}")
                self._access_token = token

    def _headers(self, authenticated: bool = True) -> Dict[str, str]:
        headers = {
            "Accept": "application/json",
            "Content-Type": "application/json",
        }
        if authenticated and self._access_token:
            headers["Authorization"] = f"Bearer {self._access_token}"
        return headers

    def _call_json(
        self,
        method: str,
        path: str,
        payload: Optional[Dict[str, Any]] = None,
        authenticated: bool = True,
    ) -> Tuple[int, Dict[str, Any]]:
        if authenticated:
            self._ensure_authenticated()
        url = f"{self._base_url}{path}"
        self._log.debug("HTTP %s %s", method, path)
        status, raw = self._request(
            method,
            url,
            self._headers(authenticated=authenticated),
            payload,
            self._config.timeout_seconds,
        )
        if status >= 400:
            preview = raw.decode("utf-8", errors="replace")[:300] if raw else ""
            self._log.warning("HTTP %s %s -> %d: %s", method, path, status, preview)
        if not raw:
            return status, {}
        try:
            decoded = json.loads(raw.decode("utf-8"))
            return status, decoded if isinstance(decoded, dict) else {"items": decoded}
        except ValueError:
            return status, {"raw": raw.decode("utf-8", errors="replace")}

    def check_appium_status(self) -> Dict[str, Any]:
        status, data = self._call_json("GET", self._endpoints.appium_status, authenticated=False)
        if status >= 400:
            raise RuntimeError(f"ConsoleLab Appium proxy indisponivel (HTTP {status}): {data}")
        return data

    def list_devices(
        self,
        device_name: str = "",
        platform_version: str = "",
    ) -> List[ConsoleLabDevice]:
        params: Dict[str, str] = {"platform": "android"}
        if platform_version:
            params["android_version"] = platform_version
        query = urllib.parse.urlencode(params)
        path = f"{self._endpoints.available_devices}?{query}"

        status, data = self._call_json("GET", path)
        if status >= 400:
            raise RuntimeError(f"ConsoleLab available-devices falhou (HTTP {status}): {data}")

        raw_items = data.get("items") or []
        devices = self._parse_available_devices(raw_items, device_name, platform_version)
        if devices:
            return devices

        # Fallback: /api/v1/devices/ (quando available-devices retorna lista vazia)
        inv_status, inv_data = self._call_json("GET", self._endpoints.inventory_devices)
        if inv_status >= 400:
            return []
        inv_items = inv_data.get("devices") or inv_data.get("items") or []
        return self._parse_inventory_devices(inv_items, device_name, platform_version)

    @staticmethod
    def _parse_available_devices(
        raw_items: List[Any],
        device_name: str,
        platform_version: str,
    ) -> List[ConsoleLabDevice]:
        devices: List[ConsoleLabDevice] = []
        for item in raw_items:
            if not isinstance(item, dict):
                continue
            dev_id_raw = item.get("device_id")
            dev_id = int(dev_id_raw) if dev_id_raw is not None else None
            adb_serial = str(item.get("adb_serial") or "").strip()
            udid = adb_serial or (str(dev_id) if dev_id is not None else "")
            name = str(item.get("device_name") or item.get("model") or "")
            ver = str(item.get("android_version") or item.get("platform_version") or "")
            if device_name and device_name.lower() not in name.lower():
                continue
            if platform_version and platform_version != ver:
                continue
            if udid:
                devices.append(
                    ConsoleLabDevice(
                        udid=udid,
                        device_id=dev_id,
                        name=name,
                        platform_version=ver,
                        status="available",
                        extra=item,
                    )
                )
        return devices

    @staticmethod
    def _parse_inventory_devices(
        raw_items: List[Any],
        device_name: str,
        platform_version: str,
    ) -> List[ConsoleLabDevice]:
        devices: List[ConsoleLabDevice] = []
        for item in raw_items:
            if not isinstance(item, dict):
                continue
            is_android = (
                item.get("device_category") == "mobile"
                or item.get("cpe_type") == "android_phone"
                or item.get("management_protocol") == "adb"
                or bool(item.get("adb_enabled"))
            )
            if not is_android:
                continue
            dev_id_raw = item.get("id") if item.get("id") is not None else item.get("device_id")
            dev_id = int(dev_id_raw) if dev_id_raw is not None else None
            adb_serial = str(item.get("adb_serial") or item.get("serial_number") or "").strip()
            udid = adb_serial or (str(dev_id) if dev_id is not None else "")
            name = str(item.get("name") or item.get("device_name") or item.get("model") or "")
            ver = str(item.get("android_version") or item.get("platform_version") or "")
            dev_status = str(item.get("status") or "unknown")
            if device_name and device_name.lower() not in name.lower():
                continue
            if platform_version and platform_version != ver:
                continue
            if udid:
                devices.append(
                    ConsoleLabDevice(
                        udid=udid,
                        device_id=dev_id,
                        name=name,
                        platform_version=ver,
                        status=dev_status,
                        extra=item,
                    )
                )
        return devices

    def _resolve_device(self, udid: str) -> Tuple[Optional[int], str, str]:
        """Resolve (device_id, adb_serial, device_name) a partir de serial ADB ou device_id numerico."""
        try:
            devices = self.list_devices()
        except Exception:
            devices = []

        for dev in devices:
            if dev.udid == udid or (dev.device_id is not None and str(dev.device_id) == udid):
                return dev.device_id, dev.udid, dev.name

        if udid.isdigit():
            return int(udid), "", ""
        return None, udid, ""

    def create_session(
        self,
        udid: str,
        capabilities: Optional[Dict[str, Any]] = None,
    ) -> Tuple[str, ConsoleLabBackend]:
        """
        Abre sessao Appium W3C via proxy /api/wd/hub/session (regra W3C: todas as caps em alwaysMatch,
        sem firstMatch duplicado para compatibilidade com Appium 3.x).
        """
        device_id, adb_serial, device_name = self._resolve_device(udid)
        always_match: Dict[str, Any] = {
            "platformName": "Android",
            "appium:automationName": "UiAutomator2",
            "appium:newCommandTimeout": 300,
            "appium:noReset": True,
        }
        if adb_serial:
            always_match["appium:udid"] = adb_serial
        if device_id is not None:
            always_match["appium:deviceId"] = device_id
        if device_name:
            always_match["appium:deviceName"] = device_name
        if capabilities:
            always_match.update(capabilities)

        self._log.info(
            "Abrindo sessao Appium no ConsoleLab (%s) para udid=%s device_id=%s...",
            self._endpoints.appium_session,
            adb_serial or udid,
            device_id,
        )
        status, data = self._call_json(
            "POST",
            self._endpoints.appium_session,
            payload={"capabilities": {"alwaysMatch": always_match}},
        )
        if status in (404, 409, 423, 503):
            raise DeviceUnavailableError(
                f"Dispositivo {udid} indisponivel no Appium Proxy do ConsoleLab (HTTP {status}): {data}"
            )
        if status >= 400:
            raise RuntimeError(f"ConsoleLab Appium create_session falhou (HTTP {status}): {data}")

        value = data.get("value") if isinstance(data.get("value"), dict) else {}
        session_id = str(value.get("sessionId") or data.get("sessionId") or data.get("session_id") or "")
        if not session_id:
            raise RuntimeError(f"ConsoleLab Appium Proxy nao retornou sessionId valido: {data}")

        session_caps = value.get("capabilities") if isinstance(value.get("capabilities"), dict) else {}
        resolved_udid = str(
            session_caps.get("deviceUDID")
            or session_caps.get("udid")
            or adb_serial
            or udid
        )
        self._log.info(
            "Sessao Appium ativa no ConsoleLab: session_id=%s udid=%s",
            session_id,
            resolved_udid,
        )

        backend = ConsoleLabBackend(
            client=self,
            appium_session_id=session_id,
            device_id=device_id,
            udid=resolved_udid,
            capabilities=session_caps,
            logger=self._log,
        )
        return session_id, backend

    def close_session(self, session_id: str) -> None:
        self._log.info("Encerrando sessao Appium %s no ConsoleLab...", session_id)
        path = self._endpoints.appium_session_cmd.format(session_id=session_id, command_path="")
        self._call_json("DELETE", path)

    # ------------------------------------------------------------------
    # Comandos W3C WebDriver / Appium Proxy (/api/wd/hub/session/{id}/...)
    # ------------------------------------------------------------------

    def wd_command(
        self,
        session_id: str,
        method: str,
        command_path: str,
        payload: Optional[Dict[str, Any]] = None,
    ) -> Tuple[int, Any]:
        norm_path = command_path if command_path.startswith("/") or command_path == "" else f"/{command_path}"
        path = self._endpoints.appium_session_cmd.format(session_id=session_id, command_path=norm_path)
        status, data = self._call_json(method, path, payload=payload)
        if status >= 400:
            return status, data
        return status, data.get("value", data)

    def wd_screenshot_png(self, session_id: str) -> Optional[bytes]:
        status, value = self.wd_command(session_id, "GET", "/screenshot")
        if status >= 400 or not isinstance(value, str) or not value:
            return None
        try:
            return base64.b64decode(value)
        except Exception:
            return None

    def wd_page_source(self, session_id: str) -> str:
        status, value = self.wd_command(session_id, "GET", "/source")
        if status >= 400 or not isinstance(value, str):
            return ""
        return value

    def wd_execute_mobile(self, session_id: str, script: str, args: List[Dict[str, Any]]) -> Tuple[int, Any]:
        return self.wd_command(
            session_id,
            "POST",
            "/execute/sync",
            payload={"script": script, "args": args},
        )

    def wd_tap(self, session_id: str, x: int, y: int) -> bool:
        actions = {
            "actions": [
                {
                    "type": "pointer",
                    "id": "finger1",
                    "parameters": {"pointerType": "touch"},
                    "actions": [
                        {"type": "pointerMove", "duration": 0, "x": int(x), "y": int(y)},
                        {"type": "pointerDown", "button": 0},
                        {"type": "pause", "duration": 60},
                        {"type": "pointerUp", "button": 0},
                    ],
                }
            ]
        }
        status, _ = self.wd_command(session_id, "POST", "/actions", payload=actions)
        return status < 400

    def wd_swipe(
        self,
        session_id: str,
        x1: int,
        y1: int,
        x2: int,
        y2: int,
        duration_ms: int = 350,
    ) -> bool:
        actions = {
            "actions": [
                {
                    "type": "pointer",
                    "id": "finger1",
                    "parameters": {"pointerType": "touch"},
                    "actions": [
                        {"type": "pointerMove", "duration": 0, "x": int(x1), "y": int(y1)},
                        {"type": "pointerDown", "button": 0},
                        {"type": "pointerMove", "duration": max(100, int(duration_ms)), "x": int(x2), "y": int(y2)},
                        {"type": "pointerUp", "button": 0},
                    ],
                }
            ]
        }
        status, _ = self.wd_command(session_id, "POST", "/actions", payload=actions)
        return status < 400

    def wd_press_keycode(self, session_id: str, keycode: int) -> bool:
        status, _ = self.wd_command(
            session_id,
            "POST",
            "/appium/device/press_keycode",
            payload={"keycode": int(keycode)},
        )
        if status < 400:
            return True
        status2, _ = self.wd_execute_mobile(session_id, "mobile: pressKey", [{"keycode": int(keycode)}])
        return status2 < 400

    def wd_send_keys_active(self, session_id: str, text: str) -> bool:
        status, elem = self.wd_command(session_id, "GET", "/element/active")
        if status >= 400 or not isinstance(elem, dict):
            return False
        elem_id = elem.get("ELEMENT") or next(iter(elem.values()), None)
        if not elem_id:
            return False
        status2, _ = self.wd_command(
            session_id,
            "POST",
            f"/element/{elem_id}/value",
            payload={"text": text, "value": list(text)},
        )
        return status2 < 400

    # ------------------------------------------------------------------
    # Endpoints ADB REST diretos do ConsoleLab (/api/v1/android/{id}/adb/*)
    # ------------------------------------------------------------------

    def get_adb_info(self, device_id: int) -> Dict[str, Any]:
        path = self._endpoints.adb_info.format(device_id=device_id)
        status, data = self._call_json("GET", path)
        return data if status < 400 else {}

    def execute_adb_shell(self, device_id: int, command: str, timeout: int = 30) -> Tuple[int, str, str]:
        path = self._endpoints.adb_shell.format(device_id=device_id)
        self._log.debug("ADB shell [%s] (timeout=%ss): %s", device_id, max(1, timeout), command[:120])
        status, data = self._call_json(
            "POST",
            path,
            payload={"command": command, "timeout_seconds": max(1, timeout)},
        )
        if status >= 400:
            return status, "", str(data)
        inner = data.get("result") if isinstance(data.get("result"), dict) else data
        if isinstance(inner.get("data"), dict):
            inner = inner["data"]
        rc = inner.get("returncode", inner.get("exit_code", 0))
        stdout = inner.get("stdout", inner.get("output", ""))
        stderr = inner.get("stderr", "")
        return int(rc or 0), str(stdout or ""), str(stderr or "")

    def capture_adb_screenshot(self, device_id: int) -> Optional[bytes]:
        self._ensure_authenticated()
        path = self._endpoints.adb_screenshot.format(device_id=device_id)
        url = f"{self._base_url}{path}"
        status, raw = self._request("POST", url, self._headers(), None, self._config.timeout_seconds)
        if status >= 400 or not raw:
            return None
        if raw.startswith(b"\x89PNG"):
            return raw
        try:
            data = json.loads(raw.decode("utf-8"))
            b64 = (
                data.get("image_base64")
                or data.get("png_base64")
                or data.get("screenshot")
                or data.get("data")
                or data.get("value")
            )
            if isinstance(b64, str) and b64:
                if "," in b64 and b64.startswith("data:"):
                    b64 = b64.split(",", 1)[1]
                return base64.b64decode(b64)
        except Exception:
            return None
        return None
