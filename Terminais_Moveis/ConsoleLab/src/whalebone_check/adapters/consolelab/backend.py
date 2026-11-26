"""Adaptador ConsoleLabBackend combinando Appium W3C Proxy (/api/wd/hub) e ADB REST API."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import TYPE_CHECKING, Any, Dict, Optional, Set, Tuple

from ...domain.models import DeviceInfo
from ..android.adb import escape_android_input_text

if TYPE_CHECKING:
    from .client import ConsoleLabClient

KEYCODE_MAP: Dict[str, int] = {
    "KEYCODE_HOME": 3,
    "KEYCODE_BACK": 4,
    "KEYCODE_DPAD_UP": 19,
    "KEYCODE_DPAD_DOWN": 20,
    "KEYCODE_DPAD_LEFT": 21,
    "KEYCODE_DPAD_RIGHT": 22,
    "KEYCODE_DPAD_CENTER": 23,
    "KEYCODE_ENTER": 66,
    "KEYCODE_DEL": 67,
    "KEYCODE_TAB": 61,
    "KEYCODE_ESCAPE": 111,
    "KEYCODE_APP_SWITCH": 187,
}


class ConsoleLabBackend:
    """
    Backend remoto para o ConsoleLab:
    - UI/Screenshots/Gestos: Appium W3C WebDriver (/api/wd/hub/session/{id}/*), igual ao Kobiton
    - Shell Android: /api/v1/android/{device_id}/adb/shell com fallback para Appium `mobile: shell`
    """

    def __init__(
        self,
        client: "ConsoleLabClient",
        appium_session_id: str,
        udid: str,
        device_id: Optional[int] = None,
        capabilities: Optional[Dict[str, Any]] = None,
        logger: Optional[logging.Logger] = None,
    ) -> None:
        self._client = client
        self._session_id = appium_session_id
        self._udid = udid
        self._device_id = device_id
        self._capabilities = capabilities or {}
        self._log = logger or logging.getLogger(__name__)

    @property
    def execution_mode(self) -> str:
        return "consolelab"

    @property
    def shell_supported(self) -> bool:
        return True

    def shell(self, command: str, timeout: int = 30) -> Tuple[int, str, str]:
        adb_err: Optional[Tuple[int, str, str]] = None
        if self._device_id is not None:
            rc, out, err = self._client.execute_adb_shell(self._device_id, command, timeout=timeout)
            if rc < 400:
                return rc, out, err
            adb_err = (rc, out, err)

        status, val = self._client.wd_execute_mobile(
            self._session_id,
            "mobile: shell",
            [{"command": "sh", "args": ["-c", command], "timeout": max(1000, timeout * 1000)}],
        )
        if status < 400:
            if isinstance(val, dict):
                return (
                    int(val.get("returncode", 0)),
                    str(val.get("stdout", "")),
                    str(val.get("stderr", "")),
                )
            return 0, str(val or ""), ""
        if adb_err is not None:
            return adb_err
        return status, "", str(val)

    def screencap(self, dest_path: Path) -> bool:
        png_bytes = self._client.wd_screenshot_png(self._session_id)
        if not png_bytes and self._device_id is not None:
            png_bytes = self._client.capture_adb_screenshot(self._device_id)
        if not png_bytes:
            return False
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        dest_path.write_bytes(png_bytes)
        return True

    def get_device_info(self) -> DeviceInfo:
        caps = self._capabilities
        model = str(caps.get("deviceModel") or caps.get("deviceName") or "")
        version = str(caps.get("platformVersion") or "")
        sdk = str(caps.get("deviceApiLevel") or "")
        serial = str(caps.get("deviceUDID") or caps.get("udid") or self._udid)

        if self._device_id is not None and (not model or not version):
            info = self._client.get_adb_info(self._device_id)
            model = model or str(info.get("model") or "")
            version = version or str(info.get("android_version") or info.get("platform_version") or "")
            sdk = sdk or str(info.get("sdk") or info.get("api_level") or "")
            serial = str(info.get("adb_serial") or info.get("serial") or serial)

        if not model:
            _, out, _ = self.shell("getprop ro.product.model", timeout=10)
            model = out.strip()
        if not version:
            _, out, _ = self.shell("getprop ro.build.version.release", timeout=10)
            version = out.strip()
        if not sdk:
            _, out, _ = self.shell("getprop ro.build.version.sdk", timeout=10)
            sdk = out.strip()

        return DeviceInfo(
            serial=serial,
            model=model,
            android_version=version,
            sdk=sdk,
            execution_mode=self.execution_mode,
        )

    def get_installed_packages(self) -> Set[str]:
        rc, out, _ = self.shell("pm list packages", timeout=20)
        if rc != 0:
            return set()
        return {
            line.replace("package:", "").strip()
            for line in out.splitlines()
            if line.strip().startswith("package:")
        }

    def dump_ui_xml(self) -> str:
        src = self._client.wd_page_source(self._session_id)
        if "<hierarchy" in src or "<android." in src:
            return src
        self.shell("uiautomator dump /sdcard/window_dump.xml", timeout=20)
        rc, out, _ = self.shell("cat /sdcard/window_dump.xml", timeout=15)
        return out if rc == 0 else ""

    def tap(self, x: int, y: int) -> None:
        if not self._client.wd_tap(self._session_id, x, y):
            self.shell(f"input tap {x} {y}", timeout=10)

    def swipe(self, x1: int, y1: int, x2: int, y2: int, duration_ms: int = 300) -> None:
        if not self._client.wd_swipe(self._session_id, x1, y1, x2, y2, duration_ms=duration_ms):
            self.shell(f"input swipe {x1} {y1} {x2} {y2} {duration_ms}", timeout=10)

    def keyevent(self, keycode: str) -> None:
        code = KEYCODE_MAP.get(keycode.upper())
        if code is None and keycode.isdigit():
            code = int(keycode)
        if code is not None and self._client.wd_press_keycode(self._session_id, code):
            return
        self.shell(f"input keyevent {keycode}", timeout=10)

    def input_text(self, text: str) -> None:
        if not self._client.wd_send_keys_active(self._session_id, text):
            self.shell(f"input text {escape_android_input_text(text)}", timeout=10)
