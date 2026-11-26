"""Adaptador local ADB implementando DeviceBackend (BR-MIGRAR-009)."""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import List, Optional, Set, Tuple

from ...domain.models import DeviceInfo


def escape_android_input_text(text: str) -> str:
    """Escapa espacos e caracteres especiais para `input text` do Android."""
    escaped = (text or "").replace(" ", "%s")
    escaped = escaped.replace("\\", r"\\").replace('"', r'\"').replace("&", r"\&").replace("?", r"\?")
    return escaped


class ADBBackend:
    """Backend local via `adb` (USB/TCP)."""

    def __init__(self, serial: Optional[str] = None, adb_bin: str = "adb") -> None:
        self._serial = serial
        self._adb_bin = adb_bin

    @property
    def execution_mode(self) -> str:
        return "adb"

    @property
    def shell_supported(self) -> bool:
        return True

    def _base_cmd(self) -> List[str]:
        cmd = [self._adb_bin]
        if self._serial:
            cmd.extend(["-s", self._serial])
        return cmd

    def shell(self, command: str, timeout: int = 30) -> Tuple[int, str, str]:
        proc = subprocess.run(
            [*self._base_cmd(), "shell", command],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr

    def screencap(self, dest_path: Path) -> bool:
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        proc = subprocess.run(
            [*self._base_cmd(), "exec-out", "screencap", "-p"],
            capture_output=True,
            timeout=30,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout:
            dest_path.write_bytes(proc.stdout)
            return True
        return False

    def get_device_info(self) -> DeviceInfo:
        _, serial, _ = self.shell("getprop ro.serialno", timeout=10)
        _, model, _ = self.shell("getprop ro.product.model", timeout=10)
        _, version, _ = self.shell("getprop ro.build.version.release", timeout=10)
        _, sdk, _ = self.shell("getprop ro.build.version.sdk", timeout=10)
        return DeviceInfo(
            serial=self._serial or serial.strip() or "adb-device",
            model=model.strip(),
            android_version=version.strip(),
            sdk=sdk.strip(),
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
        self.shell("uiautomator dump /sdcard/window_dump.xml", timeout=20)
        rc, out, _ = self.shell("cat /sdcard/window_dump.xml", timeout=15)
        return out if rc == 0 else ""

    def tap(self, x: int, y: int) -> None:
        self.shell(f"input tap {x} {y}", timeout=10)

    def swipe(self, x1: int, y1: int, x2: int, y2: int, duration_ms: int = 300) -> None:
        self.shell(f"input swipe {x1} {y1} {x2} {y2} {duration_ms}", timeout=10)

    def keyevent(self, keycode: str) -> None:
        self.shell(f"input keyevent {keycode}", timeout=10)

    def input_text(self, text: str) -> None:
        self.shell(f"input text {escape_android_input_text(text)}", timeout=10)
