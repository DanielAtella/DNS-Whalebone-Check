"""Adaptador local Termux (via rish/su) implementando DeviceBackend (BR-MIGRAR-009)."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from typing import Set, Tuple

from ...domain.models import DeviceInfo
from .adb import escape_android_input_text


class TermuxBackend:
    """Backend local rodando diretamente no Android via Termux (rish ou su)."""

    def __init__(self, privilege_cmd: str = "auto") -> None:
        if privilege_cmd == "auto":
            if shutil.which("rish"):
                self._priv = "rish"
            elif shutil.which("su"):
                self._priv = "su"
            else:
                self._priv = "sh"
        else:
            self._priv = privilege_cmd

    @property
    def execution_mode(self) -> str:
        return "termux"

    @property
    def shell_supported(self) -> bool:
        return True

    def shell(self, command: str, timeout: int = 30) -> Tuple[int, str, str]:
        if self._priv == "su":
            cmd = ["su", "-c", command]
        elif self._priv == "rish":
            cmd = ["rish", "-c", command]
        else:
            cmd = ["sh", "-c", command]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
        return proc.returncode, proc.stdout, proc.stderr

    def screencap(self, dest_path: Path) -> bool:
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        rc, _, _ = self.shell(f"screencap -p {dest_path}", timeout=20)
        return rc == 0 and dest_path.exists()

    def get_device_info(self) -> DeviceInfo:
        _, serial, _ = self.shell("getprop ro.serialno", timeout=10)
        _, model, _ = self.shell("getprop ro.product.model", timeout=10)
        _, version, _ = self.shell("getprop ro.build.version.release", timeout=10)
        _, sdk, _ = self.shell("getprop ro.build.version.sdk", timeout=10)
        return DeviceInfo(
            serial=serial.strip() or "termux-local",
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
