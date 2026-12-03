"""Privacy-conscious local host inventory."""
from __future__ import annotations

import os
import platform
import socket
import sys


def collect_inventory() -> dict[str, object]:
    return {
        "hostname": socket.gethostname(),
        "os_name": platform.system(),
        "os_release": platform.release(),
        "os_version": platform.version(),
        "architecture": platform.machine(),
        "python_version": platform.python_version(),
        "python_executable": os.path.basename(sys.executable),
        "is_admin": _is_admin(),
    }


def _is_admin() -> bool:
    try:
        if os.name == "nt":
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except (AttributeError, OSError):
        return False
