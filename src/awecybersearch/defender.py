"""Read-only integration with the built-in Microsoft Defender status API."""
from __future__ import annotations

import json
import platform
import shutil
from typing import Any

from .models import Finding

_FIELDS = ("AMServiceEnabled", "AntivirusEnabled", "RealTimeProtectionEnabled", "AntispywareEnabled")


def interpret_defender_status(status: dict[str, Any]) -> Finding:
    """Interpret only explicit boolean status fields; missing values stay unknown."""
    disabled = [name for name in _FIELDS if status.get(name) is False]
    unknown = [name for name in _FIELDS if not isinstance(status.get(name), bool)]
    evidence = json.dumps({name: status.get(name) for name in _FIELDS}, sort_keys=True)
    if disabled:
        return Finding(
            "DEFENDER-001", "medium", "Microsoft Defender is not reporting all protections enabled",
            "One or more core Microsoft Defender status flags are explicitly disabled. This may be intentional when another registered antivirus product is active; the scanner cannot confirm that product's health.",
            "endpoint-protection", evidence,
            "Confirm that another endpoint protection product is actively protecting the device; otherwise review Microsoft Defender settings and organizational policy. Do not disable other security controls.",
        )
    if unknown:
        return Finding(
            "DEFENDER-001", "info", "Microsoft Defender status unknown",
            "The scanner could not confirm every core protection flag. Unknown values are not treated as enabled.",
            "endpoint-protection", evidence,
            "Open Windows Security and verify antivirus, real-time protection and service status.",
        )
    return Finding(
        "DEFENDER-001", "info", "Microsoft Defender reports core protections enabled",
        "The selected Defender status flags are enabled. This does not guarantee the device is free of threats or replace a full security assessment.",
        "endpoint-protection", evidence,
        "Keep security intelligence and platform updates current; review alerts in Windows Security.",
    )


def check_windows_defender_status() -> list[Finding]:
    if platform.system().lower() != "windows":
        return []
    from .checks import _run_readonly

    executable = shutil.which("powershell.exe") or shutil.which("pwsh")
    if not executable:
        return [interpret_defender_status({})]
    command = (
        "Get-MpComputerStatus | Select-Object "
        "AMServiceEnabled,AntivirusEnabled,RealTimeProtectionEnabled,AntispywareEnabled "
        "| ConvertTo-Json -Compress"
    )
    result = _run_readonly([executable, "-NoProfile", "-NonInteractive", "-Command", command], timeout=5.0)
    if result is None or result[0] != 0:
        return [interpret_defender_status({})]
    try:
        payload = json.loads(result[1])
    except json.JSONDecodeError:
        return [interpret_defender_status({})]
    if not isinstance(payload, dict):
        return [interpret_defender_status({})]
    return [interpret_defender_status(payload)]
