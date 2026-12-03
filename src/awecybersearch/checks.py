"""Read-only host security posture checks; no shell and no state changes."""
from __future__ import annotations

import shutil
import subprocess
import re
from pathlib import Path
from typing import Sequence

from .models import Finding


def _run_readonly(argv: Sequence[str], timeout: float = 3.0) -> tuple[int, str] | None:
    """Run a fixed, caller-allowlisted command without a shell."""
    if not argv or timeout <= 0:
        return None
    try:
        result = subprocess.run(
            list(argv), shell=False, check=False, capture_output=True,
            text=True, timeout=min(timeout, 5.0), errors="replace",
        )
        output = (result.stdout + "\n" + result.stderr).strip()
        return result.returncode, output[:4000]
    except (OSError, subprocess.TimeoutExpired):
        return None


def check_disk_space(root: str = "/") -> Finding:
    try:
        usage = shutil.disk_usage(root)
        if usage.total <= 0:
            raise OSError("invalid disk size")
        free_percent = round((usage.free / usage.total) * 100, 1)
        if free_percent < 5:
            severity, title = "high", "Very low free disk space"
        elif free_percent < 10:
            severity, title = "medium", "Low free disk space"
        else:
            severity, title = "info", "Disk space available"
        return Finding(
            "HOST-DISK-001", severity, title,
            "Low disk space can interrupt updates, logging and security tools.",
            "host", f"{free_percent}% free ({usage.free} of {usage.total} bytes)",
            "Free disk space safely; preserve logs and system recovery files.",
        )
    except OSError as exc:
        return Finding(
            "HOST-DISK-001", "info", "Disk space status unavailable",
            "The scanner could not determine disk capacity.",
            "host", str(exc)[:300],
            "Check disk health and permissions using the operating system tools.",
        )


def _linux_firewall_is_active(output: str) -> bool | None:
    normalized = output.lower().strip()
    if "inactive" in normalized or "not running" in normalized or "not active" in normalized:
        return False
    if normalized == "running" or "status: active" in normalized or normalized == "active":
        return True
    return None


def _windows_firewall_is_enabled(output: str) -> bool | None:
    states = re.findall(r"\bstate\s+(on|off)\b", output, flags=re.IGNORECASE)
    if any(state.lower() == "off" for state in states):
        return False
    # netsh 'allprofiles' must report Domain, Private and Public profiles.
    if len(states) == 3 and all(state.lower() == "on" for state in states):
        return True
    return None


def check_firewall() -> Finding:
    system = __import__("platform").system().lower()
    candidates: list[list[str]] = []
    if system == "windows":
        candidates = [["netsh", "advfirewall", "show", "allprofiles", "state"]]
    elif system == "linux":
        candidates = [["ufw", "status"], ["firewall-cmd", "--state"]]

    for argv in candidates:
        if not shutil.which(argv[0]):
            continue
        result = _run_readonly(argv)
        if result is None:
            continue
        code, output = result
        if system == "windows":
            enabled = _windows_firewall_is_enabled(output)
            if enabled is False:
                return Finding("HOST-FW-001", "high", "Host firewall reports disabled profile",
                    "At least one Windows firewall profile reports State OFF.", "firewall",
                    output[:1000], "Review the affected profile and enable the firewall.")
            if enabled is True:
                return Finding("HOST-FW-001", "info", "Host firewall appears enabled",
                    "The Windows Defender Firewall reports enabled profiles.", "firewall",
                    output[:1000], "Keep firewall profiles enabled and review inbound rules.")
        if system == "linux":
            active = _linux_firewall_is_active(output)
            if active is True:
                return Finding("HOST-FW-001", "info", "Firewall service appears active",
                    "A supported Linux firewall tool reports an active state.", "firewall",
                    output[:1000], "Review rules and confirm the active firewall protects required interfaces.")
            if active is False:
                return Finding("HOST-FW-001", "high", "Firewall appears inactive",
                    "A supported Linux firewall tool reports an inactive state.", "firewall",
                    output[:1000], "Enable and configure a host firewall after reviewing access requirements.")
        if code != 0:
            continue

    return Finding("HOST-FW-001", "info", "Firewall state unknown",
        "No supported firewall status could be confirmed. Unknown does not mean protected.",
        "firewall", "No supported status command produced a recognized state.",
        "Inspect Windows Defender Firewall, nftables, firewalld or ufw manually.")


def check_update_tool() -> Finding:
    tools = ("winget", "apt-get", "dnf", "yum", "zypper", "pacman")
    found = [name for name in tools if shutil.which(name)]
    if found:
        return Finding("HOST-UPD-001", "info", "Update manager detected",
            "An OS package/update manager is available; update freshness was not queried.",
            "patching", ", ".join(found),
            "Use the operating system's trusted update mechanism and verify security updates.")
    return Finding("HOST-UPD-001", "info", "Update manager not detected",
        "No supported update manager was found in PATH.", "patching", "No known executable found.",
        "Check the operating system's official update mechanism.")


def run_local_checks(inventory: dict[str, object] | None = None) -> list[Finding]:
    """Execute bounded, read-only local checks."""
    from .network_inventory import check_local_listeners
    from .process_inventory import check_process_inventory
    from .service_inventory import check_service_inventory
    findings = [check_disk_space(), check_firewall(), check_update_tool(), check_local_listeners(), check_process_inventory(), check_service_inventory()]
    system = __import__("platform").system().lower()
    if system == "linux":
        from .server_checks import linux_server_checks
        findings.extend(linux_server_checks())
        from .auth_events import linux_auth_event_checks
        findings.extend(linux_auth_event_checks())
    elif system == "windows":
        from .defender import check_windows_defender_status
        findings.extend(check_windows_defender_status())
        from .windows_checks import check_windows_remote_access
        findings.extend(check_windows_remote_access())
        from .auth_events import check_local_auth_events
        findings.extend(check_local_auth_events())
    return findings
