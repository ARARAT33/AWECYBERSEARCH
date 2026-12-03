"""Read-only inventory of running/installed OS services."""
from __future__ import annotations

import platform
import re
import shutil
from pathlib import Path

from .models import Finding


def parse_systemctl_services(content: str) -> list[tuple[str, str]]:
    services: set[tuple[str, str]] = set()
    for line in content.splitlines():
        fields = line.split()
        if len(fields) >= 4 and fields[0].endswith(".service"):
            state = fields[3].lower()
            if state in {"running", "exited", "dead", "failed"}:
                services.add((fields[0], state))
    return sorted(services)


def parse_sc_services(content: str) -> list[tuple[str, str]]:
    services: list[tuple[str, str]] = []
    current: str | None = None
    for line in content.splitlines():
        name_match = re.match(r"\s*SERVICE_NAME\s*:\s*(\S+)", line, flags=re.IGNORECASE)
        if name_match:
            if current is not None:
                services.append((current, "unknown"))
            current = name_match.group(1)
            continue
        state_match = re.match(r"\s*STATE\s*:\s*\d+\s+(\w+)", line, flags=re.IGNORECASE)
        if state_match and current is not None:
            services.append((current, state_match.group(1).lower()))
            current = None
    if current is not None:
        services.append((current, "unknown"))
    return sorted(set(services))


def collect_services() -> list[tuple[str, str]] | None:
    system = platform.system().lower()
    if system == "linux":
        executable = shutil.which("systemctl")
        if not executable:
            return None
        from .checks import _run_readonly
        result = _run_readonly(
            [executable, "list-units", "--type=service", "--state=running", "--no-legend", "--no-pager"],
            timeout=5.0,
        )
        if result is None or result[0] != 0:
            return None
        return parse_systemctl_services(result[1])
    if system == "windows":
        executable = shutil.which("sc.exe") or shutil.which("sc")
        if not executable:
            return None
        from .checks import _run_readonly
        result = _run_readonly([executable, "query", "state=", "all"], timeout=5.0)
        if result is None or result[0] not in {0, 1060}:
            return None
        return parse_sc_services(result[1])
    return None


def summarize_services(services: list[tuple[str, str]]) -> Finding:
    ordered = sorted(set(services), key=lambda item: (item[1], item[0].casefold()))
    running = sum(state == "running" for _, state in ordered)
    stopped = sum(state == "stopped" for _, state in ordered)
    sample = ", ".join(f"{name} [{state}]" for name, state in ordered[:35])
    evidence = f"{len(ordered)} service record(s); running={running}; stopped={stopped}"
    if sample:
        evidence += "; sample: " + sample
    return Finding(
        "HOST-SVC-001", "info", "Local service inventory",
        "A read-only snapshot of operating-system service names and states was collected. Service presence or state alone does not establish malicious activity or exposure.",
        "host-monitoring", evidence[:3000],
        "Review unfamiliar or unnecessary services with the operating system's service manager before changing their startup or running state.",
    )


def check_service_inventory() -> Finding:
    services = collect_services()
    if services is None:
        return Finding(
            "HOST-SVC-001", "info", "Local service inventory unavailable",
            "The operating system did not provide a supported service inventory.",
            "host-monitoring", "Service data unavailable; no conclusion about service activity can be made.",
            "Inspect services using systemctl or the Windows Services management console.",
        )
    return summarize_services(services)
