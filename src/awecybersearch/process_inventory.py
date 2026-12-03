"""Privacy-conscious local process inventory for Windows and Linux.

Only process IDs and executable names are collected. Command-line arguments,
environment variables, memory, and file contents are intentionally excluded.
"""
from __future__ import annotations

import csv
import io
import platform
import shutil
from collections import Counter
from pathlib import Path

from .models import Finding


def parse_linux_proc_stat(line: str) -> tuple[int, str] | None:
    """Parse PID and comm from /proc/<pid>/stat, safely handling spaces in comm."""
    try:
        left = line.index("(")
        right = line.rindex(")")
        pid = int(line[:left].strip())
        name = line[left + 1:right]
        if pid <= 0 or not name:
            return None
        return pid, name
    except (ValueError, IndexError):
        return None


def parse_windows_tasklist(content: str) -> list[tuple[int, str]]:
    """Parse tasklist /FO CSV /NH output without collecting command arguments."""
    rows: list[tuple[int, str]] = []
    try:
        for row in csv.reader(io.StringIO(content)):
            if len(row) < 2:
                continue
            name = row[0].strip()
            try:
                pid = int(row[1].replace(",", "").strip())
            except ValueError:
                continue
            if name and pid > 0:
                rows.append((pid, name))
    except csv.Error:
        return rows
    return sorted(set(rows))


def collect_processes(proc_root: str | Path = "/proc") -> list[tuple[int, str]] | None:
    """Return local (PID, name) pairs; None means inventory unavailable."""
    system = platform.system().lower()
    if system == "linux":
        root = Path(proc_root)
        try:
            results: list[tuple[int, str]] = []
            for entry in root.iterdir():
                if not entry.name.isdigit():
                    continue
                try:
                    parsed = parse_linux_proc_stat((entry / "stat").read_text(encoding="utf-8", errors="replace"))
                except (OSError, UnicodeError):
                    continue
                if parsed is not None:
                    results.append(parsed)
            return sorted(set(results))
        except OSError:
            return None
    if system == "windows":
        executable = shutil.which("tasklist.exe") or shutil.which("tasklist")
        if not executable:
            return None
        from .checks import _run_readonly
        result = _run_readonly([executable, "/FO", "CSV", "/NH"], timeout=4.0)
        if result is None or result[0] != 0:
            return None
        return parse_windows_tasklist(result[1])
    return None


def summarize_processes(processes: list[tuple[int, str]]) -> Finding:
    """Create a bounded inventory finding without process arguments or environment."""
    ordered = sorted(set(processes), key=lambda item: (item[1].casefold(), item[0]))
    counts = Counter(name for _, name in ordered)
    popular = sorted(counts.items(), key=lambda item: (-item[1], item[0].casefold()))[:20]
    summary = ", ".join(f"{name} ({count})" for name, count in popular)
    if len(summary) > 2400:
        summary = summary[:2397] + "..."
    evidence = f"{len(ordered)} process(es) observed"
    if summary:
        evidence += "; names/counts: " + summary
    return Finding(
        "HOST-PROC-001",
        "info",
        "Local process inventory",
        "A read-only snapshot of local process names was collected. Process names alone do not establish malicious activity; no command-line arguments, environment variables, memory or file contents were collected.",
        "host-monitoring",
        evidence,
        "Review unfamiliar processes using trusted operating-system tools and verify their publisher, executable path and expected role before taking action.",
    )


def check_process_inventory() -> Finding:
    processes = collect_processes()
    if processes is None:
        return Finding(
            "HOST-PROC-001", "info", "Local process inventory unavailable",
            "The operating system did not provide a readable process inventory.",
            "host-monitoring", "Process data unavailable; no conclusion about process activity can be made.",
            "Inspect running processes using the operating system's trusted process manager.",
        )
    return summarize_processes(processes)
