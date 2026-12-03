"""Privacy-preserving local authentication event summaries."""
from __future__ import annotations

import platform
import re
import shutil
from pathlib import Path

from .models import Finding


def summarize_linux_auth_log(content: str) -> list[Finding]:
    lines = content.splitlines()
    failed = sum(bool(re.search(r"failed password|authentication failure|invalid user", line, re.I)) for line in lines)
    successful = sum(bool(re.search(r"accepted (password|publickey)", line, re.I)) for line in lines)
    findings = [Finding(
        "LINUX-AUTH-EVENTS-001", "info", "Recent Linux authentication event summary",
        "Authentication log patterns were counted locally. Usernames, IP addresses and raw log messages are deliberately excluded from the report; rotated logs and journal-only events may not be covered.",
        "identity-monitoring", f"sampled_lines={len(lines)}; failed={failed}; successful={successful}",
        "Investigate unusual failed-login volume and verify successful access against authorized maintenance activity.",
    )]
    if failed >= 10:
        findings.append(Finding(
            "LINUX-AUTH-FAIL-001", "medium", "Elevated failed authentication activity",
            "At least ten failed-password, authentication-failure or invalid-user records were found in the sampled log tail.",
            "identity-monitoring", f"failed={failed} in sampled log tail",
            "Review source systems and authentication policy using local logs; consider rate limiting and key-based access where appropriate.",
        ))
    return findings


def summarize_windows_security_events(content: str) -> list[Finding]:
    event_ids = [int(value) for value in re.findall(r"Event ID:\s*(\d+)", content, flags=re.IGNORECASE)]
    failed = event_ids.count(4625)
    cleared = event_ids.count(1102)
    created = event_ids.count(4720)
    findings = [Finding(
        "WIN-AUTH-EVENTS-001", "info", "Recent Windows Security event summary",
        "A bounded query of selected Security event IDs was summarized locally. Event details, account names and network addresses are not copied into the report.",
        "identity-monitoring", f"sampled_events={len(event_ids)}; failed_logons={failed}; account_creations={created}; log_clear_events={cleared}",
        "Correlate notable events with authorized administrative activity and the full local Event Viewer records.",
    )]
    if cleared:
        findings.append(Finding(
            "WIN-EVENT-CLEAR-001", "high", "Windows Security audit log clear event detected",
            "One or more Security event log clear records (Event ID 1102) appeared in the bounded recent-event query.",
            "identity-monitoring", f"log_clear_events={cleared}",
            "Verify whether the log clear was an authorized maintenance action and investigate the surrounding audit history.",
        ))
    if failed >= 10:
        findings.append(Finding(
            "WIN-EVENT-FAIL-001", "medium", "Elevated failed Windows logon activity",
            "At least ten failed logon records (Event ID 4625) appeared in the bounded recent-event query.",
            "identity-monitoring", f"failed_logons={failed}",
            "Review the full local Security log and verify whether the activity is expected; apply account lockout and remote-access controls appropriate to the environment.",
        ))
    if created:
        findings.append(Finding(
            "WIN-EVENT-ACCOUNT-001", "info", "Windows account creation events detected",
            "One or more account creation records (Event ID 4720) appeared in the bounded recent-event query.",
            "identity-monitoring", f"account_creations={created}",
            "Verify that each account creation was authorized using the full local Security event details.",
        ))
    return findings


def check_local_auth_events() -> list[Finding]:
    system = platform.system().lower()
    if system == "linux":
        for candidate in (Path("/var/log/auth.log"), Path("/var/log/secure")):
            try:
                with candidate.open("rb") as handle:
                    handle.seek(0, 2)
                    size = handle.tell()
                    handle.seek(max(0, size - 262144))
                    content = handle.read().decode("utf-8", errors="replace")
                return summarize_linux_auth_log(content)
            except OSError:
                continue
        return [Finding(
            "LINUX-AUTH-EVENTS-UNKNOWN", "info", "Linux authentication log unavailable",
            "The scanner could not read a supported local authentication log file. Journal-only logs may not be covered.",
            "identity-monitoring", "auth.log and secure were unavailable or unreadable.",
            "Review local authentication events using journalctl or the distribution's configured log manager.",
        )]
    if system == "windows":
        executable = shutil.which("wevtutil.exe") or shutil.which("wevtutil")
        if not executable:
            return summarize_windows_security_events("")
        from .checks import _run_readonly
        query = "*[System[(EventID=4625 or EventID=1102 or EventID=4720)]]"
        result = _run_readonly(
            [executable, "qe", "Security", f"/q:{query}", "/c:50", "/rd:true", "/f:text"],
            timeout=5.0,
        )
        if result is None or result[0] != 0:
            return [Finding(
                "WIN-AUTH-EVENTS-UNKNOWN", "info", "Windows Security event log unavailable",
                "The scanner could not query the local Security event log; access may require administrator privileges.",
                "identity-monitoring", "wevtutil query unavailable or denied.",
                "Review selected Security events in Event Viewer with an authorized administrator account.",
            )]
        return summarize_windows_security_events(result[1])
    return []


def linux_auth_event_checks() -> list[Finding]:
    if platform.system().lower() == "linux":
        return check_local_auth_events()
    return []
