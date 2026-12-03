"""Read-only Windows remote-access posture checks using registry queries."""
from __future__ import annotations

import re
import shutil

from .models import Finding


def parse_reg_dword(output: str) -> int | None:
    """Extract a REG_DWORD value from reg.exe output."""
    match = re.search(r"\bREG_DWORD\s+(0x[0-9a-f]+|[0-9]+)\b", output, flags=re.IGNORECASE)
    if not match:
        return None
    try:
        return int(match.group(1), 0)
    except ValueError:
        return None


def findings_from_remote_access_values(
    rdp_deny: int | None,
    nla: int | None,
    smb1: int | None,
) -> list[Finding]:
    findings: list[Finding] = []
    if rdp_deny == 0:
        findings.append(Finding(
            "WIN-RDP-001", "medium", "Remote Desktop is enabled",
            "The Windows registry indicates that incoming Remote Desktop connections are enabled. Actual reachability depends on firewall rules, network controls and account policy.",
            "remote-access", "fDenyTSConnections=0",
            "Disable Remote Desktop if it is not required. If required, restrict access to trusted management networks and enforce strong authentication.",
        ))
        if nla == 0:
            findings.append(Finding(
                "WIN-RDP-NLA-001", "high", "Remote Desktop Network Level Authentication is disabled",
                "The RDP listener is configured without Network Level Authentication, weakening the pre-authentication boundary.",
                "remote-access", "UserAuthentication=0",
                "Enable Network Level Authentication after confirming all clients support it, and verify firewall restrictions.",
            ))
        elif nla is None:
            findings.append(Finding(
                "WIN-RDP-NLA-UNKNOWN", "info", "Remote Desktop NLA status unknown",
                "The scanner could not read the RDP listener's Network Level Authentication setting.",
                "remote-access", "UserAuthentication value unavailable.",
                "Verify the Network Level Authentication setting in Windows Remote Desktop configuration.",
            ))
        elif nla == 1:
            findings.append(Finding(
                "WIN-RDP-NLA-INFO", "info", "Remote Desktop NLA is enabled",
                "The RDP listener registry setting indicates Network Level Authentication is enabled.",
                "remote-access", "UserAuthentication=1",
                "Keep NLA enabled and restrict RDP to trusted management networks.",
            ))
    elif rdp_deny == 1:
        findings.append(Finding(
            "WIN-RDP-INFO", "info", "Incoming Remote Desktop connections are disabled",
            "The Windows registry indicates incoming Remote Desktop connections are disabled.",
            "remote-access", "fDenyTSConnections=1",
            "Keep Remote Desktop disabled unless there is a documented operational need.",
        ))
    else:
        findings.append(Finding(
            "WIN-RDP-UNKNOWN", "info", "Remote Desktop status unknown",
            "The scanner could not determine whether incoming Remote Desktop connections are enabled.",
            "remote-access", "fDenyTSConnections value unavailable.",
            "Review Remote Desktop settings and effective Group Policy.",
        ))

    if smb1 == 1:
        findings.append(Finding(
            "WIN-SMB1-001", "high", "SMBv1 server protocol is enabled",
            "The LanmanServer registry setting explicitly enables SMBv1, an obsolete protocol with a history of serious security weaknesses.",
            "network-protocol", "SMB1=1",
            "Disable SMBv1 after checking legacy dependencies, then verify the effective SMB server configuration and restart requirements.",
        ))
    elif smb1 == 0:
        findings.append(Finding(
            "WIN-SMB1-INFO", "info", "SMBv1 server protocol is explicitly disabled",
            "The LanmanServer registry setting explicitly disables SMBv1.",
            "network-protocol", "SMB1=0",
            "Keep SMBv1 disabled and use supported SMB protocol versions.",
        ))
    else:
        findings.append(Finding(
            "WIN-SMB1-UNKNOWN", "info", "SMBv1 server protocol status unknown",
            "The scanner could not read an explicit SMB1 registry value. Absence of the value is not treated as proof that SMBv1 is disabled.",
            "network-protocol", "SMB1 registry value unavailable.",
            "Verify SMBv1 status with the supported Windows SMB configuration tools; do not infer the effective default from this result.",
        ))
    return findings


def check_windows_remote_access() -> list[Finding]:
    reg = shutil.which("reg.exe") or shutil.which("reg")
    if not reg:
        return findings_from_remote_access_values(None, None, None)

    from .checks import _run_readonly

    def query(key: str, value: str) -> int | None:
        result = _run_readonly([reg, "query", key, "/v", value], timeout=3.0)
        if result is None or result[0] != 0:
            return None
        return parse_reg_dword(result[1])

    rdp = query(
        r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server",
        "fDenyTSConnections",
    )
    nla = query(
        r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp",
        "UserAuthentication",
    )
    smb1 = query(
        r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters",
        "SMB1",
    )
    return findings_from_remote_access_values(rdp, nla, smb1)
