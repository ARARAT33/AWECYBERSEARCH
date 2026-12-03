"""Conservative, read-only server configuration checks."""
from __future__ import annotations

import os
import platform
import stat
from pathlib import Path

from .models import Finding

_DIRECTIVES = {"permitrootlogin", "passwordauthentication", "permitemptypasswords"}


def check_ssh_config(config_path: str | Path = "/etc/ssh/sshd_config") -> list[Finding]:
    """Flag only explicitly weak global directives; do not infer defaults or Match rules."""
    path = Path(config_path)
    try:
        if path.stat().st_size > 1024 * 1024:
            raise ValueError("SSH configuration exceeds 1 MiB")
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except (OSError, ValueError) as exc:
        return [Finding(
            "SSH-CONFIG-000", "info", "SSH configuration unavailable",
            "The scanner could not inspect the standard SSH daemon configuration.",
            "server-hardening", f"{path}: {str(exc)[:250]}",
            "If SSH is installed, review sshd_config and included configuration files manually.",
        )]

    values: dict[str, str] = {}
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split()
        key = parts[0].lower()
        if key == "match":
            break
        if key in _DIRECTIVES and len(parts) >= 2 and key not in values:
            values[key] = parts[1].lower()

    findings: list[Finding] = []
    if os.name == "posix":
        try:
            permissions = path.stat().st_mode
            if permissions & (stat.S_IWGRP | stat.S_IWOTH):
                findings.append(Finding(
                    "SSH-PERM-001", "medium", "SSH daemon configuration is group/world-writable",
                    "The sshd_config file is group/world-writable and can be modified by a group member or any local user, which may allow unauthorized changes to SSH access policy.",
                    "server-hardening", f"mode {stat.S_IMODE(permissions):04o} · {path}",
                    "Restrict sshd_config write access to the system administrator (commonly mode 0644 or stricter) and verify ownership.",
                ))
        except OSError as exc:
            findings.append(Finding(
                "SSH-PERM-000", "info", "SSH configuration permissions unavailable",
                "The scanner could not inspect the configuration file's permission bits.",
                "server-hardening", f"{path}: {str(exc)[:200]}",
                "Inspect file ownership and permissions with the operating system's tools.",
            ))
    rules = (
        ("permitrootlogin", "yes", "SSH-ROOT-001", "high",
         "SSH permits direct root login",
         "Disable direct root SSH login and use named administrator accounts with audited privilege elevation."),
        ("passwordauthentication", "yes", "SSH-PASS-001", "medium",
         "SSH password authentication is explicitly enabled",
         "Prefer key-based authentication where operationally appropriate; retain tested recovery access."),
        ("permitemptypasswords", "yes", "SSH-EMPTY-001", "critical",
         "SSH permits empty passwords",
         "Set PermitEmptyPasswords to no and review all SSH account authentication settings."),
    )
    for directive, risky, finding_id, severity, title, remediation in rules:
        if values.get(directive) == risky:
            findings.append(Finding(
                finding_id, severity, title,
                f"The global SSH daemon configuration explicitly sets {directive} to {risky}.",
                "server-hardening", f"{directive} {risky}",
                remediation,
            ))

    if not findings:
        findings.append(Finding(
            "SSH-CONFIG-001", "info", "No explicit weak global SSH directives found",
            "The inspected file contains no explicit risky values for the checked directives. Included files, platform defaults and effective Match rules are not fully evaluated.",
            "server-hardening", f"Inspected {path}; checked global directives only.",
            "Review the effective SSH configuration with the operating system's sshd validation tools.",
        ))
    return findings


def check_linux_network_sysctls(sysctl_root: str | Path = "/proc/sys") -> list[Finding]:
    """Audit selected Linux network sysctls without changing kernel settings."""
    root = Path(sysctl_root)
    checks = (
        (
            "net/ipv4/ip_forward",
            "NET-SYSCTL-FWD-001",
            "medium",
            "IPv4 packet forwarding is enabled",
            "The kernel is configured to forward IPv4 packets. This may be intentional on routers, VPN gateways or container hosts, but increases the importance of strict firewall policy.",
            "Disable IPv4 forwarding if this host is not intended to route traffic; otherwise review forwarding firewall rules and network segmentation.",
        ),
        (
            "net/ipv4/conf/all/accept_redirects",
            "NET-SYSCTL-REDIR-001",
            "medium",
            "IPv4 ICMP redirects are accepted",
            "The kernel accepts IPv4 ICMP redirect messages on all interfaces, which can permit route changes based on network messages.",
            "Disable ICMP redirect acceptance unless a documented network design requires it; review the default interface setting as well.",
        ),
        (
            "net/ipv4/conf/default/accept_redirects",
            "NET-SYSCTL-REDIR-001",
            "medium",
            "IPv4 ICMP redirects are accepted by default",
            "New interfaces inherit a setting that accepts IPv4 ICMP redirect messages.",
            "Set the default interface policy to reject ICMP redirects unless a documented network design requires otherwise.",
        ),
        (
            "net/ipv4/conf/all/send_redirects",
            "NET-SYSCTL-SENDREDIR-001",
            "medium",
            "IPv4 ICMP redirects may be sent",
            "The kernel is configured to send ICMP redirect messages on interfaces; this is generally unnecessary on ordinary endpoints.",
            "Disable sending redirects on endpoint systems unless the host has a documented routing role.",
        ),
        (
            "net/ipv4/conf/all/rp_filter",
            "NET-SYSCTL-RPF-001",
            "low",
            "IPv4 reverse-path filtering is disabled",
            "The kernel does not enforce reverse-path source validation globally. Strict mode can disrupt asymmetric routing, so choose a mode appropriate to the network.",
            "Consider loose or strict reverse-path filtering based on routing design; test before changing production systems.",
        ),
        (
            "net/ipv4/tcp_syncookies",
            "NET-SYSCTL-SYNCOOKIES-001",
            "medium",
            "TCP SYN cookies are disabled",
            "TCP SYN cookies are disabled, reducing one kernel defense against SYN backlog exhaustion.",
            "Enable TCP SYN cookies unless a documented compatibility requirement prevents it.",
        ),
        (
            "net/ipv4/conf/all/log_martians",
            "NET-SYSCTL-MARTIANS-001",
            "info",
            "Logging of suspicious IPv4 source addresses is disabled",
            "The kernel is not configured to log certain impossible or suspicious IPv4 source routes at the global interface setting.",
            "Consider enabling martian logging where operational log volume and privacy policy permit.",
        ),
    )
    findings: list[Finding] = []
    for relative, finding_id, severity, title, description, remediation in checks:
        path = root / relative
        try:
            raw = path.read_text(encoding="ascii").strip()
        except OSError:
            findings.append(Finding(
                finding_id + "-UNKNOWN", "info", title + " status unknown",
                "The scanner could not read this kernel setting; no safe-state conclusion can be made.",
                "server-hardening", str(path),
                "Inspect the corresponding sysctl value with the operating system's trusted tools.",
            ))
            continue
        allowed_values = {"0", "1", "2"} if finding_id == "NET-SYSCTL-RPF-001" else {"0", "1"}
        if raw not in allowed_values:
            findings.append(Finding(
                finding_id + "-UNKNOWN", "info", title + " status unknown",
                "The kernel setting returned an unrecognized value; no conclusion can be made.",
                "server-hardening", f"{path}: {raw[:80]}",
                "Inspect the corresponding sysctl value with the operating system's trusted tools.",
            ))
        else:
            risky_value = "0" if finding_id in {
                "NET-SYSCTL-RPF-001", "NET-SYSCTL-SYNCOOKIES-001", "NET-SYSCTL-MARTIANS-001"
            } else "1"
            if raw != risky_value:
                continue
            findings.append(Finding(
                finding_id, severity, title, description,
                "server-hardening", f"{relative}={raw}", remediation,
            ))
    return findings


def linux_server_checks() -> list[Finding]:
    if platform.system().lower() != "linux":
        return []
    return check_ssh_config() + check_linux_network_sysctls()
