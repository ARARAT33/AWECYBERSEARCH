"""Conservative, read-only server configuration checks."""
from __future__ import annotations

import platform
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


def linux_server_checks() -> list[Finding]:
    if platform.system().lower() != "linux":
        return []
    return check_ssh_config()
