# AWECYBERSEARCH

**Local-first cybersecurity, defensive monitoring, and authorized security assessment for Windows and Linux.**

AWECYBERSEARCH is designed to run on the machine being protected. Its core has no cloud dependency, no telemetry, no paid API requirement, and no external AI requirement. Optional AI integrations are deliberately outside the trusted security boundary.

> **Current status:** early foundational implementation. The first release provides a local control plane, host inventory, read-only posture checks, JSON reports, a local dashboard, and selected-file integrity baselines. It is not an antivirus replacement, EDR, exploit framework, or certified security product.

## Principles

- Local by default: dashboard binds to `127.0.0.1` only.
- Windows and Linux support with a lightweight Python standard-library core.
- Read-only checks by default; no automatic changes to firewall, accounts, services, or system files.
- Explicit authorization for any future remote or network assessment.
- No stealth, persistence, credential collection, data exfiltration, destructive payloads, or unauthorized exploitation.
- Findings include severity, evidence, remediation guidance, and verification advice.
- Optional AI may explain findings, but never silently authorizes or executes remediation.

## Quick start

Requires Python 3.10+.

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux: source .venv/bin/activate
python -m pip install -e .
awecyber check
awecyber scan --json report.json
awecyber serve
```

Open the URL printed by `awecyber serve` (default `http://127.0.0.1:8765`).

For a source checkout without installation:

```bash
python -m awecybersearch.cli check
python -m awecybersearch.cli serve
```

## File integrity monitoring

Create a baseline for explicitly selected files:

```bash
awecyber integrity-baseline --output baseline.json /etc/ssh/sshd_config
awecyber integrity-check --baseline baseline.json
```

On Windows, provide the exact files you want to monitor, such as application configuration files. Baselines contain absolute paths, SHA-256 digests and sizes; the baseline file is stored with owner-only permissions on POSIX systems. The checker does not modify monitored files and refuses to write the baseline over a monitored path. Protect the baseline itself and store a trusted copy separately.

## Initial capabilities

- OS, hostname, architecture, Python and privilege-context inventory.
- Read-only firewall, disk-space, update-manager and conservative Linux SSH configuration posture indicators where detectable.
- Selected-file SHA-256 integrity baselines and change detection.
- Linux SSH configuration checks for explicitly enabled root login, password authentication, empty-password allowance and unsafe group/world-writable sshd_config permissions.
- Read-only Linux network hardening audit for IPv4 forwarding and ICMP redirect acceptance; missing kernel settings are reported as unknown, not safe.
- Read-only Microsoft Defender status integration on Windows; it reports selected protection flags without changing Defender settings.
- Passive local TCP listener inventory on Windows and Linux; wildcard-bound sockets are highlighted without probing remote systems.
- Privacy-conscious local process inventory on Windows and Linux; it records process IDs and names only, never command-line arguments or environment variables.
- Read-only local service inventory for systemd and Windows Service Control Manager; it records service names and states without changing services.
- Privacy-preserving authentication event summaries: Linux auth logs and selected Windows Security events are counted locally; usernames, IP addresses and raw event messages are not copied into reports.
- Expanded Linux kernel network posture checks for forwarding, ICMP redirects, reverse-path filtering, SYN cookies and martian logging.
- Read-only Windows Remote Desktop, Network Level Authentication and SMBv1 registry posture checks; unknown registry values are not treated as secure.
- Safe local checks with bounded subprocess calls and timeouts.
- JSON report export.
- Loopback-only dashboard and read-only scan endpoint.
- CLI for checks, reports, dashboard and integrity monitoring.
- Unit tests using only the Python standard library.

## Roadmap

1. **Core foundation:** configuration, finding model, inventory, safe checks, reports, CLI and local dashboard.
2. **Host protection:** file integrity baselines, process/service inventory, event-log adapters, quarantine workflow with explicit confirmation.
3. **Assessment:** authorized local network/service inventory, TLS and web configuration checks, dependency/CVE correlation using locally supplied feeds.
4. **Response:** signed policy packs, approval gates, backups, reversible remediation and post-change verification.
5. **Optional intelligence:** offline rule packs and optional user-configured AI providers.

See [the design](docs/superpowers/specs/2026-12-03-awecybersearch-design.md) and [the implementation plan](docs/superpowers/plans/2026-12-03-awecybersearch-foundation.md).

## Safety

Run only on systems you own or are explicitly authorized to assess. The initial scanner performs local, read-only posture checks. Do not expose the dashboard to a network; remote access is intentionally not implemented in this foundation. Findings are advisory and must be reviewed by an administrator.

## License

No license has been selected yet. Do not assume this repository grants permission to redistribute or reuse its contents.
