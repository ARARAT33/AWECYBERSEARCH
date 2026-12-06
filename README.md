# AWECYBERSEARCH

**Local-first cybersecurity, defensive monitoring, and authorized security assessment for Windows and Linux.**

AWECYBERSEARCH is designed to run on the machine being protected. **The owner chooses and controls the deployment model**: local-only (default), a server the owner operates, or a cloud account/provider selected and operated by that owner. AWECYBERSEARCH does not assign a vendor cloud, require an OpenAI/AWE-hosted control plane, or send telemetry by default. Optional AI integrations are deliberately outside the trusted security boundary.

> **Current status:** early development. The repository now includes local Windows/Linux assessment modules plus initial fleet-management foundations: signed declarative policies, scoped RBAC, offline policy cache, HTTPS agent transport, and an integration registry. A production cloud control plane, secure enrollment UI, persistent device database, native service installers and production connector adapters are not yet complete. It is not an antivirus replacement, EDR, exploit framework, or certified security product.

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
# Audit one explicitly approved HTTPS website (read-only)
awecyber web-audit --url https://example.org --allow-host example.org
# Inventory an explicitly approved SQLite database without reading table rows
awecyber database-audit --database ./app.db --allow-database ./app.db
awecyber serve
# Start the local fleet policy API (separate process)
awecyber controller --database awecyber-fleet.db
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
- Read-only HTTPS website header audit for an exact owner-approved hostname, with normal TLS certificate verification, bounded response reads, same-host HTTPS redirect enforcement and no page-body storage.
- Read-only SQLite schema inventory and quick integrity check for an exact owner-approved database path; no table rows are read or exported.
- Loopback-only dashboard and read-only scan endpoint.
- CLI for checks, reports, dashboard and integrity monitoring.
- Unit tests using only the Python standard library.

## Fleet control and integrations

The first fleet-control primitives are present:
- Signed HMAC-SHA256 declarative policy packs with strict schema validation, expiry, monotonic versions and atomic local cache writes. Use a unique random key per device; never reuse one fleet-wide key.
- Offline-first endpoint state: a device can retain its last valid cached policy while disconnected. Expired policies are rejected.
- Scoped role-based access: owner, administrator, operator, security analyst, auditor and viewer roles with deny-by-default permissions; owner-controlled user-role assignments can be scoped to explicit groups.
- SQLite fleet registry with hashed per-device bearer tokens, device enrollment/revocation, monotonic policy publication and immutable audit events.
- Loopback-only controller API endpoint for enrolled agents to retrieve their signed policy; it does not expose an arbitrary command or remote terminal interface.
- HTTPS agent transport that verifies signed policy responses and caches only verified policy snapshots; offline cache use is limited by the signed policy's explicit offline grace.
- Integration registry and typed read-only connector contract for Windows/Linux endpoints, AWS/Azure/GCP, HTTPS websites, PostgreSQL/MySQL/SQL Server, Entra ID, Microsoft 365 and Google Workspace.
- Owner-defined detection rules can be embedded in signed endpoint policies and evaluated locally with bounded conditions and safe operators; no executable rules, arbitrary expressions or regex execution.\n- Offline signed rule evaluator for normalized event batches, with signature verification, bounded input sizes, redacted event payloads and a CLI interface.

Deployment ownership is explicit: `local` requires no controller or network service; `self_hosted` points to infrastructure operated by the owner; `user_managed_cloud` points only to a cloud endpoint chosen and operated by the owner. There is no default cloud URL, vendor account, mandatory cloud login, or background telemetry. `awecyber deployment init --mode local` writes a private local configuration; remote modes require an explicit HTTPS controller URL. The user can keep every endpoint fully local and disconnected.\n\nThe integration registry is currently a catalog and safety boundary, not a complete set of provider API adapters. The controller API can be started with the controller command; it is loopback-only and must sit behind a properly configured HTTPS reverse proxy for remote use. The agent client is a protocol foundation, not yet an installed background service; owner web sign-in/MFA, enrollment UI, device service installers and production key protection remain unfinished. See [Fleet Control Architecture](docs/fleet-control-architecture.md), the [Owner-Controlled Deployment Guide](docs/owner-controlled-deployment.md), and the [Web Audit Guide](docs/web-audit.md), and [SQLite Database Audit](docs/database-audit.md).

## Roadmap

1. Owner-controlled fleet control plane: local owner console, optional self-hosted or owner-selected cloud controller, MFA integration, device enrollment/revocation, groups, persistent database and audit log.
2. Endpoint agent: Windows and Linux services, per-device identity, policy refresh, offline cache and signed updates.
3. Provider integrations: AWS/Azure/GCP, web apps, databases, Entra ID, Microsoft 365 and Google Workspace.
4. Security operations: CVE/OSV correlation, TLS/web/database audits, incident timelines and approval-gated reversible remediation.
5. Office administration: tenant/user/group/device inventory, access reviews, policy assignment and compliance reporting.

See [the design](docs/superpowers/specs/2026-12-03-awecybersearch-design.md) and [the implementation plan](docs/superpowers/plans/2026-12-03-awecybersearch-foundation.md).

## Safety

Run only on systems you own or are explicitly authorized to assess. The initial scanner performs local, read-only posture checks. Do not expose the dashboard to a network. Remote fleet access is optional and must use infrastructure and TLS termination explicitly configured by the owner. Findings are advisory and must be reviewed by an administrator.

## License

No license has been selected yet. Do not assume this repository grants permission to redistribute or reuse its contents.
