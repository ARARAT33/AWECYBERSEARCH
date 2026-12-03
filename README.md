# AWECYBERSEARCH

**Local-first cybersecurity, defensive monitoring, and authorized security assessment for Windows and Linux.**

AWECYBERSEARCH is designed to run on the machine being protected. Its core has no cloud dependency, no telemetry, no paid API requirement, and no external AI requirement. Optional AI integrations are deliberately outside the trusted security boundary.

> **Current status:** foundational implementation. The first release focuses on a safe local control plane, host inventory, read-only security posture checks, JSON reports, and a local dashboard. It is not yet an antivirus replacement, EDR, exploit framework, or certified security product.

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

## Initial capabilities

- OS, Python, hostname, privilege-context and basic host inventory.
- Read-only firewall, disk-space, update-tool and remote-access posture indicators where detectable.
- Safe local checks with bounded subprocess calls and timeouts.
- JSON report export.
- Loopback-only dashboard and scan endpoint.
- CLI for checks, reports and local dashboard.
- Unit tests using only the Python standard library.

## Roadmap

1. **Core foundation:** configuration, finding model, inventory, safe checks, reports, CLI and local dashboard.
2. **Host protection:** file integrity baselines, process/service inventory, login/event-log adapters, quarantine workflow with explicit confirmation.
3. **Assessment:** authorized local network/service inventory, TLS and web configuration checks, dependency/CVE correlation using locally supplied feeds.
4. **Response:** signed policy packs, approval gates, backups, reversible remediation and post-change verification.
5. **Optional intelligence:** offline rule packs and optional user-configured AI providers.

See [the design](docs/superpowers/specs/2026-12-03-awecybersearch-design.md) and [the implementation plan](docs/superpowers/plans/2026-12-03-awecybersearch-foundation.md).

## Safety

Run only on systems you own or are explicitly authorized to assess. The initial scanner performs local, read-only posture checks. Do not expose the dashboard to a network; remote access is intentionally not implemented in this foundation. Findings are advisory and must be reviewed by an administrator.

## License

No license has been selected yet. Do not assume this repository grants permission to redistribute or reuse its contents.
