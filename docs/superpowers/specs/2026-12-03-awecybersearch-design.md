# AWECYBERSEARCH Design

## Intent
Build a local-first, extensible cybersecurity platform for protecting and assessing Windows and Linux workstations and servers. It combines a local control plane, platform-aware host agents, CLI tools, safe assessment modules, reporting, and optional AI explanations.

## Goals
- Operate without cloud services, paid APIs, telemetry, or an AI provider.
- Support Windows 10/11 and Windows Server plus mainstream Linux distributions.
- Make defensive checks understandable, evidence-based, repeatable, and safe.
- Keep the dashboard loopback-only and the initial checks read-only.
- Add modules over time without coupling the UI to privileged operations.
- Provide a small footprint suitable for modest hardware.

## Non-goals and anti-goals
- Not a claim to replace Microsoft Defender, Windows Firewall, EDR, SIEM, or a certified vulnerability scanner.
- No internet-wide scanning, stealth, persistence, credential harvesting, exfiltration, destructive payloads, or unauthorized exploitation.
- No silent remediation or changes to system configuration in the foundation.
- No cloud dependency or mandatory remote service.

## Approaches
1. Local web control plane + local system service + CLI (selected): practical cross-platform UI, automation and modularity while keeping data local. Remote management is a later, opt-in capability with mutual authentication.
2. Native desktop applications: polished OS integration but duplicates UI and packaging work across Windows/Linux.
3. Browser-only static dashboard: simple but cannot safely inspect host state without a local privileged backend.

The selected approach is a lightweight hybrid local architecture. The initial core uses Python 3.10+ standard library only, avoiding heavyweight dependencies and supporting offline installation. A future privileged service must be isolated from the unprivileged UI and expose narrow, authenticated operations.

## Architecture
- Core/domain: typed findings, severity, host inventory, report serialization.
- Platform adapters: fixed, read-only OS commands with allowlisted arguments and strict timeouts.
- Assessment modules: local posture checks initially; later authorized network, TLS, web/API, configuration and dependency checks.
- Response layer: future approval-gated, reversible changes with backups and verification.
- UI/API: loopback-only HTTP server; no CORS, no remote bind, no arbitrary command endpoint.
- CLI: check, scan/report and serve commands.
- Intelligence: offline rule/feed packs first; optional external AI only as an isolated explanatory adapter.

## Security constraints
- Default network bind is 127.0.0.1. Non-loopback binds are rejected.
- All initial checks are read-only; commands are constant allowlisted argument arrays, never shell strings.
- Subprocess calls have short timeouts and bounded output.
- No secrets, command lines, or user file contents are collected in reports.
- API endpoints are read-only and return JSON; dashboard host header is validated.
- Unknown platform state is reported as unknown, never as secure.
- Remediation must later require explicit per-action approval, backup, rollback and verification.

## Current implemented scope
The foundation now also includes passive local TCP listener inventory, privacy-conscious process and service snapshots, Linux SSH and kernel network hardening checks, Windows RDP/NLA/SMBv1 posture checks, and privacy-preserving summaries of selected authentication events. These modules feed the same finding model and appear in CLI, JSON reports and the loopback dashboard. Process snapshots deliberately omit command-line arguments and environment variables; authentication-event reports omit raw messages, usernames and IP addresses.

This remains a secure assessment foundation, not full endpoint protection. The process/service and authentication data are point-in-time snapshots, not continuous EDR monitoring. Antivirus replacement, kernel-level monitoring, real-time malware signatures, CVE feed synchronization, TLS/web scanning, remote agents and automated remediation are separate future milestones.

## Acceptance criteria
- Runs on supported Windows and Linux with Python 3.10+ and no runtime third-party dependency.
- Dashboard only listens on loopback.
- Scanner does not modify host state and does not invoke a shell.
- Every finding contains stable ID, severity, summary, evidence, remediation and category.
- JSON output is deterministic in structure and includes scan timestamp and host summary.
- Unit tests cover finding serialization, host inventory, read-only check output and server bind validation.
- CI runs tests on Windows and Ubuntu.
