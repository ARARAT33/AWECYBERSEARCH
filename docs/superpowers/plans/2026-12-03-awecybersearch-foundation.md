# AWECYBERSEARCH Foundation Implementation Plan

> **For agentic workers:** Native implementation in this session; tasks are ordered and independently verifiable.

**Goal:** Ship a lightweight, local-only Windows/Linux security assessment foundation with CLI, JSON reports and loopback dashboard.

**Architecture:** Python standard-library package with a domain model, read-only platform checks, report serializer and loopback HTTP control plane. No privileged service or remote management is introduced in this milestone.

**Tech Stack:** Python 3.10+, unittest, http.server, argparse, subprocess (fixed allowlisted commands only), GitHub Actions.

**Spec:** docs/superpowers/specs/2026-12-03-awecybersearch-design.md

## Global Constraints
- No runtime third-party dependencies.
- Support Windows and Linux.
- Bind dashboard only to 127.0.0.1.
- No shell execution, dynamic command construction, or state-changing operations.
- All subprocess calls have fixed argv, timeout, and bounded output.
- Unknown security state must remain unknown.
- No telemetry, cloud API, or required AI.

## Review Focus
- Non-loopback bind attempts must be rejected.
- Missing platform utilities must produce unknown/informational findings rather than false assurance.
- A command timeout or non-zero exit must not crash a scan.
- Disk free-space calculations must handle zero/invalid totals safely.
- Dashboard Host headers must reject untrusted hostnames.

---

### Task 1: Package and domain model

**Files:**
- Create: pyproject.toml
- Create: src/awecybersearch/__init__.py
- Create: src/awecybersearch/models.py
- Test: tests/test_models.py

**Interfaces:**
- Finding.to_dict() -> dict[str, object]
- ScanReport.to_dict() -> dict[str, object]

- [ ] Add tests for severity validation, stable finding fields and report serialization.
- [ ] Verify tests fail before implementation.
- [ ] Implement immutable Finding and ScanReport dataclasses with UTC timestamps.
- [ ] Run unittest discovery and verify green.

### Task 2: Host inventory and read-only checks

**Files:**
- Create: src/awecybersearch/inventory.py
- Create: src/awecybersearch/checks.py
- Test: tests/test_checks.py

**Interfaces:**
- collect_inventory() -> dict[str, object]
- run_local_checks(inventory: dict[str, object]) -> list[Finding]
- _run_readonly(argv: list[str], timeout: float = 3.0) -> tuple[int, str] | None

- [ ] Test disk threshold behavior and missing-tool/timeout handling.
- [ ] Verify tests fail before implementation.
- [ ] Implement inventory and fixed-argv read-only checks for firewall state and available update managers.
- [ ] Run tests on Windows and Linux.

### Task 3: Scan orchestration and reports

**Files:**
- Create: src/awecybersearch/scanner.py
- Create: src/awecybersearch/reporting.py
- Test: tests/test_scanner.py

**Interfaces:**
- run_scan() -> ScanReport
- write_json_report(report: ScanReport, destination: pathlib.Path) -> None

- [ ] Test scan includes inventory and findings; test JSON file output.
- [ ] Verify tests fail before implementation.
- [ ] Implement scan orchestration and safe JSON export.
- [ ] Run full test suite.

### Task 4: Local dashboard and CLI

**Files:**
- Create: src/awecybersearch/dashboard.py
- Create: src/awecybersearch/cli.py
- Create: src/awecybersearch/__main__.py
- Test: tests/test_dashboard.py
- Test: tests/test_cli.py

**Interfaces:**
- create_server(host: str, port: int) -> ThreadingHTTPServer
- main(argv: list[str] | None = None) -> int

- [ ] Test non-loopback bind rejection and route/CLI behavior.
- [ ] Verify tests fail before implementation.
- [ ] Implement read-only JSON endpoints and dashboard; validate Host header.
- [ ] Run full test suite.

### Task 5: Selected-file integrity monitoring

**Files:**
- Create: src/awecybersearch/integrity.py
- Create: tests/test_integrity.py

**Interfaces:**
- create_baseline(paths: Iterable[str | Path], destination: str | Path) -> int
- verify_baseline(baseline: str | Path) -> list[Finding]

- [ ] Test changed files, missing files, invalid schemas and output-path collision.
- [ ] Verify tests fail before implementation.
- [ ] Implement SHA-256 baselines for explicitly selected regular files only; cap file count and size; reject symlinks; write atomically.
- [ ] Ensure baseline output cannot overwrite a monitored file and verify tests pass.

### Task 6: Conservative Linux SSH hardening checks

**Files:**
- Create: src/awecybersearch/server_checks.py
- Create: tests/test_server_checks.py
- Modify: src/awecybersearch/checks.py

**Interfaces:**
- check_ssh_config(config_path: str | Path = "/etc/ssh/sshd_config") -> list[Finding]
- linux_server_checks() -> list[Finding]

- [ ] Test explicit weak global directives, Match block handling and missing configuration.
- [ ] Verify tests fail before implementation.
- [ ] Implement bounded read-only parsing; do not infer effective settings or included files.
- [ ] Run full tests and review findings for false assurance.

### Task 7: Microsoft Defender status integration

**Files:**
- Create: src/awecybersearch/defender.py
- Create: tests/test_defender.py
- Modify: src/awecybersearch/checks.py

**Interfaces:**
- interpret_defender_status(status: dict[str, Any]) -> Finding
- check_windows_defender_status() -> list[Finding]

- [ ] Test disabled, enabled and unknown status fields.
- [ ] Verify tests fail before implementation.
- [ ] Query only the fixed Get-MpComputerStatus status fields; do not alter Defender configuration.
- [ ] Run full tests and confirm unknown status is never presented as protected.

### Task 8: CI, documentation and security review

**Files:**
- Create: .github/workflows/tests.yml
- Create: SECURITY.md
- Modify: README.md

- [ ] Add Windows and Ubuntu CI matrix on Python 3.10, 3.11 and 3.12.
- [ ] Document local-only boundary, safe usage and current limitations.
- [ ] Verify workflow YAML, run tests, inspect all subprocess calls and bind defaults.
- [ ] Record any platform-specific limitations honestly.

## Implemented extensions after the initial foundation
The repository has since added the following read-only modules, integrated into the standard scan:
- Passive local TCP listener inventory for Linux /proc tables and Windows netstat output.
- Privacy-conscious process inventory (PID and process name only; no command-line arguments or environment variables).
- Local service inventory through systemd and Windows Service Control Manager.
- Linux SSH hardening checks for explicit weak directives and unsafe config-file permissions.
- Linux kernel network posture checks for IPv4 forwarding, ICMP redirects, redirect sending, reverse-path filtering, SYN cookies and martian logging. Values are interpreted according to each setting's semantics; unknown values remain unknown.
- Windows Remote Desktop, Network Level Authentication and SMBv1 registry posture checks.
- Privacy-preserving authentication-event summaries from Linux auth logs and selected Windows Security event IDs. Raw messages, usernames and IP addresses are not copied into reports.
- Unit tests for parsers and policy decisions; Windows/Linux CI matrix remains the acceptance gate.

## Fleet management milestone additions
The repository now contains a first fleet-management foundation:
- Strict signed declarative policies with per-device HMAC-SHA256 verification, bounded scopes, expiry, version monotonicity and atomic cache writes.
- Explicit offline grace for a last-known-good policy, device/group/platform selectors and HTTPS-only agent transport.
- Deny-by-default RBAC with owner, administrator, operator, security analyst, auditor and viewer roles; owner-controlled scoped role assignments.
- SQLite device registry with hashed device tokens, enrollment, revocation, token rotation, group reassignment, monotonic policy publication and immutable audit records.
- Loopback-only controller API for authenticated devices to retrieve signed policy; CLI command starts the local controller.
- Typed read-only connector manifest contract and metadata for endpoint, cloud, web, database, identity and office integration families.
- Signed custom detection rules can be embedded in signed endpoint policies and evaluated locally by a bounded rule engine.

Still not complete: production owner web console, MFA/OIDC integration, one-time enrollment UI, OS-protected key provisioning, Windows/Linux background-service installers, mutual TLS, secure agent auto-update, full provider API adapters, approval UI, and deployment infrastructure. The current API is a loopback service and requires a TLS reverse proxy for remote access.

## Coverage and follow-on milestones
The platform still does not implement real-time malware detection, kernel-level monitoring, quarantine, exploit validation, CVE database synchronization, TLS/web scanners, remote agents or automated remediation. Process, service and authentication inventories are snapshots, not continuous EDR monitoring. These are separate milestones and must preserve the same read-only-by-default and explicit-authorization boundaries.
