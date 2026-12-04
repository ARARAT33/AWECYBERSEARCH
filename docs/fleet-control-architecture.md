# AWECYBERSEARCH Fleet Control Architecture

## Purpose
Extend the local defensive scanner into an owner-governed control plane for enrolled endpoints, cloud accounts, websites, databases, identity tenants and office productivity environments.

## Operating model
- Control plane: SQLite-backed fleet registry stores enrolled devices, group/resource scopes, external identity subject role assignments, signed policy versions and immutable audit events. A minimal agent policy API is implemented and loopback-bound. A full owner web console and identity-provider login are still future work.
- Endpoint agent: Windows service or Linux systemd service with a dedicated unprivileged identity. It downloads signed policy over HTTPS, validates it, caches the last known-good version and performs only locally available approved checks.
- Provider connectors: least-privilege adapters for cloud, web, database, identity and office systems. Each connector declares capabilities, permissions, scope and read-only/write modes.
- Local dashboard remains loopback-only. Remote management is through the authenticated control-plane API, never by exposing the local dashboard.

## Policy contract
Policies are declarative JSON documents. The current policy module validates a strict schema, HMAC-SHA256 signature, expiry, monotonic version, bounded scan interval, bounded target count, explicit domain/CIDR/resource allowlists, module flags and approval requirements.
No policy may contain executable scripts, command strings, arbitrary file paths, arbitrary URLs or arbitrary process arguments. Policy updates are applied only after signature verification and explicit device selection. Expired policy, unknown fields, broad network ranges and downgrade attempts are rejected.
Use a distinct cryptographically random 256-bit-or-stronger key for each enrolled agent. The controller signs that agent's policy with its per-agent key; the key is provisioned during one-time authenticated enrollment and stored with OS-level secret protection. Never embed a fleet-wide signing secret in an installer or repository. Key rotation and revocation are mandatory before production rollout.

## Offline behavior
1. At first enrollment, the endpoint receives its device identity, per-device key and initial signed policy through an authenticated one-time process.
2. The agent stores the verified policy atomically in a protected local location.
3. While disconnected, it continues using the last valid cached policy and does not invent new permissions.
4. When online again, it requests a newer policy over HTTPS using its revocable device credential.
5. Expired policy does not silently become valid again. Offline grace is explicit and must be enforced by the future service runtime.
6. Revoked devices stop receiving policy and cannot re-enroll with old credentials.

## Role and scope model
- Owner: full tenant control, owner-only role changes and policy authority.
- Administrator: device, policy and connector administration, but cannot transfer ownership or grant owner role.
- Operator: view devices and policies and process assigned approvals inside assigned groups.
- Security analyst: read findings and audit events for assigned groups.
- Auditor: read-only evidence and audit access.
- Viewer: limited read-only device and policy view.
Authorization is deny-by-default. A role never overrides resource scope. Assign every user to explicit groups or resources; wildcard scope is reserved for the owner.

## Integration families
| Family | Initial connector targets | Default |
|---|---|---|
| Endpoint | Windows, Linux | Local read-only |
| Cloud | AWS, Azure, Google Cloud | Read-only inventory |
| Web | HTTPS websites and APIs | Explicit hostname allowlist |
| Database | PostgreSQL, MySQL, SQL Server | Read-only audit account |
| Identity | Microsoft Entra ID | Read-only directory audit |
| Office | Microsoft 365, Google Workspace | Read-only tenant audit |

Every adapter must publish its permission manifest, required credentials, resource scope, data collected, rate limits and supported operations. The connector contract currently validates manifests and requests; provider-specific API clients remain to be implemented.
Custom detection rules can travel inside the signed device policy, so a controller can distribute the same versioned rule set to selected devices or groups. They use a fixed JSON schema and a small operator allowlist. Rule packs cannot execute code, commands, regex expressions or scripts. The generic rule engine is implemented; wiring every platform event source into it remains a follow-up. Secrets belong in OS key stores or a dedicated secret manager, never in policy JSON or logs.

## Office and organization administration
Future office-management capabilities are provider-native and permission-bound:
- tenant, user, group, device and license inventory;
- group membership and access review;
- security posture and configuration checks;
- approved policy assignment and compliance reporting;
- optional administrative changes only after explicit approval, with before/after evidence and rollback where supported.
The product must not bypass provider authorization, MFA, consent or tenant audit controls.

## Remote management security
- HTTPS with normal certificate validation; production rollout should add mutual TLS or short-lived device credentials.
- Device enrollment requires a one-time, expiring, single-use token and owner approval.
- Device credentials are unique and revocable. Token rotation is a required follow-up before production deployment.
- No arbitrary remote terminal, arbitrary command execution, hidden persistence or stealth operation.
- Every management action is typed, scoped, logged, rate-limited and permission-checked.
- Destructive or security-sensitive changes require a second approval and rollback plan.
- The endpoint agent exposes no inbound management port; it initiates outbound controller connections.

## Implemented building blocks

- Strict declarative policy schema, per-agent HMAC-SHA256 signature verification, expiry, monotonic version checks and atomic cache writes.
- Offline cache loading with the signed policy's bounded offline grace period.
- Role and scope authorization plus owner-controlled role assignments tied to external identity subject IDs; no local password database is invented.
- SQLite device registry, SHA-256 token hashes, device revocation, policy version tracking and append-only audit event triggers.
- Loopback-only controller endpoint at /v1/agent/{device_id}/policy; agent bearer tokens are checked before signed policy data is returned.
- HTTPS-only agent client with response-size limits and signature validation.

The controller API itself speaks plain HTTP only on loopback. For remote use, place a TLS reverse proxy on the same host and configure it to forward to 127.0.0.1:8766 while rewriting the upstream Host header to 127.0.0.1:8766. Never expose the loopback service directly to the public network. The current agent client does not yet implement device token rotation, mTLS, a signed auto-updater or a Windows/Linux service wrapper.

## Production readiness gates
1. Add a real identity provider and MFA; do not invent password storage.
2. Build durable controller storage with encrypted secret storage, tenant isolation and backup/restore.
3. Implement one-time enrollment, device revocation and key rotation.
4. Add API authentication, browser-session CSRF protections, rate limits, audit integrity and secure headers.
5. Add signed agent releases, update verification, rollback and OS-specific service installers.
6. Complete threat modeling, dependency review, Windows/Linux integration tests and independent security review.
7. Test provider connectors against dedicated test tenants/accounts using minimum permissions.
8. Publish data-retention, privacy, incident-response and administrator recovery procedures.

This is an architecture and early code foundation, not a claim that production cloud management is already deployed.
