# Owner-Controlled Deployment Guide

## Non-negotiable ownership rule

AWECYBERSEARCH does not provide, rent, assign, or silently create a cloud account, server, domain, database, tunnel, or hosting subscription for the owner. The owner chooses the infrastructure, creates and pays for any account they want to use, controls its credentials, configures its network and decides where data is stored. The project has no vendor-operated control plane and no default remote endpoint.

The software must remain useful without cloud infrastructure. Local-only operation is the default and requires no account, domain, external service, telemetry, or internet connection for local checks.

## Deployment modes

| Mode | Who controls infrastructure? | Network dependency |
|---|---|---|
| `local` | No remote infrastructure | None for local checks |
| `self_hosted` | Owner operates a machine/server on their own network or rented infrastructure | Owner-configured HTTPS endpoint |
| `user_managed_cloud` | Owner selects and operates their own cloud account/provider | Owner-configured HTTPS endpoint |

AWECYBERSEARCH never chooses the provider. The endpoint is entered by the owner during configuration and can be changed or removed by the owner.

## Local-only setup

```bash
python -m pip install -e .
awecyber deployment init --mode local
awecyber deployment show
awecyber check
awecyber serve
```

The dashboard binds to loopback. It is not a remotely accessible management console.

## Owner-managed remote controller

The owner first provisions their own host, database backup plan, DNS name, firewall rules, TLS certificate and reverse proxy. They then install AWECYBERSEARCH on that host and start its controller API:

```bash
python -m pip install -e .
awecyber controller --database /owner/chosen/path/awecyber-fleet.db
```

The API binds to loopback only. The owner's reverse proxy may forward HTTPS requests to `127.0.0.1:8766`; it must preserve certificate validation at the client and must not expose the plain HTTP port publicly. The proxy and infrastructure are configured and maintained by the owner, not by AWECYBERSEARCH.

On each endpoint, the owner explicitly sets the URL they control:

```bash
awecyber deployment init --mode self_hosted --controller-url https://security.owner-domain.example
```

For a cloud account the owner personally manages:

```bash
awecyber deployment init --mode user_managed_cloud --controller-url https://security.owner-domain.example
```

The example hostname is a placeholder, not a service supplied by this project. The current CLI configuration command only saves the deployment choice; it does not provision cloud resources, create accounts, enroll endpoints, or deploy the controller.

## Data and privacy defaults

- Telemetry is disabled by default.
- External AI is disabled by default.
- No default cloud URL or vendor credentials are embedded.
- No endpoint data is uploaded by local scanning.
- Remote mode is opt-in and requires an owner-entered HTTPS URL.
- Connector credentials must be referenced from a protected secret store; they must not be placed in policy JSON, source code, issue reports or logs.
- The owner defines retention, backups, access, network boundaries and data residency for their own controller.

## What remote mode does and does not mean today

Implemented foundations include deployment configuration validation, signed policy verification, a device policy-fetch client, a SQLite fleet store, scoped role primitives and a loopback policy API. They are not yet a complete production remote-management service.

Before production use, the project still needs a secure enrollment workflow, OS-protected key provisioning, owner identity provider and MFA integration, management API and console, rate limiting, mTLS or short-lived device credentials, backup/restore procedures, native Windows/Linux service installers, signed update delivery and independent security review.

Do not expose the controller to the public internet until those production gates have been completed and reviewed. Never expose the local dashboard or raw controller port directly.

## Owner responsibilities

The owner is responsible for:
1. Selecting, provisioning and paying for any infrastructure.
2. Creating and protecting DNS, TLS, firewall and identity-provider configuration.
3. Creating least-privilege credentials for each integration.
4. Defining approved devices, domains, CIDRs, databases, cloud accounts and office tenants.
5. Backing up and restoring the controller database and protected keys.
6. Reviewing audit events, policy changes and remediation approvals.
7. Revoking lost devices and rotating credentials.

AWECYBERSEARCH must not bypass provider permissions, MFA, consent screens or audit controls.
