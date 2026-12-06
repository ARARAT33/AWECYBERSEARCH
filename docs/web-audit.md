# Read-only Website Audit

The initial web integration audits one explicitly approved HTTPS URL. It is designed for a site owner or an operator with written authorization.

## Run

```bash
awecyber web-audit --url https://example.org --allow-host example.org
```

Repeat `--allow-host` only when additional exact hostnames are explicitly in scope. The URL hostname must match one of them. The tool does not discover subdomains, crawl links, enumerate directories, submit forms, authenticate, fuzz parameters, or exploit vulnerabilities.

## What it checks

It inspects the HTTP response status and the presence of five browser-security headers: HSTS, Content-Security-Policy, X-Content-Type-Options, Referrer-Policy and Permissions-Policy. It uses the platform TLS trust store and normal certificate verification. Redirects are accepted only when they remain HTTPS and stay on the same approved hostname. The response read is bounded and the page body is discarded rather than written to a report.

Missing headers are advisory findings, not proof of a vulnerability. Header choices depend on application architecture; for example, HSTS should be enabled only after HTTPS coverage has been verified, and CSP must be tested against required application resources.

## Limits

This is not a full DAST scanner, vulnerability scanner, penetration test, WAF test, source-code review, or compliance certification. It does not yet test TLS cipher suites, certificate expiry chains, cookies, CORS, authentication, API schemas, SQL databases, cloud accounts or Office tenants. Those require separately implemented provider adapters and explicit least-privilege credentials.

The command performs one GET request to the supplied URL. Use it only against systems you own or are authorized to assess.
