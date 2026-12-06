"""Conservative, read-only HTTPS response-header audit for explicitly approved websites."""
from __future__ import annotations
from dataclasses import dataclass
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, Request, build_opener
import ssl

@dataclass(frozen=True)
class WebFinding:
    severity: str
    title: str
    evidence: str
    remediation: str
    def to_dict(self) -> dict[str, str]:
        return {"severity": self.severity, "title": self.title, "evidence": self.evidence, "remediation": self.remediation}

class WebAuditError(ValueError):
    pass

class _SameHostHTTPSRedirect(HTTPRedirectHandler):
    def __init__(self, approved_host: str):
        super().__init__()
        self.approved_host = approved_host.lower()
    def redirect_request(self, req: Request, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Request | None:
        parsed = urlsplit(newurl)
        if parsed.scheme != "https" or not parsed.hostname or parsed.hostname.lower() != self.approved_host:
            raise WebAuditError("redirect outside the approved HTTPS host was blocked")
        return super().redirect_request(req, fp, code, msg, headers, newurl)

def audit_https_headers(url: str, approved_hosts: list[str], timeout: float = 8.0) -> dict[str, Any]:
    """Fetch one HTTPS URL and inspect response headers only; never crawl or store page content."""
    parsed = urlsplit(url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        raise WebAuditError("target must be an HTTPS URL without embedded credentials")
    if parsed.fragment or len(url) > 2048:
        raise WebAuditError("URL fragment or excessive URL length is not allowed")
    host = parsed.hostname.lower()
    normalized = {item.strip().lower() for item in approved_hosts if isinstance(item, str)}
    if host not in normalized:
        raise WebAuditError("website host is not in the explicit owner-approved allowlist")
    if timeout < 1 or timeout > 20:
        raise WebAuditError("timeout must be between 1 and 20 seconds")
    request = Request(url, headers={"User-Agent": "AWECYBERSEARCH-ReadOnly-Audit/0.1", "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.1"}, method="GET")
    opener = build_opener(HTTPSHandler(context=ssl.create_default_context()), _SameHostHTTPSRedirect(host))
    try:
        with opener.open(request, timeout=timeout) as response:
            status = int(response.status)
            headers = {key.lower(): value.strip() for key, value in response.headers.items()}
            response.read(1024)  # bounded read; page content is discarded
    except WebAuditError:
        raise
    except (HTTPError, URLError, TimeoutError, ssl.SSLError, OSError) as exc:
        raise WebAuditError(f"HTTPS request failed safely: {type(exc).__name__}") from exc
    checks = [
        ("strict-transport-security", "HSTS header is missing", "high", "Enable HSTS after confirming the entire domain and required subdomains support HTTPS."),
        ("content-security-policy", "Content-Security-Policy header is missing", "medium", "Define a restrictive CSP and test it in report-only mode before enforcement."),
        ("x-content-type-options", "X-Content-Type-Options header is missing", "low", "Set X-Content-Type-Options: nosniff."),
        ("referrer-policy", "Referrer-Policy header is missing", "low", "Choose a privacy-preserving Referrer-Policy appropriate for the application."),
        ("permissions-policy", "Permissions-Policy header is missing", "low", "Disable browser features the application does not need."),
    ]
    findings = [{"severity": sev, "title": title, "evidence": f"{key} was not present in the HTTPS response.", "remediation": fix}
                for key, title, sev, fix in checks if key not in headers]
    return {"target": f"https://{host}{parsed.path or '/'}", "http_status": status, "tls_verified": True,
            "redirects_limited_to_approved_host": True, "response_body_saved": False, "findings": findings,
            "summary": {"checked_headers": len(checks), "missing_headers": len(findings)}}
