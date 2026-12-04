"""Metadata registry for explicitly scoped integration adapters."""
from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlsplit


class IntegrationError(ValueError):
    pass


@dataclass(frozen=True)
class Integration:
    integration_id: str
    category: str
    name: str
    supported_targets: str
    default_mode: str = "read_only"


BUILTIN_INTEGRATIONS = (
    Integration("windows-endpoint", "endpoint", "Windows endpoint", "Windows 10/11 and Windows Server"),
    Integration("linux-endpoint", "endpoint", "Linux endpoint", "Mainstream Linux distributions"),
    Integration("aws-cloud", "cloud", "AWS account", "Explicitly enrolled cloud account"),
    Integration("azure-cloud", "cloud", "Microsoft Azure", "Explicitly enrolled Azure subscription"),
    Integration("gcp-cloud", "cloud", "Google Cloud", "Explicitly enrolled GCP project"),
    Integration("web-http", "web", "Web application", "HTTPS hostnames in the approved domain list"),
    Integration("postgresql", "database", "PostgreSQL", "Explicitly registered database resource ID"),
    Integration("mysql", "database", "MySQL", "Explicitly registered database resource ID"),
    Integration("mssql", "database", "Microsoft SQL Server", "Explicitly registered database resource ID"),
    Integration("entra-id", "identity", "Microsoft Entra ID", "Explicitly enrolled identity tenant"),
    Integration("m365", "office", "Microsoft 365", "Explicitly enrolled Microsoft 365 tenant"),
    Integration("google-workspace", "office", "Google Workspace", "Explicitly enrolled Workspace tenant"),
)


class IntegrationRegistry:
    def __init__(self):
        self._items = {item.integration_id: item for item in BUILTIN_INTEGRATIONS}

    def list(self) -> list[dict[str, str]]:
        return [
            {"id": item.integration_id, "category": item.category, "name": item.name,
             "supported_targets": item.supported_targets, "default_mode": item.default_mode}
            for item in self._items.values()
        ]

    def get(self, integration_id: str) -> Integration:
        try:
            return self._items[integration_id]
        except KeyError as exc:
            raise IntegrationError("unknown integration") from exc

    def validate_target(self, category: str, target: str, allowlist: list[str]) -> None:
        if not isinstance(allowlist, list) or not allowlist:
            raise IntegrationError("an explicit owner-approved target allowlist is required")
        if category == "web":
            parsed = urlsplit(target)
            if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
                raise IntegrationError("web targets must be HTTPS URLs without embedded credentials")
            host = parsed.hostname.lower().rstrip(".")
            allowed = {item.lower().rstrip(".") for item in allowlist}
            if host not in allowed:
                raise IntegrationError("web target is outside the approved domain allowlist")
            return
        if target not in allowlist:
            raise IntegrationError("target is outside the approved resource allowlist")
