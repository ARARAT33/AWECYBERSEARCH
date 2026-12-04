"""Typed connector contract with explicit scopes and read-only operation gates."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

ALLOWED_CATEGORIES = {"endpoint", "cloud", "web", "database", "identity", "office"}
READ_ONLY_OPERATIONS = {"inventory", "audit", "posture", "findings", "users", "groups", "licenses", "config_read"}
SECRET_FIELD_NAMES = {"password", "secret", "token", "api_key", "private_key", "client_secret", "access_token"}


class ConnectorError(ValueError):
    pass


@dataclass(frozen=True)
class ConnectorManifest:
    connector_id: str
    category: str
    operations: tuple[str, ...]
    required_permissions: tuple[str, ...]
    version: str = "1.0"
    read_only: bool = True


@dataclass(frozen=True)
class ConnectorRequest:
    request_id: str
    connector_id: str
    operation: str
    target_id: str
    parameters: dict[str, Any]


class ConnectorRegistry:
    def __init__(self):
        self._manifests: dict[str, ConnectorManifest] = {}

    def register_manifest(self, manifest: ConnectorManifest) -> None:
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{1,63}", manifest.connector_id):
            raise ConnectorError("invalid connector ID")
        if manifest.category not in ALLOWED_CATEGORIES or not manifest.read_only:
            raise ConnectorError("connectors must declare a supported category and read-only default")
        if not manifest.operations or any(op not in READ_ONLY_OPERATIONS for op in manifest.operations):
            raise ConnectorError("connector requested an unsupported or state-changing operation")
        if not manifest.required_permissions or any(not re.fullmatch(r"[a-z]+:read", item) for item in manifest.required_permissions):
            raise ConnectorError("connectors may request only explicit read permissions")
        if manifest.connector_id in self._manifests:
            raise ConnectorError("connector ID is already registered")
        self._manifests[manifest.connector_id] = manifest

    def list_manifests(self) -> list[dict[str, Any]]:
        return [
            {"id": item.connector_id, "category": item.category, "operations": list(item.operations),
             "required_permissions": list(item.required_permissions), "version": item.version,
             "default_mode": "read_only"}
            for item in sorted(self._manifests.values(), key=lambda x: x.connector_id)
        ]

    def validate_request(self, request: ConnectorRequest, approved_targets: list[str]) -> ConnectorManifest:
        manifest = self._manifests.get(request.connector_id)
        if manifest is None:
            raise ConnectorError("connector is not registered")
        if request.operation not in manifest.operations or request.operation not in READ_ONLY_OPERATIONS:
            raise ConnectorError("operation is not allowed by the connector manifest")
        if not isinstance(request.target_id, str) or request.target_id not in approved_targets:
            raise ConnectorError("target is outside the owner-approved allowlist")
        if not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", request.request_id):
            raise ConnectorError("invalid request ID")
        if not isinstance(request.parameters, dict):
            raise ConnectorError("parameters must be an object")
        def inspect(value: Any) -> None:
            if isinstance(value, dict):
                for key, child in value.items():
                    if str(key).lower() in SECRET_FIELD_NAMES:
                        raise ConnectorError("inline credentials are forbidden; use a protected credential reference")
                    inspect(child)
            elif isinstance(value, list):
                for child in value:
                    inspect(child)
        inspect(request.parameters)
        try:
            size = len(json.dumps(request.parameters, separators=(",", ":")).encode("utf-8"))
        except (TypeError, ValueError) as exc:
            raise ConnectorError("parameters must be JSON-compatible") from exc
        if size > 16384:
            raise ConnectorError("connector request parameters exceed the size limit")
        credential_ref = request.parameters.get("credential_ref")
        if credential_ref is not None and (
            not isinstance(credential_ref, str) or not credential_ref.startswith("secret-store://")
            or len(credential_ref) > 256
        ):
            raise ConnectorError("credential_ref must point to an approved secret store")
        return manifest
