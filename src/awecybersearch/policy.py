"""Signed, bounded and declarative fleet policies.

Policies contain configuration only. They cannot carry executable commands,
scripts, arbitrary paths, or arbitrary network destinations.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

MAX_POLICY_BYTES = 262144
_ALLOWED_TOP = {"schema_version", "policy_id", "version", "issued_at", "expires_at", "selector", "scope", "modules", "controls", "approvals"}
_ALLOWED_MODULES = {"host_audit", "file_integrity", "web_audit", "database_audit", "cloud_audit", "office_audit", "identity_audit", "network_audit"}
_ALLOWED_PLATFORMS = {"windows", "linux", "macos"}
_ALLOWED_SELECTOR = {"device_ids", "groups", "platforms"}
_ALLOWED_SCOPE = {"domains", "cidrs", "database_ids", "cloud_account_ids", "office_tenant_ids"}
_ALLOWED_CONTROLS = {"scan_interval_seconds", "offline_grace_seconds", "max_targets_per_scan"}
_ALLOWED_APPROVALS = {"remediation_required", "remote_admin_required", "policy_change_requires_owner"}


class PolicyError(ValueError):
    """A policy is invalid, expired, out of scope, or has an invalid signature."""


def _canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _timestamp(value: object, field: str) -> datetime:
    if not isinstance(value, str):
        raise PolicyError(f"{field} must be an ISO-8601 timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise PolicyError(f"{field} is not a valid timestamp") from exc
    if parsed.tzinfo is None:
        raise PolicyError(f"{field} must include a timezone")
    return parsed.astimezone(timezone.utc)


def _string_list(value: object, field: str, maximum: int = 256) -> list[str]:
    if not isinstance(value, list) or len(value) > maximum:
        raise PolicyError(f"{field} must be a list of at most {maximum} entries")
    if any(not isinstance(item, str) or not item or len(item) > 253 for item in value):
        raise PolicyError(f"{field} contains an invalid entry")
    if len(set(value)) != len(value):
        raise PolicyError(f"{field} must not contain duplicates")
    return value


def validate_policy(policy: object, now: datetime | None = None, allow_expired_grace: bool = False) -> dict[str, Any]:
    if not isinstance(policy, dict):
        raise PolicyError("policy fields do not match the supported schema")
    keys = set(policy)
    if keys != _ALLOWED_TOP and keys != (_ALLOWED_TOP | {"rules"}):
        raise PolicyError("policy fields do not match the supported schema")
    if policy["schema_version"] != "1.0":
        raise PolicyError("unsupported policy schema version")
    if not isinstance(policy["policy_id"], str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,80}", policy["policy_id"]):
        raise PolicyError("invalid policy_id")
    if not isinstance(policy["version"], int) or isinstance(policy["version"], bool) or policy["version"] < 1:
        raise PolicyError("version must be a positive integer")
    issued = _timestamp(policy["issued_at"], "issued_at")
    expires = _timestamp(policy["expires_at"], "expires_at")
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        raise PolicyError("validation clock must be timezone-aware")
    if expires <= current.astimezone(timezone.utc):
        controls_for_grace = policy.get("controls", {}) if isinstance(policy, dict) else {}
        grace = controls_for_grace.get("offline_grace_seconds", 0) if isinstance(controls_for_grace, dict) else 0
        if (not allow_expired_grace or not isinstance(grace, int) or isinstance(grace, bool)
                or (current.astimezone(timezone.utc) - expires).total_seconds() > grace):
            raise PolicyError("policy has expired or its offline grace has elapsed")
    if issued > current.astimezone(timezone.utc):
        raise PolicyError("policy issue time is in the future")
    if expires <= issued or (expires - issued).total_seconds() > 366 * 86400:
        raise PolicyError("policy lifetime must be between zero and 366 days")

    selector = policy["selector"]
    if not isinstance(selector, dict) or set(selector) != _ALLOWED_SELECTOR:
        raise PolicyError("invalid device selector")
    for key in ("device_ids", "groups"):
        values = _string_list(selector[key], f"selector.{key}")
        if any(not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", item) for item in values):
            raise PolicyError(f"invalid selector.{key} entry")
    platforms = _string_list(selector["platforms"], "selector.platforms", 3)
    if any(item not in _ALLOWED_PLATFORMS for item in platforms):
        raise PolicyError("unsupported platform selector")

    scope = policy["scope"]
    if not isinstance(scope, dict) or set(scope) != _ALLOWED_SCOPE:
        raise PolicyError("invalid scope schema")
    domains = _string_list(scope["domains"], "scope.domains")
    for domain in domains:
        normalized = domain.lower().rstrip(".")
        if normalized == "*" or "/" in normalized or not re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", normalized):
            raise PolicyError("scope.domains must contain explicit DNS names, not wildcards")
    cidrs = _string_list(scope["cidrs"], "scope.cidrs")
    for cidr in cidrs:
        try:
            network = ipaddress.ip_network(cidr, strict=True)
        except ValueError as exc:
            raise PolicyError("invalid network scope") from exc
        if network.prefixlen == 0 or network.num_addresses > 65536:
            raise PolicyError("network scope is too broad; split it into explicitly authorized ranges")
    for key in ("database_ids", "cloud_account_ids", "office_tenant_ids"):
        _string_list(scope[key], f"scope.{key}")

    modules = policy["modules"]
    if not isinstance(modules, dict) or set(modules) != _ALLOWED_MODULES or any(type(v) is not bool for v in modules.values()):
        raise PolicyError("modules must contain only supported boolean feature switches")
    controls = policy["controls"]
    if not isinstance(controls, dict) or set(controls) != _ALLOWED_CONTROLS:
        raise PolicyError("invalid controls schema")
    limits = {"scan_interval_seconds": (60, 604800), "offline_grace_seconds": (0, 2592000), "max_targets_per_scan": (1, 10000)}
    for key, (minimum, maximum) in limits.items():
        value = controls[key]
        if not isinstance(value, int) or isinstance(value, bool) or not minimum <= value <= maximum:
            raise PolicyError(f"controls.{key} is outside its permitted range")
    approvals = policy["approvals"]
    if not isinstance(approvals, dict) or set(approvals) != _ALLOWED_APPROVALS or any(type(v) is not bool for v in approvals.values()):
        raise PolicyError("invalid approval controls")
    if "rules" in policy:
        from .rules import validate_rule_pack, RuleError
        try:
            validate_rule_pack({
                "schema_version": "1.0", "pack_id": policy["policy_id"],
                "version": policy["version"], "expires_at": "2999-01-01T00:00:00+00:00",
                "rules": policy["rules"],
            })
        except RuleError as exc:
            raise PolicyError("embedded detection rules are invalid") from exc
    encoded = _canonical(policy)
    if len(encoded) > MAX_POLICY_BYTES:
        raise PolicyError("policy exceeds maximum size")
    return policy


def create_signed_policy(policy: dict[str, Any], agent_key: bytes) -> dict[str, Any]:
    if not isinstance(agent_key, bytes) or len(agent_key) < 32:
        raise PolicyError("agent signing key must contain at least 32 bytes")
    validated = validate_policy(policy)
    signature = hmac.new(agent_key, _canonical(validated), hashlib.sha256).hexdigest()
    return {"policy": validated, "signature": signature, "signature_algorithm": "HMAC-SHA256"}


def verify_signed_policy(envelope: object, agent_key: bytes, now: datetime | None = None, allow_expired_grace: bool = False) -> dict[str, Any]:
    if not isinstance(agent_key, bytes) or len(agent_key) < 32:
        raise PolicyError("agent signing key must contain at least 32 bytes")
    if not isinstance(envelope, dict) or set(envelope) != {"policy", "signature", "signature_algorithm"}:
        raise PolicyError("invalid signed policy envelope")
    if envelope["signature_algorithm"] != "HMAC-SHA256" or not isinstance(envelope["signature"], str):
        raise PolicyError("unsupported signature envelope")
    policy = validate_policy(envelope["policy"], now=now, allow_expired_grace=allow_expired_grace)
    expected = hmac.new(agent_key, _canonical(policy), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, envelope["signature"]):
        raise PolicyError("policy signature verification failed")
    return policy


def save_policy_cache(envelope: dict[str, Any], destination: str | Path) -> None:
    path = Path(destination)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink():
        raise PolicyError("policy cache must not be a symbolic link")
    data = json.dumps(envelope, sort_keys=True, indent=2).encode("utf-8")
    if len(data) > MAX_POLICY_BYTES:
        raise PolicyError("policy cache exceeds maximum size")
    fd, temporary = tempfile.mkstemp(prefix=".policy-", dir=str(path.parent))
    try:
        if os.name != "nt":
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        if os.name != "nt":
            os.chmod(path, 0o600)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def load_policy_cache(source: str | Path, agent_key: bytes, now: datetime | None = None) -> dict[str, Any]:
    path = Path(source)
    if path.is_symlink():
        raise PolicyError("policy cache must not be a symbolic link")
    try:
        if path.stat().st_size > MAX_POLICY_BYTES:
            raise PolicyError("policy cache exceeds maximum size")
        envelope = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise PolicyError("policy cache cannot be read") from exc
    return verify_signed_policy(envelope, agent_key, now=now, allow_expired_grace=True)
