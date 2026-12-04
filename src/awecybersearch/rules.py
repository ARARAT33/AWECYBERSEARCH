"""Signed declarative detection rules; no eval, regex, shell or executable rule content."""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from datetime import datetime, timezone
from typing import Any

from .models import Finding

SOURCES = {"host", "process", "service", "auth_event", "network", "web", "cloud", "database", "identity", "office"}
OPERATORS = {"eq", "neq", "contains", "startswith", "gt", "gte", "lt", "lte", "in", "exists"}
SEVERITIES = {"info", "low", "medium", "high", "critical"}
RULE_FIELDS = {"rule_id", "name", "source", "match", "conditions", "severity", "category", "description", "remediation"}
PACK_FIELDS = {"schema_version", "pack_id", "version", "expires_at", "rules"}


class RuleError(ValueError):
    pass


def _canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _field_value(record: dict[str, Any], path: str) -> Any:
    current: Any = record
    for part in path.split("."):
        if not isinstance(current, dict):
            return None
        current = current.get(part)
    return current


def _condition_matches(actual: Any, operator: str, expected: Any) -> bool:
    if operator == "exists":
        return (actual is not None) is expected
    if operator == "eq":
        return actual == expected
    if operator == "neq":
        return actual != expected
    if operator == "contains":
        return isinstance(actual, (str, list, tuple)) and expected in actual
    if operator == "startswith":
        return isinstance(actual, str) and actual.startswith(expected)
    if operator in {"gt", "gte", "lt", "lte"}:
        if isinstance(actual, bool) or not isinstance(actual, (int, float)) or isinstance(expected, bool) or not isinstance(expected, (int, float)):
            return False
        return {"gt": actual > expected, "gte": actual >= expected, "lt": actual < expected, "lte": actual <= expected}[operator]
    if operator == "in":
        return isinstance(expected, list) and actual in expected
    return False


def validate_rule_pack(pack: object) -> dict[str, Any]:
    if not isinstance(pack, dict) or set(pack) != PACK_FIELDS:
        raise RuleError("rule pack fields do not match the supported schema")
    if pack["schema_version"] != "1.0":
        raise RuleError("unsupported rule pack schema")
    if not isinstance(pack["pack_id"], str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,80}", pack["pack_id"]):
        raise RuleError("invalid rule pack ID")
    if not isinstance(pack["version"], int) or isinstance(pack["version"], bool) or pack["version"] < 1:
        raise RuleError("rule pack version must be positive")
    try:
        expiry = datetime.fromisoformat(str(pack["expires_at"]).replace("Z", "+00:00"))
    except ValueError as exc:
        raise RuleError("invalid rule pack expiry") from exc
    if expiry.tzinfo is None or expiry.astimezone(timezone.utc) <= datetime.now(timezone.utc):
        raise RuleError("rule pack is expired or has no timezone")
    rules = pack["rules"]
    if not isinstance(rules, list) or not 1 <= len(rules) <= 500:
        raise RuleError("rule pack must contain 1 to 500 rules")
    seen: set[str] = set()
    for rule in rules:
        if not isinstance(rule, dict) or set(rule) != RULE_FIELDS:
            raise RuleError("rule fields do not match the supported schema")
        rule_id = rule["rule_id"]
        if not isinstance(rule_id, str) or not re.fullmatch(r"[A-Z0-9][A-Z0-9._-]{1,63}", rule_id) or rule_id in seen:
            raise RuleError("invalid or duplicate rule ID")
        seen.add(rule_id)
        if (not isinstance(rule["source"], str) or not isinstance(rule["severity"], str)
                or not isinstance(rule["match"], str) or rule["source"] not in SOURCES
                or rule["severity"] not in SEVERITIES or rule["match"] not in {"all", "any"}):
            raise RuleError("unsupported rule source, severity or match mode")
        for field in ("name", "category", "description", "remediation"):
            if not isinstance(rule[field], str) or not rule[field] or len(rule[field]) > 1000:
                raise RuleError(f"invalid rule {field}")
        conditions = rule["conditions"]
        if not isinstance(conditions, list) or not 1 <= len(conditions) <= 20:
            raise RuleError("rule must contain 1 to 20 conditions")
        for condition in conditions:
            if not isinstance(condition, dict) or set(condition) != {"field", "operator", "value"}:
                raise RuleError("invalid condition schema")
            if not isinstance(condition["field"], str) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.]{0,127}", condition["field"]):
                raise RuleError("invalid condition field path")
            if not isinstance(condition["operator"], str) or condition["operator"] not in OPERATORS:
                raise RuleError("unsupported condition operator")
            value = condition["value"]
            operator = condition["operator"]
            if operator == "exists":
                if type(value) is not bool:
                    raise RuleError("exists operator requires a boolean")
            elif operator == "startswith" and not isinstance(value, str):
                raise RuleError("startswith requires a string value")
            elif operator == "contains" and not isinstance(value, str):
                raise RuleError("contains requires a string value")
            elif operator in {"gt", "gte", "lt", "lte"} and (
                isinstance(value, bool) or not isinstance(value, (int, float))
            ):
                raise RuleError("numeric comparisons require a numeric value")
            elif operator == "in" and (
                not isinstance(value, list) or len(value) > 100
                or any(isinstance(item, (dict, list)) for item in value)
            ):
                raise RuleError("in requires a bounded list of scalar values")
            elif operator in {"eq", "neq"} and (
                not isinstance(value, (str, int, float, bool)) or isinstance(value, float) and not __import__("math").isfinite(value)
            ):
                raise RuleError("comparison value must be a finite scalar")
    encoded = _canonical(pack)
    if len(encoded) > 524288:
        raise RuleError("rule pack exceeds maximum size")
    return pack


def create_signed_rule_pack(pack: dict[str, Any], signing_key: bytes) -> dict[str, Any]:
    if not isinstance(signing_key, bytes) or len(signing_key) < 32:
        raise RuleError("rule signing key must contain at least 32 bytes")
    validated = validate_rule_pack(pack)
    signature = hmac.new(signing_key, _canonical(validated), hashlib.sha256).hexdigest()
    return {"pack": validated, "signature": signature, "signature_algorithm": "HMAC-SHA256"}


def verify_signed_rule_pack(envelope: object, signing_key: bytes) -> dict[str, Any]:
    if not isinstance(envelope, dict) or set(envelope) != {"pack", "signature", "signature_algorithm"}:
        raise RuleError("invalid signed rule pack envelope")
    if not isinstance(signing_key, bytes) or len(signing_key) < 32 or envelope["signature_algorithm"] != "HMAC-SHA256":
        raise RuleError("invalid signing key or signature algorithm")
    pack = validate_rule_pack(envelope["pack"])
    expected = hmac.new(signing_key, _canonical(pack), hashlib.sha256).hexdigest()
    if not isinstance(envelope["signature"], str) or not hmac.compare_digest(expected, envelope["signature"]):
        raise RuleError("rule pack signature verification failed")
    return pack


class RuleEngine:
    @classmethod
    def from_policy(cls, policy: dict[str, Any]) -> "RuleEngine":
        return cls(policy.get("rules", []))

    def __init__(self, rules: list[dict[str, Any]]):
        self.rules = []
        for rule in rules:
            # Validate a single rule using a short-lived in-memory pack.
            wrapper = {"schema_version": "1.0", "pack_id": "runtime", "version": 1,
                       "expires_at": "2999-01-01T00:00:00+00:00", "rules": [rule]}
            validate_rule_pack(wrapper)
            self.rules.append(rule)

    def evaluate(self, source: str, record: dict[str, Any]) -> list[Finding]:
        if source not in SOURCES or not isinstance(record, dict):
            return []
        findings = []
        for rule in self.rules:
            if rule["source"] != source:
                continue
            outcomes = [
                _condition_matches(_field_value(record, item["field"]), item["operator"], item["value"])
                for item in rule["conditions"]
            ]
            matched = all(outcomes) if rule["match"] == "all" else any(outcomes)
            if matched:
                findings.append(Finding(
                    rule["rule_id"], rule["severity"], rule["name"], rule["description"],
                    rule["category"], f"Rule {rule['rule_id']} matched a {source} event; raw event data is not included.",
                    rule["remediation"],
                ))
        return findings
