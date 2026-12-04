"""Persistent local fleet registry, device credential checks and append-only audit events."""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import sqlite3
from pathlib import Path
from typing import Any

from .rbac import authorize, ROLES
from .policy import validate_policy, PolicyError


class FleetError(ValueError):
    pass


def generate_device_token() -> str:
    """Generate a high-entropy one-time or device credential; return it only once."""
    return secrets.token_urlsafe(48)


class FleetStore:
    def __init__(self, database_path: str | Path = ":memory:"):
        self.database_path = str(database_path)
        self.connection = sqlite3.connect(self.database_path, isolation_level=None, check_same_thread=False)
        self.connection.row_factory = sqlite3.Row
        self.connection.execute("PRAGMA foreign_keys=ON")
        if self.database_path != ":memory:":
            self.connection.execute("PRAGMA journal_mode=WAL")
        self._initialize()

    def _initialize(self) -> None:
        self.connection.executescript("""
        CREATE TABLE IF NOT EXISTS devices (
            device_id TEXT PRIMARY KEY,
            resource_scope TEXT NOT NULL,
            platform TEXT NOT NULL,
            token_hash TEXT NOT NULL,
            active INTEGER NOT NULL DEFAULT 1,
            last_seen TEXT,
            policy_json TEXT,
            policy_version INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
        );
        CREATE TABLE IF NOT EXISTS user_roles (
            subject_id TEXT PRIMARY KEY,
            role TEXT NOT NULL,
            scopes_json TEXT NOT NULL,
            updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
        );
        CREATE TABLE IF NOT EXISTS audit_events (
            event_id INTEGER PRIMARY KEY AUTOINCREMENT,
            action TEXT NOT NULL,
            actor_role TEXT NOT NULL,
            resource_id TEXT NOT NULL,
            resource_scope TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
        );
        CREATE TRIGGER IF NOT EXISTS audit_no_update
        BEFORE UPDATE ON audit_events BEGIN SELECT RAISE(ABORT, 'audit events are immutable'); END;
        CREATE TRIGGER IF NOT EXISTS audit_no_delete
        BEFORE DELETE ON audit_events BEGIN SELECT RAISE(ABORT, 'audit events are immutable'); END;
        """)

    def close(self) -> None:
        self.connection.close()

    def _audit(self, action: str, actor_role: str, resource_id: str, scope: str) -> None:
        self.connection.execute(
            "INSERT INTO audit_events(action,actor_role,resource_id,resource_scope) VALUES(?,?,?,?)",
            (action, actor_role, resource_id, scope),
        )

    def register_device(self, actor: dict[str, Any], device_id: str, resource_scope: str, platform: str, token: str) -> None:
        authorize(actor, "device:enroll", resource_scope)
        if not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", device_id):
            raise FleetError("invalid device ID")
        if platform not in {"windows", "linux", "macos"}:
            raise FleetError("unsupported platform")
        if not isinstance(token, str) or len(token) < 32 or len(token) > 512:
            raise FleetError("device token must be a high-entropy secret of at least 32 characters")
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        try:
            with self.connection:
                self.connection.execute(
                    "INSERT INTO devices(device_id,resource_scope,platform,token_hash) VALUES(?,?,?,?)",
                    (device_id, resource_scope, platform, digest),
                )
                self._audit("device.enrolled", actor["role"], device_id, resource_scope)
        except sqlite3.IntegrityError as exc:
            raise FleetError("device already exists") from exc

    def authenticate_device(self, device_id: str, token: str) -> bool:
        row = self.connection.execute(
            "SELECT token_hash,active FROM devices WHERE device_id=?", (device_id,)
        ).fetchone()
        if row is None or row["active"] != 1 or not isinstance(token, str):
            return False
        supplied = hashlib.sha256(token.encode("utf-8")).hexdigest()
        valid = hmac.compare_digest(row["token_hash"], supplied)
        if valid:
            with self.connection:
                self.connection.execute(
                    "UPDATE devices SET last_seen=strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE device_id=?",
                    (device_id,),
                )
        return valid

    def rotate_device_token(self, actor: dict[str, Any], device_id: str, new_token: str) -> None:
        row = self.connection.execute(
            "SELECT resource_scope,active FROM devices WHERE device_id=?", (device_id,)
        ).fetchone()
        if row is None or row["active"] != 1:
            raise FleetError("device is not active")
        authorize(actor, "device:revoke", row["resource_scope"])
        if not isinstance(new_token, str) or len(new_token) < 32 or len(new_token) > 512:
            raise FleetError("replacement token must be a high-entropy secret of at least 32 characters")
        digest = hashlib.sha256(new_token.encode("utf-8")).hexdigest()
        with self.connection:
            self.connection.execute("UPDATE devices SET token_hash=? WHERE device_id=?", (digest, device_id))
            self._audit("device.credential_rotated", actor["role"], device_id, row["resource_scope"])

    def move_device(self, actor: dict[str, Any], device_id: str, new_scope: str) -> None:
        row = self.connection.execute(
            "SELECT resource_scope,active FROM devices WHERE device_id=?", (device_id,)
        ).fetchone()
        if row is None or row["active"] != 1:
            raise FleetError("device is not active")
        authorize(actor, "device:move", row["resource_scope"])
        if not isinstance(new_scope, str) or not re.fullmatch(r"(?:group|resource):[A-Za-z0-9._:-]{1,120}", new_scope):
            raise FleetError("new scope must be an explicit group or resource identifier")
        with self.connection:
            self.connection.execute("UPDATE devices SET resource_scope=? WHERE device_id=?", (new_scope, device_id))
            self._audit("device.scope_changed", actor["role"], device_id, new_scope)

    def publish_policy(self, actor: dict[str, Any], device_id: str, envelope: dict[str, Any]) -> None:
        row = self.connection.execute(
            "SELECT resource_scope,policy_version,active FROM devices WHERE device_id=?", (device_id,)
        ).fetchone()
        if row is None or row["active"] != 1:
            raise FleetError("device is not active")
        authorize(actor, "policy:write", row["resource_scope"])
        if not isinstance(envelope, dict) or set(envelope) != {"policy", "signature", "signature_algorithm"}:
            raise FleetError("invalid signed policy envelope")
        policy = envelope["policy"]
        if (envelope["signature_algorithm"] != "HMAC-SHA256"
                or not isinstance(envelope["signature"], str)
                or not re.fullmatch(r"[0-9a-f]{64}", envelope["signature"])
                or not isinstance(policy, dict)):
            raise FleetError("invalid signed policy metadata")
        try:
            policy = validate_policy(policy)
        except PolicyError as exc:
            raise FleetError("policy failed schema or scope validation") from exc
        if policy["version"] <= row["policy_version"]:
            raise FleetError("policy version must increase monotonically")
        selector = policy.get("selector", {})
        if device_id not in selector.get("device_ids", []):
            raise FleetError("policy must explicitly select the target device")
        encoded = json.dumps(envelope, sort_keys=True, separators=(",", ":"))
        if len(encoded.encode("utf-8")) > 262144:
            raise FleetError("policy exceeds size limit")
        with self.connection:
            self.connection.execute(
                "UPDATE devices SET policy_json=?,policy_version=? WHERE device_id=?",
                (encoded, policy["version"], device_id),
            )
            self._audit("policy.published", actor["role"], device_id, row["resource_scope"])

    def get_policy(self, device_id: str, token: str) -> dict[str, Any]:
        if not self.authenticate_device(device_id, token):
            raise PermissionError("device authentication failed")
        row = self.connection.execute(
            "SELECT policy_json FROM devices WHERE device_id=? AND active=1", (device_id,)
        ).fetchone()
        if row is None or row["policy_json"] is None:
            raise FleetError("no policy has been published for this device")
        return json.loads(row["policy_json"])

    def revoke_device(self, actor: dict[str, Any], device_id: str) -> None:
        row = self.connection.execute(
            "SELECT resource_scope,active FROM devices WHERE device_id=?", (device_id,)
        ).fetchone()
        if row is None:
            raise FleetError("unknown device")
        authorize(actor, "device:revoke", row["resource_scope"])
        with self.connection:
            self.connection.execute("UPDATE devices SET active=0,token_hash='' WHERE device_id=?", (device_id,))
            self._audit("device.revoked", actor["role"], device_id, row["resource_scope"])

    def list_devices(self, actor: dict[str, Any]) -> list[dict[str, Any]]:
        rows = self.connection.execute(
            "SELECT device_id,resource_scope,platform,active,last_seen,policy_version,created_at FROM devices ORDER BY device_id"
        ).fetchall()
        result = []
        for row in rows:
            try:
                authorize(actor, "device:read", row["resource_scope"])
            except PermissionError:
                continue
            result.append(dict(row))
        return result

    def assign_user_role(self, actor: dict[str, Any], subject_id: str, role: str, scopes: list[str]) -> None:
        authorize(actor, "role:write", "fleet:all")
        if not isinstance(subject_id, str) or not re.fullmatch(r"[A-Za-z0-9._:@-]{1,160}", subject_id):
            raise FleetError("invalid identity subject")
        if role not in ROLES:
            raise FleetError("unknown role")
        if not isinstance(scopes, list) or not scopes or any(not isinstance(item, str) or not item for item in scopes):
            raise FleetError("at least one explicit resource scope is required")
        if role == "owner":
            if subject_id != actor.get("subject_id") or scopes != ["*"]:
                raise PermissionError("owner authority cannot be delegated to another identity")
        elif "*" in scopes:
            raise FleetError("wildcard scope is reserved for the owner")
        if len(set(scopes)) != len(scopes) or len(scopes) > 256:
            raise FleetError("invalid or duplicate resource scopes")
        encoded = json.dumps(scopes, separators=(",", ":"))
        with self.connection:
            self.connection.execute(
                "INSERT INTO user_roles(subject_id,role,scopes_json) VALUES(?,?,?) "
                "ON CONFLICT(subject_id) DO UPDATE SET role=excluded.role,scopes_json=excluded.scopes_json,updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now')",
                (subject_id, role, encoded),
            )
            self._audit("user.role_assigned", actor["role"], subject_id, "identity:" + subject_id)

    def get_user_assignment(self, subject_id: str) -> dict[str, Any] | None:
        row = self.connection.execute(
            "SELECT subject_id,role,scopes_json,updated_at FROM user_roles WHERE subject_id=?",
            (subject_id,),
        ).fetchone()
        if row is None:
            return None
        return {"subject_id": row["subject_id"], "role": row["role"],
                "scopes": json.loads(row["scopes_json"]), "updated_at": row["updated_at"]}

    def authorize_subject(self, subject_id: str, action: str, resource_scope: str) -> None:
        assignment = self.get_user_assignment(subject_id)
        if assignment is None:
            raise PermissionError("identity has no assigned role")
        authorize(assignment, action, resource_scope)

    def list_audit_events(self, actor: dict[str, Any], limit: int = 100) -> list[dict[str, Any]]:
        if not isinstance(limit, int) or not 1 <= limit <= 1000:
            raise FleetError("audit limit must be between 1 and 1000")
        rows = self.connection.execute(
            "SELECT event_id,action,actor_role,resource_id,resource_scope,created_at FROM audit_events ORDER BY event_id DESC LIMIT ?",
            (min(limit * 10, 10000),),
        ).fetchall()
        result = []
        for row in rows:
            try:
                authorize(actor, "audit:read", row["resource_scope"])
            except PermissionError:
                continue
            result.append(dict(row))
            if len(result) >= limit:
                break
        return result
