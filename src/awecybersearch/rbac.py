"""Deny-by-default role and resource-scope authorization."""
from __future__ import annotations

class AuthorizationError(PermissionError):
    pass

ROLES = {
    "owner": {"device:read", "device:enroll", "device:revoke", "device:move", "policy:read", "policy:write", "role:read", "role:write", "audit:read", "integration:read", "integration:write", "approval:decide", "remediation:approve"},
    "administrator": {"device:read", "device:enroll", "device:revoke", "policy:read", "policy:write", "role:read", "audit:read", "integration:read", "integration:write", "approval:decide", "remediation:approve"},
    "operator": {"device:read", "policy:read", "audit:read", "integration:read", "approval:decide"},
    "security_analyst": {"device:read", "policy:read", "audit:read", "integration:read"},
    "auditor": {"device:read", "policy:read", "audit:read"},
    "viewer": {"device:read", "policy:read"},
}

def authorize(actor: dict, action: str, resource_scope: str) -> None:
    if not isinstance(actor, dict) or not isinstance(action, str) or not isinstance(resource_scope, str):
        raise AuthorizationError("invalid authorization request")
    role = actor.get("role")
    scopes = actor.get("scopes")
    if role not in ROLES or not isinstance(scopes, list) or action not in ROLES[role]:
        raise AuthorizationError("action is not permitted for this role")
    if role == "owner" and scopes == ["*"]:
        return
    if "*" in scopes or resource_scope not in scopes:
        raise AuthorizationError("resource is outside the actor's assigned scope")
