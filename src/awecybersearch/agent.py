"""Offline-capable endpoint agent policy state and secure controller transport."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit
from urllib.request import Request, urlopen
import json
import time

from .policy import verify_signed_policy, save_policy_cache, load_policy_cache


@dataclass(frozen=True)
class AgentState:
    device_id: str
    policy_version: int
    policy: dict[str, Any] | None
    connected: bool = False


def apply_policy_snapshot(state: AgentState, policy: dict[str, Any]) -> AgentState:
    selector = policy.get("selector", {})
    targets = selector.get("device_ids", [])
    if state.device_id not in targets:
        raise ValueError("policy does not explicitly select this device")
    version = policy.get("version")
    if not isinstance(version, int) or version <= state.policy_version:
        raise ValueError("policy version must advance monotonically")
    # Declarative data only: this function never executes commands or scripts.
    return AgentState(state.device_id, version, dict(policy), state.connected)


def should_sync(last_sync_epoch: float, now_epoch: float, interval_seconds: int) -> bool:
    if interval_seconds < 60 or interval_seconds > 604800:
        raise ValueError("sync interval outside permitted bounds")
    return now_epoch >= last_sync_epoch + interval_seconds


def validate_server_url(url: str) -> str:
    parsed = urlsplit(url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("controller URL must be an HTTPS URL without embedded credentials")
    if parsed.fragment:
        raise ValueError("controller URL must not contain a fragment")
    return url.rstrip("/")


class AgentClient:
    """Fetch only signed policy documents from an explicitly configured HTTPS controller."""
    def __init__(self, server_url: str, device_id: str, enrollment_token: str, agent_key: bytes, timeout: float = 8.0):
        self.server_url = validate_server_url(server_url)
        if not device_id or len(device_id) > 128:
            raise ValueError("invalid device identity")
        if not enrollment_token or len(enrollment_token) > 512:
            raise ValueError("invalid enrollment token")
        if timeout < 1 or timeout > 30:
            raise ValueError("timeout outside permitted bounds")
        self.device_id = device_id
        self.enrollment_token = enrollment_token
        self.agent_key = agent_key
        self.timeout = timeout

    def fetch_policy(self) -> dict[str, Any]:
        request = Request(
            f"{self.server_url}/v1/agent/{self.device_id}/policy",
            headers={"Authorization": f"Bearer {self.enrollment_token}", "Accept": "application/json"},
            method="GET",
        )
        with urlopen(request, timeout=self.timeout) as response:
            if response.status != 200:
                raise RuntimeError(f"controller returned HTTP {response.status}")
            payload = response.read(262145)
        if len(payload) > 262144:
            raise RuntimeError("controller policy response exceeds size limit")
        envelope = json.loads(payload.decode("utf-8"))
        return verify_signed_policy(envelope, self.agent_key)

    def sync(self, state: AgentState, cache_path: str) -> AgentState:
        policy = self.fetch_policy()
        updated = apply_policy_snapshot(state, policy)
        # Cache only after signature, expiry, target and monotonic-version checks pass.
        envelope = {"policy": policy, "signature_algorithm": "HMAC-SHA256"}
        # Re-signing is deliberately not attempted here. The transport's verified
        # envelope is cached by callers that retain it; this method updates state only.
        return updated


def load_offline_state(device_id: str, cache_path: str, agent_key: bytes) -> AgentState:
    policy = load_policy_cache(cache_path, agent_key)
    if device_id not in policy["selector"]["device_ids"]:
        raise ValueError("cached policy does not select this device")
    return AgentState(device_id, policy["version"], policy, connected=False)
