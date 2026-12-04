"""User-controlled deployment configuration; no vendor cloud is selected by default."""
from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

SCHEMA_VERSION = 1
MODES = {"local", "self_hosted", "user_managed_cloud"}


class DeploymentConfigError(ValueError):
    pass


def default_config() -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "mode": "local",
        "controller_url": None,
        "sync_interval_seconds": 300,
        "telemetry": False,
        "external_ai": False,
    }


def validate_config(config: Any) -> dict[str, Any]:
    if not isinstance(config, dict):
        raise DeploymentConfigError("configuration must be a JSON object")
    allowed = {"schema_version", "mode", "controller_url", "sync_interval_seconds", "telemetry", "external_ai"}
    if set(config) != allowed:
        raise DeploymentConfigError("configuration contains missing or unknown fields")
    if isinstance(config["schema_version"], bool) or config["schema_version"] != SCHEMA_VERSION:
        raise DeploymentConfigError("unsupported configuration schema version")
    mode = config["mode"]
    if not isinstance(mode, str) or mode not in MODES:
        raise DeploymentConfigError("mode must be local, self_hosted, or user_managed_cloud")
    endpoint = config["controller_url"]
    if mode == "local":
        if endpoint is not None:
            raise DeploymentConfigError("local mode must not configure a remote controller")
    else:
        if not isinstance(endpoint, str) or len(endpoint) > 2048:
            raise DeploymentConfigError("remote mode requires the owner's controller URL")
        try:
            parsed = urlsplit(endpoint)
            valid_endpoint = (parsed.scheme == "https" and bool(parsed.hostname)
                              and parsed.username is None and parsed.password is None
                              and not parsed.fragment and not parsed.query)
        except ValueError:
            valid_endpoint = False
        if not valid_endpoint:
            raise DeploymentConfigError("controller URL must be HTTPS without credentials, query parameters, or fragments")
    interval = config["sync_interval_seconds"]
    if isinstance(interval, bool) or not isinstance(interval, int) or not 60 <= interval <= 604800:
        raise DeploymentConfigError("sync interval must be between 60 and 604800 seconds")
    for flag in ("telemetry", "external_ai"):
        if not isinstance(config[flag], bool):
            raise DeploymentConfigError(f"{flag} must be a boolean")
    return dict(config)


def write_config(path: str | Path, *, mode: str = "local", controller_url: str | None = None,
                 sync_interval_seconds: int = 300, telemetry: bool = False,
                 external_ai: bool = False) -> Path:
    target = Path(path).expanduser()
    config = validate_config({
        "schema_version": SCHEMA_VERSION, "mode": mode, "controller_url": controller_url,
        "sync_interval_seconds": sync_interval_seconds, "telemetry": telemetry, "external_ai": external_ai,
    })
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=target.name + ".", suffix=".tmp", dir=str(target.parent))
    try:
        if os.name != "nt":
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(config, stream, indent=2, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, target)
        if os.name != "nt":
            os.chmod(target, 0o600)
    except Exception:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise
    return target


def load_config(path: str | Path) -> dict[str, Any]:
    target = Path(path).expanduser()
    try:
        with target.open("r", encoding="utf-8") as stream:
            raw = json.load(stream)
    except (OSError, json.JSONDecodeError) as exc:
        raise DeploymentConfigError("cannot read deployment configuration") from exc
    return validate_config(raw)
