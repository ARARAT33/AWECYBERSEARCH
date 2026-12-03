"""Explicit, read-only file integrity baselines for selected files."""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import tempfile
from pathlib import Path
from typing import Iterable

from .models import Finding

_SCHEMA = "1.0"
_MAX_FILES = 1000
_MAX_FILE_BYTES = 50 * 1024 * 1024
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


def _hash_file(path: Path) -> tuple[str, int]:
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode):
        raise ValueError(f"Symbolic links are not followed: {path}")
    if not stat.S_ISREG(info.st_mode):
        raise ValueError(f"Not a regular file: {path}")
    if info.st_size > _MAX_FILE_BYTES:
        raise ValueError(f"File exceeds {_MAX_FILE_BYTES} byte limit: {path}")
    digest = hashlib.sha256()
    total = 0
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            total += len(chunk)
            if total > _MAX_FILE_BYTES:
                raise ValueError(f"File grew beyond {_MAX_FILE_BYTES} byte limit: {path}")
            digest.update(chunk)
    return digest.hexdigest(), total


def create_baseline(paths: Iterable[str | Path], destination: str | Path) -> int:
    """Hash only explicitly selected regular files and atomically save metadata."""
    selected = list(paths)
    if not selected or len(selected) > _MAX_FILES:
        raise ValueError(f"Select between 1 and {_MAX_FILES} files")
    entries: list[dict[str, object]] = []
    seen: set[str] = set()
    target = Path(destination).expanduser()
    target_canonical = target.resolve(strict=False)
    for item in selected:
        path = Path(item).expanduser()
        canonical_path = path.resolve(strict=True)
        if canonical_path == target_canonical or (target.exists() and os.path.samefile(path, target)):
            raise ValueError("Baseline output must not be one of the monitored files")
        digest, size = _hash_file(path)
        canonical = str(canonical_path)
        if canonical in seen:
            continue
        seen.add(canonical)
        entries.append({"path": canonical, "sha256": digest, "size": size})

    payload = {"schema_version": _SCHEMA, "algorithm": "sha256", "files": entries}
    target.parent.mkdir(parents=True, exist_ok=True)
    temp_name: str | None = None
    try:
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=target.parent,
                                         prefix=".awe-baseline-", delete=False) as stream:
            temp_name = stream.name
            json.dump(payload, stream, indent=2, ensure_ascii=False)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp_name, target)
        if os.name != "nt":
            target.chmod(0o600)
    finally:
        if temp_name and os.path.exists(temp_name):
            os.unlink(temp_name)
    return len(entries)


def verify_baseline(baseline: str | Path) -> list[Finding]:
    """Compare selected files to a baseline; never changes target files."""
    source = Path(baseline).expanduser()
    try:
        data = json.loads(source.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Cannot read integrity baseline: {exc}") from exc
    if (not isinstance(data, dict) or data.get("schema_version") != _SCHEMA
            or data.get("algorithm") != "sha256" or not isinstance(data.get("files"), list)
            or not 1 <= len(data["files"]) <= _MAX_FILES):
        raise ValueError("Unsupported or invalid integrity baseline schema")

    findings: list[Finding] = []
    for index, entry in enumerate(data["files"]):
        if not isinstance(entry, dict):
            raise ValueError("Invalid file entry in integrity baseline")
        path_text, expected = entry.get("path"), entry.get("sha256")
        if not isinstance(path_text, str) or not path_text or not isinstance(expected, str) or not _SHA256.fullmatch(expected):
            raise ValueError("Invalid path or SHA-256 value in integrity baseline")
        path = Path(path_text)
        try:
            actual, size = _hash_file(path)
        except FileNotFoundError:
            findings.append(Finding(
                f"FILE-INT-{index + 1:03d}", "high", "Baselined file is missing",
                "A file recorded in the integrity baseline is no longer present.",
                "integrity", path_text, "Confirm whether removal was authorized; restore from a trusted backup if required.",
            ))
            continue
        except (OSError, ValueError) as exc:
            findings.append(Finding(
                f"FILE-INT-{index + 1:03d}", "medium", "File integrity could not be verified",
                "The selected path could not be safely hashed.", "integrity",
                f"{path_text}: {str(exc)[:250]}", "Review the path, permissions and file type before retrying.",
            ))
            continue
        if actual != expected:
            findings.append(Finding(
                f"FILE-INT-{index + 1:03d}", "high", "File content differs from baseline",
                "The SHA-256 digest no longer matches the approved baseline.",
                "integrity", f"{path_text} · {size} bytes · SHA-256 {actual}",
                "Review the change against an approved change record; restore only from a trusted source.",
            ))
    return findings
