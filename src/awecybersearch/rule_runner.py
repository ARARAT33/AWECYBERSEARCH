"""Bounded offline evaluation of signed detection rules against normalized event batches."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .rules import RuleEngine, verify_signed_rule_pack, RuleError


MAX_EVENT_FILE_BYTES = 5 * 1024 * 1024
MAX_EVENTS = 10_000


class RuleEvaluationError(ValueError):
    pass


def evaluate_event_batch(envelope: object, signing_key: bytes, events: object) -> dict[str, Any]:
    try:
        pack = verify_signed_rule_pack(envelope, signing_key)
    except RuleError as exc:
        raise RuleEvaluationError("signed detection rule pack could not be verified") from exc
    if not isinstance(events, list) or len(events) > MAX_EVENTS:
        raise RuleEvaluationError("events must be a list containing no more than 10000 entries")
    engine = RuleEngine(pack["rules"])
    findings = []
    for index, event in enumerate(events):
        if not isinstance(event, dict) or set(event) != {"source", "record"}:
            raise RuleEvaluationError(f"event {index} must contain only source and record")
        if not isinstance(event["source"], str) or not isinstance(event["record"], dict):
            raise RuleEvaluationError(f"event {index} has an invalid source or record")
        findings.extend(item.to_dict() for item in engine.evaluate(event["source"], event["record"]))
    return {
        "schema_version": "1.0",
        "pack_id": pack["pack_id"],
        "pack_version": pack["version"],
        "events_evaluated": len(events),
        "findings_count": len(findings),
        "findings": findings,
        "privacy": "Raw event records are not included in this report.",
    }


def evaluate_event_files(pack_path: str | Path, events_path: str | Path, signing_key: bytes) -> dict[str, Any]:
    pack_file = Path(pack_path).expanduser()
    events_file = Path(events_path).expanduser()
    try:
        if pack_file.stat().st_size > 600 * 1024:
            raise RuleEvaluationError("signed rule pack file exceeds size limit")
        if events_file.stat().st_size > MAX_EVENT_FILE_BYTES:
            raise RuleEvaluationError("event file exceeds 5 MiB size limit")
        envelope = json.loads(pack_file.read_text(encoding="utf-8"))
        events = json.loads(events_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuleEvaluationError("cannot read rule pack or event JSON file") from exc
    return evaluate_event_batch(envelope, signing_key, events)
