"""Stable domain models for security findings and scan reports."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

SEVERITIES = {"info", "low", "medium", "high", "critical"}


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


@dataclass(frozen=True)
class Finding:
    finding_id: str
    severity: str
    title: str
    description: str
    category: str
    evidence: str
    remediation: str
    status: str = "observed"

    def __post_init__(self) -> None:
        if self.severity not in SEVERITIES:
            raise ValueError(f"Unsupported severity: {self.severity}")
        if not self.finding_id.strip():
            raise ValueError("finding_id must not be empty")

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.finding_id,
            "severity": self.severity,
            "title": self.title,
            "description": self.description,
            "category": self.category,
            "evidence": self.evidence,
            "remediation": self.remediation,
            "status": self.status,
        }


@dataclass(frozen=True)
class ScanReport:
    scan_id: str
    created_at: str
    host: dict[str, Any]
    findings: list[Finding] = field(default_factory=list)
    scanner_version: str = "0.1.0"

    def to_dict(self) -> dict[str, Any]:
        counts = {level: 0 for level in ("critical", "high", "medium", "low", "info")}
        for finding in self.findings:
            counts[finding.severity] += 1
        return {
            "schema_version": "1.0",
            "scan_id": self.scan_id,
            "created_at": self.created_at,
            "scanner_version": self.scanner_version,
            "host": self.host,
            "summary": {"total_findings": len(self.findings), "by_severity": counts},
            "findings": [item.to_dict() for item in self.findings],
        }
