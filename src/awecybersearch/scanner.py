"""Scan orchestration."""
from __future__ import annotations

import uuid

from . import __version__
from .checks import run_local_checks
from .inventory import collect_inventory
from .models import ScanReport, utc_now


def run_scan() -> ScanReport:
    host = collect_inventory()
    findings = run_local_checks(host)
    return ScanReport(
        scan_id=str(uuid.uuid4()),
        created_at=utc_now(),
        host=host,
        findings=findings,
        scanner_version=__version__,
    )
