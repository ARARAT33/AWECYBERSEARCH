"""Report serialization and safe local export."""
from __future__ import annotations

import json
from pathlib import Path

from .models import ScanReport


def write_json_report(report: ScanReport, destination: Path) -> None:
    path = destination.expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + "\n"
    path.write_text(payload, encoding="utf-8")
