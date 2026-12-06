"""Read-only SQLite security inventory; never executes user-supplied SQL or reads table rows."""
from __future__ import annotations
import sqlite3
from pathlib import Path
from typing import Any
from urllib.parse import quote

class DatabaseAuditError(ValueError):
    pass

def audit_sqlite_database(database: str, approved_databases: list[str], *, timeout_seconds: float = 5.0) -> dict[str, Any]:
    if not isinstance(database, str) or not database or len(database) > 4096:
        raise DatabaseAuditError("database path is invalid")
    if not 0.1 <= timeout_seconds <= 15:
        raise DatabaseAuditError("timeout must be between 0.1 and 15 seconds")
    try:
        target = Path(database).expanduser().resolve(strict=True)
        approved = {Path(item).expanduser().resolve(strict=True) for item in approved_databases}
    except (OSError, RuntimeError, ValueError) as exc:
        raise DatabaseAuditError("database or approved path could not be resolved") from exc
    if target not in approved:
        raise DatabaseAuditError("database path is not in the explicit owner-approved allowlist")
    if not target.is_file():
        raise DatabaseAuditError("approved target is not a regular file")
    uri = target.as_uri() + "?mode=ro"
    connection = None
    try:
        connection = sqlite3.connect(uri, uri=True, timeout=timeout_seconds)
        connection.execute("PRAGMA query_only = ON")
        # Bound VM work to avoid spending unbounded time on a hostile/corrupt file.
        connection.set_progress_handler(lambda: 1, 100_000)
        integrity = connection.execute("PRAGMA quick_check(1)").fetchone()
        objects = connection.execute(
            "SELECT type, name, tbl_name FROM sqlite_master "
            "WHERE type IN ('table','view','index','trigger') AND name NOT LIKE 'sqlite_%' "
            "ORDER BY type, name LIMIT 500"
        ).fetchall()
        tables = []
        for kind, name, table_name in objects:
            if kind != "table":
                continue
            columns = connection.execute(f"PRAGMA table_info({quote_identifier(name)})").fetchall()
            tables.append({
                "name": name,
                "columns": [{"name": row[1], "type": row[2], "not_null": bool(row[3]),
                             "primary_key_position": int(row[5])} for row in columns[:200]],
                "column_count": len(columns),
            })
        summary = {"objects": len(objects), "tables": len(tables),
                   "views": sum(1 for row in objects if row[0] == "view"),
                   "indexes": sum(1 for row in objects if row[0] == "index"),
                   "triggers": sum(1 for row in objects if row[0] == "trigger")}
        return {"database": target.name, "engine": "SQLite", "read_only": True,
                "table_rows_read": False, "integrity_check": integrity[0] if integrity else "unknown",
                "summary": summary, "tables": tables,
                "objects": [{"type": row[0], "name": row[1], "table": row[2]} for row in objects]}
    except (sqlite3.Error, OSError) as exc:
        raise DatabaseAuditError(f"read-only database audit failed: {type(exc).__name__}") from exc
    finally:
        if connection is not None:
            connection.close()

def quote_identifier(identifier: str) -> str:
    """Quote an identifier for a fixed PRAGMA metadata query; never accepts SQL fragments."""
    if not isinstance(identifier, str) or not identifier or "\x00" in identifier:
        raise DatabaseAuditError("invalid SQLite identifier")
    return '"' + identifier.replace('"', '""') + '"'
