"""Command-line interface."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

from .dashboard import create_server
from .controller_api import create_controller_server
from .deployment import load_config, write_config
from .fleet_store import FleetStore
from .integrity import create_baseline, verify_baseline
from .reporting import write_json_report
from .rule_runner import evaluate_event_files, RuleEvaluationError
from .scanner import run_scan
from .web_audit import WebAuditError, audit_https_headers
from .database_audit import DatabaseAuditError, audit_sqlite_database


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="awecyber", description="Local-first defensive security tools")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("check", help="run read-only local security checks")
    scan = sub.add_parser("scan", help="run checks and optionally export JSON")
    scan.add_argument("--json", metavar="FILE", help="write report to JSON file")
    serve = sub.add_parser("serve", help="start the loopback-only dashboard")
    serve.add_argument("--host", default="127.0.0.1", help=argparse.SUPPRESS)
    serve.add_argument("--port", type=int, default=8765)
    controller = sub.add_parser("controller", help="start the loopback-only fleet policy controller API")
    controller.add_argument("--database", default="awecyber-fleet.db", metavar="FILE")
    controller.add_argument("--port", type=int, default=8766)
    deployment = sub.add_parser("deployment", help="view or initialize owner-controlled deployment settings")
    deployment.add_argument("action", choices=("init", "show"))
    deployment.add_argument("--config", default="awecyber.json", metavar="FILE")
    deployment.add_argument("--mode", choices=("local", "self_hosted", "user_managed_cloud"), default="local")
    deployment.add_argument("--controller-url", default=None, metavar="HTTPS_URL")
    deployment.add_argument("--sync-interval", type=int, default=300, metavar="SECONDS")
    rules = sub.add_parser("rules-evaluate", help="evaluate a signed rule pack against a bounded offline JSON event batch")
    rules.add_argument("--pack", required=True, metavar="FILE", help="signed rule pack JSON")
    rules.add_argument("--events", required=True, metavar="FILE", help="normalized event batch JSON")
    rules.add_argument("--key-env", default="AWECYBER_RULE_SIGNING_KEY_HEX", metavar="ENV", help="environment variable containing the signing key as hex")
    rules.add_argument("--output", metavar="FILE", help="optional JSON findings report")
    web_audit = sub.add_parser("web-audit", help="run a read-only HTTPS header audit on explicitly approved hosts")
    web_audit.add_argument("--url", required=True, help="single HTTPS URL to inspect")
    web_audit.add_argument("--allow-host", action="append", required=True, help="exact approved hostname; repeat as needed")
    web_audit.add_argument("--timeout", type=float, default=8.0)
    db_audit = sub.add_parser("database-audit", help="inventory an explicitly approved SQLite database in read-only mode")
    db_audit.add_argument("--database", required=True, metavar="FILE")
    db_audit.add_argument("--allow-database", action="append", required=True, metavar="FILE", help="exact approved database path")
    db_audit.add_argument("--timeout", type=float, default=5.0)
    baseline = sub.add_parser("integrity-baseline", help="create a SHA-256 baseline for selected files")
    baseline.add_argument("--output", required=True, metavar="FILE")
    baseline.add_argument("paths", nargs="+", metavar="PATH")
    verify = sub.add_parser("integrity-check", help="compare selected files with a saved baseline")
    verify.add_argument("--baseline", required=True, metavar="FILE")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command in {"check", "scan"}:
        report = run_scan()
        if args.command == "check":
            print(f"Host: {report.host['hostname']} ({report.host['os_name']} {report.host['os_release']})")
            for item in report.findings:
                print(f"[{item.severity.upper()}] {item.title}: {item.evidence}")
        else:
            output = json.dumps(report.to_dict(), indent=2, ensure_ascii=False)
            if args.json:
                write_json_report(report, Path(args.json))
                print(f"Report written to {Path(args.json).expanduser()}")
            else:
                print(output)
        return 0
    if args.command == "rules-evaluate":
        encoded_key = os.environ.get(args.key_env, "")
        try:
            signing_key = bytes.fromhex(encoded_key)
        except ValueError:
            raise SystemExit(f"{args.key_env} must contain a hexadecimal signing key")
        if len(signing_key) < 32:
            raise SystemExit(f"{args.key_env} must contain at least 32 bytes (64 hexadecimal characters)")
        try:
            result = evaluate_event_files(args.pack, args.events, signing_key)
        except RuleEvaluationError as exc:
            raise SystemExit(str(exc)) from exc
        output = json.dumps(result, indent=2, ensure_ascii=False)
        if args.output:
            target = Path(args.output).expanduser()
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(output + "\n", encoding="utf-8")
            print(f"Rule evaluation report written to {target}")
        else:
            print(output)
        return 0
    if args.command == "deployment":
        if args.action == "init":
            path = write_config(args.config, mode=args.mode, controller_url=args.controller_url,
                                sync_interval_seconds=args.sync_interval)
            print(f"Saved owner-controlled deployment settings: {path}")
        else:
            print(json.dumps(load_config(args.config), indent=2, ensure_ascii=False))
        return 0
    if args.command == "serve":
        server = create_server(args.host, args.port)
        print(f"AWECYBERSEARCH local dashboard: http://127.0.0.1:{server.server_port}")
        print("Press Ctrl+C to stop. The dashboard is not exposed to your network.")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            server.server_close()
        return 0
    if args.command == "controller":
        store = FleetStore(args.database)
        server = create_controller_server(store, "127.0.0.1", args.port)
        print(f"AWECYBERSEARCH controller API: http://127.0.0.1:{server.server_port}")
        print("Loopback only. Remote agents require an owner-configured TLS reverse proxy; do not expose this port publicly.")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            server.server_close()
            store.close()
        return 0
    if args.command == "web-audit":
        try:
            report = audit_https_headers(args.url, args.allow_host, args.timeout)
        except WebAuditError as exc:
            print(f"Web audit refused/failed: {exc}")
            return 2
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0 if not report["findings"] else 1
    if args.command == "database-audit":
        try:
            report = audit_sqlite_database(args.database, args.allow_database, timeout_seconds=args.timeout)
        except DatabaseAuditError as exc:
            print(f"Database audit refused/failed: {exc}")
            return 2
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0 if report["integrity_check"] == "ok" else 1
    if args.command == "integrity-baseline":
        count = create_baseline(args.paths, args.output)
        print(f"Saved SHA-256 baseline for {count} file(s): {Path(args.output).expanduser()}")
        return 0
    if args.command == "integrity-check":
        findings = verify_baseline(args.baseline)
        if not findings:
            print("Integrity OK: all selected files match the baseline.")
            return 0
        for item in findings:
            print(f"[{item.severity.upper()}] {item.title}: {item.evidence}")
        return 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
