# Read-only SQLite Database Audit

This integration inventories a local SQLite database selected by the owner. It uses Python's standard-library `sqlite3` module, so it adds no third-party dependency.

## Run

```bash
awecyber database-audit --database ./app.db --allow-database ./app.db
```

The resolved database path must exactly match an owner-approved path. The connection is opened with SQLite `mode=ro`, query-only mode is enabled, and a bounded progress handler limits SQLite virtual-machine work. The command runs a quick integrity check and lists bounded schema metadata: tables, columns, views, indexes and triggers.

## Privacy and safety

- It never executes caller-provided SQL.
- It never selects or exports table rows.
- It does not print column values or stored records.
- It does not change schema or data.
- It does not upload database contents or metadata.
- It reports at most 500 schema objects and 200 columns per table.
- It is limited to SQLite files available to the local operating-system account.

A schema can still reveal sensitive business structure. Treat the generated report as internal security information.

## Current integration boundary

This is a local SQLite adapter, not a remote PostgreSQL, MySQL, SQL Server, Oracle, MongoDB or cloud database connector. Those integrations require their own official drivers, owner-configured credentials with read-only grants, TLS verification, tenant/resource allowlists, query budgets and tested provider-specific adapters. No database password should be placed on the command line or in a report.
