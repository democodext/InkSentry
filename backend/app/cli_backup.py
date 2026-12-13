"""Online SQLite WAL-safe backup and integrity verification CLI.

Usage (from backend/):
  python -m app.cli_backup backup --dest /var/backups/inksentry/inksentry_meta.bak.db
  python -m app.cli_backup verify --path /var/backups/inksentry/inksentry_meta.bak.db
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sqlite3
import sys
from typing import Sequence

from app.core.config import Settings, get_settings
from app.storage.database import backup_sqlite_database, ping_sqlite


def run_backup_cli(argv: Sequence[str] | None = None, *, settings: Settings | None = None) -> dict[str, object]:
    """Execute backup or integrity verification on the inkSentry SQLite database."""
    parser = argparse.ArgumentParser(
        prog="python -m app.cli_backup",
        description="Perform WAL-safe online SQLite backup and integrity checks.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    b_p = sub.add_parser("backup", help="Create a consistent online backup snapshot.")
    b_p.add_argument("--dest", required=True, help="Destination snapshot file path.")

    v_p = sub.add_parser("verify", help="Verify SQLite integrity and required inkSentry tables.")
    v_p.add_argument("--path", default=None, help="SQLite file path (defaults to INKSENTRY_SQLITE_PATH).")

    args = parser.parse_args(argv)
    resolved = settings or get_settings()

    if args.command == "backup":
        dest = str(Path(args.dest))
        backup_sqlite_database(resolved.sqlite_path, dest)
        return {
            "action": "backup_completed",
            "source_configured": resolved.sqlite_path != ":memory:",
            "destination": dest,
            "integrity": "ok",
        }

    if args.command == "verify":
        target = str(args.path or resolved.sqlite_path)
        if not Path(target).exists():
            raise ValueError(f"SQLite file does not exist: {target}")
        with sqlite3.connect(target, timeout=5.0) as conn:
            row = conn.execute("PRAGMA integrity_check").fetchone()
            ok_integrity = bool(row and str(row[0]).lower() == "ok")
        tables_ok = ping_sqlite(target)
        if not ok_integrity or not tables_ok:
            raise ValueError("SQLite integrity or required schema check failed.")
        return {
            "action": "verify_ok",
            "path": target,
            "integrity": "ok",
            "schema_ready": True,
        }

    raise ValueError(f"Unsupported command: {args.command}")


def main(argv: Sequence[str] | None = None) -> int:
    try:
        res = run_backup_cli(argv)
    except (ValueError, RuntimeError, sqlite3.Error) as exc:
        print(json.dumps({"error": str(exc)}, indent=2), file=sys.stderr)
        return 2
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
