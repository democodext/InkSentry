"""Lightweight SQLite metadata, TTL cache, and encrypted OAuth token storage.

Strictly stores anonymized scan metadata, SHA-256-keyed cache entries, OAuth
PKCE state, and Fernet-encrypted OAuth tokens. Raw email bodies, headers, and
uploaded documents are NEVER persisted.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from contextlib import contextmanager
import sqlite3
from pathlib import Path

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS scan_audit_metadata (
    scan_id TEXT PRIMARY KEY,
    input_type TEXT NOT NULL,
    status TEXT NOT NULL,
    finding_codes_json TEXT NOT NULL,
    checked_at TEXT NOT NULL,
    owner_subject TEXT
);

CREATE TABLE IF NOT EXISTS threat_cache (
    cache_key_sha256 TEXT PRIMARY KEY,
    provider TEXT NOT NULL,
    verdict_json TEXT NOT NULL,
    expires_at_epoch INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS gmail_oauth_states (
    state TEXT PRIMARY KEY,
    code_verifier TEXT NOT NULL,
    connection_id TEXT NOT NULL,
    expires_at_epoch INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS gmail_oauth_tokens (
    connection_id TEXT PRIMARY KEY,
    account_email TEXT,
    scope TEXT NOT NULL,
    encrypted_refresh_token TEXT NOT NULL,
    encrypted_access_token TEXT NOT NULL,
    expires_at_epoch INTEGER NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scan_user_assertions (
    assertion_id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL,
    verdict TEXT NOT NULL,
    context_category TEXT,
    redacted_note TEXT,
    reported_at TEXT NOT NULL,
    owner_subject TEXT
);

CREATE TABLE IF NOT EXISTS beta_tester_tokens (
    token_id TEXT PRIMARY KEY,
    tester_id TEXT NOT NULL,
    token_prefix TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked_at TEXT,
    last_used_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_beta_tester_tokens_tester_id
    ON beta_tester_tokens (tester_id);

CREATE TABLE IF NOT EXISTS domain_observations (
    observation_id TEXT PRIMARY KEY,
    domain_sha256 TEXT NOT NULL,
    registrable_domain TEXT NOT NULL,
    resolved_ips_json TEXT NOT NULL,
    mx_json TEXT NOT NULL,
    spf_present INTEGER NOT NULL DEFAULT 0,
    domain_age_days INTEGER,
    cert_summary TEXT,
    last_reputation_status TEXT NOT NULL,
    observed_at_epoch INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_domain_observations_domain_sha
    ON domain_observations (domain_sha256, observed_at_epoch DESC);

CREATE TABLE IF NOT EXISTS threat_indicators (
    indicator_key TEXT PRIMARY KEY,
    indicator_type TEXT NOT NULL,
    registrable_domain TEXT NOT NULL,
    campaign_id TEXT,
    provider TEXT NOT NULL,
    match_category TEXT NOT NULL,
    severity TEXT NOT NULL,
    observed_at TEXT NOT NULL,
    expires_at_epoch INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_threat_indicators_domain
    ON threat_indicators (registrable_domain, expires_at_epoch);

CREATE TABLE IF NOT EXISTS research_cache (
    cache_key_sha256 TEXT PRIMARY KEY,
    provider TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    expires_at_epoch INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_research_cache_expiry
    ON research_cache (expires_at_epoch);
"""


@contextmanager
def open_sqlite_connection(sqlite_path: str, *, timeout: float = 5.0) -> Iterator[sqlite3.Connection]:
    """Open and deterministically close a SQLite connection with busy timeout."""
    conn = sqlite3.connect(sqlite_path, timeout=timeout)
    try:
        conn.execute("PRAGMA busy_timeout = 5000")
        yield conn
    finally:
        conn.close()


def _migrate_existing_schema(conn: sqlite3.Connection) -> None:
    """Safely add Phase 2.1 ownership columns to pre-existing SQLite databases."""
    for table_name in ("scan_audit_metadata", "scan_user_assertions"):
        cols = {str(row[1]) for row in conn.execute(f"PRAGMA table_info({table_name})").fetchall()}
        if "owner_subject" not in cols:
            conn.execute(f"ALTER TABLE {table_name} ADD COLUMN owner_subject TEXT")
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_scan_audit_metadata_owner_subject ON scan_audit_metadata (owner_subject)"
    )


def init_sqlite_schema(sqlite_path: str) -> None:
    """Initialize SQLite schema synchronously if it does not exist."""
    if sqlite_path != ":memory:":
        Path(sqlite_path).parent.mkdir(parents=True, exist_ok=True)
    with open_sqlite_connection(sqlite_path, timeout=5.0) as conn:
        if sqlite_path != ":memory:":
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute("PRAGMA synchronous = NORMAL")
        conn.executescript(_SCHEMA_SQL)
        _migrate_existing_schema(conn)
        conn.commit()


_REQUIRED_TABLES = (
    "scan_audit_metadata",
    "threat_cache",
    "gmail_oauth_states",
    "gmail_oauth_tokens",
    "scan_user_assertions",
    "beta_tester_tokens",
    "domain_observations",
    "threat_indicators",
    "research_cache",
)


def ping_sqlite(sqlite_path: str) -> bool:
    """Verify SQLite connectivity and presence of core schema tables."""
    try:
        with open_sqlite_connection(sqlite_path, timeout=2.0) as conn:
            cursor = conn.execute("SELECT 1")
            row = cursor.fetchone()
            if row is None or row[0] != 1:
                return False
            tables = {
                str(r[0])
                for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            }
            return all(name in tables for name in _REQUIRED_TABLES)
    except sqlite3.Error:
        return False


def checkpoint_sqlite_wal(sqlite_path: str) -> None:
    """Flush and truncate WAL journal on graceful shutdown for safe persistence."""
    if not sqlite_path or sqlite_path == ":memory:":
        return
    try:
        with open_sqlite_connection(sqlite_path, timeout=5.0) as conn:
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    except sqlite3.Error:
        return


def backup_sqlite_database(sqlite_path: str, dest_path: str) -> None:
    """Create a consistent, WAL-safe SQLite snapshot via the native online backup API."""
    if not sqlite_path or sqlite_path == ":memory:":
        raise ValueError("Cannot back up an in-memory SQLite database.")
    dest = Path(dest_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    with open_sqlite_connection(sqlite_path, timeout=5.0) as src_conn:
        with sqlite3.connect(str(dest), timeout=5.0) as dst_conn:
            src_conn.backup(dst_conn)
            integrity = dst_conn.execute("PRAGMA integrity_check").fetchone()
            if not integrity or str(integrity[0]).lower() != "ok":
                raise RuntimeError("SQLite backup failed PRAGMA integrity_check.")


async def ensure_database_ready(sqlite_path: str) -> None:
    """Initialize metadata tables without blocking the event loop."""
    await asyncio.to_thread(init_sqlite_schema, sqlite_path)


async def check_database_ready(sqlite_path: str) -> bool:
    """Async wrapper checking SQLite readiness."""
    return await asyncio.to_thread(ping_sqlite, sqlite_path)


async def checkpoint_database_wal(sqlite_path: str) -> None:
    """Async wrapper running WAL checkpoint during shutdown."""
    await asyncio.to_thread(checkpoint_sqlite_wal, sqlite_path)
