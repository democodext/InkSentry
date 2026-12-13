"""Repository interfaces for anonymized scan metadata and short-TTL caches."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import secrets
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Protocol

from app.storage.database import open_sqlite_connection


@dataclass(frozen=True, slots=True)
class ScanMetadataRecord:
    """Anonymized scan record containing zero raw user text."""

    scan_id: str
    input_type: str
    status: str
    finding_codes: list[str]
    checked_at: str
    owner_subject: str | None = None


@dataclass(frozen=True, slots=True)
class ThreatCacheEntry:
    """Cached reputation or DNS verdict stored by SHA-256 hash key."""

    cache_key_sha256: str
    provider: str
    verdict: dict[str, object]
    expires_at_epoch: int


@dataclass(frozen=True, slots=True)
class OAuthStateRecord:
    """Short-lived OAuth PKCE state record."""

    state: str
    code_verifier: str
    connection_id: str
    expires_at_epoch: int


@dataclass(frozen=True, slots=True)
class EncryptedGmailTokenRecord:
    """Stored Gmail connection carrying Fernet-encrypted refresh & access tokens."""

    connection_id: str
    account_email: str | None
    scope: str
    encrypted_refresh_token: str
    encrypted_access_token: str
    expires_at_epoch: int
    updated_at: str


@dataclass(frozen=True, slots=True)
class UserAssertionRecord:
    """User-submitted scan assertion kept strictly separate from verified threat intel."""

    assertion_id: str
    scan_id: str
    verdict: str
    context_category: str | None
    redacted_note: str | None
    reported_at: str
    owner_subject: str | None = None


class ScanMetadataRepositoryPort(Protocol):
    """Port for persisting and pruning anonymized scan audit metadata."""

    async def save_metadata(self, record: ScanMetadataRecord) -> None:
        """Persist anonymized scan metadata."""

    async def list_recent(self, limit: int = 20) -> list[ScanMetadataRecord]:
        """List recent anonymized scan summaries."""

    async def purge_older_than(self, retention_days: int) -> int:
        """Delete metadata records older than retention_days."""


class ThreatCacheRepositoryPort(Protocol):
    """Port for short-TTL SHA-256-keyed threat-intel and DNS caches."""

    async def get_valid(self, raw_key: str) -> ThreatCacheEntry | None:
        """Return unexpired cache entry for raw_key, or None."""

    async def set_entry(
        self,
        raw_key: str,
        provider: str,
        verdict: dict[str, object],
        ttl_seconds: int,
    ) -> None:
        """Store cache entry hashed via SHA-256 with TTL."""

    async def purge_expired(self) -> int:
        """Remove expired cache entries."""


def hash_cache_key(raw_key: str) -> str:
    """Hash a normalized URL/domain cache key with SHA-256 before persistence."""
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


class SqliteScanMetadataRepository:
    """SQLite implementation storing strictly non-PII scan metadata."""

    def __init__(self, sqlite_path: str) -> None:
        self._sqlite_path = sqlite_path

    def _insert_sync(self, record: ScanMetadataRecord) -> None:
        with open_sqlite_connection(self._sqlite_path, timeout=5.0) as conn:
            conn.execute(
                """
                INSERT INTO scan_audit_metadata
                (scan_id, input_type, status, finding_codes_json, checked_at, owner_subject)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(scan_id) DO UPDATE SET
                    input_type = excluded.input_type,
                    status = excluded.status,
                    finding_codes_json = excluded.finding_codes_json,
                    checked_at = excluded.checked_at,
                    owner_subject = COALESCE(excluded.owner_subject, scan_audit_metadata.owner_subject)
                """,
                (
                    record.scan_id,
                    record.input_type,
                    record.status,
                    json.dumps(record.finding_codes),
                    record.checked_at,
                    record.owner_subject,
                ),
            )
            conn.commit()

    def _bind_owner_sync(
        self,
        *,
        scan_id: str,
        owner_subject: str,
        input_type: str,
        status: str,
        finding_codes: list[str],
        checked_at: str,
    ) -> None:
        with open_sqlite_connection(self._sqlite_path, timeout=5.0) as conn:
            cursor = conn.execute(
                """
                UPDATE scan_audit_metadata
                SET owner_subject = COALESCE(owner_subject, ?)
                WHERE scan_id = ?
                """,
                (owner_subject, scan_id),
            )
            if cursor.rowcount == 0:
                conn.execute(
                    """
                    INSERT INTO scan_audit_metadata
                    (scan_id, input_type, status, finding_codes_json, checked_at, owner_subject)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        scan_id,
                        input_type,
                        status,
                        json.dumps(finding_codes),
                        checked_at,
                        owner_subject,
                    ),
                )
            conn.commit()

    def _get_by_scan_id_sync(self, scan_id: str) -> ScanMetadataRecord | None:
        with open_sqlite_connection(self._sqlite_path, timeout=5.0) as conn:
            row = conn.execute(
                """
                SELECT scan_id, input_type, status, finding_codes_json, checked_at, owner_subject
                FROM scan_audit_metadata
                WHERE scan_id = ?
                """,
                (scan_id,),
            ).fetchone()
        if row is None:
            return None
        return ScanMetadataRecord(
            scan_id=row[0],
            input_type=row[1],
            status=row[2],
            finding_codes=list(json.loads(row[3])),
            checked_at=row[4],
            owner_subject=row[5],
        )

    def _list_recent_sync(self, limit: int) -> list[ScanMetadataRecord]:
        safe_limit = max(1, min(limit, 100))
        with open_sqlite_connection(self._sqlite_path, timeout=5.0) as conn:
            rows = conn.execute(
                """
                SELECT scan_id, input_type, status, finding_codes_json, checked_at, owner_subject
                FROM scan_audit_metadata
                ORDER BY checked_at DESC
                LIMIT ?
                """,
                (safe_limit,),
            ).fetchall()
        return [
            ScanMetadataRecord(
                scan_id=row[0],
                input_type=row[1],
                status=row[2],
                finding_codes=list(json.loads(row[3])),
                checked_at=row[4],
                owner_subject=row[5],
            )
            for row in rows
        ]

    def _purge_older_than_sync(self, retention_days: int) -> int:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=retention_days)).isoformat()
        with open_sqlite_connection(self._sqlite_path, timeout=5.0) as conn:
            cursor = conn.execute(
                "DELETE FROM scan_audit_metadata WHERE checked_at < ?",
                (cutoff,),
            )
            conn.commit()
            return cursor.rowcount

    async def save_metadata(self, record: ScanMetadataRecord) -> None:
        await asyncio.to_thread(self._insert_sync, record)

    async def bind_scan_owner(
        self,
        *,
        scan_id: str,
        owner_subject: str,
        input_type: str,
        status: str,
        finding_codes: list[str],
        checked_at: str,
    ) -> None:
        await asyncio.to_thread(
            self._bind_owner_sync,
            scan_id=scan_id,
            owner_subject=owner_subject,
            input_type=input_type,
            status=status,
            finding_codes=finding_codes,
            checked_at=checked_at,
        )

    async def get_by_scan_id(self, scan_id: str) -> ScanMetadataRecord | None:
        return await asyncio.to_thread(self._get_by_scan_id_sync, scan_id)

    async def list_recent(self, limit: int = 20) -> list[ScanMetadataRecord]:
        return await asyncio.to_thread(self._list_recent_sync, limit)

    async def purge_older_than(self, retention_days: int) -> int:
        return await asyncio.to_thread(self._purge_older_than_sync, retention_days)


class SqliteThreatCacheRepository:
    """SQLite short-TTL cache storing SHA-256-keyed threat/DNS verdicts."""

    def __init__(self, sqlite_path: str) -> None:
        self._sqlite_path = sqlite_path

    def _get_valid_sync(self, hashed_key: str, now_epoch: int) -> ThreatCacheEntry | None:
        with open_sqlite_connection(self._sqlite_path, timeout=5.0) as conn:
            row = conn.execute(
                """
                SELECT cache_key_sha256, provider, verdict_json, expires_at_epoch
                FROM threat_cache
                WHERE cache_key_sha256 = ? AND expires_at_epoch > ?
                """,
                (hashed_key, now_epoch),
            ).fetchone()
        if row is None:
            return None
        return ThreatCacheEntry(
            cache_key_sha256=row[0],
            provider=row[1],
            verdict=dict(json.loads(row[2])),
            expires_at_epoch=int(row[3]),
        )

    def _set_entry_sync(
        self,
        hashed_key: str,
        provider: str,
        verdict: dict[str, object],
        expires_at_epoch: int,
    ) -> None:
        with open_sqlite_connection(self._sqlite_path, timeout=5.0) as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO threat_cache
                (cache_key_sha256, provider, verdict_json, expires_at_epoch)
                VALUES (?, ?, ?, ?)
                """,
                (hashed_key, provider, json.dumps(verdict), expires_at_epoch),
            )
            conn.commit()

    def _purge_expired_sync(self, now_epoch: int) -> int:
        with open_sqlite_connection(self._sqlite_path, timeout=5.0) as conn:
            cursor = conn.execute(
                "DELETE FROM threat_cache WHERE expires_at_epoch <= ?",
                (now_epoch,),
            )
            conn.commit()
            return cursor.rowcount

    async def get_valid(self, raw_key: str) -> ThreatCacheEntry | None:
        hashed_key = hash_cache_key(raw_key)
        now_epoch = int(time.time())
        return await asyncio.to_thread(self._get_valid_sync, hashed_key, now_epoch)

    async def set_entry(
        self,
        raw_key: str,
        provider: str,
        verdict: dict[str, object],
        ttl_seconds: int,
    ) -> None:
        hashed_key = hash_cache_key(raw_key)
        expires_at_epoch = int(time.time()) + max(1, ttl_seconds)
        await asyncio.to_thread(self._set_entry_sync, hashed_key, provider, verdict, expires_at_epoch)

    async def purge_expired(self) -> int:
        now_epoch = int(time.time())
        return await asyncio.to_thread(self._purge_expired_sync, now_epoch)


class SqliteGmailOAuthRepository:
    """SQLite storage for single-use PKCE OAuth state and encrypted Gmail tokens."""

    def __init__(self, sqlite_path: str) -> None:
        self._sqlite_path = sqlite_path

    def _save_state_sync(self, record: OAuthStateRecord) -> None:
        now_epoch = int(time.time())
        with open_sqlite_connection(self._sqlite_path, timeout=5.0) as conn:
            conn.execute("DELETE FROM gmail_oauth_states WHERE expires_at_epoch <= ?", (now_epoch,))
            conn.execute(
                """
                INSERT OR REPLACE INTO gmail_oauth_states
                (state, code_verifier, connection_id, expires_at_epoch)
                VALUES (?, ?, ?, ?)
                """,
                (
                    record.state,
                    record.code_verifier,
                    record.connection_id,
                    record.expires_at_epoch,
                ),
            )
            conn.commit()

    def _consume_state_sync(self, state: str) -> OAuthStateRecord | None:
        now_epoch = int(time.time())
        with open_sqlite_connection(self._sqlite_path, timeout=5.0) as conn:
            row = conn.execute(
                """
                SELECT state, code_verifier, connection_id, expires_at_epoch
                FROM gmail_oauth_states
                WHERE state = ?
                """,
                (state,),
            ).fetchone()
            conn.execute("DELETE FROM gmail_oauth_states WHERE state = ?", (state,))
            conn.commit()
        if row is None or int(row[3]) <= now_epoch:
            return None
        return OAuthStateRecord(
            state=row[0],
            code_verifier=row[1],
            connection_id=row[2],
            expires_at_epoch=int(row[3]),
        )

    def _save_tokens_sync(self, record: EncryptedGmailTokenRecord) -> None:
        with open_sqlite_connection(self._sqlite_path, timeout=5.0) as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO gmail_oauth_tokens
                (connection_id, account_email, scope, encrypted_refresh_token, encrypted_access_token, expires_at_epoch, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.connection_id,
                    record.account_email,
                    record.scope,
                    record.encrypted_refresh_token,
                    record.encrypted_access_token,
                    record.expires_at_epoch,
                    record.updated_at,
                ),
            )
            conn.commit()

    def _get_tokens_sync(self, connection_id: str) -> EncryptedGmailTokenRecord | None:
        with open_sqlite_connection(self._sqlite_path, timeout=5.0) as conn:
            row = conn.execute(
                """
                SELECT connection_id, account_email, scope, encrypted_refresh_token,
                       encrypted_access_token, expires_at_epoch, updated_at
                FROM gmail_oauth_tokens
                WHERE connection_id = ?
                """,
                (connection_id,),
            ).fetchone()
        if row is None:
            return None
        return EncryptedGmailTokenRecord(
            connection_id=row[0],
            account_email=row[1],
            scope=row[2],
            encrypted_refresh_token=row[3],
            encrypted_access_token=row[4],
            expires_at_epoch=int(row[5]),
            updated_at=row[6],
        )

    def _delete_tokens_sync(self, connection_id: str) -> int:
        with open_sqlite_connection(self._sqlite_path, timeout=5.0) as conn:
            cursor = conn.execute(
                "DELETE FROM gmail_oauth_tokens WHERE connection_id = ?",
                (connection_id,),
            )
            conn.commit()
            return cursor.rowcount

    async def save_state(self, record: OAuthStateRecord) -> None:
        await asyncio.to_thread(self._save_state_sync, record)

    async def consume_state(self, state: str) -> OAuthStateRecord | None:
        return await asyncio.to_thread(self._consume_state_sync, state)

    async def save_tokens(self, record: EncryptedGmailTokenRecord) -> None:
        await asyncio.to_thread(self._save_tokens_sync, record)

    async def get_tokens(self, connection_id: str) -> EncryptedGmailTokenRecord | None:
        return await asyncio.to_thread(self._get_tokens_sync, connection_id)

    async def delete_tokens(self, connection_id: str) -> int:
        return await asyncio.to_thread(self._delete_tokens_sync, connection_id)


class SqliteUserAssertionRepository:
    """Stores user scan assertions strictly isolated from ThreatCache / RiskPolicyEngine."""

    def __init__(self, sqlite_path: str) -> None:
        self._sqlite_path = sqlite_path

    def _save_sync(self, record: UserAssertionRecord) -> None:
        with open_sqlite_connection(self._sqlite_path, timeout=5.0) as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO scan_user_assertions
                (assertion_id, scan_id, verdict, context_category, redacted_note, reported_at, owner_subject)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.assertion_id,
                    record.scan_id,
                    record.verdict,
                    record.context_category,
                    record.redacted_note,
                    record.reported_at,
                    record.owner_subject,
                ),
            )
            conn.commit()

    def _list_for_scan_sync(
        self,
        scan_id: str,
        *,
        owner_subject: str | None = None,
    ) -> list[UserAssertionRecord]:
        with open_sqlite_connection(self._sqlite_path, timeout=5.0) as conn:
            if owner_subject is not None:
                rows = conn.execute(
                    """
                    SELECT assertion_id, scan_id, verdict, context_category, redacted_note, reported_at, owner_subject
                    FROM scan_user_assertions
                    WHERE scan_id = ? AND owner_subject = ?
                    ORDER BY reported_at DESC
                    LIMIT 20
                    """,
                    (scan_id, owner_subject),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT assertion_id, scan_id, verdict, context_category, redacted_note, reported_at, owner_subject
                    FROM scan_user_assertions
                    WHERE scan_id = ?
                    ORDER BY reported_at DESC
                    LIMIT 20
                    """,
                    (scan_id,),
                ).fetchall()
        return [
            UserAssertionRecord(
                assertion_id=row[0],
                scan_id=row[1],
                verdict=row[2],
                context_category=row[3],
                redacted_note=row[4],
                reported_at=row[5],
                owner_subject=row[6],
            )
            for row in rows
        ]

    async def save_assertion(self, record: UserAssertionRecord) -> None:
        await asyncio.to_thread(self._save_sync, record)

    async def list_for_scan(
        self,
        scan_id: str,
        *,
        owner_subject: str | None = None,
    ) -> list[UserAssertionRecord]:
        return await asyncio.to_thread(
            self._list_for_scan_sync,
            scan_id,
            owner_subject=owner_subject,
        )


@dataclass(frozen=True, slots=True)
class BetaTesterTokenRecord:
    """Metadata for an invite-only beta tester API token (never holds raw token)."""

    token_id: str
    tester_id: str
    token_prefix: str
    created_at: str
    expires_at: str
    revoked_at: str | None = None
    last_used_at: str | None = None


def hash_tester_token(raw_token: str, pepper: str) -> str:
    """Compute server-side HMAC-SHA256 digest of a raw tester API token."""
    return hmac.new(
        pepper.encode("utf-8"),
        raw_token.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def generate_raw_tester_token() -> str:
    """Generate a high-entropy CSPRNG opaque beta tester API token."""
    return f"inks_beta_{secrets.token_urlsafe(32)}"


class SqliteBetaTokenRepository:
    """SQLite repository storing HMAC-SHA256-hashed per-tester API credentials."""

    def __init__(self, sqlite_path: str) -> None:
        self._sqlite_path = sqlite_path

    def _issue_sync(
        self,
        *,
        tester_id: str,
        raw_token: str,
        pepper: str,
        ttl_days: int = 30,
        now: datetime | None = None,
    ) -> BetaTesterTokenRecord:
        if not pepper:
            raise ValueError("HMAC token pepper must be provided.")
        current = now or datetime.now(timezone.utc)
        expires = current + timedelta(days=max(1, ttl_days))
        token_id = f"tok_{secrets.token_hex(8)}"
        token_prefix = raw_token[:14]
        digest = hash_tester_token(raw_token, pepper)
        record = BetaTesterTokenRecord(
            token_id=token_id,
            tester_id=tester_id,
            token_prefix=token_prefix,
            created_at=current.isoformat(),
            expires_at=expires.isoformat(),
            revoked_at=None,
            last_used_at=None,
        )
        with open_sqlite_connection(self._sqlite_path, timeout=5.0) as conn:
            conn.execute(
                """
                INSERT INTO beta_tester_tokens
                (token_id, tester_id, token_prefix, token_hash, created_at, expires_at, revoked_at, last_used_at)
                VALUES (?, ?, ?, ?, ?, ?, NULL, NULL)
                """,
                (
                    record.token_id,
                    record.tester_id,
                    record.token_prefix,
                    digest,
                    record.created_at,
                    record.expires_at,
                ),
            )
            conn.commit()
        return record

    def _verify_and_touch_sync(
        self,
        *,
        raw_token: str,
        pepper: str,
        now: datetime | None = None,
        touch_interval_seconds: int = 300,
    ) -> BetaTesterTokenRecord | None:
        if not raw_token or not pepper:
            return None
        current = now or datetime.now(timezone.utc)
        candidate_hash = hash_tester_token(raw_token, pepper)
        with open_sqlite_connection(self._sqlite_path, timeout=5.0) as conn:
            row = conn.execute(
                """
                SELECT token_id, tester_id, token_prefix, token_hash,
                       created_at, expires_at, revoked_at, last_used_at
                FROM beta_tester_tokens
                WHERE token_hash = ?
                """,
                (candidate_hash,),
            ).fetchone()
            if row is None:
                return None
            stored_hash = str(row[3])
            if not hmac.compare_digest(stored_hash.encode("ascii"), candidate_hash.encode("ascii")):
                return None
            revoked_at = row[6]
            if revoked_at is not None:
                return None
            expires_at_str = str(row[5])
            if datetime.fromisoformat(expires_at_str) <= current:
                return None

            last_used_str: str | None = row[7]
            should_touch = last_used_str is None
            if not should_touch and last_used_str is not None:
                elapsed = (current - datetime.fromisoformat(last_used_str)).total_seconds()
                should_touch = elapsed >= touch_interval_seconds

            updated_last_used = last_used_str
            if should_touch:
                updated_last_used = current.isoformat()
                conn.execute(
                    "UPDATE beta_tester_tokens SET last_used_at = ? WHERE token_id = ?",
                    (updated_last_used, row[0]),
                )
                conn.commit()

        return BetaTesterTokenRecord(
            token_id=str(row[0]),
            tester_id=str(row[1]),
            token_prefix=str(row[2]),
            created_at=str(row[4]),
            expires_at=expires_at_str,
            revoked_at=None,
            last_used_at=updated_last_used,
        )

    def _revoke_tester_sync(self, tester_id: str, *, now: datetime | None = None) -> int:
        current_iso = (now or datetime.now(timezone.utc)).isoformat()
        with open_sqlite_connection(self._sqlite_path, timeout=5.0) as conn:
            cursor = conn.execute(
                """
                UPDATE beta_tester_tokens
                SET revoked_at = ?
                WHERE tester_id = ? AND revoked_at IS NULL
                """,
                (current_iso, tester_id),
            )
            conn.commit()
            return cursor.rowcount

    def _revoke_token_id_sync(self, token_id: str, *, now: datetime | None = None) -> int:
        current_iso = (now or datetime.now(timezone.utc)).isoformat()
        with open_sqlite_connection(self._sqlite_path, timeout=5.0) as conn:
            cursor = conn.execute(
                """
                UPDATE beta_tester_tokens
                SET revoked_at = ?
                WHERE token_id = ? AND revoked_at IS NULL
                """,
                (current_iso, token_id),
            )
            conn.commit()
            return cursor.rowcount

    def _rotate_tester_sync(
        self,
        *,
        tester_id: str,
        raw_token: str,
        pepper: str,
        ttl_days: int = 30,
        revoke_previous: bool = True,
        now: datetime | None = None,
    ) -> BetaTesterTokenRecord:
        current = now or datetime.now(timezone.utc)
        if revoke_previous:
            self._revoke_tester_sync(tester_id, now=current)
        return self._issue_sync(
            tester_id=tester_id,
            raw_token=raw_token,
            pepper=pepper,
            ttl_days=ttl_days,
            now=current,
        )

    def _list_tokens_sync(self, tester_id: str | None = None) -> list[BetaTesterTokenRecord]:
        with open_sqlite_connection(self._sqlite_path, timeout=5.0) as conn:
            if tester_id:
                rows = conn.execute(
                    """
                    SELECT token_id, tester_id, token_prefix, created_at, expires_at, revoked_at, last_used_at
                    FROM beta_tester_tokens
                    WHERE tester_id = ?
                    ORDER BY created_at DESC
                    """,
                    (tester_id,),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT token_id, tester_id, token_prefix, created_at, expires_at, revoked_at, last_used_at
                    FROM beta_tester_tokens
                    ORDER BY created_at DESC
                    """
                ).fetchall()
        return [
            BetaTesterTokenRecord(
                token_id=str(row[0]),
                tester_id=str(row[1]),
                token_prefix=str(row[2]),
                created_at=str(row[3]),
                expires_at=str(row[4]),
                revoked_at=row[5],
                last_used_at=row[6],
            )
            for row in rows
        ]

    async def issue_token(
        self,
        *,
        tester_id: str,
        raw_token: str,
        pepper: str,
        ttl_days: int = 30,
    ) -> BetaTesterTokenRecord:
        return await asyncio.to_thread(
            self._issue_sync,
            tester_id=tester_id,
            raw_token=raw_token,
            pepper=pepper,
            ttl_days=ttl_days,
        )

    async def verify_and_touch(
        self,
        *,
        raw_token: str,
        pepper: str,
        now: datetime | None = None,
    ) -> BetaTesterTokenRecord | None:
        return await asyncio.to_thread(
            self._verify_and_touch_sync,
            raw_token=raw_token,
            pepper=pepper,
            now=now,
        )

    async def revoke_tester(self, tester_id: str) -> int:
        return await asyncio.to_thread(self._revoke_tester_sync, tester_id)

    async def revoke_token_id(self, token_id: str) -> int:
        return await asyncio.to_thread(self._revoke_token_id_sync, token_id)

    async def rotate_tester_token(
        self,
        *,
        tester_id: str,
        raw_token: str,
        pepper: str,
        ttl_days: int = 30,
        revoke_previous: bool = True,
    ) -> BetaTesterTokenRecord:
        return await asyncio.to_thread(
            self._rotate_tester_sync,
            tester_id=tester_id,
            raw_token=raw_token,
            pepper=pepper,
            ttl_days=ttl_days,
            revoke_previous=revoke_previous,
        )

    async def list_tokens(self, tester_id: str | None = None) -> list[BetaTesterTokenRecord]:
        return await asyncio.to_thread(self._list_tokens_sync, tester_id)


@dataclass(frozen=True, slots=True)
class DomainObservationRecord:
    """Non-PII historical infrastructure and reputation observation for a domain."""

    observation_id: str
    domain_sha256: str
    registrable_domain: str
    resolved_ips: list[str]
    mx_records: list[str]
    spf_present: bool
    domain_age_days: int | None
    cert_summary: str | None
    last_reputation_status: str
    observed_at_epoch: int


@dataclass(frozen=True, slots=True)
class ThreatIndicatorRecord:
    """Privacy-safe threat indicator linking domains, IPs, feeds, and campaign IDs."""

    indicator_key: str
    indicator_type: str
    registrable_domain: str
    campaign_id: str | None
    provider: str
    match_category: str
    severity: str
    observed_at: str
    expires_at_epoch: int


class SqliteThreatCorrelationRepository:
    """Stores and queries privacy-safe domain infrastructure history and campaign links."""

    def __init__(self, sqlite_path: str) -> None:
        self._sqlite_path = sqlite_path

    def _record_domain_observation_sync(self, rec: DomainObservationRecord) -> None:
        with open_sqlite_connection(self._sqlite_path, timeout=5.0) as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO domain_observations
                (observation_id, domain_sha256, registrable_domain, resolved_ips_json, mx_json,
                 spf_present, domain_age_days, cert_summary, last_reputation_status, observed_at_epoch)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec.observation_id,
                    rec.domain_sha256,
                    rec.registrable_domain,
                    json.dumps(rec.resolved_ips),
                    json.dumps(rec.mx_records),
                    int(rec.spf_present),
                    rec.domain_age_days,
                    rec.cert_summary,
                    rec.last_reputation_status,
                    rec.observed_at_epoch,
                ),
            )
            conn.commit()

    def _list_domain_history_sync(self, registrable_domain: str, limit: int = 10) -> list[DomainObservationRecord]:
        dom_sha = hash_cache_key(registrable_domain.lower().strip("."))
        with open_sqlite_connection(self._sqlite_path, timeout=5.0) as conn:
            rows = conn.execute(
                """
                SELECT observation_id, domain_sha256, registrable_domain, resolved_ips_json, mx_json,
                       spf_present, domain_age_days, cert_summary, last_reputation_status, observed_at_epoch
                FROM domain_observations
                WHERE domain_sha256 = ?
                ORDER BY observed_at_epoch DESC
                LIMIT ?
                """,
                (dom_sha, max(1, min(limit, 50))),
            ).fetchall()
        return [
            DomainObservationRecord(
                observation_id=str(r[0]),
                domain_sha256=str(r[1]),
                registrable_domain=str(r[2]),
                resolved_ips=list(json.loads(r[3])),
                mx_records=list(json.loads(r[4])),
                spf_present=bool(r[5]),
                domain_age_days=int(r[6]) if r[6] is not None else None,
                cert_summary=str(r[7]) if r[7] is not None else None,
                last_reputation_status=str(r[8]),
                observed_at_epoch=int(r[9]),
            )
            for r in rows
        ]

    def _upsert_indicator_sync(self, rec: ThreatIndicatorRecord) -> None:
        with open_sqlite_connection(self._sqlite_path, timeout=5.0) as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO threat_indicators
                (indicator_key, indicator_type, registrable_domain, campaign_id,
                 provider, match_category, severity, observed_at, expires_at_epoch)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec.indicator_key,
                    rec.indicator_type,
                    rec.registrable_domain,
                    rec.campaign_id,
                    rec.provider,
                    rec.match_category,
                    rec.severity,
                    rec.observed_at,
                    rec.expires_at_epoch,
                ),
            )
            conn.commit()

    def _find_related_indicators_sync(
        self,
        *,
        domains: list[str],
        ips: list[str],
        now_epoch: int,
    ) -> list[ThreatIndicatorRecord]:
        keys = [hash_cache_key(f"ind:domain:{d.lower()}") for d in domains if d] + [
            hash_cache_key(f"ind:ip:{ip}") for ip in ips if ip
        ]
        clean_domains = [d.lower() for d in domains if d]
        if not keys and not clean_domains:
            return []
        with open_sqlite_connection(self._sqlite_path, timeout=5.0) as conn:
            placeholders_k = ",".join("?" for _ in keys)
            placeholders_d = ",".join("?" for _ in clean_domains)
            if keys and clean_domains:
                sql = (
                    "SELECT indicator_key, indicator_type, registrable_domain, campaign_id, "
                    "provider, match_category, severity, observed_at, expires_at_epoch "
                    f"FROM threat_indicators WHERE expires_at_epoch > ? "
                    f"AND (indicator_key IN ({placeholders_k}) OR registrable_domain IN ({placeholders_d}))"
                )
                params: list[object] = [now_epoch, *keys, *clean_domains]
            elif keys:
                sql = (
                    "SELECT indicator_key, indicator_type, registrable_domain, campaign_id, "
                    "provider, match_category, severity, observed_at, expires_at_epoch "
                    f"FROM threat_indicators WHERE expires_at_epoch > ? AND indicator_key IN ({placeholders_k})"
                )
                params = [now_epoch, *keys]
            else:
                sql = (
                    "SELECT indicator_key, indicator_type, registrable_domain, campaign_id, "
                    "provider, match_category, severity, observed_at, expires_at_epoch "
                    f"FROM threat_indicators WHERE expires_at_epoch > ? AND registrable_domain IN ({placeholders_d})"
                )
                params = [now_epoch, *clean_domains]
            rows = conn.execute(sql, params).fetchall()
        return [
            ThreatIndicatorRecord(
                indicator_key=str(r[0]),
                indicator_type=str(r[1]),
                registrable_domain=str(r[2]),
                campaign_id=str(r[3]) if r[3] is not None else None,
                provider=str(r[4]),
                match_category=str(r[5]),
                severity=str(r[6]),
                observed_at=str(r[7]),
                expires_at_epoch=int(r[8]),
            )
            for r in rows
        ]

    async def record_domain_observation(self, rec: DomainObservationRecord) -> None:
        await asyncio.to_thread(self._record_domain_observation_sync, rec)

    async def list_domain_history(self, registrable_domain: str, limit: int = 10) -> list[DomainObservationRecord]:
        return await asyncio.to_thread(self._list_domain_history_sync, registrable_domain, limit)

    async def upsert_indicator(self, rec: ThreatIndicatorRecord) -> None:
        await asyncio.to_thread(self._upsert_indicator_sync, rec)

    async def find_related_indicators(
        self,
        *,
        domains: list[str],
        ips: list[str],
        now_epoch: int | None = None,
    ) -> list[ThreatIndicatorRecord]:
        epoch = now_epoch if now_epoch is not None else int(time.time())
        return await asyncio.to_thread(
            self._find_related_indicators_sync,
            domains=domains,
            ips=ips,
            now_epoch=epoch,
        )


class SqliteResearchCacheRepository:
    """Short-TTL SQLite cache for bounded web research queries and public page fetches."""

    def __init__(self, sqlite_path: str) -> None:
        self._sqlite_path = sqlite_path

    def _get_sync(self, hashed_key: str, now_epoch: int) -> dict[str, object] | None:
        with open_sqlite_connection(self._sqlite_path, timeout=5.0) as conn:
            row = conn.execute(
                """
                SELECT payload_json
                FROM research_cache
                WHERE cache_key_sha256 = ? AND expires_at_epoch > ?
                """,
                (hashed_key, now_epoch),
            ).fetchone()
        if row is None:
            return None
        loaded = json.loads(row[0])
        return dict(loaded) if isinstance(loaded, dict) else None

    def _set_sync(
        self,
        hashed_key: str,
        provider: str,
        payload: dict[str, object],
        expires_at_epoch: int,
    ) -> None:
        with open_sqlite_connection(self._sqlite_path, timeout=5.0) as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO research_cache
                (cache_key_sha256, provider, payload_json, expires_at_epoch)
                VALUES (?, ?, ?, ?)
                """,
                (hashed_key, provider, json.dumps(payload), expires_at_epoch),
            )
            conn.commit()

    async def get_cached(self, hashed_key: str, *, now_epoch: int | None = None) -> dict[str, object] | None:
        epoch = now_epoch if now_epoch is not None else int(time.time())
        return await asyncio.to_thread(self._get_sync, hashed_key, epoch)

    async def set_cached(
        self,
        *,
        hashed_key: str,
        provider: str,
        payload: dict[str, object],
        ttl_seconds: int,
        now_epoch: int | None = None,
    ) -> None:
        epoch = now_epoch if now_epoch is not None else int(time.time())
        await asyncio.to_thread(self._set_sync, hashed_key, provider, payload, epoch + max(1, ttl_seconds))

