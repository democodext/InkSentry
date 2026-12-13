"""Administrative CLI for invite-only beta tester API token lifecycle.

Usage (from backend/):
  python -m app.cli_tokens issue [--tester-id tst_abc] [--ttl-days 30]
  python -m app.cli_tokens list [--tester-id tst_abc]
  python -m app.cli_tokens revoke (--tester-id tst_abc | --token-id tok_123)
  python -m app.cli_tokens rotate --tester-id tst_abc [--ttl-days 30] [--keep-previous]

Requires INKSENTRY_TOKEN_HASH_PEPPER (and INKSENTRY_SQLITE_PATH) via env or .env.
Raw tokens are displayed ONCE upon issuance/rotation and never stored in plaintext.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import secrets
import sys
from typing import Sequence

from app.core.config import Settings, get_settings
from app.storage.database import init_sqlite_schema
from app.storage.repositories import (
    BetaTesterTokenRecord,
    SqliteBetaTokenRepository,
    generate_raw_tester_token,
)


def _token_status(record: BetaTesterTokenRecord, now: datetime) -> str:
    if record.revoked_at is not None:
        return "revoked"
    if datetime.fromisoformat(record.expires_at) <= now:
        return "expired"
    return "active"


def _require_pepper(settings: Settings) -> str:
    pepper = settings.parsed_token_hash_pepper
    if not pepper:
        raise ValueError(
            "INKSENTRY_TOKEN_HASH_PEPPER must be set in environment/.env before issuing or rotating tokens."
        )
    if settings.env == "production" and len(pepper) < 24:
        raise ValueError("INKSENTRY_TOKEN_HASH_PEPPER must be at least 24 characters in production.")
    return pepper


def run_cli(argv: Sequence[str] | None = None, *, settings: Settings | None = None) -> dict[str, object]:
    """Execute beta token management command and return structured audit-safe output."""
    parser = argparse.ArgumentParser(
        prog="python -m app.cli_tokens",
        description="Manage invite-only inkSentry beta tester API tokens.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    issue_p = sub.add_parser("issue", help="Issue a unique CSPRNG token for one beta tester.")
    issue_p.add_argument("--tester-id", default=None, help="Optional opaque tester ID (auto-generated if omitted).")
    issue_p.add_argument("--ttl-days", type=int, default=30, help="Token lifetime in days (1..365).")

    list_p = sub.add_parser("list", help="List token metadata (never displays hashes or raw tokens).")
    list_p.add_argument("--tester-id", default=None, help="Filter by opaque tester ID.")

    rev_p = sub.add_parser("revoke", help="Immediately revoke token(s) for a tester or token ID.")
    rev_group = rev_p.add_mutually_exclusive_group(required=True)
    rev_group.add_argument("--tester-id", help="Revoke all active tokens for this tester ID.")
    rev_group.add_argument("--token-id", help="Revoke one specific token ID.")

    rot_p = sub.add_parser("rotate", help="Issue a replacement token for an existing tester.")
    rot_p.add_argument("--tester-id", required=True, help="Opaque tester ID to rotate.")
    rot_p.add_argument("--ttl-days", type=int, default=30, help="New token lifetime in days (1..365).")
    rot_p.add_argument(
        "--keep-previous",
        action="store_true",
        help="Keep previous active token(s) valid temporarily instead of revoking immediately.",
    )

    args = parser.parse_args(argv)
    resolved = settings or get_settings()
    init_sqlite_schema(resolved.sqlite_path)
    repo = SqliteBetaTokenRepository(resolved.sqlite_path)

    if args.command == "issue":
        pepper = _require_pepper(resolved)
        ttl_days = max(1, min(365, int(args.ttl_days)))
        tester_id = (args.tester_id or f"tst_{secrets.token_hex(6)}").strip()
        raw_token = generate_raw_tester_token()
        rec = repo._issue_sync(
            tester_id=tester_id,
            raw_token=raw_token,
            pepper=pepper,
            ttl_days=ttl_days,
        )
        return {
            "action": "issued",
            "token_id": rec.token_id,
            "tester_id": rec.tester_id,
            "token_prefix": rec.token_prefix,
            "expires_at": rec.expires_at,
            "raw_token": raw_token,
            "notice": "Save raw_token now and deliver out-of-band. It will NEVER be shown again or stored in plaintext.",
        }

    if args.command == "list":
        now = datetime.now(timezone.utc)
        records = repo._list_tokens_sync(tester_id=args.tester_id)
        return {
            "action": "list",
            "count": len(records),
            "tokens": [
                {
                    "token_id": r.token_id,
                    "tester_id": r.tester_id,
                    "token_prefix": r.token_prefix,
                    "status": _token_status(r, now),
                    "created_at": r.created_at,
                    "expires_at": r.expires_at,
                    "revoked_at": r.revoked_at,
                    "last_used_at": r.last_used_at,
                }
                for r in records
            ],
        }

    if args.command == "revoke":
        if args.tester_id:
            count = repo._revoke_tester_sync(args.tester_id.strip())
            return {"action": "revoked", "scope": "tester", "tester_id": args.tester_id.strip(), "revoked_count": count}
        count = repo._revoke_token_id_sync(args.token_id.strip())
        return {"action": "revoked", "scope": "token", "token_id": args.token_id.strip(), "revoked_count": count}

    if args.command == "rotate":
        pepper = _require_pepper(resolved)
        ttl_days = max(1, min(365, int(args.ttl_days)))
        raw_token = generate_raw_tester_token()
        rec = repo._rotate_tester_sync(
            tester_id=args.tester_id.strip(),
            raw_token=raw_token,
            pepper=pepper,
            ttl_days=ttl_days,
            revoke_previous=not args.keep_previous,
        )
        return {
            "action": "rotated",
            "token_id": rec.token_id,
            "tester_id": rec.tester_id,
            "token_prefix": rec.token_prefix,
            "expires_at": rec.expires_at,
            "previous_revoked": not args.keep_previous,
            "raw_token": raw_token,
            "notice": "Save raw_token now and deliver out-of-band. It will NEVER be shown again or stored in plaintext.",
        }

    raise ValueError(f"Unsupported command: {args.command}")


def main(argv: Sequence[str] | None = None) -> int:
    try:
        output = run_cli(argv)
    except ValueError as exc:
        print(json.dumps({"error": str(exc)}, indent=2), file=sys.stderr)
        return 2
    print(json.dumps(output, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
