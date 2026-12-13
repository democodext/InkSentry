# inkSentry Hosted Closed-Beta Deployment Guide

This guide describes the minimal, low-cost **single-instance architecture** for hosting the inkSentry FastAPI backend during controlled closed beta (invite-only testers using the Chrome/Edge MV3 extension).

> [!IMPORTANT]
> **Single-Worker Requirement:** Because closed beta uses SQLite (`WAL` mode) and per-process sliding-window rate limiters (`InMemoryRateLimitMiddleware`, `SlidingWindowIpLimiter`), run Uvicorn with **`--workers 1`**. Multi-worker or multi-node deployments are not supported until PostgreSQL and Redis rate limiting are introduced.

---

## 1. Deployment Architecture

```text
+-----------------------------------+
| Beta Tester Browser               |
| Chrome/Edge MV3 Extension         |
| - Connects strictly via https://  |
| - Sends Authorization: Bearer ... |
+-----------------+-----------------+
                  | HTTPS (TLS 1.2/1.3)
                  v
+-----------------------------------+
| Reverse Proxy (Caddy or Nginx)    |
| - Terminates TLS, enforces HTTPS  |
| - Blocks *.db*, *.sqlite*, .env   |
| - Caps body <= 6 MB, 30s timeout  |
| - Sets X-Forwarded-For from peer  |
+-----------------+-----------------+
                  | HTTP on 127.0.0.1:8000 (loopback only)
                  v
+-----------------------------------+
| inkSentry Backend (uvicorn -w 1)  |
| - INKSENTRY_ENV=production        |
| - Swagger /docs & /openapi off    |
| - Trusted proxy: 127.0.0.1        |
| - GET /api/v1/ready (200 / 503)   |
+-----------------+-----------------+
                  |
                  v
+-----------------------------------+
| Persistent Volume (/var/lib/...)  |
| - /var/lib/inksentry/             |
|   inksentry_meta.db (+ -wal/-shm) |
| - chmod 700 dir, 600 .db and .env |
+-----------------------------------+
```

---

## 2. Recommended Hosting & Resource Sizing (Closed Beta: ~5–30 Testers)

- **Compute:** 1 small Linux VM / container instance (**1–2 vCPU**, **1–2 GB RAM**, **15–20 GB SSD**).
  - FastAPI + `dnspython` + `httpx` + `pypdf` use `< 200 MB` RAM at idle; 1 GB+ RAM gives headroom for concurrent 5 MB PDF parses and TLS proxy.
- **Network Requirements:**
  - Inbound: TCP `443` (and TCP `80` solely for Let's Encrypt HTTP-01 + HTTP→HTTPS redirect). Keep port `8000` bound to `127.0.0.1` so the backend is never directly reachable without TLS.
  - Outbound: DNS (`53` UDP/TCP or system resolver), HTTPS (`443`) / HTTP (`80`) for public `SafeHttpClient` redirect/RDAP checks (and Web Risk / URLhaus / Google OAuth if configured).
- **Estimated Cost Profile:** Single entry-tier VPS (typically ~\$4–\$10/month depending on cloud provider) plus an existing domain/subdomain with DNS A/AAAA record. *(No managed DB, Redis, or paid AI/TI plan is strictly required for closed beta.)*

---

## 3. Initial Server Setup (Unexecuted Reference Steps)

1. **Create persistent storage outside the code directory:**
   ```bash
   sudo mkdir -p /var/lib/inksentry /var/backups/inksentry
   sudo chmod 700 /var/lib/inksentry /var/backups/inksentry
   ```
2. **Prepare production `.env` from [`backend/.env.beta.example`](backend/.env.beta.example):**
   - Set `INKSENTRY_ENV=production`
   - Generate a fresh pepper: `python -c "import secrets; print(secrets.token_urlsafe(32))"` → `INKSENTRY_TOKEN_HASH_PEPPER`
   - Keep `INKSENTRY_ALLOW_LEGACY_STATIC_TOKENS=false` and `INKSENTRY_API_AUTH_TOKENS=` empty.
   - Set `INKSENTRY_CORS_ORIGINS=chrome-extension://<32-char-extension-id>` (from `chrome://extensions`).
   - Set `INKSENTRY_TRUSTED_PROXY_IPS=127.0.0.1` (match the local proxy IP).
   - Set `INKSENTRY_SQLITE_PATH=/var/lib/inksentry/inksentry_meta.db`.
   - Restrict file permissions: `chmod 600 /path/to/backend/.env`.
3. **Configure Reverse Proxy:** Adapt [`deploy/Caddyfile.example`](deploy/Caddyfile.example) or [`deploy/nginx.conf.example`](deploy/nginx.conf.example) with your real domain.
4. **Start Single-Worker Process (or Docker via [`backend/Dockerfile`](backend/Dockerfile)):**
   ```bash
   uvicorn app.main:app --host 127.0.0.1 --port 8000 --workers 1
   ```
5. **Verify Health & Readiness:**
   - `GET https://api.example.com/api/v1/health` → `200 OK`
   - `GET https://api.example.com/api/v1/ready` → `200 OK` (`503` if DB unavailable)
   - `GET https://api.example.com/docs` and `/openapi.json` → `404 Not Found` (disabled in production)
6. **Issue Individual Tester Tokens:**
   ```bash
   python -m app.cli_tokens issue --ttl-days 30
   ```
   Deliver the one-time `raw_token` out-of-band to each invited tester.

---

## 4. Operational Reliability: SQLite WAL, Backup, Restore & Restart Recovery

- **WAL Mode & Shutdown:** On startup, `ensure_database_ready()` initializes missing tables/migrations and enables `PRAGMA journal_mode = WAL`, `PRAGMA synchronous = NORMAL`, and `PRAGMA busy_timeout = 5000`, then purges expired threat-cache entries and scan metadata older than `INKSENTRY_SCAN_METADATA_RETENTION_DAYS`. On graceful shutdown (`SIGTERM`), `lifespan` executes `PRAGMA wal_checkpoint(TRUNCATE)`.
- **Online Backup Procedure (safe while server is running):**
  ```bash
  python -m app.cli_backup backup --dest /var/backups/inksentry/inksentry_$(date -u +%Y%m%dT%H%M%SZ).db
  ```
  This uses Python's `sqlite3.Connection.backup()` API and runs `PRAGMA integrity_check` on the snapshot automatically. **Never** copy `.db` with `cp` while running without WAL checkpointing.
- **Restore Procedure:**
  1. Stop the backend (`systemctl stop inksentry` or stop container).
  2. Remove stale `-wal` and `-shm` sidecar files alongside `/var/lib/inksentry/inksentry_meta.db`.
  3. Copy verified backup into `/var/lib/inksentry/inksentry_meta.db` (`chmod 600`).
  4. Verify integrity: `python -m app.cli_backup verify --path /var/lib/inksentry/inksentry_meta.db`.
  5. Restart backend and probe `/api/v1/ready`.
- **Restart Recovery:** Tester tokens (`beta_tester_tokens`), encrypted Gmail OAuth tokens (`gmail_oauth_tokens`), threat cache (`threat_cache`), and scan audit/feedback ownership survive restarts automatically on persistent storage. In-memory sliding-window rate-limit counters reset cleanly on restart.
