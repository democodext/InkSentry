# inkSentry Pre-Deployment Checklist (Hosted Closed Beta)

Verify every item below **before** starting the hosted beta backend or sharing an endpoint URL with testers.

## 1. Secrets & Configuration Hygiene
- [ ] `backend/.env` exists **only** on the target host (`chmod 600`) and is **not** committed to Git.
- [ ] `INKSENTRY_ENV=production` is set.
- [ ] `INKSENTRY_TOKEN_HASH_PEPPER` is a freshly generated random value (`>= 32` chars; not a placeholder).
- [ ] `INKSENTRY_ALLOW_LEGACY_STATIC_TOKENS=false` and `INKSENTRY_API_AUTH_TOKENS` is blank.
- [ ] `INKSENTRY_CORS_ORIGINS` contains **only** the exact `chrome-extension://<32-char-id>` origin(s) — zero `*`, zero `null`, zero `http://localhost`.
- [ ] If Gmail OAuth is enabled: `INKSENTRY_GMAIL_REDIRECT_URI` uses `https://`, `INKSENTRY_GMAIL_CLIENT_ID` & `INKSENTRY_GMAIL_CLIENT_SECRET` are set, and `INKSENTRY_GMAIL_TOKEN_ENCRYPTION_KEY` is a persistent Fernet key.
- [ ] No API keys, peppers, or development backend URLs are embedded in `extension/dist/`.

## 2. Network, Reverse Proxy & Storage
- [ ] Reverse proxy terminates valid TLS (`https://`) and redirects `http://` → `https://`.
- [ ] Uvicorn listens on `127.0.0.1:8000` (not exposed directly to the public internet) with `--workers 1`.
- [ ] `INKSENTRY_TRUSTED_PROXY_IPS` matches **only** the reverse proxy IP (e.g., `127.0.0.1`).
- [ ] Reverse proxy sets request body limit `>= 6 MB` (for 5 MB document uploads) and blocks `.db`, `.db-wal`, `.db-shm`, `.sqlite*`, and `.env*` paths.
- [ ] `INKSENTRY_SQLITE_PATH` points to a persistent directory outside the application source tree (e.g., `/var/lib/inksentry/inksentry_meta.db`).

## 3. Smoke Checks After Boot (Without Real Tester Traffic)
- [ ] `GET /api/v1/health` and `GET /api/v1/ready` return HTTP `200` over HTTPS.
- [ ] `GET /docs` and `GET /openapi.json` return HTTP `404`.
- [ ] Unauthenticated `POST /api/v1/analyze/url` returns HTTP `401 UNAUTHORIZED`.
- [ ] Online backup test succeeds: `python -m app.cli_backup backup --dest ...` and `verify`.
- [ ] Issue one dedicated test token (`python -m app.cli_tokens issue`), verify extension **Test Connection**, then revoke the test token (`python -m app.cli_tokens revoke`) before inviting beta users.
