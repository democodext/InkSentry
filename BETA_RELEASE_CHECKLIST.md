# inkSentry Beta & Production Release Checklist

Status reflects actual verified state as of `2026-12-12` (`v1.0.0-beta.1`). Items marked `[ ]` are **incomplete / pending operator action** and must not be represented as done.

---

## A. Required Before Closed Beta (Invite-Only Unpacked Extension + Hosted Beta Backend)

- [x] **Core Automated Test Suite:** Backend `pytest` (`150` passed), Extension `tsc --noEmit` (passed), Vitest (`36` passed), production bundle (`extension/dist/`).
- [x] **Live Browser Multi-Scenario Validation:** Unpacked Edge Side Panel (`extension/dist`) validated across 6 core scenarios against live `127.0.0.1:8000` (`0` console errors, `0` failed requests, `0` service worker errors).
- [x] **Verdict & UI Consistency:** `NO KNOWN THREAT DETECTED`, `NEEDS VERIFICATION`, `UNABLE TO VERIFY`, `Partially checked` badges, and recommended actions verified consistent across API and UI.
- [x] **SSRF, Auth & Upload Guards:** `_PinnedSSRFTransport` IP pinning, `require_client_auth` fail-closed production mode, `128 KB` / `5 MB` upload limits, and `PrivacyJsonFormatter` verified by tests.
- [x] **Remote HTTPS Enforcement in Extension:** `normalizeBackendUrl()` rejects non-localhost `http://` endpoints.
- [x] **Beta Documentation & Config Template:** `README.md`, `PRIVACY.md`, `SECURITY.md`, `BETA_TESTING.md`, `CHANGELOG.md`, and `backend/.env.beta.example` created.
- [ ] **HTTPS Hosting & Reverse Proxy Provisioning:** Deploy backend on a public `https://` origin behind TLS-terminating reverse proxy (Caddy/Nginx/Cloud).
- [ ] **Production Secrets & CORS Binding:** Generate strong `INKSENTRY_API_AUTH_TOKENS`, bind `INKSENTRY_CORS_ORIGINS` to exact tester `chrome-extension://<ID>` value(s), and verify `GET /api/v1/health` returns `200 OK` over HTTPS.
- [ ] **Threat Intelligence Provider Keys:** Provision `INKSENTRY_WEBRISK_API_KEY` (Google Web Risk) and/or `INKSENTRY_URLHAUS_AUTH_KEY` (URLhaus) if live reputation lookup is enabled for closed beta; otherwise keep disabled and communicate `Partially checked` behavior to testers.
- [ ] **Real-User Unpacked Testing Across Live Sites:** Collect feedback from 5–10 beta testers scanning live Gmail, LinkedIn, Internshala, and Naukri pages to verify DOM extraction across real user sessions.

---

## B. Required Before Wider Beta (Larger Tester Cohort / Chrome Web Store Unlisted or Public Beta)

- [ ] **Chrome Web Store Packaging & Store Review:** Create store icons/screenshots, publish Privacy Policy URL (`PRIVACY.md`), justify `activeTab`, `scripting`, `contextMenus`, `storage`, `sidePanel`, `tabs`, and `optional_host_permissions` (`https://*/*`) in the Chrome Web Store Developer Dashboard, and pass Google review.
- [ ] **Labelled Real-World Accuracy Benchmark:** Populate [`evaluation/dataset_schema.json`](evaluation/dataset_schema.json) with real sanitized samples across all 9 categories and verify target Precision, Recall, FPR, FNR, and Unverifiable Rate thresholds.
- [ ] **AI Provider Configuration & Safety Verification (If Enabled):** Configure `INKSENTRY_AI_PROVIDER` (`openai` or `gemini`) + `INKSENTRY_AI_API_KEY` if AI-assisted extraction is offered in wider beta, and test prompt-defense & PII-scrubber behavior under live API calls.
- [ ] **Persistent Managed Database:** Migrate backend storage (`scan_audit_metadata`, `threat_cache`, `scan_user_assertions`, OAuth tables) from single-node SQLite (`inksentry_meta.db`) to PostgreSQL (or managed persistent DB with automated backups).
- [ ] **Distributed Rate Limiting:** Replace or supplement single-process `InMemoryRateLimitMiddleware` with Redis-backed or gateway-level rate limiting across worker processes.
- [ ] **Startup Auth-Token Fail-Fast Check:** Enforce non-empty `INKSENTRY_API_AUTH_TOKENS` inside `Settings` validation when `INKSENTRY_ENV=production` (instead of waiting until first request returns `401`) and update production config tests accordingly.
- [ ] **Gmail OAuth Testing Cohort Configuration:** If Gmail inbox selection is offered to wider beta testers, register Google Cloud OAuth Client ID/Secret, set HTTPS `INKSENTRY_GMAIL_REDIRECT_URI`, provision persistent `INKSENTRY_GMAIL_TOKEN_ENCRYPTION_KEY`, and manage Google Cloud Testing-mode allowlisted accounts (up to 100 test users).

---

## C. Required Before Public Production Release

- [ ] **Google OAuth App Verification & CASA Tier 2 Assessment:** Complete Google restricted-scope (`gmail.readonly`) brand verification and pass an independent **CASA Tier 2** security audit if public Gmail OAuth integration is shipped to general users.
- [ ] **Independent External Security Audit & Penetration Test:** Conduct third-party penetration testing covering SSRF, DNS rebinding, MV3 extension message passing, PDF parsing, and OAuth token storage.
- [ ] **Production Monitoring, Alerting & Incident Response:** Configure centralized log aggregation, error/latency SLO alerts, automated DB backup/restore drills, and rotation playbooks for API/Fernet/provider keys.
- [ ] **Self-Service User Data Deletion & Privacy Portal:** Provide user-accessible deletion controls for any stored server assertions/OAuth records alongside clear terms of service and published privacy policy.
- [ ] **Multi-Browser & Auto-Update CI/CD Pipeline:** Automated CI checks (`pytest`, `tsc`, `vitest`, Playwright live side-panel smoke tests, vulnerability scanning) gating signed extension releases.
