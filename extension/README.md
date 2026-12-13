# inkSentry Chrome Extension (Manifest V3 — Stage 1)

Universal Chrome Manifest V3 extension built with **TypeScript, React, and Vite**, connected to the Stage 2 inkSentry FastAPI backend.

---

## Structure

- `manifest.json` — MV3 manifest (`activeTab`, `scripting`, `contextMenus`, `storage`; localhost backend host permissions + optional HTTPS backend origin).
- `src/background/` — Service worker & context menu handlers (`Scan This Link`, `Scan Selected Text / URL`).
- `src/content/` — Generic visible-DOM page & link extractor (`page-extractor.ts`, `link-extractor.ts`), compiled as a self-contained IIFE (`dist/content/page-extractor.js`).
- `src/services/` — Reusable `InkSentryApiClient`, `ScanService`, and `chrome.storage` wrappers.
- `src/popup/` — Dark-navy cybersecurity popup (`Scan This Page`, `Scan This Link`, `Manual Scan`, `History`, `RiskReportPanel`).
- `src/options/` — Backend URL, optional client token, timeout, connection test, and permission disclosures.

---

## Build, Typecheck & Test

From `extension/`:

```powershell
npm install
npm run typecheck
npm test
npm run build
```

Production build output is written to `extension/dist/`.

---

## Loading Unpacked in Chrome

1. Start the backend from `backend/`:
   ```powershell
   uvicorn app.main:app --host 127.0.0.1 --port 8000
   ```
2. Build the extension from `extension/`:
   ```powershell
   npm run build
   ```
3. Open `chrome://extensions/` in Google Chrome.
4. Enable **Developer mode** (top right).
5. Click **Load unpacked** and select `d:\lab lab H\extension\dist`.
6. (If enabling CORS restriction or auth in `backend/.env`) Add `chrome-extension://<your-extension-id>` to `INKSENTRY_CORS_ORIGINS` and configure your client token in the extension **Settings** page.
