# inkSentry Controlled Beta Testing Guide (`v1.0.0-beta.1`)

Thank you for participating in the **inkSentry** controlled beta. Please follow this guide to install the extension, run the core test scenarios, and submit structured feedback.

> [!NOTE]
> In the default beta configuration, **Threat Intelligence** (Google Web Risk / URLhaus), **AI Extraction**, and **Gmail OAuth** may be unconfigured unless explicitly announced by the beta coordinator. When unconfigured, inkSentry marks those checks honestly as `Not checked` and surfaces `Partially checked` in **Analysis overview**.

---

## 1. Tester Installation Guide

### Option A — Connecting to a Hosted Beta HTTPS Backend (Recommended for Testers)
1. Download and unzip the `extension/dist/` bundle (or pull the tagged repo and run `npm install && npm run build` inside `extension/`).
2. Open `chrome://extensions/` (Chrome) or `edge://extensions/` (Edge) and enable **Developer mode**.
3. Click **Load unpacked** and select the `dist/` folder.
4. Copy the generated **Extension ID** shown on the extension card and confirm with the beta coordinator that it is in `INKSENTRY_CORS_ORIGINS`.
5. Click the **inkSentry** toolbar icon → click the **Settings** gear icon:
   - **Backend API URL:** Enter the HTTPS beta endpoint (e.g., `https://beta-api.example.com`). Plain `http://` is blocked for remote hosts.
   - **Access Token:** Paste your unique personal beta token (`inks_beta_...`) issued by the coordinator (do not share tokens between testers; contact the coordinator for immediate rotation if exposed).
   - Click **Test Connection** (should show `Connected successfully`) and **Save Settings**.

### Option B — Local Backend Testing
Run the FastAPI backend locally per [`README.md`](README.md) (`http://127.0.0.1:8000`) and keep default extension settings (`http://127.0.0.1:8000`, blank token in dev mode).

---

## 2. Beta Test Scenarios & Expected Outcomes

Please exercise each workflow below and compare your Side Panel output with the expected behavior:

| # | Scenario | How to Test | Expected Verdict & Key Checks |
|---|---|---|---|
| **1** | **Third-Party Job Board Listing (Unverified Employer & Sender)** | Open an Internshala/job-board listing (or paste listing text + `internshala.com/...` URL via **Check email, message, or PDF → Paste Message**). | `NEEDS VERIFICATION` (if employer claimed without corporate domain) or `UNABLE TO VERIFY` (if neither employer nor sender can be extracted). Must **never** show `NO KNOWN THREAT DETECTED` while Organization & Sender are both unverified. |
| **2** | **Ordinary Personal / Event Confirmation Email** | Paste an ordinary email or event booking confirmation into **Email, Gmail & PDF** (or scan a normal Gmail message tab). | `NO KNOWN THREAT DETECTED`. No false `Recruitment Uses Free Webmail Address` warning; explanation notes if header auth was not checked and clarifies safety is not guaranteed. |
| **3** | **Recruitment Email Without Sender Auth Headers** | Submit an email from a company domain asking to schedule an interview, leaving **Raw email headers** blank. | `NEEDS VERIFICATION` (`Domain Exists, But Sender Authorization Is Unverified`), Organization/Sender marked `Unverified`, advising verification on the company's official website. |
| **4** | **Paid Training / Referral Email With Upfront Fees** | Submit an email referencing an organization via personal Gmail, asking for a registration/program fee (e.g., `₹3,500` total, `₹2,000` registration) with conditional referral payouts and a Google Form link. | `HIGH RISK / SUSPICIOUS` (or `NEEDS VERIFICATION` depending on corroborated signals). **View Full Evidence → Financial Claims** lists separate canonical claims cleanly without duplicating `program_fee` vs `registration_fee`. |
| **5** | **Normal Non-Job LinkedIn / SaaS Post** | Open a normal LinkedIn article/SaaS post and click **Scan This Page**. | Classified as `Web Page` (`website`), not misclassified as a job opportunity, with no false Organization/Sender verification errors. |
| **6** | **Malformed / Unsupported Link & SSRF Guard** | Try `not-a-valid-url`, `javascript:alert(1)`, or `http://127.0.0.1:8000/test` in **Scan a link**. | `not-a-valid-url` and `javascript:` are blocked client-side with an error banner; `127.0.0.1` is blocked server-side with `Blocked Internal or Localhost URL Target`. |
| **7** | **Side Panel Persistence & Tab Switching** | Switch across 3 tabs with the Side Panel open, scan Tab A, switch to Tab B, return to Tab A, then click `X` (**Close inkSentry panel**). | Side Panel stays open across tabs, never leaks Tab A's report onto Tab B, restores Tab A's report when returning, and closes cleanly on `X`. |
| **8** | **Offline / Reconnect Recovery** | Stop the backend (or enter an unreachable URL), attempt a scan, then restart the backend and re-open/retry. | Shows clear offline/network error banner; recovers cleanly once backend returns without requiring extension reinstall. |

---

## 3. Submitting In-App Assessment Feedback

Inside any scan result, click **View Full Evidence** → scroll to **Disagree with or want to flag this result? → Provide feedback**:
- Choose `Looks legitimate`, `Suspicious`, or `Confirmed fraudulent` (plus an optional note without passwords/OTPs).
- User assertions are stored separately as unverified user feedback and do not automatically alter threat intelligence verdicts.

---

## 4. Bug Reporting Template

Copy and fill out this template when reporting an issue to the beta coordinator:

```markdown
### Summary
[One-sentence description of the unexpected behavior]

### Environment
- Extension Version: 1.0.0-beta.1
- Browser & OS: [e.g., Chrome 131 on Windows 11]
- Backend Mode: [Hosted Beta HTTPS / Localhost]

### Scenario & Input Type
- Workflow used: [Scan This Page / Scan a Link / Paste Message / Email Form / PDF Upload]
- Target context (DO NOT paste personal passwords, OTPs, or private inbox dumps): [e.g., public job board URL or redacted snippet]

### Expected vs Actual Result
- Expected Verdict & Overview Status:
- Actual Verdict & Overview Status:
- Visible Findings / Claims Issue:

### Diagnostics
- `X-Correlation-ID` / `scan_id` (if visible in Technical Verification Details):
- Console / Extension Errors (from chrome://extensions → Errors):
- Screenshot attached: [Yes / No]
```
