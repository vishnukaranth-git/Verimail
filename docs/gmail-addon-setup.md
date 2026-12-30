# VeriMail — Verify Before You Trust (Gmail Add-on Setup)

## 1. Google Cloud Project Setup
1. Open the [Google Cloud Console](https://console.cloud.google.com/) and create/select a project.
2. Enable under **APIs & Services → Library**:
   - **Gmail API**
   - **Google Workspace Add-ons API** (optional Cloud deployment)
   - **Apps Script API**

## 2. OAuth Consent Screen & Minimum Scopes
Configure **APIs & Services → OAuth consent screen** with only the minimum required scopes:
- `https://www.googleapis.com/auth/gmail.addons.execute`
- `https://www.googleapis.com/auth/gmail.addons.current.message.readonly`
- `https://www.googleapis.com/auth/script.external_request`
- `https://www.googleapis.com/auth/gmail.readonly` (backend OAuth retrieval)

## 3. OAuth 2.0 Client (Backend)
1. **Credentials → Create Credentials → OAuth client ID → Web application**.
2. Add redirect URI:
   - Local: `http://localhost:8000/api/v1/gmail/connect/callback`
   - Production: `https://<your-api-domain>/api/v1/gmail/connect/callback`
3. Set `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GOOGLE_REDIRECT_URI`, and `GMAIL_TOKEN_ENCRYPTION_KEY` in `backend/.env`.

## 4. Expose Local Backend Over HTTPS (Local Testing Only)
Google Apps Script requires an **HTTPS** URL (it cannot reach `http://localhost:8000`):
```powershell
ngrok http 8000
# or: cloudflared tunnel --url http://localhost:8000
```
Copy the generated `https://...` URL. Never expose an unauthenticated production API.

## 5. Apps Script Project Configuration
1. Open [Google Apps Script](https://script.google.com/) → **New project**.
2. Enable **Project Settings → Show "appsscript.json" manifest file in editor**.
3. Copy `addons/gmail/appsscript.json` and `addons/gmail/Code.gs`.
4. Replace `https://your-verimail-api.example.com/` in `urlFetchWhitelist` and `logoUrl` inside `appsscript.json` with your HTTPS backend URL.
5. Under **Project Settings → Script Properties**, add:
   - `VERIMAIL_API_BASE` = `https://<your-api-domain>/api/v1`
   - `VERIMAIL_LOGO_URL` = `https://<your-api-domain>/static/verimail-logo.png` (optional)

## 6. Triggers
- **Homepage trigger** (`addOns.common.homepageTrigger`): calls `buildHomepageCard` — shows backend status and scan-by-ID lookup (`GET /api/v1/scan/{scan_id}`).
- **Contextual trigger** (`addOns.gmail.contextualTriggers`): calls `buildEmailContextCard` when an email is opened — shows sender/subject/attachments and **Scan This Email**.

## 7. Test Deployment Installation
1. Click **Deploy → Test deployments**.
2. Select **Install**.
3. Refresh Gmail — open the **VeriMail** icon in the right-hand sidebar.

## 8. End-to-End Testing Checklist (Inside Gmail)
1. Open Gmail and click the VeriMail sidebar icon (verify homepage card renders).
2. Open a benign email and click **Scan This Email** → verify `LOW RISK` result card & caveat.
3. Open a suspicious test email → verify sections (Overall Assessment, Sender Verification, Company Verification, Email Authentication, Suspicious Phrases, Domain & URL Security, Attachment Security, Key Evidence).
4. Click **Refresh** → verify `GET /api/v1/scan/{scan_id}` reloads the scan.
5. Click **Report Suspicious** → verify confirmation card appears before submission to `POST /api/v1/reports`, and duplicate submissions are prevented.
6. Test fallback consent card when backend Gmail OAuth is disconnected.

## 9. Troubleshooting
- **UrlFetch blocked**: verify the HTTPS origin matches `urlFetchWhitelist` in `appsscript.json`.
- **VERIMAIL_API_BASE error**: ensure it starts with `https://` and has no trailing slash.
- **401 / 403**: user needs to connect backend Gmail OAuth or grant consent on the fallback card.
- **No emails modified**: VeriMail never deletes, replies to, forwards, or alters Gmail messages.
