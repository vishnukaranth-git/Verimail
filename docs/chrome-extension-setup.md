# VeriMail Chrome Extension Setup Guide (Gmail)

The VeriMail Chrome Extension (Manifest V3) integrates directly with **`https://mail.google.com/`** — no Google Apps Script or Workspace Add-on deployment is required.

## 1. Make sure the VeriMail backend is running
```powershell
cd backend
uvicorn app.main:app --reload --port 8000
```
Confirm `http://127.0.0.1:8000/health` returns `{"status":"ok",...}`.

## 2. Load the extension in Chrome
1. Open Chrome and go to **`chrome://extensions/`**.
2. Turn **ON** **Developer mode** (top-right toggle).
3. Click **Load unpacked** (top-left button).
4. Select the **`extension/`** folder inside this repository:
   ```
   Verimail\extension
   ```
5. Pin **VeriMail** in Chrome's toolbar so you can easily check backend status.

## 3. Scan an email in Gmail
1. Open **`https://mail.google.com/`** and open any email.
2. Click the blue **Scan with VeriMail** button next to the email subject (or click the VeriMail toolbar icon → **Scan Opened Gmail Message**).
3. A slide-over panel opens showing:
   - Risk score (`/100`) and category (`LOW RISK`, `SUSPICIOUS`, or `HIGH RISK`)
   - Sender verification, company verification, and authentication status
   - Suspicious phrases
   - Domain & URL findings
   - Detected attachment names & findings
   - Key evidence (`what_detected` + `why_it_matters`)
   - Recommended next action, **Rescan**, and **Report Suspicious** (explicit consent required)

## 4. Configuring the Backend URL
Click the **VeriMail** toolbar icon to update **Backend API URL** (defaults to `http://127.0.0.1:8000`). If you point to a new production HTTPS domain, also add it to `host_permissions` in `extension/manifest.json` and reload the extension.

## 5. Troubleshooting
- **Badge says `Offline`**: verify `uvicorn app.main:app --port 8000` is running and `http://127.0.0.1:8000/health` opens in Chrome.
- **No "Scan with VeriMail" button appears**: refresh Gmail (`F5`) after loading/reloading the extension, and make sure you have an individual email **opened** (not just the inbox list).
- **Async scan falls back to sync scan**: this is normal when no Celery worker is running locally — the extension polls `/api/v1/scan/{scan_id}/status` first and falls back to `/api/v1/scan` so scanning always completes.
- **Privacy**: emails are only read when you click Scan, never modified/deleted/replied to, and full email bodies are never stored in `chrome.storage`.
