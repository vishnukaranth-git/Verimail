# VeriMail Production Chrome Web Store Package

## Contents
- `verimail-chrome-extension/` — clean Manifest V3 production folder (NO `.env`, NO `localhost`, NO test data)
- `verimail-chrome-webstore.zip` — ready-to-upload Chrome Web Store archive (after updating your real production HTTPS URL & orange logo)
- `PRIVACY_POLICY.md` — privacy policy draft
- `CHROME_WEB_STORE_LISTING.md` — store listing copy, permission justifications, and QA checklist

## Production Backend Requirements (NOT yet deployed)
Before publishing the extension publicly:
1. Deploy `backend/` to a public HTTPS host (e.g., Render, Railway, Fly.io, GCP Cloud Run, AWS ECS) with:
   - `APP_ENV=production`, `DEBUG=false`
   - Managed PostgreSQL (`DATABASE_URL` with `?ssl=require`) + `alembic upgrade head`
   - Managed Redis (`REDIS_URL`, `CELERY_BROKER_URL`, `CELERY_RESULT_BACKEND`) + Celery worker (optional for sync mode, recommended for async scale)
   - Strong `SECRET_KEY`, `GMAIL_TOKEN_ENCRYPTION_KEY`, `ADMIN_API_KEY`
   - `CORS_ORIGINS` configured appropriately
2. Replace `https://api.verimail.app` in `verimail-chrome-extension/manifest.json` and `verimail-chrome-extension/background.js` with your real HTTPS domain.
3. Re-zip `verimail-chrome-extension/` into `verimail-chrome-webstore.zip` and upload to the [Chrome Web Store Developer Dashboard](https://chrome.google.com/webstore/devconsole/).

> **Status note:** VeriMail is **not** publicly published on the Chrome Web Store yet. It must be uploaded, reviewed, and approved by Google before public availability.
