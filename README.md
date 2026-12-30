# VeriMail — Verify Before You Trust

AI & cybersecurity email protection integrated directly into **Gmail** via a **Manifest V3 Chrome Extension** and a **FastAPI** backend.

## Install in 30 Seconds (Free — No Setup Needed!)
1. **[Download `verimail-chrome-webstore.zip`](https://github.com/vishnukaranth-git/Verimail/raw/main/release/verimail-chrome-webstore.zip)** and unzip it into a folder on your computer.
2. Open Chrome and go to **`chrome://extensions/`**.
3. Turn **ON** **Developer mode** (top-right toggle).
4. Click **Load unpacked** (top-left) and select the unzipped folder.
5. Open **`https://mail.google.com/`**, open any email, and click **Scan with VeriMail**!

*(Connects automatically to the live VeriMail backend — no backend or Python installation required for users.)*

## Features
- **Gmail Chrome Extension (`extension/`)** — futuristic dark neon-green cyber interface with full-viewport laser scanning overlay, animated circular threat gauge, plain-language explanations, grouped URL analysis, multilingual script detection, and confirmation-gated Smart Actions (`Keep Email`, `Report Spam`, `Report Phishing`, `Block Sender`, `Unsubscribe`).
- **Unified Risk Scoring Engine** — combines ML classification, SPF/DKIM/DMARC alignment, domain intelligence, company & institution impersonation detection, subject–content mismatch detection, URL/phishing analysis, attachment findings, shared scam intelligence, payment requests, and recruiter identity checks.
- **Opportunity Protection** — protects genuine job/internship offers and interview invitations from being auto-flagged or discarded.
- **Attachment Scanning** — inspects PDF (PyMuPDF), PNG/JPG (Tesseract OCR), DOCX (`python-docx`), and TXT safely with zip-bomb/macro/encryption/corruption guards.
- **Shared Scam Intelligence Registry** — PostgreSQL/SQLAlchemy models & Alembic migrations with normalization, deduplication, consent-gating, rate limits, and admin review/appeals.
- **Production Web Store Package (`release/`)** — clean MV3 release folder, `verimail-chrome-webstore.zip`, privacy policy draft, and listing copy.

## Repository Structure
```text
Verimail/
├── backend/       # FastAPI, SQLAlchemy, Alembic, Celery, ML model & pytest suite
├── extension/     # Local dev Manifest V3 Chrome Extension (points to 127.0.0.1:8000)
├── release/       # Production Chrome Web Store package, ZIP, privacy policy & listing
├── docs/          # Setup guides, security review & test report
└── addons/gmail/  # Legacy Apps Script add-on files (superseded by Chrome Extension)
```

## Quick Start (Local)
### 1. Backend
```powershell
cd backend
copy .env.example .env   # Fill in DATABASE_URL, REDIS_URL, SECRET_KEY, OAuth keys
pip install -r requirements.txt
alembic upgrade head
uvicorn app.main:app --reload --port 8000
```
API docs: `http://127.0.0.1:8000/docs`

### 2. Chrome Extension
1. Open `chrome://extensions/` and enable **Developer mode**.
2. Click **Load unpacked** and select `extension/`.
3. Open `https://mail.google.com/`, open any email, and click **Scan with VeriMail**.

### 3. Tests
```powershell
cd backend
python -m pytest -v
```

## Free Hosting Options (Backend)
- **Hugging Face Spaces (Docker)** — free CPU Basic tier (2 vCPU, 16 GB RAM, HTTPS URL, runs your `backend/Dockerfile` with Tesseract OCR).
- **Render (Web Service Free tier)** — use **New → Web Service** (not Blueprint) and select the **Free** instance type; note free instances sleep after inactivity.
- **Koyeb / Fly.io** — free/hobby Docker tiers (availability varies by region/account).

## Documentation
- Backend details: [backend/README.md](backend/README.md)
- Chrome Extension setup: [docs/chrome-extension-setup.md](docs/chrome-extension-setup.md)
- Security review: [docs/security-review.md](docs/security-review.md)
- Test report: [docs/test-report.md](docs/test-report.md)
- Web Store release notes: [release/README.md](release/README.md)

## Security & Privacy
- Never commit `.env` files, API keys, or database credentials.
- VeriMail scans only the opened email when explicitly clicked and never deletes, replies to, forwards, or blocks emails automatically.
