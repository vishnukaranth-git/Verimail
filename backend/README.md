# VeriMail Backend

FastAPI backend for **VeriMail** — email scam detection, cybersecurity verification, attachment scanning, URL/phishing analysis, shared scam intelligence, unified risk scoring, and Gmail add-on integration.

## Architecture
- **API**: FastAPI (`app/main.py`, routes under `/api/v1`)
- **Database**: PostgreSQL 16 + SQLAlchemy 2.0 (async) + Alembic migrations
- **Cache & Queue**: Redis 7 + Celery 5 workers (`verimail.default`, `verimail.ai`, `verimail.domain`, `verimail.url`, `verimail.attachment`)
- **OCR & Docs**: PyMuPDF, `python-docx`, Pillow, Tesseract OCR
- **Gmail Add-on**: `addons/gmail/` (Google Workspace Add-on manifest & Apps Script sidebar)

## Prerequisites
- Python 3.12+
- Docker & Docker Compose (for local PostgreSQL, Redis, and Celery)
- Tesseract OCR (`tesseract-ocr` on Linux, included in `Dockerfile`)

## Local Installation
```bash
cd backend
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env
```

## Environment Variables
Edit `.env` (never commit real secrets to Git). Key variables:
- `SECRET_KEY` — long random string for signing tokens and hashing reporter IDs
- `DATABASE_URL` — `postgresql+asyncpg://...`
- `REDIS_URL`, `CELERY_BROKER_URL`, `CELERY_RESULT_BACKEND`
- `CORS_ORIGINS` — comma-separated allowlist
- `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GOOGLE_REDIRECT_URI`, `GMAIL_TOKEN_ENCRYPTION_KEY`
- `ADMIN_API_KEY` — optional key protecting `/api/v1/admin/reports/{report_id}/review`
- `VIRUSTOTAL_API_KEY`, `GOOGLE_SAFE_BROWSING_API_KEY` — optional when `URL_REPUTATION_ENABLED=true`

## Database Setup & Migrations
```bash
alembic upgrade head
```
To roll back the latest migration:
```bash
alembic downgrade -1
```

## Running Services
### With Docker Compose (Recommended)
```bash
docker compose up --build
```
Starts API (`:8000`), PostgreSQL (`:5432`), Redis (`:6379`), and Celery workers consuming all queues.

### Manual Local Run
```bash
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
celery -A app.tasks.celery_app:celery_app worker --loglevel=INFO -Q verimail.default,verimail.ai,verimail.domain,verimail.url,verimail.attachment
```

API docs are available at `http://localhost:8000/docs`.

## Running Tests
```bash
pytest -v
```
See `../docs/test-report.md` for the latest executed test results and known environment gaps.

## Gmail OAuth & Add-on Setup
See `../docs/gmail-addon-setup.md` for Google Cloud project creation, required APIs, minimal OAuth scopes, redirect URIs, and Apps Script deployment.

## Production Deployment Checklist
1. Terminate HTTPS via a reverse proxy (Nginx/Caddy/Cloud Load Balancer).
2. Set `APP_ENV=production`, `DEBUG=false`, and restrict `CORS_ORIGINS`.
3. Provision secrets via a secrets manager (never `.env` in Git).
4. Configure PostgreSQL automated backups (`pg_dump` / managed snapshots) and test restores.
5. Monitor Celery workers (`celery -A app.tasks.celery_app:celery_app inspect ping` or Flower) and wire error tracking (e.g., Sentry DSN) into structured logs.
6. Train and validate the ML model (`ML_MODEL_PATH`) on a labelled dataset before calibrating risk thresholds (`RISK_LOW_MAX`, `RISK_SUSPICIOUS_MAX`).
7. Review `../docs/security-review.md` before launch.

## Troubleshooting
- **Tesseract not found on Windows**: set `ATTACHMENT_TESSERACT_CMD=C:\Program Files\Tesseract-OCR\tesseract.exe`.
- **Database connection errors**: verify PostgreSQL is running and `DATABASE_URL` matches credentials.
- **Celery tasks stuck in `queued`**: verify Redis is reachable and the worker is consuming all configured queues.
