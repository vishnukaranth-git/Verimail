# VeriMail Test & QA Report

Generated from actual command runs in this workspace. No test results or ML metrics have been fabricated.

## Executed Unit & API Test Results

| Test Suite | Executed | Passed | Failed | Notes |
| --- | :---: | :---: | :---: | --- |
| `tests/test_security_engine.py` | 17 | 17 | 0 | Auth header parsing, alignment, lookalikes, homoglyphs, punycode, mocked checkdmarc/RDAP, company registry, passing-auth-on-scam-domain, 3 API endpoints |
| `tests/test_attachments.py` | 12 | 12 | 0 | TXT, PDF (PyMuPDF), DOCX (python-docx), PNG/JPG (live Tesseract OCR), encrypted/corrupted docs, JS markers, DOCX traversal, validation, retention, 2 API endpoints |
| `tests/test_url_engine.py` | 10 | 10 | 0 | Normal URLs, HTML anchor mismatch, shorteners, lookalikes, IP/SSRF guards, malformed/dangerous schemes, redirects, mocked VT/SafeBrowsing, 2 API endpoints |
| `tests/test_intelligence_registry.py` | 4 | 4 | 0 | Async SQLAlchemy + SQLite (`aiosqlite`): normalization, consent, dedup (`409`), rate limit (`429`), single-report protection, domain lookup, statistics, admin review/appeal/overturn |
| `tests/test_unified_scan.py` | 7 | 7 | 0 | Genuine offer, fake recruitment + payment scam, phishing/impersonation, caching, eviction, async idempotency, latency metrics, size limit |
| `tests/test_security_qa.py` | 4 | 4 | 0 | RBAC tokens/refresh/headers, rate limit middleware, IDOR-safe account deletion, 11-scenario QA matrix |
| **Total Executed** | **54** | **54** | **0** | 2 upstream `dnspython` DSA deprecation warnings only |

### Fix Applied During QA
- Fixed `TypeError: got multiple values for argument 'event'` in `app/security/auth_rbac.py` (`log_security_event`) by renaming the keyword field to `security_event=event`.

## Tests & Metrics NOT Executed in This Environment
The following could **not** be executed here and must be run in a full staging environment before declaring production readiness:
1. `tests/test_gmail_messages.py` — requires `bleach` and `redis` (not installed in the global Python 3.14 interpreter).
2. Live PostgreSQL 16 + Alembic migration execution (`alembic upgrade head` / `downgrade`).
3. Live Redis 7 + Celery worker execution across queues and real broker retry timing.
4. Live Google OAuth 2.0 flow and Gmail API integration against a test Google account.
5. **ML Classifier Evaluation Metrics** (Precision, Recall, F1-score, Confusion Matrix, FPR, FNR) — not fabricated because no labelled production evaluation dataset is bundled or trained in this environment. Populate these after training and evaluating `models/verimail.joblib` on a representative labelled corpus.
