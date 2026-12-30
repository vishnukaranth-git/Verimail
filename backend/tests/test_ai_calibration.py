import asyncio
from pathlib import Path

from app.ml.dataset import load_dataset
from app.ml.training import train_model
from app.schemas.unified_scan import UnifiedScanRequest
from app.services.scan_cache import domain_cache
from app.services.unified_risk import run_unified_scan

DATASET_PATH = Path(__file__).parent / "fixtures" / "starter_eval_dataset.csv"


def test_iit_delhi_unverified_sender_with_missing_auth_is_not_low_risk() -> None:
    domain_cache.clear()
    resp = asyncio.run(
        run_unified_scan(
            UnifiedScanRequest(
                from_address="IIT Delhi Program <alerts@unknown-mailer.com>",
                subject="Congratulations! You have been shortlisted for IIT Delhi program",
                body="You are shortlisted for the upcoming certification course. Limited seats available.",
                authentication_results=None,
            ),
            use_cache=False,
        )
    )
    assert resp.risk_score >= 30
    assert resp.risk_category in {"SUSPICIOUS", "HIGH RISK"}
    assert resp.sender_verification_status == "unverified_missing_header"
    assert resp.domain_verification_status in {"company_mismatch", "institution_unverified_domain"}
    assert "unavailable_heuristic_fallback" in resp.confidence_note or "trained_model:" in resp.confidence_note


def test_legitimate_iit_delhi_with_missing_auth_stays_low_risk() -> None:
    domain_cache.clear()
    resp = asyncio.run(
        run_unified_scan(
            UnifiedScanRequest(
                from_address="Admissions <admissions@iitd.ac.in>",
                subject="IIT Delhi Seminar Reminder",
                body="Reminder: departmental seminar starts at 4 PM in Lecture Hall 2.",
                authentication_results=None,
            ),
            use_cache=False,
        )
    )
    assert resp.domain_verification_status == "verified_company_domain:IIT Delhi"
    assert resp.sender_verification_status == "unverified_missing_header"
    assert resp.risk_category == "LOW RISK"


def test_fraudulent_course_offer_from_free_email_is_flagged() -> None:
    domain_cache.clear()
    resp = asyncio.run(
        run_unified_scan(
            UnifiedScanRequest(
                from_address="Campus Coordinator <campus.program2026@gmail.com>",
                subject="Shortlisted for IIT certification workshop",
                body="Pay workshop fee Rs. 1999 now to confirm your limited seat. Guaranteed placement!",
                authentication_results=None,
            ),
            use_cache=False,
        )
    )
    assert resp.risk_category in {"SUSPICIOUS", "HIGH RISK"}
    assert resp.risk_score >= 42


def test_generic_institution_claim_from_unverified_domain() -> None:
    domain_cache.clear()
    resp = asyncio.run(
        run_unified_scan(
            UnifiedScanRequest(
                from_address="Admissions Desk <info@random-marketing.net>",
                subject="Indian Institute of Technology shortlisting notice",
                body="You have been shortlisted for the executive program batch starting Monday.",
                authentication_results=None,
            ),
            use_cache=False,
        )
    )
    assert resp.risk_category in {"SUSPICIOUS", "HIGH RISK"}
    assert any(f.code == "institution_domain_unverified" for f in resp.important_evidence)


def test_starter_dataset_training_and_real_metrics() -> None:
    loaded = load_dataset(DATASET_PATH)
    assert loaded.skipped_rows == 0
    assert len(loaded.records) == 40
    _, report = train_model(loaded.records, version="starter-eval-v0", threshold=0.55, test_size=0.3)
    m = report.metrics
    assert m.test_examples == 12
    assert 0.0 <= m.precision <= 1.0
    assert 0.0 <= m.recall <= 1.0
    assert 0.0 <= m.f1_score <= 1.0
    assert 0.0 <= m.false_positive_rate <= 1.0
    assert 0.0 <= m.false_negative_rate <= 1.0
    print(
        "\nSTARTER_EVAL_METRICS",
        {
            "dataset_size": len(loaded.records),
            "train_examples": report.training_examples,
            "test_examples": m.test_examples,
            "precision": round(m.precision, 4),
            "recall": round(m.recall, 4),
            "f1_score": round(m.f1_score, 4),
            "fpr": round(m.false_positive_rate, 4),
            "fnr": round(m.false_negative_rate, 4),
            "confusion_matrix": m.confusion_matrix,
        },
    )
