import json
from pathlib import Path

import pytest

from app.ml.dataset import DatasetRecord, load_dataset
from app.ml.evidence import find_suspicious_evidence
from app.ml.inference import ModelManager, ModelUnavailableError
from app.ml.preprocessing import clean_text, tokenize
from app.ml.training import save_model, train_model


SCENARIOS = [
    ("genuine internship", "We are pleased to offer you a paid software internship. There is no application fee. The hiring panel will review your work and contact you with the formal offer.", 0, None),
    ("fake internship fee", "Congratulations on your internship selection. Pay the internship application fee today to reserve your position.", 1, "internship_application_fee"),
    ("fake joining fee", "Your job offer is confirmed. Pay a joining fee to receive your appointment letter.", 1, "joining_fee"),
    ("unrealistic salary", "No experience required. Earn ₹500000 per day with guaranteed selection.", 1, "unrealistic_job_offer"),
    ("urgent recruitment", "Urgent selection: respond within 12 hours or your offer expires today.", 1, "urgent_selection"),
    ("genuine corporate recruitment", "Thank you for applying to Northwind. Our recruiting team will arrange two interviews and share the salary range in the written offer.", 0, None),
    ("WhatsApp recruitment", "Contact our recruiter only on WhatsApp to complete your job selection.", 1, "whatsapp_only_recruitment"),
    ("company impersonation", "Example Corporation selected you for a role. Send your details today.", 1, "company_impersonation"),
]


def test_preprocessing_removes_html_but_preserves_negation_and_amounts() -> None:
    cleaned = clean_text("<p>No registration fee. Salary is ₹50,000.</p><script>ignore this</script>")
    assert "<p>" not in cleaned
    assert "ignore this" not in cleaned
    tokens = tokenize(cleaned)
    assert "no" in tokens
    assert "fee" in tokens
    assert any("50,000" in token for token in tokens)


@pytest.mark.parametrize("name,text,label,expected_category", SCENARIOS, ids=[scenario[0] for scenario in SCENARIOS])
def test_scenario_evidence_is_contextual(name: str, text: str, label: int, expected_category: str | None) -> None:
    # These controlled examples exercise explanations only; they are not evaluation data.
    matches = find_suspicious_evidence(
        text,
        sender_email="recruiter@gmail.com" if expected_category == "company_impersonation" else None,
        claimed_company="Example Corporation" if expected_category == "company_impersonation" else None,
    )
    categories = {match.category for match in matches}
    if expected_category:
        assert expected_category in categories, name
    else:
        assert not categories, name


def test_explicit_negated_fee_is_not_presented_as_payment_evidence() -> None:
    matches = find_suspicious_evidence("There is no registration fee. An application fee is not required, and we don't charge a training fee.")
    assert not any(match.category == "registration_fee" for match in matches)
    assert not any(match.category == "internship_application_fee" for match in matches)
    assert not any(match.category == "training_fee" for match in matches)


@pytest.mark.parametrize(("text", "category"), [
    ("Pay a registration fee to reserve the job.", "registration_fee"),
    ("The mandatory training fee is due before you start.", "training_fee"),
    ("Please submit the security deposit before onboarding.", "security_deposit"),
    ("Transfer payment to our recruiter’s personal account.", "suspicious_payment_instructions"),
])
def test_fee_and_payment_category_evidence(text: str, category: str) -> None:
    assert category in {match.category for match in find_suspicious_evidence(text)}


def test_reply_to_domain_mismatch_is_recruiter_identity_evidence() -> None:
    matches = find_suspicious_evidence(
        "Please reply to confirm your interview.",
        sender_email="recruiting@northwind.example",
        reply_to="recruiter@personal-mail.example",
    )
    assert "fake_recruiter_identity" in {match.category for match in matches}


def test_dataset_loader_skips_missing_and_invalid_rows(tmp_path: Path) -> None:
    csv_path = tmp_path / "emails.csv"
    csv_path.write_text(
        "text,label,category,source,language\n"
        '"Formal interview invitation",0,recruitment,company,en\n'
        '"Pay a registration fee",1,registration_fee,reported,en\n'
        ',0,,,\n'
        '"Invalid label",fraud,,,\n',
        encoding="utf-8",
    )
    loaded = load_dataset(csv_path)
    assert len(loaded.records) == 2
    assert loaded.skipped_rows == 2
    assert loaded.records[1].category == "registration_fee"
    assert len(loaded.issues) == 2


def test_train_evaluate_save_and_reload_model(tmp_path: Path) -> None:
    # A small controlled fixture verifies the training and artifact lifecycle only.
    records: list[DatasetRecord] = []
    for index in range(12):
        records.append(DatasetRecord(f"Formal company interview and written role details sequence {index}", 0))
        records.append(DatasetRecord(f"Pay a registration fee and transfer money before selection sequence {index}", 1))
    bundle, report = train_model(records, version="unit-smoke-1", threshold=0.65, test_size=0.25)
    assert report.model_version == "unit-smoke-1"
    assert report.metrics.test_examples > 0
    assert set(report.metrics.confusion_matrix) == {"true_negative", "false_positive", "false_negative", "true_positive"}
    assert 0 <= report.metrics.false_positive_rate <= 1
    artifact = save_model(bundle, tmp_path / "models" / "unit.joblib")
    manager = ModelManager(artifact)
    result = manager.analyze("Pay a registration fee and transfer money before selection sequence 0")
    assert result.prediction in {"legitimate", "suspicious"}
    assert 0 <= result.confidence <= 1
    assert result.model_version == "unit-smoke-1"
    assert manager.info()["available"] is True


def test_trained_model_scenario_smoke_fixture(tmp_path: Path) -> None:
    # This deliberately small, repeated fixture tests wiring and is not a performance benchmark.
    records = [DatasetRecord(text, label) for _ in range(4) for _, text, label, _ in SCENARIOS]
    bundle, _ = train_model(records, version="scenario-smoke", threshold=0.65)
    artifact = save_model(bundle, tmp_path / "scenario-smoke.joblib")
    manager = ModelManager(artifact)
    for name, text, expected_label, _ in SCENARIOS:
        result = manager.analyze(text)
        assert result.prediction == ("suspicious" if expected_label else "legitimate"), name


def test_model_manager_reports_missing_artifact(tmp_path: Path) -> None:
    manager = ModelManager(tmp_path / "missing.joblib")
    assert manager.info()["available"] is False
    with pytest.raises(ModelUnavailableError, match="No trained VeriMail model"):
        manager.analyze("An email body")
