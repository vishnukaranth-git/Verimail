import os
import tempfile
from collections import Counter
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline

from app.ml.dataset import DatasetRecord
from app.ml.preprocessing import STOP_WORDS, tokenize

ARTIFACT_FORMAT = 1


@dataclass(frozen=True)
class EvaluationMetrics:
    accuracy: float
    precision: float
    recall: float
    f1_score: float
    confusion_matrix: dict[str, int]
    false_positive_rate: float
    false_negative_rate: float
    test_examples: int


@dataclass(frozen=True)
class TrainingReport:
    model_version: str
    created_at: str
    training_examples: int
    test_examples: int
    class_counts: dict[str, int]
    threshold: float
    metrics: EvaluationMetrics


def train_model(
    records: Sequence[DatasetRecord], *, version: str, threshold: float = 0.65, test_size: float = 0.25,
) -> tuple[dict[str, Any], TrainingReport]:
    if not version.strip():
        raise ValueError("Model version cannot be empty")
    if not 0.5 <= threshold <= 0.99:
        raise ValueError("Threshold must be between 0.5 and 0.99")
    if not 0.1 <= test_size <= 0.5:
        raise ValueError("Test size must be between 0.1 and 0.5")
    labels = [record.label for record in records]
    counts = Counter(labels)
    if set(counts) != {0, 1} or min(counts.values()) < 2:
        raise ValueError("Training requires at least two valid records for each label")
    test_count = max(2, round(len(records) * test_size))
    if len(records) - test_count < 2:
        raise ValueError("Dataset is too small for the selected train/test split")

    texts = [record.text for record in records]
    train_texts, test_texts, train_labels, test_labels = train_test_split(
        texts, labels, test_size=test_count, random_state=42, stratify=labels,
    )
    pipeline = Pipeline([
        ("tfidf", TfidfVectorizer(
            tokenizer=tokenize,
            token_pattern=None,
            lowercase=False,
            stop_words=sorted(STOP_WORDS),
            ngram_range=(1, 2),
            min_df=1,
            max_features=100_000,
            sublinear_tf=True,
        )),
        ("classifier", LogisticRegression(max_iter=2_000, class_weight="balanced", random_state=42)),
    ])
    pipeline.fit(train_texts, train_labels)
    probabilities = _suspicious_probabilities(pipeline, test_texts)
    predicted = [int(probability >= threshold) for probability in probabilities]
    tn, fp, fn, tp = confusion_matrix(test_labels, predicted, labels=[0, 1]).ravel().tolist()
    metrics = EvaluationMetrics(
        accuracy=float(accuracy_score(test_labels, predicted)),
        precision=float(precision_score(test_labels, predicted, zero_division=0)),
        recall=float(recall_score(test_labels, predicted, zero_division=0)),
        f1_score=float(f1_score(test_labels, predicted, zero_division=0)),
        confusion_matrix={"true_negative": tn, "false_positive": fp, "false_negative": fn, "true_positive": tp},
        false_positive_rate=float(fp / (fp + tn)) if fp + tn else 0.0,
        false_negative_rate=float(fn / (fn + tp)) if fn + tp else 0.0,
        test_examples=len(test_labels),
    )
    created_at = datetime.now(timezone.utc).isoformat()
    bundle = {
        "artifact_format": ARTIFACT_FORMAT,
        "pipeline": pipeline,
        "metadata": {
            "model_version": version,
            "created_at": created_at,
            "training_examples": len(train_labels),
            "source_records": len(records),
            "class_counts": {"legitimate": counts[0], "suspicious": counts[1]},
            "threshold": threshold,
        },
    }
    report = TrainingReport(
        model_version=version,
        created_at=created_at,
        training_examples=len(train_labels),
        test_examples=len(test_labels),
        class_counts={"legitimate": counts[0], "suspicious": counts[1]},
        threshold=threshold,
        metrics=metrics,
    )
    return bundle, report


def save_model(bundle: dict[str, Any], path: str | Path) -> Path:
    """Atomically save a trusted, locally trained model artifact."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    temp_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile(prefix=f".{target.name}.", suffix=".tmp", dir=target.parent, delete=False) as temporary:
            temp_path = temporary.name
        joblib.dump(bundle, temp_path, compress=3)
        os.replace(temp_path, target)
    finally:
        if temp_path and os.path.exists(temp_path):
            os.unlink(temp_path)
    return target


def report_as_dict(report: TrainingReport) -> dict[str, Any]:
    return asdict(report)


def _suspicious_probabilities(pipeline: Pipeline, texts: Sequence[str]) -> list[float]:
    probabilities = pipeline.predict_proba(list(texts))
    classifier = pipeline.named_steps["classifier"]
    suspicious_index = list(classifier.classes_).index(1)
    return [float(row[suspicious_index]) for row in probabilities]
