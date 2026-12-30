from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
import re
from threading import RLock
from typing import Any, Protocol

import joblib
import numpy as np
from sklearn.pipeline import Pipeline

from app.ml.evidence import EvidenceMatch, find_suspicious_evidence
from app.ml.preprocessing import clean_text
from app.ml.training import ARTIFACT_FORMAT


class ModelUnavailableError(RuntimeError):
    """No valid trained model artifact is available."""


class ExplanationProvider(Protocol):
    """Optional explanation provider. External implementations require caller consent."""

    def explain(self, *, text: str, prediction: str, evidence: list[EvidenceMatch]) -> str: ...


@dataclass(frozen=True)
class AnalysisResult:
    prediction: str
    confidence: float
    suspicious_probability: float
    threshold: float
    detected_category: str | None
    detected_categories: list[str]
    suspicious_phrases: list[str]
    evidence: list[dict[str, str]]
    explanation: str
    model_version: str


class ModelManager:
    """Lazy local artifact loader; reloads automatically when the artifact changes."""

    def __init__(self, model_path: str | Path) -> None:
        self.model_path = Path(model_path)
        self._bundle: dict[str, Any] | None = None
        self._loaded_mtime_ns: int | None = None
        self._lock = RLock()

    def load(self) -> dict[str, Any]:
        with self._lock:
            if not self.model_path.is_file():
                self._bundle = None
                self._loaded_mtime_ns = None
                raise ModelUnavailableError("No trained VeriMail model is installed")
            mtime_ns = self.model_path.stat().st_mtime_ns
            if self._bundle is None or self._loaded_mtime_ns != mtime_ns:
                try:
                    candidate = joblib.load(self.model_path)
                except Exception as exc:
                    raise ModelUnavailableError("The configured model artifact could not be loaded") from exc
                if not _is_valid_bundle(candidate):
                    raise ModelUnavailableError("The configured model artifact has an unsupported format")
                self._bundle = candidate
                self._loaded_mtime_ns = mtime_ns
            return self._bundle

    def info(self) -> dict[str, Any]:
        try:
            metadata = self.load()["metadata"]
        except ModelUnavailableError:
            return {"available": False, "model_version": None, "created_at": None, "threshold": None, "training_examples": None}
        return {
            "available": True,
            "model_version": metadata["model_version"],
            "created_at": metadata["created_at"],
            "threshold": metadata["threshold"],
            "training_examples": metadata["training_examples"],
        }

    def analyze(
        self,
        text: str,
        *,
        sender_email: str | None = None,
        reply_to: str | None = None,
        claimed_company: str | None = None,
        threshold: float | None = None,
        explanation_provider: ExplanationProvider | None = None,
    ) -> AnalysisResult:
        bundle = self.load()
        pipeline: Pipeline = bundle["pipeline"]
        metadata = bundle["metadata"]
        decision_threshold = float(threshold if threshold is not None else metadata["threshold"])
        if not 0.5 <= decision_threshold <= 0.99:
            raise ValueError("Threshold must be between 0.5 and 0.99")
        normalized = clean_text(text)
        if not normalized:
            raise ValueError("Email text cannot be empty after preprocessing")
        probability = float(pipeline.predict_proba([normalized])[0][list(pipeline.named_steps["classifier"].classes_).index(1)])
        prediction = "suspicious" if probability >= decision_threshold else "legitimate"
        confidence = probability if prediction == "suspicious" else 1.0 - probability
        matches = find_suspicious_evidence(normalized, sender_email=sender_email, reply_to=reply_to, claimed_company=claimed_company)
        categories = list(dict.fromkeys(match.category for match in matches))
        detected_category = (categories[0] if categories else "other_suspicious") if prediction == "suspicious" else None
        evidence = _important_evidence(normalized, matches, pipeline)
        if prediction == "suspicious":
            explanation = (
                f"The model classified this message as suspicious with {confidence:.0%} confidence "
                f"(suspicious probability {probability:.0%}, decision threshold {decision_threshold:.0%})."
            )
            if matches:
                explanation += " Supporting indicators: " + "; ".join(dict.fromkeys(match.explanation for match in matches))
        else:
            explanation = (
                f"The model classified this message as legitimate with {confidence:.0%} confidence "
                f"(suspicious probability {probability:.0%}, decision threshold {decision_threshold:.0%}). "
                "This model result is not proof that the message is safe."
            )
            if matches:
                explanation += " The following contextual indicators still merit review: " + "; ".join(dict.fromkeys(match.explanation for match in matches))
        if explanation_provider is not None:
            explanation = explanation_provider.explain(text=text, prediction=prediction, evidence=matches)
        return AnalysisResult(
            prediction=prediction,
            confidence=confidence,
            suspicious_probability=probability,
            threshold=decision_threshold,
            detected_category=detected_category,
            detected_categories=categories,
            suspicious_phrases=list(dict.fromkeys(match.phrase for match in matches)),
            evidence=evidence,
            explanation=explanation,
            model_version=str(metadata["model_version"]),
        )


def _is_valid_bundle(value: object) -> bool:
    return (
        isinstance(value, dict)
        and value.get("artifact_format") == ARTIFACT_FORMAT
        and isinstance(value.get("pipeline"), Pipeline)
        and isinstance(value.get("metadata"), dict)
        and isinstance(value["metadata"].get("model_version"), str)
        and isinstance(value["metadata"].get("threshold"), (int, float))
        and 0.5 <= value["metadata"]["threshold"] <= 0.99
    )


def _important_evidence(text: str, matches: list[EvidenceMatch], pipeline: Pipeline) -> list[dict[str, str]]:
    results: list[dict[str, str]] = []
    for match in matches:
        context = _sentence_for_phrase(text, match.phrase)
        results.append({"category": match.category, "phrase": match.phrase, "context": context or match.explanation})
    if results:
        return results[:8]
    vectorizer = pipeline.named_steps["tfidf"]
    classifier = pipeline.named_steps["classifier"]
    row = vectorizer.transform([text])
    feature_names = vectorizer.get_feature_names_out()
    coefficients = classifier.coef_[0]
    contributions = row.multiply(coefficients).toarray()[0]
    top_indexes = np.argsort(contributions)[::-1]
    for index in top_indexes:
        if contributions[index] <= 0 or len(results) >= 5:
            break
        feature = str(feature_names[index])
        context = _sentence_for_phrase(text, feature)
        if context:
            results.append({"category": "model_feature", "phrase": feature, "context": context})
    return results


def _sentence_for_phrase(text: str, phrase: str) -> str | None:
    sentences = re.split(r"(?<=[.!?])\s+|\n+", text)
    words = [word for word in phrase.lower().split() if word]
    for sentence in sentences:
        lowered = sentence.lower()
        if phrase.lower() in lowered or (words and all(word in lowered for word in words)):
            return sentence.strip()[:400]
    return None


@lru_cache
def get_default_model_manager() -> ModelManager:
    from app.core.config import settings

    return ModelManager(settings.ml_model_path)
