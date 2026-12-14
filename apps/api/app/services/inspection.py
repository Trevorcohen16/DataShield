from __future__ import annotations

from functools import lru_cache
from typing import Any

from app.detection.models import Detection
from app.detection.policy import InspectionPolicy
from app.detection.recognizers import (
    detect_international_phones,
    detect_secrets,
    detect_ugandan_phones,
)


@lru_cache(maxsize=1)
def _get_analyzer() -> Any:
    """Create Presidio's analyzer lazily with a documented, lightweight English model."""
    from presidio_analyzer import AnalyzerEngine
    from presidio_analyzer.nlp_engine import NlpEngineProvider

    provider = NlpEngineProvider(
        nlp_configuration={
            "nlp_engine_name": "spacy",
            "models": [{"lang_code": "en", "model_name": "en_core_web_sm"}],
        }
    )
    nlp_engine = provider.create_engine()
    return AnalyzerEngine(
        nlp_engine=nlp_engine,
        supported_languages=["en"],
    )


def _remove_overlaps(items: list[Detection]) -> list[Detection]:
    """Resolve intersecting spans deterministically, preferring longer matches."""
    ordered = sorted(
        items,
        key=lambda item: (
            item.start,
            -(item.end - item.start),
            -item.confidence,
            item.entity_type,
        ),
    )
    accepted: list[Detection] = []
    for item in ordered:
        if item.start < 0 or item.end <= item.start:
            continue
        if accepted and item.start < accepted[-1].end:
            continue
        accepted.append(item)
    return accepted


def detect_sensitive_data(
    text: str,
    policy: InspectionPolicy | None = None,
) -> list[Detection]:
    """Return sensitive spans without retaining or returning matched values."""
    active_policy = policy or InspectionPolicy()
    presidio_results = _get_analyzer().analyze(text=text, language="en")

    detections = [
        Detection(
            entity_type=result.entity_type,
            start=result.start,
            end=result.end,
            confidence=float(result.score),
            detector="presidio",
        )
        for result in presidio_results
    ]
    detections.extend(detect_secrets(text))
    detections.extend(detect_international_phones(text))
    detections.extend(detect_ugandan_phones(text))
    return _remove_overlaps(active_policy.select(detections))


def findings_for_inspection(detections: list[Detection]) -> list[dict[str, Any]]:
    return [
        {
            "entity_type": item.entity_type,
            "start": item.start,
            "end": item.end,
            "confidence": round(item.confidence, 4),
            "action": "detected",
        }
        for item in detections
    ]


def apply_redactions(text: str, detections: list[Detection]) -> str:
    """Replace spans from right to left so earlier offsets remain valid."""
    protected = text
    for item in sorted(detections, key=lambda item: item.start, reverse=True):
        if item.start < 0 or item.end > len(text) or item.start >= item.end:
            continue
        protected = (
            protected[: item.start]
            + f"[{item.entity_type}]"
            + protected[item.end :]
        )
    return protected


def inspect_and_redact(
    text: str,
    policy: InspectionPolicy | None = None,
) -> tuple[str, list[dict[str, Any]]]:
    detections = detect_sensitive_data(text, policy)
    findings = [
        {**item, "action": "replaced"}
        for item in findings_for_inspection(detections)
    ]
    return apply_redactions(text, detections), findings
