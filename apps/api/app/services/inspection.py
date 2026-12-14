from __future__ import annotations

from functools import lru_cache
from typing import Any

from app.detection.models import Detection
from app.detection.recognizers import detect_secrets, detect_ugandan_phones


@lru_cache(maxsize=1)
def _get_analyzer() -> Any:
    """Create Presidio's analyzer lazily so importing the API stays lightweight."""
    from presidio_analyzer import AnalyzerEngine

    return AnalyzerEngine()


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
        if item.start < 0 or item.end > 1_000_000 or item.start >= item.end:
            continue
        if accepted and item.start < accepted[-1].end:
            continue
        accepted.append(item)
    return accepted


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


def inspect_and_redact(text: str) -> tuple[str, list[dict[str, Any]]]:
    analyzer = _get_analyzer()
    presidio_results = analyzer.analyze(text=text, language="en")

    detections = [
        Detection(
            entity_type=result.entity_type,
            start=result.start,
            end=result.end,
            confidence=float(result.score),
            detector="presidio",
        )
        for result in presidio_results
        if float(result.score) >= 0.4
    ]
    detections.extend(detect_secrets(text))
    detections.extend(detect_ugandan_phones(text))
    detections = _remove_overlaps(detections)

    protected_text = apply_redactions(text, detections)
    findings = [
        {
            "entity_type": item.entity_type,
            "confidence": round(item.confidence, 4),
            "action": "replaced",
        }
        for item in detections
    ]
    return protected_text, findings
