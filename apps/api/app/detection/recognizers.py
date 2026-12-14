from __future__ import annotations

import re
from collections.abc import Iterable

import phonenumbers

from app.detection.models import Detection


_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str], float], ...] = (
    (
        "GITHUB_TOKEN",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
        0.99,
    ),
    (
        "AWS_ACCESS_KEY",
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        0.99,
    ),
    (
        "BEARER_TOKEN",
        re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{20,}"),
        0.96,
    ),
    (
        "PASSWORD_ASSIGNMENT",
        re.compile(
            r"""(?i)\b(?:password|passwd|secret)\s*[:=]\s*["']?[^\s"'&]{8,}"""
        ),
        0.90,
    ),
)


def detect_secrets(text: str) -> list[Detection]:
    detections: list[Detection] = []
    for entity_type, pattern, confidence in _SECRET_PATTERNS:
        for match in pattern.finditer(text):
            detections.append(
                Detection(
                    entity_type=entity_type,
                    start=match.start(),
                    end=match.end(),
                    confidence=confidence,
                    detector="secret-patterns",
                )
            )
    return _remove_overlaps(detections)


def detect_international_phones(text: str) -> list[Detection]:
    """Detect valid phone numbers written with an explicit international + prefix."""
    detections: list[Detection] = []
    pattern = r"(?<![\w+])\+\d[\d ()-]{5,}\d(?!\w)"
    for match in re.finditer(pattern, text):
        try:
            number = phonenumbers.parse(match.group(0), None)
        except phonenumbers.NumberParseException:
            continue
        if phonenumbers.is_valid_number(number):
            detections.append(
                Detection(
                    entity_type="PHONE_NUMBER",
                    start=match.start(),
                    end=match.end(),
                    confidence=0.98,
                    detector="phone-libphonenumber",
                )
            )
    return _remove_overlaps(detections)


def detect_ugandan_phones(text: str) -> list[Detection]:
    """Detect valid Ugandan national-format numbers beginning with 0."""
    detections: list[Detection] = []
    pattern = r"(?<!\w)0\d[\d ()-]{5,}\d(?!\w)"
    for match in re.finditer(pattern, text):
        try:
            number = phonenumbers.parse(match.group(0), "UG")
        except phonenumbers.NumberParseException:
            continue
        if number.country_code == 256 and phonenumbers.is_valid_number(number):
            detections.append(
                Detection(
                    entity_type="PHONE_NUMBER",
                    start=match.start(),
                    end=match.end(),
                    confidence=0.98,
                    detector="phone-libphonenumber",
                )
            )
    return _remove_overlaps(detections)


def _remove_overlaps(items: Iterable[Detection]) -> list[Detection]:
    """Keep the longest match first when recognizers identify overlapping spans."""
    ordered = sorted(items, key=lambda item: (item.start, -(item.end - item.start)))
    accepted: list[Detection] = []
    for item in ordered:
        if accepted and item.start < accepted[-1].end:
            continue
        accepted.append(item)
    return accepted
