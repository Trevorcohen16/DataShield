"""Typed response models returned by the DataShield API."""
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Finding:
    entity_type: str
    start: int
    end: int
    confidence: float
    action: str

    @classmethod
    def from_dict(cls, data: dict) -> "Finding":
        return cls(
            entity_type=str(data["entity_type"]),
            start=int(data["start"]),
            end=int(data["end"]),
            confidence=float(data["confidence"]),
            action=str(data["action"]),
        )


@dataclass(frozen=True, slots=True)
class InspectionResult:
    findings: tuple[Finding, ...]
    inspected_characters: int
    warning: str

    @classmethod
    def from_dict(cls, data: dict) -> "InspectionResult":
        return cls(
            findings=tuple(Finding.from_dict(item) for item in data["findings"]),
            inspected_characters=int(data["inspected_characters"]),
            warning=str(data["warning"]),
        )


@dataclass(frozen=True, slots=True)
class AnonymizationResult:
    protected_text: str
    findings: tuple[Finding, ...]
    warning: str

    @classmethod
    def from_dict(cls, data: dict) -> "AnonymizationResult":
        return cls(
            protected_text=str(data["protected_text"]),
            findings=tuple(Finding.from_dict(item) for item in data["findings"]),
            warning=str(data["warning"]),
        )
