from __future__ import annotations

from dataclasses import dataclass, field

from app.detection.models import Detection


@dataclass(frozen=True, slots=True)
class InspectionPolicy:
    """Controls which detections are eligible for redaction.

    An empty entity allowlist means all detected entity types are eligible.
    Confidence is a heuristic score, not a probability of correctness.
    """

    min_confidence: float = 0.4
    entity_allowlist: frozenset[str] = field(default_factory=frozenset)

    def __post_init__(self) -> None:
        if not 0.0 <= self.min_confidence <= 1.0:
            raise ValueError("min_confidence must be between 0 and 1")

    def select(self, detections: list[Detection]) -> list[Detection]:
        selected = []
        for detection in detections:
            if detection.confidence < self.min_confidence:
                continue
            if self.entity_allowlist and detection.entity_type not in self.entity_allowlist:
                continue
            selected.append(detection)
        return selected
