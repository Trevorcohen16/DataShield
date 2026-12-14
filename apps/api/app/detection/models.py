from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Detection:
    """A sensitive span. The matched value is deliberately never stored."""

    entity_type: str
    start: int
    end: int
    confidence: float
    detector: str
