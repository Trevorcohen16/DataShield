import pytest

from app.detection.models import Detection
from app.detection.policy import InspectionPolicy


def test_policy_filters_by_confidence():
    detections = [
        Detection("EMAIL_ADDRESS", 0, 10, 0.95, "test"),
        Detection("PERSON", 11, 20, 0.25, "test"),
    ]
    selected = InspectionPolicy(min_confidence=0.5).select(detections)
    assert [item.entity_type for item in selected] == ["EMAIL_ADDRESS"]


def test_policy_can_allow_only_selected_entity_types():
    detections = [
        Detection("EMAIL_ADDRESS", 0, 10, 0.95, "test"),
        Detection("PHONE_NUMBER", 11, 20, 0.99, "test"),
    ]
    policy = InspectionPolicy(entity_allowlist=frozenset({"PHONE_NUMBER"}))
    assert [item.entity_type for item in policy.select(detections)] == [
        "PHONE_NUMBER"
    ]


def test_policy_rejects_invalid_confidence_threshold():
    with pytest.raises(ValueError):
        InspectionPolicy(min_confidence=1.1)


def test_policy_can_be_passed_into_inspection(monkeypatch):
    from app.services import inspection

    class FakeAnalyzer:
        def analyze(self, text, language):
            return []

    monkeypatch.setattr(inspection, "_get_analyzer", lambda: FakeAnalyzer())
    text = "Contact jane@example.com or +256 772 123 456"
    protected, findings = inspection.inspect_and_redact(
        text,
        InspectionPolicy(entity_allowlist=frozenset({"PHONE_NUMBER"})),
    )
    assert "jane@example.com" in protected
    assert "[PHONE_NUMBER]" in protected
    assert [item["entity_type"] for item in findings] == ["PHONE_NUMBER"]
