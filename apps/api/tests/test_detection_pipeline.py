from app.detection.models import Detection
from app.services.inspection import apply_redactions, _remove_overlaps


def test_redactions_are_applied_from_right_to_left():
    text = "Email a@example.com or call +256772123456"
    detections = [
        Detection("EMAIL_ADDRESS", 8, 21, 0.99, "test"),
        Detection("PHONE_NUMBER", 30, 43, 0.98, "test"),
    ]
    assert apply_redactions(text, detections) == (
        "Email [EMAIL_ADDRESS] or call [PHONE_NUMBER]"
    )


def test_overlap_resolution_prefers_longest_match():
    detections = [
        Detection("SHORT", 2, 6, 0.99, "test"),
        Detection("LONG", 2, 9, 0.8, "test"),
    ]
    result = _remove_overlaps(detections)
    assert [item.entity_type for item in result] == ["LONG"]


def test_redaction_does_not_modify_text_without_findings():
    assert apply_redactions("ordinary text", []) == "ordinary text"
