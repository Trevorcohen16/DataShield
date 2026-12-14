from app.detection.models import Detection
from app.services.inspection import apply_redactions, _remove_overlaps


def test_redactions_are_applied_from_right_to_left():
    text = "Email a@example.com or call +256772123456"
    detections = [
        Detection("EMAIL_ADDRESS", 6, 19, 0.99, "test"),
        Detection("PHONE_NUMBER", 28, 41, 0.98, "test"),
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


def test_inspection_combines_secret_and_phone_detectors(monkeypatch):
    from app.services import inspection

    class FakeAnalyzer:
        def analyze(self, text, language):
            return []

    monkeypatch.setattr(inspection, "_get_analyzer", lambda: FakeAnalyzer())
    raw_token = "ghp_" + "A" * 30
    protected, findings = inspection.inspect_and_redact(
        f"Use {raw_token} or call +256 772 123 456"
    )
    assert raw_token not in protected
    assert "[GITHUB_TOKEN]" in protected
    assert "[PHONE_NUMBER]" in protected
    assert {item["entity_type"] for item in findings} == {
        "GITHUB_TOKEN",
        "PHONE_NUMBER",
    }


def test_presidio_engine_detects_an_email_address():
    from app.services.inspection import _get_analyzer

    results = _get_analyzer().analyze(
        text="Please contact jane@example.com for details.",
        language="en",
    )
    assert any(item.entity_type == "EMAIL_ADDRESS" for item in results)
