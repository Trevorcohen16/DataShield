from app.detection.recognizers import detect_secrets, detect_ugandan_phones


def test_detects_github_token_without_returning_secret_value():
    text = "token=ghp_" + "A" * 30
    findings = detect_secrets(text)
    assert len(findings) == 1
    assert findings[0].entity_type == "GITHUB_TOKEN"
    assert not hasattr(findings[0], "value")


def test_detects_valid_ugandan_phone_in_international_format():
    findings = detect_ugandan_phones("Call me on +256 772 123 456.")
    assert len(findings) == 1
    assert findings[0].entity_type == "PHONE_NUMBER"


def test_ignores_invalid_ugandan_phone():
    assert detect_ugandan_phones("Call 0000000000") == []
