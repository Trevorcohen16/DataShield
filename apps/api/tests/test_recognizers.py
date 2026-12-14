from app.detection.recognizers import (
    detect_international_phones,
    detect_secrets,
    detect_ugandan_phones,
)


def test_detects_github_token_without_returning_secret_value():
    text = "token=ghp_" + "A" * 30
    findings = detect_secrets(text)
    assert len(findings) == 1
    assert findings[0].entity_type == "GITHUB_TOKEN"
    assert not hasattr(findings[0], "value")


def test_detects_valid_ugandan_phone_in_international_format():
    findings = detect_international_phones("Call me on +256 772 123 456.")
    assert len(findings) == 1
    assert findings[0].entity_type == "PHONE_NUMBER"


def test_detects_valid_ugandan_phone_in_national_format():
    findings = detect_ugandan_phones("Call me on 0772 123 456.")
    assert len(findings) == 1
    assert findings[0].entity_type == "PHONE_NUMBER"


def test_detects_other_international_phone_formats():
    findings = detect_international_phones("UK office: +44 20 7946 0958")
    assert len(findings) == 1
    assert findings[0].entity_type == "PHONE_NUMBER"


def test_ignores_invalid_phone_numbers():
    assert detect_ugandan_phones("Call 0000000000") == []
    assert detect_international_phones("Call +999 123 456 789") == []


def test_ignores_short_password_assignments():
    assert detect_secrets("password=short") == []
