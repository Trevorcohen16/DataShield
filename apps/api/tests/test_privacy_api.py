from fastapi.testclient import TestClient

from app.detection.models import Detection
from app.main import app

client = TestClient(app)


def test_inspect_returns_findings_without_echoing_submitted_text(monkeypatch):
    from app import main

    monkeypatch.setattr(
        main,
        "detect_sensitive_data",
        lambda text, policy: [Detection("EMAIL_ADDRESS", 8, 24, 0.95, "test")],
    )
    response = client.post(
        "/api/v1/inspect",
        json={"text": "Contact jane@example.com"},
    )

    assert response.status_code == 200
    body = response.json()
    assert body["inspected_characters"] == len("Contact jane@example.com")
    assert body["findings"] == [
        {
            "entity_type": "EMAIL_ADDRESS",
            "start": 8,
            "end": 24,
            "confidence": 0.95,
            "action": "detected",
        }
    ]
    assert "jane@example.com" not in response.text


def test_inspect_passes_policy_configuration(monkeypatch):
    from app import main

    captured = {}

    def fake_detect(text, policy):
        captured["policy"] = policy
        return []

    monkeypatch.setattr(main, "detect_sensitive_data", fake_detect)
    response = client.post(
        "/api/v1/inspect",
        json={
            "text": "Example text",
            "min_confidence": 0.75,
            "entity_allowlist": ["PHONE_NUMBER"],
        },
    )

    assert response.status_code == 200
    assert captured["policy"].min_confidence == 0.75
    assert captured["policy"].entity_allowlist == frozenset({"PHONE_NUMBER"})


def test_inspect_rejects_invalid_policy_values():
    response = client.post(
        "/api/v1/inspect",
        json={"text": "Example", "min_confidence": 1.5},
    )
    assert response.status_code == 422


def test_anonymize_uses_policy_configuration(monkeypatch):
    from app import main

    captured = {}

    def fake_inspect(text, policy):
        captured["policy"] = policy
        return "[EMAIL_ADDRESS]", [
            {
                "entity_type": "EMAIL_ADDRESS",
                "start": 0,
                "end": 5,
                "confidence": 0.95,
                "action": "replaced",
            }
        ]

    monkeypatch.setattr(main, "inspect_and_redact", fake_inspect)
    response = client.post(
        "/api/v1/anonymize",
        json={
            "text": "email",
            "entity_allowlist": ["EMAIL_ADDRESS"],
        },
    )

    assert response.status_code == 200
    assert response.json()["protected_text"] == "[EMAIL_ADDRESS]"
    assert captured["policy"].entity_allowlist == frozenset({"EMAIL_ADDRESS"})
