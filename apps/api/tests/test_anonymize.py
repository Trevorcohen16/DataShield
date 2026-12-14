from app.main import app
from fastapi.testclient import TestClient

client = TestClient(app)


def test_anonymize_rejects_empty_text():
    response = client.post("/api/v1/anonymize", json={"text": ""})
    assert response.status_code == 422
