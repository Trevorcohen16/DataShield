import httpx
import pytest

from datashield import (
    DataShield,
    DataShieldAPIError,
    DataShieldProtocolError,
)


def make_client(handler, api_key=None):
    transport = httpx.MockTransport(handler)
    http = httpx.Client(transport=transport)
    return DataShield(
        "https://api.example.test/",
        api_key=api_key,
        http_client=http,
    )


def test_inspect_parses_typed_response():
    def handler(request):
        assert request.url.path == "/api/v1/inspect"
        assert request.read() == (
            b'{"text":"hello","min_confidence":0.4,'
            b'"entity_allowlist":["EMAIL_ADDRESS"]}'
        )
        return httpx.Response(200, json={
            "findings": [{
                "entity_type": "EMAIL_ADDRESS",
                "start": 0,
                "end": 5,
                "confidence": 0.9,
                "action": "detected",
            }],
            "inspected_characters": 5,
            "warning": "Best effort",
        })

    with make_client(handler) as client:
        result = client.inspect(
            "hello", entity_allowlist=["EMAIL_ADDRESS"]
        )
    assert result.inspected_characters == 5
    assert result.findings[0].entity_type == "EMAIL_ADDRESS"


def test_anonymize_returns_protected_text():
    def handler(request):
        return httpx.Response(200, json={
            "protected_text": "Call [PHONE_NUMBER]",
            "findings": [],
            "warning": "Best effort",
        })

    with make_client(handler) as client:
        result = client.anonymize("Call 0772123456")
    assert result.protected_text == "Call [PHONE_NUMBER]"


def test_api_key_is_sent_only_when_configured():
    def handler(request):
        assert request.headers["X-API-Key"] == "ds_test_key"
        return httpx.Response(200, json={
            "findings": [],
            "inspected_characters": 5,
            "warning": "Best effort",
        })

    with make_client(handler, api_key="ds_test_key") as client:
        client.inspect("hello")


def test_http_error_is_typed():
    def handler(request):
        return httpx.Response(422, json={"detail": "Invalid input"})

    with make_client(handler) as client:
        with pytest.raises(DataShieldAPIError) as error:
            client.inspect("")
    assert error.value.status_code == 422


def test_invalid_json_schema_raises_protocol_error():
    def handler(request):
        return httpx.Response(200, json={"unexpected": True})

    with make_client(handler) as client:
        with pytest.raises(DataShieldProtocolError):
            client.inspect("hello")
