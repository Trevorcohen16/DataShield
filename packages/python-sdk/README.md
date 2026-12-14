# DataShield Python SDK

Early alpha client for the versioned DataShield REST API. The API and detection engine are still under active development and are not production-ready.

## Install

From the repository root:

```bash
pip install ./packages/python-sdk
```

## Use

```python
from datashield import DataShield

with DataShield(
    base_url="https://api.example.com",
    api_key="YOUR_API_KEY",
    timeout=10,
) as client:
    result = client.inspect(
        "Contact jane@example.com",
        entity_allowlist=["EMAIL_ADDRESS"],
    )
    for finding in result.findings:
        print(finding.entity_type, finding.start, finding.end)

    protected = client.anonymize("Contact jane@example.com")
    print(protected.protected_text)
```

The `api_key` option is optional for local development and sends the key in the `X-API-Key` header when supplied. Keep API keys on trusted server-side systems; do not embed them in browser or mobile application bundles.

The SDK sends text only when you explicitly call `inspect` or `anonymize`. It does not log request bodies, persist submitted text, or call an external AI provider. Use TLS for remote API instances and do not send data you are not authorized to process.

## Errors and lifecycle

- `DataShieldAPIError` represents a non-2xx API response and exposes `status_code`.
- `DataShieldProtocolError` represents an unexpected response shape.
- HTTPX transport errors (for example, timeouts) are allowed to propagate.
- Use the client as a context manager or call `close()` when finished.
- A supplied `httpx.Client` remains owned by the caller and is not closed by DataShield.

## Development

```bash
python -m pip install -e ".[test]"
pytest
```

The SDK is compatible with Python 3.10+ and uses HTTPX. See the root [API documentation](../../docs/API.md) for request limits, policies, and security guidance.
