# DataShield Developer API

> **Status:** Early-stage. The detection engine is best-effort, English-first, and not production-ready. Do not treat a successful response as proof that text contains no sensitive information.

## Base URL

For local development, run the FastAPI application from `apps/api`:

```bash
uvicorn app.main:app --reload
```

The API is available at `http://localhost:8000`. Interactive OpenAPI documentation is available at `/docs`.

## Endpoints

### `POST /api/v1/inspect`

Detects possible sensitive spans without changing or returning the submitted text.

Request:

```json
{
  "text": "Contact jane@example.com or call +256 772 123 456",
  "min_confidence": 0.4,
  "entity_allowlist": ["EMAIL_ADDRESS", "PHONE_NUMBER"]
}
```

Response shape:

```json
{
  "findings": [
    {
      "entity_type": "EMAIL_ADDRESS",
      "start": 8,
      "end": 24,
      "confidence": 0.85,
      "action": "detected"
    }
  ],
  "inspected_characters": 50,
  "warning": "Best-effort detection only..."
}
```

Offsets are zero-based character positions in the original submitted string. Findings deliberately omit matched values. Confidence is a heuristic detector score, not a calibrated probability.

### `POST /api/v1/anonymize`

Uses the same detection policy and replaces detected spans in the submitted text.

Request:

```json
{
  "text": "Contact jane@example.com",
  "min_confidence": 0.4,
  "entity_allowlist": ["EMAIL_ADDRESS"]
}
```

Response shape:

```json
{
  "protected_text": "Contact [EMAIL_ADDRESS]",
  "findings": [
    {
      "entity_type": "EMAIL_ADDRESS",
      "start": 8,
      "end": 24,
      "confidence": 0.85,
      "action": "replaced"
    }
  ],
  "warning": "Best-effort detection only..."
}
```

## Policy fields

Both endpoints accept:

| Field | Type | Default | Meaning |
|---|---|---:|---|
| `text` | string | required | Text to process; 1–20,000 characters |
| `min_confidence` | number | `0.4` | Minimum heuristic score, from 0 to 1 |
| `entity_allowlist` | string array or null | `null` | If supplied, only listed entity types are eligible |

An empty or omitted allowlist means all detected entity types are eligible. The allowlist is capped at 50 entries. Thresholds trade off missed detections against false positives; raising the threshold can leave sensitive values unredacted.

## Validation and errors

Invalid request bodies and field values return FastAPI's standard `422 Unprocessable Entity` response. The API currently uses FastAPI's standard validation error format; a custom stable error envelope is a future compatibility milestone.

## Privacy and security notes

- The inspection response does not echo the submitted text or matched values.
- Findings include offsets and entity labels; do not expose them to users who should not know where sensitive content was detected.
- Do not log request bodies, prompts, credentials, or raw findings in application logs.
- Use TLS in deployed environments and apply authentication, rate limits, request-size controls, and abuse monitoring before exposing an instance publicly.
- Anonymization is irreversible replacement in this API. There is no restoration endpoint.
- Detection coverage is incomplete. Validate outputs against your own labelled evaluation data before relying on this system.
