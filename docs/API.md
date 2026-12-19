# DataShield Developer API

> **Status:** Early-stage. The detection engine is best-effort, English-first, and not production-ready. Do not treat a successful response as proof that text contains no sensitive information.

## Base URL

For local development, run the FastAPI application from `apps/api`:

```bash
uvicorn app.main:app --reload
```

The API is available at `http://localhost:8000`. Interactive OpenAPI documentation is available at `/docs`.

## Authentication

The privacy endpoints accept `X-API-Key`. In database-auth mode, each key belongs to one organization and must carry the endpoint's required scope.

Administrative endpoints use a separate `X-DataShield-Admin-Key` header. This credential is configured independently and must never be distributed to ordinary API customers. Keep it in a secrets manager and restrict administrative routes at the network/gateway layer. See [security configuration](SECURITY_CONFIGURATION.md).

## Privacy endpoints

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

## Administrative endpoints

All administrative routes require the separate `X-DataShield-Admin-Key` credential. They are intended for trusted operator tooling, not direct use by customer applications.

### `GET /api/v1/admin/organizations?limit=50&offset=0`

Lists organization metadata, newest first. `limit` is 1–100 and `offset` is non-negative. The response includes only organization ID, name, slug, status, and creation time.

### `POST /api/v1/admin/organizations`

Creates an organization.

Request:

```json
{
  "name": "Acme Incorporated",
  "slug": "acme-inc"
}
```

The slug must contain lowercase letters/numbers separated by single hyphens. Duplicate slugs return `409 Conflict`.

### `GET /api/v1/admin/organizations/{organization_id}/keys?limit=50&offset=0`

Lists safe key metadata for one organization, newest first. The response includes the key ID, name, non-secret prefix, scopes, active/revoked state, creation/expiry/last-use timestamps. It never returns the raw API key or its stored digest.

### `POST /api/v1/admin/organizations/{organization_id}/keys`

Issues a key for an active organization.

Request:

```json
{
  "name": "Production backend",
  "scopes": ["inspect", "anonymize"],
  "expires_at": null
}
```

The response contains the complete `api_key` exactly once. Copy it immediately into the customer's trusted server-side secret store. It cannot be retrieved later. Only the prefix and SHA-256 digest are persisted. Expiration, when supplied, must include a timezone and be in the future.

### `DELETE /api/v1/admin/keys/{key_id}`

Revokes a key immediately. Repeating the operation is safe and does not create duplicate revocation audit events.

### `GET /api/v1/admin/audit-events?limit=50&offset=0`

Lists administrative audit metadata newest first. Supports optional exact `organization_id` and `action` filters. `limit` is 1–100 and `offset` is non-negative. The response includes event ID, organization ID, actor type, action, resource type/ID, and timestamp. It deliberately excludes the free-form `details` JSON payload to avoid accidentally disclosing secrets or sensitive values as the audit schema evolves.

Administrative mutations create audit records containing action, resource identifiers, safe metadata, and timestamps. Audit records never include raw API keys or submitted privacy text.

## Policy fields

Both privacy endpoints accept:

| Field | Type | Default | Meaning |
|---|---|---:|---|
| `text` | string | required | Text to process; 1–20,000 characters |
| `min_confidence` | number | `0.4` | Minimum heuristic score, from 0 to 1 |
| `entity_allowlist` | string array or null | `null` | If supplied, only listed entity types are eligible |

An empty or omitted allowlist means all detected entity types are eligible. The allowlist is capped at 50 entries. Thresholds trade off missed detections against false positives; raising the threshold can leave sensitive values unredacted.

## Validation and errors

Invalid request bodies and field values return FastAPI's standard `422 Unprocessable Entity` response. The API currently uses FastAPI's standard validation error format; a custom stable error envelope is a future compatibility milestone.

- `401 Unauthorized`: missing or invalid API/admin credential.
- `403 Forbidden`: valid data-plane key without the endpoint's required scope.
- `404 Not Found`: unknown organization or API key.
- `409 Conflict`: duplicate organization slug or inactive organization.
- `503 Service Unavailable`: required authentication mode is not configured.

## Privacy and security notes

- The inspection response does not echo the submitted text or matched values.
- Findings include offsets and entity labels; do not expose them to users who should not know where sensitive content was detected.
- Do not log request bodies, prompts, credentials, or raw findings in application logs.
- Use TLS in deployed environments and apply authentication, rate limits, request-size controls, and abuse monitoring before exposing an instance publicly.
- Anonymization is irreversible replacement in this API. There is no restoration endpoint.
- Detection coverage is incomplete. Validate outputs against your own labelled evaluation data before relying on this system.
