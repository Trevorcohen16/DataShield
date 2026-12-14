# Initial Threat Model

## Assets

- Submitted text and documents.
- Detected personal information and credentials.
- API credentials.
- Future placeholder-to-original mappings.
- Workspace policy and audit metadata.

## Trust boundaries

- Client application to DataShield API.
- API process to database/cache.
- DataShield to any future external AI provider.
- Organization/workspace boundaries.

## Threats and initial controls

| Threat | Control |
|---|---|
| Oversized input / denial of service | Strict body/text limits and timeouts |
| Sensitive values in logs | Redacted structured logging; no body logging |
| API credential compromise | Hash stored API keys, prefix lookup, revocation |
| Cross-workspace access | Explicit authorization and tenant-scoped queries |
| Malicious files (future) | Isolated parsers, type validation, size limits |
| False negatives | Clear warnings and benchmark corpus |
| False positives | Confidence thresholds and configurable policies |
| Placeholder replay (future) | Random tokens, session binding, expiry, authorization |
| SSRF (future integrations) | No arbitrary URL fetch; strict outbound allowlists |

## Non-goals

- Guaranteeing complete detection.
- Replacing DLP, endpoint security, or secure development practices.
- Automatically intercepting all network traffic.
- Storing raw user content for analytics.

## Open questions

- Retention defaults for scan metadata.
- Key management for future restoration mappings.
- Tenant isolation strategy before hosted multi-tenant launch.
