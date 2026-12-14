# API security configuration

## API key authentication

Local development keeps authentication disabled by default. For a protected deployment, configure:

- `DATASHIELD_REQUIRE_AUTH=true`
- `DATASHIELD_API_KEY_SHA256=<lowercase SHA-256 hex digest of the client key>`

Generate a high-entropy random key outside the application, deliver it securely, and store only its SHA-256 digest in the server environment. Clients send the raw key over HTTPS in the `X-API-Key` header. Never commit keys or digests to source control. This first version supports one active key; key issuance, per-key revocation, rotation overlap, and tenant isolation remain future work.

Generate a digest with:

```bash
python -c "import hashlib; print(hashlib.sha256(b'REPLACE_WITH_RANDOM_KEY').hexdigest())"
```

If authentication is required but no digest is configured, protected endpoints fail closed with HTTP 503. Missing or incorrect keys receive HTTP 401. The health endpoint remains public and reveals no configuration.

## Rate limiting

The current implementation allows 60 requests per client IP per 60-second sliding window by default. Configure with `DATASHIELD_RATE_LIMIT` and `DATASHIELD_RATE_WINDOW_SECONDS`.

**Limitation:** this limiter is in-memory and local to one process. It resets on restart and does not coordinate workers or replicas. Use a shared Redis-backed limiter or gateway limits before horizontal scaling. Deploy behind a correctly configured trusted proxy; do not blindly trust forwarded-IP headers.

## Before public launch

- Terminate TLS and use HTTPS for all remote clients.
- Keep API keys in a secrets manager; never put them in browser code.
- Configure gateway body-size limits and request timeouts.
- Add key issuance, revocation, rotation overlap, tenant isolation, and usage accounting.
- Use shared rate limiting for multiple workers/replicas.
- Keep request bodies and API keys out of logs and traces.
- Monitor aggregate status and latency without recording submitted text.
