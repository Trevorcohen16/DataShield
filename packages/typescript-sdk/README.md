# DataShield TypeScript SDK

Early-alpha TypeScript client for the DataShield v1 inspection API.

## Requirements

- Node.js 18+
- A reachable DataShield API instance

## Install

From the repository root:

```bash
npm install ./packages/typescript-sdk
```

## Use

```ts
import { DataShield } from "@datashield/sdk";

const shield = new DataShield({
  baseUrl: "http://localhost:8000",
  timeoutMs: 10_000,
});

const inspection = await shield.inspect("Contact jane@example.com", {
  entityAllowlist: ["EMAIL_ADDRESS"],
});

const protectedResult = await shield.anonymize("Contact jane@example.com");
console.log(protectedResult.protected_text);
```

The client uses the built-in Fetch API and has no runtime dependencies. It sends data only when `inspect` or `anonymize` is explicitly called. It does not log or persist submitted text. Use HTTPS for remote deployments.

## Errors

- `DataShieldAPIError` represents a non-2xx API response and exposes its HTTP status.
- `DataShieldProtocolError` represents an unexpected response.
- Network and abort errors from Fetch propagate to the caller.
- Input validation errors are thrown locally as `TypeError`.

Authentication is not included because the server does not yet implement API authentication. Do not expose an unauthenticated API publicly. Detection is best-effort, not a guarantee that all sensitive data will be found.

## Development

```bash
npm install
npm test
```
