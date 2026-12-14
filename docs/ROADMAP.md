# Roadmap

## Milestone 0 — Repository foundation
- [x] Initial repository structure and core docs
- [x] FastAPI application skeleton
- [x] Local PostgreSQL and Redis services
- [ ] CI validation and dependency lockfiles
- [ ] Verify clean installation on supported environments

## Milestone 1 — Reliable text inspection
- [x] Define entity allowlist and confidence thresholds
- [ ] Add secret recognizers with synthetic fixtures
- [x] Add deterministic redaction policies
- [x] Add initial synthetic exact-span precision/recall benchmark
- [ ] Add request limits and safe error handling

## Milestone 2 — Developer integration
- [ ] Versioned API contract
- [ ] Python and TypeScript SDKs
- [ ] Integration examples

## Milestone 3 — Dashboard
- [ ] Scanner playground
- [ ] API key lifecycle
- [ ] Scan metadata history (no raw text)
- [ ] Policy editor

## Milestone 4 — Hardening
- [ ] Authentication and authorization
- [ ] Rate limiting and quotas
- [ ] Tenant isolation
- [ ] Security testing and dependency review
- [ ] Deployment runbooks

## Later
- [ ] Document processing
- [ ] Explicit AI provider adapters
- [ ] Encrypted, short-lived placeholder restoration
- [ ] Organization and business edition


## Current implementation checkpoint

- [x] Initial secret-pattern recognizers
- [x] Initial Uganda phone validation
- [x] Unified detection spans and deterministic overlap handling
- [x] Offset-safe redaction
- [x] Explicit international phone-number recognition\n- [ ] Broader international PII evaluation
- [x] Initial synthetic precision/recall benchmark
