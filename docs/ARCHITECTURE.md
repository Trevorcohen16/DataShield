# Architecture

## Initial architecture

DataShield starts as a modular monolith with a separately deployable web frontend. The API owns request validation, inspection orchestration, policy evaluation, and response shaping. Detection and anonymization are isolated behind service interfaces so implementations can be replaced.

```text
Integrating application -> HTTP/SDK -> FastAPI -> Inspection service
                                                |-> PII adapter
                                                |-> Secret recognizers
                                                -> Policy evaluator -> Redaction -> Protected response
```

## MVP boundaries

- Explicit SDK/API integration only; no transparent traffic interception.
- Text-only synchronous processing initially.
- No external AI provider forwarding in the first milestone.
- No raw-content persistence by default.
- No placeholder restoration until session scoping, encryption, expiry, and authorization are implemented and tested.

## Data flow

1. Validate request size and schema.
2. Inspect content in memory.
3. Apply configured actions.
4. Return protected text and non-sensitive finding metadata.
5. Never write submitted text or detected values to logs.

Add background workers only when document processing or workload volume justifies asynchronous jobs.
