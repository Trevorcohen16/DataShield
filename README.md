# DataShield

**An open-source privacy firewall for applications that inspect and protect sensitive data before sending it to external services.**

> Status: early development — not production-ready. Detection is probabilistic; a clean scan is not proof that content contains no sensitive information.

## Initial scope

- PII detection through Microsoft Presidio.
- Extensible secret recognizers.
- Text redaction and replacement.
- Versioned REST API.
- Python SDK (early alpha); TypeScript SDK (planned).
- Self-hosted deployment (planned).

## Repository layout

- `apps/api/` — FastAPI service
- `apps/web/` — Next.js dashboard scaffold
- `engine/` — detection and anonymization modules
- `packages/` — SDKs (planned)
- `docs/` — architecture, threat model and roadmap

## Backend quick start

Requires Python 3.11+.

```bash
python -m venv .venv
# Activate the virtual environment, then:
pip install -r requirements-dev.txt
cd apps/api
uvicorn app.main:app --reload
```

API docs: `http://localhost:8000/docs`.

## Principles

1. Minimize collection and retention of original sensitive content.
2. Never log raw prompts, credentials, or detected values.
3. Keep detection providers replaceable.
4. Require explicit application integration; do not silently intercept traffic.
5. Treat detection as best-effort, not a security guarantee.
6. Ship tests and documentation with every feature.

See [Architecture](docs/ARCHITECTURE.md), [Threat Model](docs/THREAT_MODEL.md), [Roadmap](docs/ROADMAP.md), [Contributing](CONTRIBUTING.md), and [Security](SECURITY.md).

## License

Apache-2.0. See [LICENSE](LICENSE).


## Detection engine status

The API currently combines Presidio's English-language PII recognizers with
DataShield's initial secret-pattern and Uganda phone-number recognizers.
Matches are replaced with typed placeholders such as `[EMAIL_ADDRESS]`.
Detection is best-effort: validate output for your use case and never treat
a clean scan as proof that content contains no sensitive information.

The initial custom recognizers cover selected GitHub token formats, AWS access
key IDs, bearer-style credentials, password/secret assignments, and valid
Ugandan phone numbers. Coverage is intentionally incomplete and will expand
through measured tests rather than claims of universal detection.


### Backend setup

The English PII adapter uses Presidio with spaCy's small English model. After
installing `requirements-dev.txt`, install the model once:

```bash
python -m spacy download en_core_web_sm
```

Then run the API from `apps/api` with `uvicorn app.main:app --reload`.
The model is used locally by the API; DataShield does not send inspected text
to a third-party detection service.


## Detection policies and evaluation

The API's internal `InspectionPolicy` supports a minimum confidence threshold
and an optional entity allowlist. Confidence scores are heuristic detector
scores, not calibrated probabilities. The default policy is intentionally
conservative about API complexity and currently applies a 0.4 threshold.

A small synthetic benchmark is available from the backend directory:

```bash
cd apps/api
PYTHONPATH=. python -m evaluation.run_benchmark
```

It reports exact-span precision, recall and F1 against synthetic examples.
This is a development smoke test only: the dataset is small, synthetic, and
not representative of all languages, formats, or real-world traffic.


## Python SDK (early alpha)

The initial Python client is available in `packages/python-sdk`:

```bash
pip install ./packages/python-sdk
```

```python
from datashield import DataShield

with DataShield(base_url="http://localhost:8000") as client:
    result = client.inspect("Contact jane@example.com")
    protected = client.anonymize("Contact jane@example.com")
    print(protected.protected_text)
```

See [Python SDK documentation](packages/python-sdk/README.md). The SDK is an early client for the current API contract; authentication is not yet implemented, and the API must not be exposed publicly without appropriate access controls.
