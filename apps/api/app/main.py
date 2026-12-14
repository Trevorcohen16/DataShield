from fastapi import FastAPI

from app.schemas import AnonymizeRequest, AnonymizeResponse, Finding
from app.services.inspection import inspect_and_redact

app = FastAPI(
    title="DataShield API",
    version="0.1.0",
    description="Early-stage privacy inspection API. Not production-ready.",
)


@app.get("/health", tags=["health"])
def health() -> dict[str, str]:
    return {"status": "ok", "service": "datashield-api"}


@app.post("/api/v1/anonymize", response_model=AnonymizeResponse, tags=["privacy"])
def anonymize(payload: AnonymizeRequest) -> AnonymizeResponse:
    protected_text, findings = inspect_and_redact(payload.text)
    return AnonymizeResponse(
        protected_text=protected_text,
        findings=[Finding(**item) for item in findings],
        warning="Best-effort detection only; review results before relying on them.",
    )
