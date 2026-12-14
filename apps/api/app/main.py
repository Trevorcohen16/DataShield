from fastapi import Depends, FastAPI, Request

from app.detection.policy import InspectionPolicy
from app.schemas import (
    AnonymizeRequest,
    AnonymizeResponse,
    Finding,
    InspectionRequest,
    InspectionResponse,
)
from app.security import enforce_rate_limit, require_api_key
from app.services.inspection import (
    detect_sensitive_data,
    findings_for_inspection,
    inspect_and_redact,
)

app = FastAPI(
    title="DataShield API",
    version="0.2.0",
    description=(
        "Early-stage privacy inspection API. Detection is best-effort "
        "and the service is not production-ready."
    ),
)


def _policy_from_request(payload: InspectionRequest) -> InspectionPolicy:
    return InspectionPolicy(
        min_confidence=payload.min_confidence,
        entity_allowlist=frozenset(payload.entity_allowlist or []),
    )


@app.get("/health", tags=["health"])
def health() -> dict[str, str]:
    return {"status": "ok", "service": "datashield-api"}


@app.post(
    "/api/v1/inspect",
    response_model=InspectionResponse,
    tags=["privacy"],
    summary="Detect sensitive information without modifying the text",
)
def inspect(
    payload: InspectionRequest,
    request: Request,
    _: None = Depends(require_api_key),
) -> InspectionResponse:
    enforce_rate_limit(request)
    detections = detect_sensitive_data(payload.text, _policy_from_request(payload))
    return InspectionResponse(
        findings=[Finding(**item) for item in findings_for_inspection(detections)],
        inspected_characters=len(payload.text),
        warning=(
            "Best-effort detection only. Findings may include false positives "
            "or miss sensitive data. The submitted text is not returned."
        ),
    )


@app.post(
    "/api/v1/anonymize",
    response_model=AnonymizeResponse,
    tags=["privacy"],
    summary="Replace detected sensitive information",
)
def anonymize(
    payload: AnonymizeRequest,
    request: Request,
    _: None = Depends(require_api_key),
) -> AnonymizeResponse:
    enforce_rate_limit(request)
    protected_text, findings = inspect_and_redact(
        payload.text,
        _policy_from_request(payload),
    )
    return AnonymizeResponse(
        protected_text=protected_text,
        findings=[Finding(**item) for item in findings],
        warning="Best-effort detection only; review results before relying on them.",
    )
