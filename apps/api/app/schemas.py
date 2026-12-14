from pydantic import BaseModel, Field


class InspectionRequest(BaseModel):
    text: str = Field(min_length=1, max_length=20_000)
    min_confidence: float = Field(default=0.4, ge=0.0, le=1.0)
    entity_allowlist: list[str] | None = Field(default=None, max_length=50)


class AnonymizeRequest(InspectionRequest):
    """Request to inspect text and replace detected sensitive spans."""


class Finding(BaseModel):
    entity_type: str
    start: int = Field(ge=0)
    end: int = Field(gt=0)
    confidence: float = Field(ge=0, le=1)
    action: str


class InspectionResponse(BaseModel):
    findings: list[Finding]
    inspected_characters: int = Field(ge=0)
    warning: str


class AnonymizeResponse(BaseModel):
    protected_text: str
    findings: list[Finding]
    warning: str
