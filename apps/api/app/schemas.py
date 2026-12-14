from pydantic import BaseModel, Field


class AnonymizeRequest(BaseModel):
    text: str = Field(min_length=1, max_length=20_000)


class Finding(BaseModel):
    entity_type: str
    confidence: float = Field(ge=0, le=1)
    action: str


class AnonymizeResponse(BaseModel):
    protected_text: str
    findings: list[Finding]
    warning: str
