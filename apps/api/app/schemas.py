from datetime import datetime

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


class OrganizationCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=160)
    slug: str = Field(
        min_length=2,
        max_length=80,
        pattern=r"^[a-z0-9]+(?:-[a-z0-9]+)*$",
    )


class OrganizationResponse(BaseModel):
    id: str
    name: str
    slug: str
    status: str
    created_at: datetime


class APIKeyCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    scopes: list[str] = Field(min_length=1, max_length=2)
    expires_at: datetime | None = None


class APIKeyCreatedResponse(BaseModel):
    id: str
    name: str
    key_prefix: str
    api_key: str
    scopes: list[str]
    created_at: datetime
    expires_at: datetime | None
    warning: str


class APIKeyRevokedResponse(BaseModel):
    id: str
    revoked: bool


class APIKeySummary(BaseModel):
    """Safe API key metadata; never includes the raw key or stored digest."""

    id: str
    name: str
    key_prefix: str
    scopes: list[str]
    is_active: bool
    created_at: datetime
    expires_at: datetime | None
    last_used_at: datetime | None
    revoked_at: datetime | None


class AuditEventSummary(BaseModel):
    """Safe audit metadata; deliberately excludes the free-form details payload."""

    id: str
    organization_id: str | None
    actor_type: str
    action: str
    resource_type: str
    resource_id: str
    created_at: datetime


class UsageSummaryResponse(BaseModel):
    organization_id: str
    total_requests: int
    inspect_requests: int
    anonymize_requests: int
    inspected_characters: int
    average_duration_ms: float
    period_start: datetime | None
    period_end: datetime | None
