from datetime import datetime
from time import perf_counter

from fastapi import Depends, FastAPI, HTTPException, Query, Request, status
from sqlalchemy import case, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.db import get_db
from app.detection.policy import InspectionPolicy
from app.models import APIKey, AuditEvent, Organization, UsageEvent
from app.schemas import (
    APIKeyCreateRequest,
    APIKeyCreatedResponse,
    APIKeyRevokedResponse,
    APIKeySummary,
    AuditEventSummary,
    AnonymizeRequest,
    AnonymizeResponse,
    Finding,
    InspectionRequest,
    InspectionResponse,
    OrganizationCreateRequest,
    OrganizationResponse,
    UsageSummaryResponse,
)
from app.security import api_key_auth, enforce_admin_rate_limit, enforce_rate_limit, require_admin_key
from app.services.api_keys import (
    AuthenticatedAPIKey,
    create_api_key,
    revoke_api_key,
)
from app.services.inspection import (
    detect_sensitive_data,
    findings_for_inspection,
    inspect_and_redact,
)

app = FastAPI(
    title="DataShield API",
    version="0.4.0",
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


def _record_admin_event(
    session: Session,
    *,
    organization_id: str | None,
    action: str,
    resource_type: str,
    resource_id: str,
    details: dict,
) -> None:
    session.add(
        AuditEvent(
            organization_id=organization_id,
            actor_type="bootstrap_admin_key",
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            details=details,
        )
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
    auth: AuthenticatedAPIKey | None = Depends(api_key_auth("inspect")),
    session: Session = Depends(get_db),
) -> InspectionResponse:
    started = perf_counter()
    enforce_rate_limit(
        request,
        auth.key_id if auth else None,
        auth.organization_id if auth else None,
    )
    detections = detect_sensitive_data(payload.text, _policy_from_request(payload))
    if auth is not None:
        session.add(UsageEvent(
            organization_id=auth.organization_id,
            api_key_id=auth.key_id,
            operation="inspect",
            inspected_characters=len(payload.text),
            duration_ms=max(0, round((perf_counter() - started) * 1000)),
        ))
        session.commit()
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
    auth: AuthenticatedAPIKey | None = Depends(api_key_auth("anonymize")),
    session: Session = Depends(get_db),
) -> AnonymizeResponse:
    started = perf_counter()
    enforce_rate_limit(
        request,
        auth.key_id if auth else None,
        auth.organization_id if auth else None,
    )
    protected_text, findings = inspect_and_redact(
        payload.text,
        _policy_from_request(payload),
    )
    if auth is not None:
        session.add(UsageEvent(
            organization_id=auth.organization_id,
            api_key_id=auth.key_id,
            operation="anonymize",
            inspected_characters=len(payload.text),
            duration_ms=max(0, round((perf_counter() - started) * 1000)),
        ))
        session.commit()
    return AnonymizeResponse(
        protected_text=protected_text,
        findings=[Finding(**item) for item in findings],
        warning="Best-effort detection only; review results before relying on them.",
    )


@app.post(
    "/api/v1/admin/organizations",
    response_model=OrganizationResponse,
    status_code=status.HTTP_201_CREATED,
    tags=["administration"],
    summary="Create an organization",
)
def create_organization(
    payload: OrganizationCreateRequest,
    request: Request,
    _: None = Depends(require_admin_key),
    session: Session = Depends(get_db),
) -> OrganizationResponse:
    enforce_admin_rate_limit(request)
    name = payload.name.strip()
    if not name:
        raise HTTPException(status_code=422, detail="Organization name cannot be blank")

    organization = Organization(name=name, slug=payload.slug)
    session.add(organization)
    try:
        session.flush()
        _record_admin_event(
            session,
            organization_id=organization.id,
            action="organization.created",
            resource_type="organization",
            resource_id=organization.id,
            details={"slug": organization.slug},
        )
        session.commit()
    except IntegrityError as exc:
        session.rollback()
        raise HTTPException(
            status_code=409,
            detail="An organization with this slug already exists",
        ) from exc

    return OrganizationResponse(
        id=organization.id,
        name=organization.name,
        slug=organization.slug,
        status=organization.status,
        created_at=organization.created_at,
    )


@app.post(
    "/api/v1/admin/organizations/{organization_id}/keys",
    response_model=APIKeyCreatedResponse,
    status_code=status.HTTP_201_CREATED,
    tags=["administration"],
    summary="Issue an organization API key; the secret is returned once",
)
def issue_organization_api_key(
    organization_id: str,
    payload: APIKeyCreateRequest,
    request: Request,
    _: None = Depends(require_admin_key),
    session: Session = Depends(get_db),
) -> APIKeyCreatedResponse:
    enforce_admin_rate_limit(request)
    organization = session.get(Organization, organization_id)
    if organization is None:
        raise HTTPException(status_code=404, detail="Organization not found")
    if organization.status != "active":
        raise HTTPException(status_code=409, detail="Organization is not active")

    try:
        record, raw_key = create_api_key(
            session,
            organization_id=organization_id,
            name=payload.name,
            scopes=set(payload.scopes),
            expires_at=payload.expires_at,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    _record_admin_event(
        session,
        organization_id=organization_id,
        action="api_key.created",
        resource_type="api_key",
        resource_id=record.id,
        details={
            "name": record.name,
            "key_prefix": record.key_prefix,
            "scopes": record.scopes,
            "expires_at": record.expires_at.isoformat() if record.expires_at else None,
        },
    )
    session.commit()
    return APIKeyCreatedResponse(
        id=record.id,
        name=record.name,
        key_prefix=record.key_prefix,
        api_key=raw_key,
        scopes=record.scopes,
        created_at=record.created_at,
        expires_at=record.expires_at,
        warning="Copy this API key now. It will not be shown again.",
    )


@app.delete(
    "/api/v1/admin/keys/{key_id}",
    response_model=APIKeyRevokedResponse,
    tags=["administration"],
    summary="Revoke an API key",
)
def revoke_organization_api_key(
    key_id: str,
    request: Request,
    _: None = Depends(require_admin_key),
    session: Session = Depends(get_db),
) -> APIKeyRevokedResponse:
    enforce_admin_rate_limit(request)
    record = session.get(APIKey, key_id)
    if record is None:
        raise HTTPException(status_code=404, detail="API key not found")

    was_active = record.revoked_at is None
    if not revoke_api_key(session, key_id):
        raise HTTPException(status_code=404, detail="API key not found")
    if was_active:
        _record_admin_event(
            session,
            organization_id=record.organization_id,
            action="api_key.revoked",
            resource_type="api_key",
            resource_id=record.id,
            details={"key_prefix": record.key_prefix, "name": record.name},
        )
    session.commit()
    return APIKeyRevokedResponse(id=key_id, revoked=True)


@app.get(
    "/api/v1/admin/organizations",
    response_model=list[OrganizationResponse],
    tags=["administration"],
    summary="List organizations without exposing credentials",
)
def list_organizations(
    request: Request,
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0, le=10_000),
    _: None = Depends(require_admin_key),
    session: Session = Depends(get_db),
) -> list[OrganizationResponse]:
    enforce_admin_rate_limit(request)
    records = session.scalars(
        select(Organization)
        .order_by(Organization.created_at.desc())
        .limit(limit)
        .offset(offset)
    ).all()
    return [
        OrganizationResponse(
            id=record.id,
            name=record.name,
            slug=record.slug,
            status=record.status,
            created_at=record.created_at,
        )
        for record in records
    ]


@app.get(
    "/api/v1/admin/organizations/{organization_id}/keys",
    response_model=list[APIKeySummary],
    tags=["administration"],
    summary="List safe API key metadata for one organization",
)
def list_organization_api_keys(
    organization_id: str,
    request: Request,
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0, le=10_000),
    _: None = Depends(require_admin_key),
    session: Session = Depends(get_db),
) -> list[APIKeySummary]:
    enforce_admin_rate_limit(request)
    organization = session.get(Organization, organization_id)
    if organization is None:
        raise HTTPException(status_code=404, detail="Organization not found")

    records = session.scalars(
        select(APIKey)
        .where(APIKey.organization_id == organization_id)
        .order_by(APIKey.created_at.desc())
        .limit(limit)
        .offset(offset)
    ).all()
    return [
        APIKeySummary(
            id=record.id,
            name=record.name,
            key_prefix=record.key_prefix,
            scopes=record.scopes,
            is_active=record.is_active,
            created_at=record.created_at,
            expires_at=record.expires_at,
            last_used_at=record.last_used_at,
            revoked_at=record.revoked_at,
        )
        for record in records
    ]



@app.get(
    "/api/v1/admin/organizations/{organization_id}/usage",
    response_model=UsageSummaryResponse,
    tags=["administration"],
    summary="Get privacy-safe aggregate usage for one organization",
)
def get_organization_usage(
    organization_id: str,
    request: Request,
    period_start: datetime | None = Query(default=None),
    period_end: datetime | None = Query(default=None),
    _: None = Depends(require_admin_key),
    session: Session = Depends(get_db),
) -> UsageSummaryResponse:
    enforce_admin_rate_limit(request)
    if period_start is not None and period_end is not None and period_start > period_end:
        raise HTTPException(status_code=422, detail="period_start must not exceed period_end")
    if session.get(Organization, organization_id) is None:
        raise HTTPException(status_code=404, detail="Organization not found")

    statement = select(
        func.count(UsageEvent.id),
        func.sum(case((UsageEvent.operation == "inspect", 1), else_=0)),
        func.sum(case((UsageEvent.operation == "anonymize", 1), else_=0)),
        func.coalesce(func.sum(UsageEvent.inspected_characters), 0),
        func.coalesce(func.avg(UsageEvent.duration_ms), 0.0),
    ).where(UsageEvent.organization_id == organization_id)
    if period_start is not None:
        statement = statement.where(UsageEvent.created_at >= period_start)
    if period_end is not None:
        statement = statement.where(UsageEvent.created_at <= period_end)
    total, inspect_count, anonymize_count, characters, average_ms = session.execute(statement).one()
    return UsageSummaryResponse(
        organization_id=organization_id,
        total_requests=total or 0,
        inspect_requests=inspect_count or 0,
        anonymize_requests=anonymize_count or 0,
        inspected_characters=characters or 0,
        average_duration_ms=round(float(average_ms or 0), 2),
        period_start=period_start,
        period_end=period_end,
    )


@app.get(
    "/api/v1/admin/audit-events",
    response_model=list[AuditEventSummary],
    tags=["administration"],
    summary="List privacy-safe administrative audit metadata",
)
def list_audit_events(
    request: Request,
    organization_id: str | None = Query(default=None, max_length=36),
    action: str | None = Query(default=None, min_length=1, max_length=80),
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0, le=10_000),
    _: None = Depends(require_admin_key),
    session: Session = Depends(get_db),
) -> list[AuditEventSummary]:
    enforce_admin_rate_limit(request)
    statement = select(AuditEvent)
    if organization_id is not None:
        statement = statement.where(AuditEvent.organization_id == organization_id)
    if action is not None:
        statement = statement.where(AuditEvent.action == action)

    records = session.scalars(
        statement.order_by(AuditEvent.created_at.desc(), AuditEvent.id.desc())
        .limit(limit)
        .offset(offset)
    ).all()
    return [
        AuditEventSummary(
            id=record.id,
            organization_id=record.organization_id,
            actor_type=record.actor_type,
            action=record.action,
            resource_type=record.resource_type,
            resource_id=record.resource_id,
            created_at=record.created_at,
        )
        for record in records
    ]
