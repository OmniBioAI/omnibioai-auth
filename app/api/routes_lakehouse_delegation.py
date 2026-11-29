"""
OmniBioAI app.api.routes_lakehouse_delegation.

Purpose:
    Workbench -> Auth -> Lakehouse API delegation (ADR-LH-001): issue_lakehouse_delegation and
    introspect_lakehouse_delegation. Additive sibling of routes_delegated_execution (same
    `/service/delegations` prefix and `<audience>` / `<audience>/introspect` shape); the ToolServer
    routes are unchanged.

    Both endpoints require a client_credentials bearer. Issuance: a client holding
    `lakehouse.delegate`. Introspection: a separate client holding `lakehouse.introspect` (D-12).
    Missing/invalid authentication -> 401; authenticated but not allowed -> 403
    `service_not_allowed` (D-8, C-3). Tokens are never logged or written to audit metadata.
"""

import logging

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.core import rate_limit
from app.core.config import settings
from app.db.session import get_db
from app.schemas.lakehouse_delegation import (
    LakehouseDelegationIntrospectionOut,
    LakehouseDelegationIntrospectionRequest,
    LakehouseDelegationTokenOut,
    LakehouseDelegationTokenRequest,
)
from app.services import audit_service
from app.services import lakehouse_delegation_service as svc

logger = logging.getLogger("omnibioai.auth.lakehouse_delegation")

router = APIRouter(prefix="/service/delegations", tags=["lakehouse-delegation"])
_bearer = HTTPBearer(auto_error=False)

RATE_LIMITED = "rate_limited"


def _trace_id(request: Request) -> str | None:
    value = request.headers.get("x-request-id") or request.headers.get("x-trace-id")
    return value[:128] if value else None


def _credentials(caller: HTTPAuthorizationCredentials | None) -> str | None:
    return caller.credentials if caller is not None and caller.scheme.lower() == "bearer" else None


class RateLimited(HTTPException):
    def __init__(self, newly_locked: bool):
        super().__init__(429, detail={"code": RATE_LIMITED, "message": "Too many requests; try again later"})
        self.newly_locked = newly_locked


def _enforce_rate_limit(kind: str, client_id: str, limit: int, window: int) -> None:
    """Per authenticated client, after authentication, so unauthenticated
    traffic cannot lock a legitimate client out. Same record_attempt
    convention as routes_service_mint: limit + 1 lets exactly `limit` through."""
    key = str(client_id)[:64]
    result = rate_limit.record_attempt(
        f"lh-{kind}:count:{key}", f"lh-{kind}:lock:{key}",
        window_seconds=window, max_attempts=limit + 1, lockout_seconds=window,
        fallback_window_seconds=window, fallback_max_attempts=limit + 1,
    )
    if result.locked:
        raise RateLimited(result.newly_locked)


def _deny(db: Session, event: str, exc: HTTPException, request: Request, **metadata) -> None:
    if isinstance(exc, RateLimited) and not exc.newly_locked:
        return  # one audit row when the limit is first hit, not one per request
    code = exc.detail.get("code") if isinstance(exc.detail, dict) else "dependency_unavailable"
    audit_service.log_event(
        db, event,
        metadata={"audience": svc.LAKEHOUSE_AUDIENCE, "code": code, "status": exc.status_code,
                  "trace_id": _trace_id(request), **metadata},
    )


@router.post("/lakehouse", response_model=LakehouseDelegationTokenOut)
def issue_lakehouse_delegation(
    body: LakehouseDelegationTokenRequest,
    request: Request,
    caller: HTTPAuthorizationCredentials | None = Depends(_bearer),  # noqa: B008
    db: Session = Depends(get_db),  # noqa: B008
):
    requested = sorted(set(body.permissions))[:4]
    client_id = None
    try:
        service_payload, client = svc.authenticate_delegating_client(db, _credentials(caller))
        client_id = client.client_id
        _enforce_rate_limit("delegate", client_id, settings.LAKEHOUSE_DELEGATION_RATE_LIMIT,
                            settings.LAKEHOUSE_DELEGATION_RATE_WINDOW_SECONDS)
        issued = svc.issue(
            db, service_payload=service_payload, client=client, initiating_token=body.initiating_token,
            organization_id=body.organization_id, permissions=body.permissions,
        )
    except HTTPException as exc:
        _deny(db, audit_service.AuditEventType.LAKEHOUSE_DELEGATION_TOKEN_DENIED, exc, request,
              client_id=client_id, requested_organization_id=body.organization_id,
              permissions=[p[:64] for p in requested])
        raise
    grant = issued.grant
    audit_service.log_event(
        db,
        audit_service.AuditEventType.LAKEHOUSE_DELEGATION_TOKEN_ISSUED,
        actor_user_id=grant.user_id,
        target_user_id=grant.user_id,
        organization_id=grant.organization_id,
        resource_type="lakehouse_delegation",
        resource_id=grant.delegation_id,
        metadata={"client_id": grant.client_id, "audience": grant.audience, "permissions": grant.permissions,
                  "delegation_id": grant.delegation_id, "expires_in": issued.expires_in,
                  "trace_id": _trace_id(request)},
    )
    return LakehouseDelegationTokenOut(
        access_token=issued.token, expires_in=issued.expires_in, delegation_id=grant.delegation_id,
        audience=svc.LAKEHOUSE_AUDIENCE, permissions=list(grant.permissions),
    )


@router.post("/lakehouse/introspect", response_model=LakehouseDelegationIntrospectionOut)
def introspect_lakehouse_delegation(
    body: LakehouseDelegationIntrospectionRequest,
    request: Request,
    caller: HTTPAuthorizationCredentials | None = Depends(_bearer),  # noqa: B008
    db: Session = Depends(get_db),  # noqa: B008
):
    try:
        _, client = svc.authenticate_introspection_client(db, _credentials(caller))
        _enforce_rate_limit("introspect", client.client_id, settings.LAKEHOUSE_INTROSPECTION_RATE_LIMIT,
                            settings.LAKEHOUSE_INTROSPECTION_RATE_WINDOW_SECONDS)
    except HTTPException as exc:
        _deny(db, audit_service.AuditEventType.LAKEHOUSE_DELEGATION_INTROSPECTION_DENIED, exc, request)
        raise
    try:
        identity = svc.introspect(db, body.token)
    except svc.Invalid as invalid:
        # Category + delegation id only: the token itself is never logged.
        logger.info("lakehouse delegation introspection invalid category=%s delegation_id=%s caller=%s",
                    invalid.category, invalid.delegation_id, client.client_id)
        return LakehouseDelegationIntrospectionOut(valid=False)
    return LakehouseDelegationIntrospectionOut(valid=True, **identity)
