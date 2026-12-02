"""Issuance and authenticated live introspection for Workbench -> Lakehouse API delegation.

ADR-LH-001 (accepted 2026-11-27, D-1..D-12). Sibling of
delegated_execution_service (TES -> ToolServer), not a mode of it: that
module's public contract is left untouched (D-1). What is shared is the
authoritative state, not the code path:

- the same revocable grant table (DelegatedExecutionGrant), distinguished by
  `audience == "lakehouse-api"`;
- the same user-permission resolution (delegated_execution_service._user_permissions);
- the same revocation primitive (token_revocation.assert_token_usable);
- the same signing choke point (app.core.jwt._sign) -- stage one keeps the
  existing signing model (D-3); the Lakehouse never verifies signatures itself.

Differences from the ToolServer path, all deliberately stricter:

- Introspection is authenticated (D-12) by a *dedicated* Lakehouse API client
  (`lakehouse.introspect`). A client holding `lakehouse.delegate` can never
  introspect, and an introspecting client can never request delegations, so
  the Workbench delegation credential cannot be reused for introspection.
- Issuer, audience, type, jti and lifetime are *required* claims at
  introspection, not opportunistic ones.
- The organization must be active (not merely exist), and the organization is
  taken from the verified initiating token whenever it carries one: a caller
  cannot steer the delegation into a different org than the user's session.
- Lifetime is capped at 300 s regardless of configuration.
- `lakehouse.admin` is not a registered permission (ADR C-1) and can never be
  requested.
- Errors carry a stable `code` (D-8: `service_not_allowed`), never token
  contents or authorization internals.
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta

from fastapi import HTTPException
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.jwt import create_lakehouse_delegation_token, decode_token, decode_token_for_audience
from app.core.permission_names import is_known_permission
from app.core.token_revocation import assert_token_usable
from app.db.models import DelegatedExecutionGrant, OAuthClient, Organization, OrganizationMembership, User
from app.services.delegated_execution_service import _user_permissions

LAKEHOUSE_AUDIENCE = "lakehouse-api"
TOKEN_TYPE = "lakehouse_delegation"
DELEGATION_SCOPE = "lakehouse.delegate"
INTROSPECTION_SCOPE = "lakehouse.introspect"
ACCEPTED_PERMISSIONS = frozenset({"lakehouse.read", "lakehouse.write"})
MAX_LIFETIME_SECONDS = 300

# Stable error codes (response `detail.code`). Messages are fixed strings.
INVALID_SERVICE_TOKEN = "invalid_service_token"
SERVICE_NOT_ALLOWED = "service_not_allowed"
INVALID_INITIATING_TOKEN = "invalid_initiating_token"
ORGANIZATION_REQUIRED = "organization_required"
ORGANIZATION_MISMATCH = "organization_mismatch"
DELEGATION_CONTEXT_UNAVAILABLE = "delegation_context_unavailable"
INVALID_PERMISSION = "invalid_permission"
PERMISSION_DENIED = "permission_denied"

_MESSAGES = {
    INVALID_SERVICE_TOKEN: "Service authentication is invalid",
    SERVICE_NOT_ALLOWED: "Service is not allowed to use this capability",
    INVALID_INITIATING_TOKEN: "Initiating user token is invalid",
    ORGANIZATION_REQUIRED: "Organization context is required",
    ORGANIZATION_MISMATCH: "Organization does not match the initiating session",
    DELEGATION_CONTEXT_UNAVAILABLE: "Delegation context unavailable",
    INVALID_PERMISSION: "Unsupported delegated permission",
    PERMISSION_DENIED: "Delegated permission denied",
}


class LakehouseDelegationError(HTTPException):
    def __init__(self, status_code: int, code: str):
        headers = {"WWW-Authenticate": "Bearer"} if status_code == 401 else None
        super().__init__(status_code, detail={"code": code, "message": _MESSAGES[code]}, headers=headers)
        self.code = code


def lifetime_seconds() -> int:
    """Configured delegated-execution lifetime, hard-capped at 5 minutes (ADR §4)."""
    configured = settings.DELEGATED_EXECUTION_TOKEN_EXPIRE_MINUTES * 60
    return max(1, min(configured, MAX_LIFETIME_SECONDS))


def _client_is_active(client: OAuthClient | None) -> bool:
    if client is None or client.status != "active":
        return False
    return not (client.expires_at and client.expires_at < datetime.utcnow())


def _authenticate_service(db: Session, service_token: str | None, required_scope: str,
                          forbidden_scope: str, allowed_client_ids: frozenset[str]) -> tuple[dict, OAuthClient]:
    """Verify a client_credentials bearer and its live client record.

    401 for anything that is not a currently valid service credential
    (missing, malformed, expired, revoked, client disabled/expired, org
    mismatch). 403 `service_not_allowed` for an authenticated principal that
    may not use this capability: a user token, a client lacking
    `required_scope` (in the token *and* on the live client), a client
    that also holds `forbidden_scope` (credential separation, D-12), or a
    client that is not one of the configured service principals
    (`allowed_client_ids`: holding the scope alone is not enough, since an
    org-created client could hold it).
    503 propagates when revocation state is unavailable.
    """
    if not service_token:
        raise LakehouseDelegationError(401, INVALID_SERVICE_TOKEN)
    try:
        payload = decode_token(service_token)
    except Exception as exc:
        raise LakehouseDelegationError(401, INVALID_SERVICE_TOKEN) from exc
    if payload.get("type") != "access":
        raise LakehouseDelegationError(401, INVALID_SERVICE_TOKEN)
    try:
        assert_token_usable(payload, db)
    except HTTPException as exc:
        if exc.status_code == 503:
            raise
        raise LakehouseDelegationError(401, INVALID_SERVICE_TOKEN) from exc
    if payload.get("auth_method") != "client_credentials" or payload.get("sub") is not None:
        raise LakehouseDelegationError(403, SERVICE_NOT_ALLOWED)
    client = db.query(OAuthClient).filter(OAuthClient.client_id == payload.get("client_id")).first()
    if not _client_is_active(client):
        raise LakehouseDelegationError(401, INVALID_SERVICE_TOKEN)
    if str(payload.get("org_id")) != str(client.organization_id):
        raise LakehouseDelegationError(401, INVALID_SERVICE_TOKEN)
    token_scopes, current_scopes = set(payload.get("scopes") or []), set(client.scopes or [])
    if required_scope not in token_scopes or required_scope not in current_scopes:
        raise LakehouseDelegationError(403, SERVICE_NOT_ALLOWED)
    if forbidden_scope in token_scopes or forbidden_scope in current_scopes:
        raise LakehouseDelegationError(403, SERVICE_NOT_ALLOWED)
    if client.client_id not in allowed_client_ids:
        raise LakehouseDelegationError(403, SERVICE_NOT_ALLOWED)
    return payload, client


def authenticate_delegating_client(db: Session, service_token: str | None) -> tuple[dict, OAuthClient]:
    return _authenticate_service(db, service_token, DELEGATION_SCOPE, INTROSPECTION_SCOPE,
                                 settings.LAKEHOUSE_DELEGATE_CLIENT_IDS)


def authenticate_introspection_client(db: Session, service_token: str | None) -> tuple[dict, OAuthClient]:
    return _authenticate_service(db, service_token, INTROSPECTION_SCOPE, DELEGATION_SCOPE,
                                 settings.LAKEHOUSE_INTROSPECT_CLIENT_IDS)


def _initiating_identity(db: Session, token: str) -> tuple[dict, User]:
    """Only a currently usable *user access* token can initiate a delegation."""
    try:
        payload = decode_token(token)
    except Exception as exc:
        raise LakehouseDelegationError(401, INVALID_INITIATING_TOKEN) from exc
    if payload.get("type") != "access" or payload.get("auth_method") == "client_credentials":
        raise LakehouseDelegationError(401, INVALID_INITIATING_TOKEN)
    try:
        assert_token_usable(payload, db)
    except HTTPException as exc:
        if exc.status_code == 503:
            raise
        raise LakehouseDelegationError(401, INVALID_INITIATING_TOKEN) from exc
    try:
        user_id = int(payload["sub"])
    except (KeyError, TypeError, ValueError) as exc:
        raise LakehouseDelegationError(401, INVALID_INITIATING_TOKEN) from exc
    user = db.query(User).filter(User.id == user_id, User.status == "active").first()
    if user is None:
        raise LakehouseDelegationError(401, INVALID_INITIATING_TOKEN)
    return payload, user


def _resolve_organization_id(initiating: dict, requested: int | None) -> int:
    """The organization comes from the verified session when it carries one;
    a request may only restate it, never change it."""
    session_org = initiating.get("org_id")
    if session_org is not None:
        try:
            session_org = int(session_org)
        except (TypeError, ValueError) as exc:
            raise LakehouseDelegationError(401, INVALID_INITIATING_TOKEN) from exc
        if requested is not None and requested != session_org:
            raise LakehouseDelegationError(403, ORGANIZATION_MISMATCH)
        return session_org
    if requested is None:
        raise LakehouseDelegationError(400, ORGANIZATION_REQUIRED)
    return requested


def _active_membership(db: Session, user_id: int, organization_id: int) -> OrganizationMembership | None:
    org = db.query(Organization).filter(Organization.id == organization_id, Organization.status == "active").first()
    if org is None:
        return None
    return db.query(OrganizationMembership).filter(
        OrganizationMembership.user_id == user_id,
        OrganizationMembership.organization_id == organization_id,
        OrganizationMembership.status == "active",
    ).first()


def _validate_requested(permissions: list[str]) -> set[str]:
    requested = set(permissions or [])
    if not requested or not requested <= ACCEPTED_PERMISSIONS or any(not is_known_permission(p) for p in requested):
        raise LakehouseDelegationError(400, INVALID_PERMISSION)
    return requested


@dataclass(frozen=True)
class IssuedDelegation:
    token: str
    grant: DelegatedExecutionGrant
    expires_in: int


def issue(db: Session, *, service_payload: dict, client: OAuthClient, initiating_token: str,
          organization_id: int | None, permissions: list[str]) -> IssuedDelegation:
    """`service_payload`/`client` must come from authenticate_delegating_client()."""
    requested = _validate_requested(permissions)
    initiating, user = _initiating_identity(db, initiating_token)
    org_id = _resolve_organization_id(initiating, organization_id)
    membership = _active_membership(db, user.id, org_id)
    if membership is None:
        raise LakehouseDelegationError(403, DELEGATION_CONTEXT_UNAVAILABLE)
    client_permissions = set(service_payload.get("scopes") or []) & set(client.scopes or [])
    if not requested <= _user_permissions(user, membership) or not requested <= client_permissions:
        raise LakehouseDelegationError(403, PERMISSION_DENIED)

    delegation_id = str(uuid.uuid4())
    ttl = lifetime_seconds()
    issued_at = datetime.utcnow()
    grant = DelegatedExecutionGrant(
        delegation_id=delegation_id, client_id=client.client_id, user_id=user.id, organization_id=org_id,
        permissions=sorted(requested), audience=LAKEHOUSE_AUDIENCE,
        expires_at=issued_at + timedelta(seconds=ttl),
    )
    # Sign before committing, so a signing failure leaves no orphan grant row.
    token = create_lakehouse_delegation_token(
        client_id=client.client_id, user_id=user.id, organization_id=org_id, permissions=sorted(requested),
        delegation_id=delegation_id, issued_at=issued_at, lifetime_seconds=ttl,
    )
    db.add(grant)
    db.commit()
    return IssuedDelegation(token=token, grant=grant, expires_in=ttl)


# --- introspection ---------------------------------------------------------

# Failure categories for logs/metrics only; never returned to the caller,
# whose answer for every invalid token is the same `{"valid": false}`.
class Invalid(Exception):
    def __init__(self, category: str, delegation_id: str | None = None):
        super().__init__(category)
        self.category = category
        self.delegation_id = delegation_id


def _claims(token: str) -> dict:
    if not isinstance(token, str) or not token or len(token) > 8192:
        raise Invalid("malformed")
    try:
        payload = decode_token_for_audience(token, LAKEHOUSE_AUDIENCE)
    except Exception as exc:
        raise Invalid("signature_or_claims") from exc
    # jose checks `aud` only when present and iss is opportunistic in
    # decode_token_for_audience; both are mandatory here.
    if payload.get("aud") != LAKEHOUSE_AUDIENCE:
        raise Invalid("audience")
    if payload.get("iss") != settings.JWT_ISSUER:
        raise Invalid("issuer")
    if payload.get("type") != TOKEN_TYPE:
        raise Invalid("type")
    delegation_id = payload.get("delegation_id")
    if not isinstance(delegation_id, str) or not delegation_id or payload.get("jti") != delegation_id:
        raise Invalid("delegation_id")
    if "email" in payload:
        raise Invalid("unexpected_claims", delegation_id)
    for key in ("sub", "client_id"):
        if not isinstance(payload.get(key), str) or not payload.get(key):
            raise Invalid("missing_claims", delegation_id)
    if not isinstance(payload.get("org_id"), int) or isinstance(payload.get("org_id"), bool):
        raise Invalid("missing_claims", delegation_id)
    perms = payload.get("permissions")
    if (not isinstance(perms, list) or not perms or any(not isinstance(p, str) for p in perms)
            or not set(perms) <= ACCEPTED_PERMISSIONS or len(set(perms)) != len(perms)):
        raise Invalid("permissions", delegation_id)
    iat, exp = payload.get("iat"), payload.get("exp")
    if not isinstance(iat, int) or not isinstance(exp, int) or exp - iat > MAX_LIFETIME_SECONDS or exp <= iat:
        raise Invalid("lifetime", delegation_id)
    return payload


def introspect(db: Session, token: str) -> dict:
    """Returns the verified identity of a valid delegation, or raises
    `Invalid` (caller answers `{"valid": false}`). Revocation-state outage
    raises HTTPException(503) and must not be turned into an answer."""
    payload = _claims(token)
    delegation_id = payload["delegation_id"]
    try:
        assert_token_usable(payload, db)
    except HTTPException as exc:
        if exc.status_code == 503:
            raise
        raise Invalid("revoked_or_inactive_user", delegation_id) from exc

    grant = db.query(DelegatedExecutionGrant).filter(DelegatedExecutionGrant.delegation_id == delegation_id).first()
    if grant is None:
        raise Invalid("unknown_delegation", delegation_id)
    if grant.revoked_at is not None:
        raise Invalid("revoked", delegation_id)
    if grant.expires_at < datetime.utcnow():
        raise Invalid("expired", delegation_id)
    if (grant.audience != LAKEHOUSE_AUDIENCE or grant.client_id != payload["client_id"]
            or str(grant.user_id) != payload["sub"] or grant.organization_id != payload["org_id"]
            or sorted(grant.permissions or []) != sorted(payload["permissions"])):
        raise Invalid("grant_mismatch", delegation_id)

    client = db.query(OAuthClient).filter(OAuthClient.client_id == grant.client_id).first()
    if not _client_is_active(client):
        raise Invalid("client_inactive", delegation_id)
    client_scopes = set(client.scopes or [])
    if (DELEGATION_SCOPE not in client_scopes or INTROSPECTION_SCOPE in client_scopes
            or client.client_id not in settings.LAKEHOUSE_DELEGATE_CLIENT_IDS):
        raise Invalid("client_not_allowed", delegation_id)
    if not set(grant.permissions) <= client_scopes:
        raise Invalid("client_scope_removed", delegation_id)
    user = db.query(User).filter(User.id == grant.user_id, User.status == "active").first()
    if user is None:
        raise Invalid("user_inactive", delegation_id)
    membership = _active_membership(db, grant.user_id, grant.organization_id)
    if membership is None:
        raise Invalid("membership_or_org_inactive", delegation_id)
    if not set(grant.permissions) <= _user_permissions(user, membership):
        raise Invalid("user_permission_removed", delegation_id)

    return {
        "client_id": grant.client_id, "user_id": str(grant.user_id),
        "organization_id": str(grant.organization_id), "permissions": sorted(grant.permissions),
        "delegation_id": delegation_id, "audience": LAKEHOUSE_AUDIENCE, "token_type": TOKEN_TYPE,
        "expires_at": int(payload["exp"]),
    }
