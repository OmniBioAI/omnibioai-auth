"""
OmniBioAI app.services.oauth_client_service.

Purpose:
    Defines create_oauth_client, list_oauth_clients, get_oauth_client and revoke_oauth_client for app.services.oauth_client_service.

Author:
    Manish Kumar <manish@omnibioai.org>
"""

import difflib
import hashlib
import secrets
from datetime import datetime

from sqlalchemy.orm import Session

from app.core.permission_names import REGISTRY, is_known_permission
from app.db.models import OAuthClient
from app.services import audit_service
from app.services.audit_service import AuditEventType

_CLIENT_ID_ALPHABET = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
_CLIENT_ID_LENGTH = 24
_CLIENT_ID_PREFIX = "omni_client_"

_SECRET_ALPHABET = _CLIENT_ID_ALPHABET
_SECRET_LENGTH = 40


def _generate_client_id() -> str:
    return _CLIENT_ID_PREFIX + "".join(
        secrets.choice(_CLIENT_ID_ALPHABET) for _ in range(_CLIENT_ID_LENGTH)
    )


def _generate_client_secret() -> str:
    return "".join(secrets.choice(_SECRET_ALPHABET) for _ in range(_SECRET_LENGTH))


def _hash_secret(secret: str) -> str:
    return hashlib.sha256(secret.encode()).hexdigest()


def create_oauth_client(
    db: Session,
    organization_id: int,
    creator_user_id: int,
    name: str,
    scopes: list[str],
    caller_permissions: set[str],
    *,
    extra_metadata: dict | None = None,
    commit: bool = True,
) -> tuple[OAuthClient, str]:
    """Returns (OAuthClient row, plaintext client_secret). The plaintext is
    never persisted -- only its sha256 hash is stored -- so this is the
    only moment the caller can see it. Mirrors apikey_service.create_api_key.

    `caller_permissions` gates what scopes can be granted: a client's
    scopes must never exceed what the issuing user themselves holds in
    this org, or OAuth clients become a privilege-escalation path, same
    reasoning as API keys.

    PR9: every scope must also be a name registered in the Permission
    Registry (app/core/permission_names.py) -- checked first, before the
    privilege check above, so a typo'd scope gets the more specific
    "unknown permission" message (with a nearest-match suggestion, same
    stdlib difflib approach role_service._validate_permission_names
    already established in PR6) rather than being folded into the
    unrelated "you don't hold this" message a garbage string would
    otherwise trigger there too (it can never be in caller_permissions
    either, since every real permission a caller can hold is already
    registry-valid by construction).

    `extra_metadata` is merged into the audit metadata; commit=False leaves
    the transaction to the caller (scripts/create_lakehouse_clients.py).
    """
    for scope in scopes:
        if not is_known_permission(scope):
            suggestions = difflib.get_close_matches(scope, REGISTRY.keys(), n=3, cutoff=0.6)
            if suggestions:
                raise ValueError(
                    f"Unknown service permission: {scope}. Did you mean: {', '.join(suggestions)}?"
                )
            raise ValueError(f"Unknown service permission: {scope}")

    invalid_scopes = set(scopes) - caller_permissions
    if invalid_scopes:
        raise ValueError(f"Cannot grant scopes you don't hold: {sorted(invalid_scopes)}")

    client_id = _generate_client_id()
    while db.query(OAuthClient).filter(OAuthClient.client_id == client_id).first():
        client_id = _generate_client_id()

    client_secret = _generate_client_secret()
    oauth_client = OAuthClient(
        organization_id=organization_id,
        created_by_user_id=creator_user_id,
        client_id=client_id,
        client_secret_hash=_hash_secret(client_secret),
        name=name,
        scopes=scopes,
        status="active",
        created_at=datetime.utcnow(),
    )
    db.add(oauth_client)
    db.flush()
    db.refresh(oauth_client)
    # PR11.4b: never client_secret (or its hash) in audit metadata.
    audit_service.log_event(
        db, AuditEventType.OAUTH_CLIENT_CREATED, actor_user_id=creator_user_id,
        organization_id=organization_id, resource_type="oauth_client", resource_id=oauth_client.id,
        after_state={"name": oauth_client.name, "scopes": oauth_client.scopes, "status": oauth_client.status},
        metadata={
            **(extra_metadata or {}),
            "client_id": oauth_client.client_id, "client_name": oauth_client.name, "scopes": oauth_client.scopes,
        },
        commit=False,
    )
    if commit:
        db.commit()
    return oauth_client, client_secret


def list_oauth_clients(db: Session, organization_id: int) -> list[OAuthClient]:
    return db.query(OAuthClient).filter(OAuthClient.organization_id == organization_id).all()


def get_oauth_client(db: Session, organization_id: int, client_id: int) -> OAuthClient | None:
    return (
        db.query(OAuthClient)
        .filter(OAuthClient.id == client_id, OAuthClient.organization_id == organization_id)
        .first()
    )


def revoke_oauth_client(
    db: Session, oauth_client: OAuthClient, reason: str | None = None, actor_user_id: int | None = None,
) -> OAuthClient:
    oauth_client.status = "revoked"
    oauth_client.revoked_at = datetime.utcnow()
    oauth_client.revoked_reason = reason
    db.flush()
    db.refresh(oauth_client)
    # PR11.4b. `actor_user_id` is a new, optional kwarg, same reasoning
    # as apikey_service.revoke_api_key -- see
    # docs/pr11-identity-audit-discovery.md §4b.
    audit_service.log_event(
        db, AuditEventType.OAUTH_CLIENT_REVOKED, actor_user_id=actor_user_id,
        organization_id=oauth_client.organization_id, resource_type="oauth_client", resource_id=oauth_client.id,
        before_state={"status": "active"}, after_state={"status": "revoked"},
        metadata={"client_id": oauth_client.client_id, "client_name": oauth_client.name, "scopes": oauth_client.scopes, "reason": reason},
        commit=False,
    )
    db.commit()
    return oauth_client


def verify_client_credentials(db: Session, client_id: str, client_secret: str) -> OAuthClient | None:
    """Looks up by the public client_id (not a hash of it -- client_id is
    not a secret, only client_secret is), then confirms the presented
    secret's hash matches. Returns None on any mismatch, revoked status,
    or expiry -- callers must not distinguish these cases in the response
    (RFC 6749 SS5.2: invalid_client covers all of them alike)."""
    oauth_client = db.query(OAuthClient).filter(OAuthClient.client_id == client_id).first()
    if not oauth_client or oauth_client.status != "active":
        return None
    if oauth_client.expires_at and oauth_client.expires_at < datetime.utcnow():
        return None
    if oauth_client.client_secret_hash != _hash_secret(client_secret):
        return None
    return oauth_client


def mark_used(db: Session, oauth_client: OAuthClient) -> None:
    oauth_client.last_used_at = datetime.utcnow()
    db.add(oauth_client)
    db.commit()
