"""
OmniBioAI app.services.lakehouse_client_service.

Purpose:
    Operator path for creating the two OAuth clients Lakehouse delegation
    needs (#115): the Workbench (delegating) client "lakehouse-workbench"
    (lakehouse.delegate + lakehouse.read + lakehouse.write) and the
    introspection client "lakehouse-introspection" (lakehouse.introspect).
    Used by scripts/create_lakehouse_clients.py; deliberately has no HTTP
    route.

    Names and scope sets are fixed here, and only for them is the "scopes
    you hold" rule of POST /orgs/{org}/oauth-clients bypassed: the actor, a
    self-asserted platform admin (see operator_cli_common; #107 B-1 keeps
    service-only scopes platform-admin only), need not hold lakehouse.write
    in the org. Every check runs before the first write; the client rows
    and their oauth_client_created audit rows are staged in one transaction
    that the caller commits or rolls back (dry run). The plaintext secrets
    are returned to the caller only, never logged.

Author:
    Manish Kumar <manish@omnibioai.org>
"""
from dataclasses import dataclass, field

from sqlalchemy.orm import Session

from app.db.models import OAuthClient
from app.services import oauth_client_service
from app.services.operator_cli_common import (
    ACTOR_ASSERTION,
    CLI_METHOD,
    OperatorValidationError,
    resolve_actor,
    resolve_org,
)

GRANT_TYPE = "client_credentials"  # the only grant an OAuthClient has

# key -> (fixed name, fixed scopes); the key is the CLI's JSON key.
CLIENTS = {
    "introspection": ("lakehouse-introspection", ("lakehouse.introspect",)),
    "workbench": ("lakehouse-workbench", ("lakehouse.delegate", "lakehouse.read", "lakehouse.write")),
}


class LakehouseClientValidationError(OperatorValidationError):
    """Any refusal before a write (CLI exit 4)."""


class LakehouseClientConflict(Exception):
    """A client holding one of the names exists in the org, whatever its
    status (CLI exit 3). `existing` maps key -> {name, row_id, status}."""

    def __init__(self, existing: dict):
        super().__init__("A Lakehouse client name is already taken in this organization")
        self.existing = existing


@dataclass
class CreatedClient:
    row_id: int
    client_id: str
    name: str
    scopes: list[str]
    # Plaintext: the CLI prints it once in its --json object, nowhere else.
    client_secret: str = field(repr=False)


@dataclass
class LakehouseClientsResult:
    organization_id: int
    clients: dict  # key -> CreatedClient


def planned_clients() -> dict:
    return {key: {"name": name, "scopes": list(scopes), "grant_type": GRANT_TYPE}
            for key, (name, scopes) in CLIENTS.items()}


def create_lakehouse_clients(
    db: Session, *, org_id: int, actor_email: str, host_user: str | None = None,
) -> LakehouseClientsResult:
    """Validate everything, then stage both clients on `db` without committing.

    The caller commits (apply) or rolls back (dry run, or any exception).
    """
    try:
        org = resolve_org(db, org_id)
        actor = resolve_actor(db, actor_email)
    except OperatorValidationError as exc:
        raise LakehouseClientValidationError(str(exc)) from None

    # Any status: a revoked client keeps its name, so a rerun never makes a twin.
    existing = {}
    for key, (name, _) in CLIENTS.items():
        row = db.query(OAuthClient).filter(OAuthClient.organization_id == org.id, OAuthClient.name == name).first()
        if row is not None:
            existing[key] = {"name": name, "row_id": row.id, "status": row.status}
    if existing:
        raise LakehouseClientConflict(existing)

    metadata = {"method": CLI_METHOD, "actor_assertion": ACTOR_ASSERTION}
    if host_user:
        metadata["host_user"] = host_user

    created = {}
    for key, (name, scopes) in CLIENTS.items():
        # The bypass: caller_permissions is exactly this fixed scope set,
        # so create_oauth_client's registry check still runs and nothing
        # outside the set can be granted.
        client, secret = oauth_client_service.create_oauth_client(
            db, org.id, actor.id, name, list(scopes), set(scopes),
            extra_metadata=dict(metadata, lakehouse_client=key), commit=False,
        )
        created[key] = CreatedClient(
            row_id=client.id, client_id=client.client_id, name=client.name,
            scopes=list(client.scopes or []), client_secret=secret,
        )

    return LakehouseClientsResult(organization_id=org.id, clients=created)
