"""
OmniBioAI app.services.operator_cli_common.

Purpose:
    Checks shared by the operator commands that run inside the Auth
    container with a self-asserted actor (scripts/create_local_user.py,
    scripts/assign_role.py). None of them writes.

    The actor is whoever can run the command and names an email; nothing
    authenticates it. It is checked to be an active platform admin, and role
    resolution is stricter than the API's platform-admin path: a role
    carrying any platform-wide, service-only or unregistered permission is
    refused.

Author:
    Manish Kumar <manish@omnibioai.org>
"""
from collections.abc import Iterable

from sqlalchemy.orm import Session

from app.core.permission_names import is_known_permission
from app.db.models import Organization, User
from app.rbac import MANAGE_ALL_ORGS
from app.services import role_service

ACTOR_ASSERTION = "self_asserted_cli"
CLI_METHOD = "admin_cli"

# #110: an org grant of lakehouse.write must come with workflow.execute.
LAKEHOUSE_WRITE = "lakehouse.write"
WORKFLOW_EXECUTE = "workflow.execute"


class OperatorValidationError(Exception):
    """A refusal before any write."""


def resolve_actor(db: Session, actor_email: str) -> User:
    actor = db.query(User).filter(User.email == (actor_email or "").strip()).first()
    if actor is None or actor.status != "active":
        raise OperatorValidationError("Actor is not an existing active user")
    if MANAGE_ALL_ORGS not in role_service.permissions_for_roles(actor.roles):
        raise OperatorValidationError(f"Actor does not hold the platform-admin permission {MANAGE_ALL_ORGS}")
    return actor


def resolve_org(db: Session, org_id: int) -> Organization:
    org = db.query(Organization).filter(Organization.id == org_id).first()
    if org is None:
        raise OperatorValidationError(f"Organization {org_id} does not exist")
    if org.status != "active":
        raise OperatorValidationError(f"Organization {org_id} is not active")
    return org


def check_write_requires_execute(permissions: Iterable[str]) -> None:
    permissions = set(permissions)
    if LAKEHOUSE_WRITE in permissions and WORKFLOW_EXECUTE not in permissions:
        raise OperatorValidationError(f"{LAKEHOUSE_WRITE} requires {WORKFLOW_EXECUTE} in the same membership")


def resolve_roles(
    db: Session, role_names: list[str], org: Organization, actor: User, *, org_scoped_only: bool = False,
) -> list:
    """Resolve role names in `org`'s catalog and refuse any role the
    command must not grant. With org_scoped_only, a platform-wide role
    (organization_id NULL) is refused even when its permissions would pass.
    The write => execute check is the caller's: its scope differs."""
    if not role_names:
        raise OperatorValidationError("At least one --role is required")
    if len(set(role_names)) != len(role_names):
        raise OperatorValidationError("Duplicate --role")
    try:
        # The actor was checked to be a platform admin, so this does not
        # take the org-manager refusal path (which would write a
        # ROLE_ASSIGNMENT_DENIED row and commit). The stricter check below
        # replaces it.
        roles = role_service.resolve_roles_for_org(
            db, role_names, org.id, caller_is_platform_admin=True, actor_user_id=actor.id,
        )
    except ValueError as exc:
        raise OperatorValidationError(str(exc)) from exc

    for role in roles:
        if org_scoped_only and role.organization_id != org.id:
            raise OperatorValidationError(
                f"Role {role.name!r} is platform-wide; this command assigns roles of organization {org.id} only"
            )
        perms = {p.name for p in role.permissions}
        forbidden = perms & role_service.ORG_FORBIDDEN_PERMISSIONS
        unknown = {p for p in perms if not is_known_permission(p)}
        if forbidden or unknown:
            raise OperatorValidationError(
                f"Role {role.name!r} carries permissions this command cannot grant: "
                f"{', '.join(sorted(forbidden | unknown))}"
            )
    return roles
