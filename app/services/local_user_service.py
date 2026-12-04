"""
OmniBioAI app.services.local_user_service.

Purpose:
    Operator path for creating a local account that is an ACTIVE member of
    one organization, without email delivery (#111). Used by
    scripts/create_local_user.py; deliberately has no HTTP route.

    Every check runs before the first write, and the user, membership and
    audit rows are written in one transaction that the caller commits or
    rolls back (dry run). The password is validated and hashed here and
    never appears in a return value, an exception message or audit data.

    The actor is self-asserted: whoever can run the command inside the Auth
    container names it, and nothing authenticates it. It is checked to be an
    active platform admin and recorded with actor_assertion
    "self_asserted_cli". Because of that, role resolution is stricter than
    the API's platform-admin path: a role carrying any platform-wide,
    service-only or unregistered permission is refused.

Author:
    Manish Kumar <manish@omnibioai.org>
"""
from dataclasses import dataclass, field
from datetime import datetime

from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.password_policy import PasswordPolicyError, validate_new_password
from app.core.permission_names import is_known_permission
from app.core.security import hash_password
from app.db.models import Organization, OrganizationMembership, User
from app.rbac import MANAGE_ALL_ORGS
from app.services import audit_service, role_service
from app.services.audit_service import AuditEventType

ACTOR_ASSERTION = "self_asserted_cli"
CREATION_METHOD = "admin_cli"
MEMBERSHIP_REASON = "admin_created"

# #110: an org grant of lakehouse.write must come with workflow.execute.
LAKEHOUSE_WRITE = "lakehouse.write"
WORKFLOW_EXECUTE = "workflow.execute"


class LocalUserError(Exception):
    """Base class. Messages never contain the password."""


class LocalUserConflict(LocalUserError):
    """The email is already taken (CLI exit 3)."""


class LocalUserValidationError(LocalUserError):
    """Any other refusal before a write (CLI exit 4)."""


@dataclass
class LocalUserResult:
    user_id: int
    membership_id: int
    email: str
    organization_id: int
    roles: list[str]
    effective_permissions: list[str]
    audit_event_types: list[str] = field(default_factory=list)


def _validate_email(email: str) -> str:
    email = (email or "").strip()
    local, sep, domain = email.partition("@")
    if not sep or not local or not domain or "@" in domain or any(c.isspace() for c in email):
        raise LocalUserValidationError("Invalid email address")
    return email


def _resolve_actor(db: Session, actor_email: str) -> User:
    actor = db.query(User).filter(User.email == (actor_email or "").strip()).first()
    if actor is None or actor.status != "active":
        raise LocalUserValidationError("Actor is not an existing active user")
    if MANAGE_ALL_ORGS not in role_service.permissions_for_roles(actor.roles):
        raise LocalUserValidationError(f"Actor does not hold the platform-admin permission {MANAGE_ALL_ORGS}")
    return actor


def _resolve_org(db: Session, org_id: int) -> Organization:
    org = db.query(Organization).filter(Organization.id == org_id).first()
    if org is None:
        raise LocalUserValidationError(f"Organization {org_id} does not exist")
    if org.status != "active":
        raise LocalUserValidationError(f"Organization {org_id} is not active")
    return org


def _resolve_roles(db: Session, role_names: list[str], org: Organization, actor: User) -> list:
    if not role_names:
        raise LocalUserValidationError("At least one --role is required")
    if len(set(role_names)) != len(role_names):
        raise LocalUserValidationError("Duplicate --role")
    try:
        # The actor was checked to be a platform admin, so this does not
        # take the org-manager refusal path (which would write a
        # ROLE_ASSIGNMENT_DENIED row and commit). The stricter check below
        # replaces it.
        roles = role_service.resolve_roles_for_org(
            db, role_names, org.id, caller_is_platform_admin=True, actor_user_id=actor.id,
        )
    except ValueError as exc:
        raise LocalUserValidationError(str(exc)) from exc

    for role in roles:
        perms = {p.name for p in role.permissions}
        forbidden = perms & role_service.ORG_FORBIDDEN_PERMISSIONS
        unknown = {p for p in perms if not is_known_permission(p)}
        if forbidden or unknown:
            raise LocalUserValidationError(
                f"Role {role.name!r} carries permissions this command cannot grant: "
                f"{', '.join(sorted(forbidden | unknown))}"
            )

    effective = role_service.permissions_for_roles(roles)
    if LAKEHOUSE_WRITE in effective and WORKFLOW_EXECUTE not in effective:
        raise LocalUserValidationError(f"{LAKEHOUSE_WRITE} requires {WORKFLOW_EXECUTE} in the same membership")
    return roles


def create_local_user(
    db: Session,
    *,
    email: str,
    password: str,
    org_id: int,
    role_names: list[str],
    actor_email: str,
    host_user: str | None = None,
) -> LocalUserResult:
    """Validate everything, then stage the writes on `db` without committing.

    The caller commits (apply) or rolls back (dry run, or any exception).
    """
    if settings.EMAIL_MFA_ENABLED:
        raise LocalUserValidationError(
            "EMAIL_MFA_ENABLED is true: a new account would depend on email delivery; use the invitation flow"
        )

    email = _validate_email(email)
    try:
        validate_new_password(password, email=email)
    except PasswordPolicyError as exc:
        raise LocalUserValidationError(f"Password rejected by policy ({exc.reason})") from None

    if db.query(User).filter(User.email == email).first() is not None:
        raise LocalUserConflict("A user with this email already exists")

    org = _resolve_org(db, org_id)
    actor = _resolve_actor(db, actor_email)
    roles = _resolve_roles(db, role_names, org, actor)
    role_list = sorted(r.name for r in roles)

    user = User(email=email, hashed_password=hash_password(password), status="active")
    db.add(user)
    db.flush()
    role_service.assign_default_role(db, user)

    membership = OrganizationMembership(
        organization_id=org.id,
        user_id=user.id,
        status="active",
        invited_by_user_id=actor.id,
        joined_at=datetime.utcnow(),
        roles=list(roles),
    )
    db.add(membership)
    db.flush()

    user_metadata = {"method": CREATION_METHOD, "email": email, "actor_assertion": ACTOR_ASSERTION}
    if host_user:
        user_metadata["host_user"] = host_user
    audit_service.log_event(
        db, AuditEventType.USER_CREATED, actor_user_id=actor.id, target_user_id=user.id,
        resource_type="user", resource_id=user.id,
        after_state={"status": user.status}, metadata=user_metadata, commit=False,
    )
    audit_service.log_event(
        db, AuditEventType.ORG_MEMBERSHIP_CHANGED, actor_user_id=actor.id, target_user_id=user.id,
        organization_id=org.id, resource_type="organization_membership", resource_id=membership.id,
        after_state={"status": membership.status, "roles": role_list},
        metadata={"reason": MEMBERSHIP_REASON, "actor_assertion": ACTOR_ASSERTION}, commit=False,
    )
    # One ROLE_ASSIGNED per role, the shape org_service.add_member_role uses.
    for name in role_list:
        audit_service.log_event(
            db, AuditEventType.ROLE_ASSIGNED, actor_user_id=actor.id, target_user_id=user.id,
            organization_id=org.id, resource_type="organization_membership_roles", resource_id=membership.id,
            after_state={"role": name}, metadata={"actor_assertion": ACTOR_ASSERTION}, commit=False,
        )

    return LocalUserResult(
        user_id=user.id,
        membership_id=membership.id,
        email=email,
        organization_id=org.id,
        roles=role_list,
        effective_permissions=sorted(role_service.permissions_for_roles(roles)),
        audit_event_types=[AuditEventType.USER_CREATED, AuditEventType.ORG_MEMBERSHIP_CHANGED]
        + [AuditEventType.ROLE_ASSIGNED] * len(role_list),
    )
