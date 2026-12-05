"""
OmniBioAI app.services.role_assignment_service.

Purpose:
    Operator path for adding org-scoped roles to an EXISTING user's ACTIVE
    membership (#114). Used by scripts/assign_role.py; deliberately has no
    HTTP route.

    It only adds: it never removes or replaces a role, never creates a
    membership and never touches global roles. Every check runs before the
    first write, and the role rows and audit rows are written in one
    transaction that the caller commits or rolls back (dry run).

    The actor is self-asserted (see operator_cli_common) and may be the
    target user: this is the operator path the HTTP self-grant guard
    deliberately does not offer. Every audit row records actor_assertion
    "self_asserted_cli" and whether it was a self-grant.

Author:
    Manish Kumar <manish@omnibioai.org>
"""
from dataclasses import dataclass, field

from sqlalchemy.orm import Session

from app.db.models import OrganizationMembership, User
from app.services import audit_service, role_service
from app.services.audit_service import AuditEventType
from app.services.operator_cli_common import (
    ACTOR_ASSERTION,
    CLI_METHOD,
    OperatorValidationError,
    check_write_requires_execute,
    resolve_actor,
    resolve_org,
    resolve_roles,
)

MEMBERSHIP_REASON = "admin_cli_role_assigned"


class RoleAssignmentValidationError(OperatorValidationError):
    """Any refusal before a write (CLI exit 4)."""


@dataclass
class RoleAssignmentResult:
    user_id: int
    membership_id: int
    organization_id: int
    self_grant: bool
    roles_added: list[str]
    roles_already_assigned: list[str]
    roles_before: list[str]
    roles_after: list[str]
    effective_permissions_before: list[str]
    effective_permissions_after: list[str]
    audit_event_types: list[str] = field(default_factory=list)


def _resolve_target(db: Session, user_email: str) -> User:
    user = db.query(User).filter(User.email == (user_email or "").strip()).first()
    if user is None:
        raise RoleAssignmentValidationError("Target user does not exist")
    if user.status != "active":
        raise RoleAssignmentValidationError("Target user is not active")
    return user


def _resolve_membership(db: Session, user: User, org_id: int) -> OrganizationMembership:
    membership = db.query(OrganizationMembership).filter(
        OrganizationMembership.user_id == user.id, OrganizationMembership.organization_id == org_id,
    ).first()
    if membership is None:
        raise RoleAssignmentValidationError(f"Target user has no membership in organization {org_id}")
    if membership.status != "active":
        raise RoleAssignmentValidationError(f"Target user's membership in organization {org_id} is not active")
    return membership


def assign_org_roles(
    db: Session,
    *,
    user_email: str,
    org_id: int,
    role_names: list[str],
    actor_email: str,
    host_user: str | None = None,
) -> RoleAssignmentResult:
    """Validate everything, then stage the writes on `db` without committing.

    The caller commits (apply) or rolls back (dry run, or any exception).
    Roles the membership already has are reported and skipped; when every
    role is already there nothing is staged.
    """
    try:
        org = resolve_org(db, org_id)
        actor = resolve_actor(db, actor_email)
        user = _resolve_target(db, user_email)
        membership = _resolve_membership(db, user, org.id)
        roles = resolve_roles(db, role_names, org, actor, org_scoped_only=True)
    except RoleAssignmentValidationError:
        raise
    except OperatorValidationError as exc:
        raise RoleAssignmentValidationError(str(exc)) from None

    existing = list(membership.roles)
    existing_ids = {r.id for r in existing}
    new_roles = [r for r in roles if r.id not in existing_ids]
    after = existing + new_roles

    effective_before = role_service.permissions_for_roles(existing)
    effective_after = role_service.permissions_for_roles(after)
    try:
        check_write_requires_execute(effective_after)
    except OperatorValidationError as exc:
        raise RoleAssignmentValidationError(str(exc)) from None

    roles_before = sorted(r.name for r in existing)
    roles_after = sorted(r.name for r in after)
    added = sorted(r.name for r in new_roles)
    self_grant = actor.id == user.id
    audit_types: list[str] = []

    if new_roles:
        metadata = {"method": CLI_METHOD, "actor_assertion": ACTOR_ASSERTION, "self_grant": self_grant}
        if host_user:
            metadata["host_user"] = host_user
        membership.roles.extend(new_roles)
        db.flush()
        # One ROLE_ASSIGNED per role, the shape org_service.add_member_role uses.
        for name in added:
            audit_service.log_event(
                db, AuditEventType.ROLE_ASSIGNED, actor_user_id=actor.id, target_user_id=user.id,
                organization_id=org.id, resource_type="organization_membership_roles", resource_id=membership.id,
                after_state={"role": name}, metadata=dict(metadata), commit=False,
            )
        audit_service.log_event(
            db, AuditEventType.ORG_MEMBERSHIP_CHANGED, actor_user_id=actor.id, target_user_id=user.id,
            organization_id=org.id, resource_type="organization_membership", resource_id=membership.id,
            before_state={"roles": roles_before}, after_state={"roles": roles_after},
            metadata={**metadata, "reason": MEMBERSHIP_REASON}, commit=False,
        )
        audit_types = [AuditEventType.ROLE_ASSIGNED] * len(added) + [AuditEventType.ORG_MEMBERSHIP_CHANGED]

    return RoleAssignmentResult(
        user_id=user.id,
        membership_id=membership.id,
        organization_id=org.id,
        self_grant=self_grant,
        roles_added=added,
        roles_already_assigned=sorted(r.name for r in roles if r.id in existing_ids),
        roles_before=roles_before,
        roles_after=roles_after,
        effective_permissions_before=sorted(effective_before),
        effective_permissions_after=sorted(effective_after),
        audit_event_types=audit_types,
    )
