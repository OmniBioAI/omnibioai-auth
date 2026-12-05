#!/usr/bin/env python3
"""Add org-scoped roles to an EXISTING user's ACTIVE membership in one
organization (#114). No HTTP surface: run it inside the Auth container,
which already holds the DB connection.

    docker exec -i <auth container> python -m scripts.assign_role \\
      --user-email <existing user> --org-id <id> --role <org role> [--role ...] \\
      --actor-email <platform admin email> [--dry-run]

It only adds: it never removes or replaces a role, never creates a
membership and never touches global roles. The actor may be the target
user (a platform admin granting a role to themselves); the HTTP routes
refuse that, this command records it with self_grant true.

Refusals (nothing is written): the target user is missing or not active;
the user has no membership in the org, or it is not active; the org is
missing or not active; the actor is not an active user holding
manage_all_orgs; a role is unknown, belongs to another org, is
platform-wide, or carries a platform-wide, service-only or unregistered
permission; the membership's resulting permissions would include
lakehouse.write without workflow.execute.

A role the membership already has is reported as already assigned and
skipped; when all of them are, nothing is written. Otherwise the roles and
the audit rows (one role_assigned per added role, and one
organization_membership_changed with reason admin_cli_role_assigned, all
with actor_assertion self_asserted_cli and self_grant) are written in one
transaction. --dry-run runs everything, prints the result and rolls back.

Exit codes: 0 assigned, nothing to do, or dry run passed; 2 usage;
4 validation; 1 unexpected error (rolled back).

Undo (existing supported path; removing a role is never self-guarded):
    DELETE /orgs/{org}/members/{user id}/roles/{role id}
(The name-based DELETE /organizations/{org}/members/{user id}/roles/{name}
resolves platform-wide role names only, so it cannot remove an org role.)
"""

import argparse
import getpass
import json
import sys
from pathlib import Path

# See scripts/verify_schema.py: make this repo's own app/ win on sys.path.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

EXIT_OK = 0
EXIT_UNEXPECTED = 1
EXIT_USAGE = 2
EXIT_VALIDATION = 4

USAGE_ERROR_MESSAGE = "usage error; see --help"


class _Parser(argparse.ArgumentParser):
    """Never echo argv on a usage error (same parser as create_local_user):
    stock argparse quotes unrecognized arguments, and stderr can end up in
    logs."""

    def error(self, message):  # noqa: ARG002 - message deliberately dropped
        self.exit(EXIT_USAGE, f"{self.prog}: {USAGE_ERROR_MESSAGE}\n")


def build_parser() -> argparse.ArgumentParser:
    # allow_abbrev=False: only the exact option names are accepted.
    parser = _Parser(
        prog="assign_role",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        allow_abbrev=False,
    )
    parser.add_argument("--user-email", required=True)
    parser.add_argument("--org-id", type=int, required=True)
    parser.add_argument("--role", action="append", required=True, dest="roles", metavar="ROLE")
    parser.add_argument("--actor-email", required=True)
    parser.add_argument("--dry-run", action="store_true", help="Validate and show the result; write nothing.")
    return parser


def _host_user() -> str | None:
    try:
        return getpass.getuser()
    except Exception:
        return None


def main(argv=None, *, session_factory=None) -> int:
    args = build_parser().parse_args(argv)

    from app.services.role_assignment_service import RoleAssignmentValidationError, assign_org_roles

    if session_factory is None:
        from app.db.session import SessionLocal as session_factory

    db = session_factory()
    try:
        try:
            result = assign_org_roles(
                db, user_email=args.user_email, org_id=args.org_id, role_names=args.roles,
                actor_email=args.actor_email, host_user=_host_user(),
            )
        except RoleAssignmentValidationError as exc:
            db.rollback()
            print(f"assign_role: refused: {exc}", file=sys.stderr)
            return EXIT_VALIDATION
        except Exception as exc:
            db.rollback()
            # Type only: an unexpected exception's text is not vetted.
            print(f"assign_role: unexpected error ({type(exc).__name__}); rolled back", file=sys.stderr)
            return EXIT_UNEXPECTED

        if args.dry_run or not result.roles_added:
            db.rollback()
        else:
            try:
                db.commit()
            except Exception as exc:
                db.rollback()
                print(f"assign_role: commit failed ({type(exc).__name__}); rolled back", file=sys.stderr)
                return EXIT_UNEXPECTED
    finally:
        db.close()

    if args.dry_run:
        mode = "dry_run"
    elif result.roles_added:
        mode = "assigned"
    else:
        mode = "nothing_to_do"
    out = {
        "mode": mode,
        "user_id": result.user_id,
        "membership_id": result.membership_id,
        "organization_id": result.organization_id,
        "self_grant": result.self_grant,
        "roles_added": result.roles_added,
        "roles_already_assigned": result.roles_already_assigned,
        "roles_before": result.roles_before,
        "roles_after": result.roles_after,
        "effective_org_permissions_before": result.effective_permissions_before,
        "effective_org_permissions_after": result.effective_permissions_after,
        "audit_events": result.audit_event_types,
    }
    print(json.dumps(out, indent=2))
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
