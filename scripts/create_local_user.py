#!/usr/bin/env python3
"""Create a local account with an ACTIVE membership in one organization,
for deployments without email delivery (#111). No HTTP surface: run it
inside the Auth container, which already holds the DB connection.

    docker exec -i <auth container> python -m scripts.create_local_user \\
      --email <email> --org-id <id> --role <org role> [--role ...] \\
      --actor-email <platform admin email> --password-stdin [--dry-run] \\
      < <0600 password file>

Password input: --password-stdin reads one line from stdin (one trailing
newline is stripped), or, without it and on a TTY, an interactive prompt.
There is no option that takes the password on the command line.

Refusals (nothing is written): EMAIL_MFA_ENABLED is true; the password
fails the /auth/register policy; the email exists; the org is missing or
not active; the actor is not an active user holding manage_all_orgs; a
role is unknown, belongs to another org, or carries a platform-wide,
service-only or unregistered permission; the roles grant lakehouse.write
without workflow.execute.

The user, the membership and the audit rows (user_created,
organization_membership_changed with reason admin_created, and one
role_assigned per role, all with actor_assertion self_asserted_cli) are
written in one transaction. --dry-run runs everything, prints the result
and rolls back.

Exit codes: 0 created (or dry run passed); 2 usage; 3 email already
exists; 4 validation; 1 unexpected error (rolled back).

Undo (existing supported paths):
    PATCH  /platform/users/{id}  {"status": "suspended", "reason": "..."}
    DELETE /organizations/{org}/members/{id}/roles/{role}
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
EXIT_CONFLICT = 3
EXIT_VALIDATION = 4

USAGE_ERROR_MESSAGE = "usage error; no password option exists; see --help"


class _Parser(argparse.ArgumentParser):
    """Never echo argv on a usage error: a mistyped `--password <value>`
    would otherwise be printed (stock argparse quotes unrecognized
    arguments), and stderr can end up in logs."""

    def error(self, message):  # noqa: ARG002 - message deliberately dropped
        self.exit(EXIT_USAGE, f"{self.prog}: {USAGE_ERROR_MESSAGE}\n")


def build_parser() -> argparse.ArgumentParser:
    # allow_abbrev=False: otherwise `--password` would be accepted as an
    # abbreviation of --password-stdin and a value could land in argv.
    parser = _Parser(
        prog="create_local_user",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        allow_abbrev=False,
    )
    parser.add_argument("--email", required=True)
    parser.add_argument("--org-id", type=int, required=True)
    parser.add_argument("--role", action="append", required=True, dest="roles", metavar="ROLE")
    parser.add_argument("--actor-email", required=True)
    parser.add_argument("--password-stdin", action="store_true", help="Read the password as one line from stdin.")
    parser.add_argument("--dry-run", action="store_true", help="Validate and show the result; write nothing.")
    return parser


def read_password(from_stdin: bool, stdin=None) -> str | None:
    """None means no usable input mode (a usage error)."""
    stdin = stdin if stdin is not None else sys.stdin
    if from_stdin:
        line = stdin.readline()
        if line.endswith("\n"):
            line = line[:-1]
            if line.endswith("\r"):
                line = line[:-1]
        return line
    if not stdin.isatty():
        return None
    first = getpass.getpass("Password: ")
    if first != getpass.getpass("Repeat password: "):
        print("Passwords do not match", file=sys.stderr)
        return None
    return first


def _host_user() -> str | None:
    try:
        return getpass.getuser()
    except Exception:
        return None


def main(argv=None, *, session_factory=None, stdin=None) -> int:
    args = build_parser().parse_args(argv)

    password = read_password(args.password_stdin, stdin)
    if password is None:
        print(f"create_local_user: {USAGE_ERROR_MESSAGE}", file=sys.stderr)
        return EXIT_USAGE

    from app.services.local_user_service import LocalUserConflict, LocalUserValidationError, create_local_user

    if session_factory is None:
        from app.db.session import SessionLocal as session_factory

    db = session_factory()
    try:
        try:
            result = create_local_user(
                db, email=args.email, password=password, org_id=args.org_id, role_names=args.roles,
                actor_email=args.actor_email, host_user=_host_user(),
            )
        except LocalUserConflict as exc:
            db.rollback()
            print(f"create_local_user: conflict: {exc}", file=sys.stderr)
            return EXIT_CONFLICT
        except LocalUserValidationError as exc:
            db.rollback()
            print(f"create_local_user: refused: {exc}", file=sys.stderr)
            return EXIT_VALIDATION
        except Exception as exc:
            db.rollback()
            # Type only: an unexpected exception's text is not vetted.
            print(f"create_local_user: unexpected error ({type(exc).__name__}); rolled back", file=sys.stderr)
            return EXIT_UNEXPECTED

        if args.dry_run:
            db.rollback()
        else:
            try:
                db.commit()
            except Exception as exc:
                db.rollback()
                print(f"create_local_user: commit failed ({type(exc).__name__}); rolled back", file=sys.stderr)
                return EXIT_UNEXPECTED
    finally:
        db.close()

    out = {
        "mode": "dry_run" if args.dry_run else "created",
        "user_id": None if args.dry_run else result.user_id,
        "membership_id": None if args.dry_run else result.membership_id,
        "email": result.email,
        "organization_id": result.organization_id,
        "membership_status": "active",
        "roles": result.roles,
        "effective_org_permissions": result.effective_permissions,
        "audit_events": result.audit_event_types,
    }
    print(json.dumps(out, indent=2))
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
