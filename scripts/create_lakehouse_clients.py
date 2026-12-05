#!/usr/bin/env python3
"""Create the two OAuth clients Lakehouse delegation needs, in one
organization (#115). No HTTP surface: run it inside the Auth container,
which already holds the DB connection, with stdout redirected on the host
into a new 0600 file:

    (umask 077; docker exec <auth container> python -m scripts.create_lakehouse_clients \\
      --org-id <id> --actor-email <platform admin email> --json > <new file>)

Clients (names, scopes and grant type are fixed; there is no option for
them):
    workbench      lakehouse-workbench      lakehouse.delegate lakehouse.read lakehouse.write
    introspection  lakehouse-introspection  lakehouse.introspect
Both use grant type client_credentials. The actor need not hold these
scopes in the org: the HTTP route's "scopes you hold" rule is bypassed for
exactly these two sets.

Output: a real run requires --json and refuses (exit 2) when stdout is a
terminal, so the secrets never land on a screen. stdout is then exactly one
JSON object with each client's row_id, client_id, client_secret, scopes,
name and grant_type; it is valid only when the exit code is 0. Messages go
to stderr and never contain a secret. --dry-run writes nothing and prints
the planned clients without secrets (a terminal is fine).

Refusals (nothing is written): the org is missing or not active; the actor
is not an active user holding manage_all_orgs (an org_admin is refused); a
client named lakehouse-workbench or lakehouse-introspection exists in the
org, whatever its status (exit 3; stdout lists names, row ids and status).

Both clients and their audit rows (oauth_client_created, with method
admin_cli and actor_assertion self_asserted_cli) are written in one
transaction; secrets are stored as sha256 like every client. The JSON is
written and flushed before the commit, so a failed write leaves nothing
created.

Exit codes: 0 created (or dry run passed); 2 usage, no --json, or stdout is
a terminal; 3 a name is taken; 4 validation; 1 unexpected error (rolled
back).

Afterwards list the client_ids in LAKEHOUSE_DELEGATE_CLIENT_IDS (workbench)
and LAKEHOUSE_INTROSPECT_CLIENT_IDS (introspection). Undo (revoke):
DELETE /orgs/{org}/oauth-clients/{row_id}.
"""

import argparse
import getpass
import json
import os
import sys
from pathlib import Path

# See scripts/verify_schema.py: make this repo's own app/ win on sys.path.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

EXIT_OK = 0
EXIT_UNEXPECTED = 1
EXIT_USAGE = 2
EXIT_CONFLICT = 3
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
        prog="create_lakehouse_clients",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        allow_abbrev=False,
    )
    parser.add_argument("--org-id", type=int, required=True)
    parser.add_argument("--actor-email", required=True, help="An active platform admin (manage_all_orgs).")
    parser.add_argument("--dry-run", action="store_true", help="Validate and show the plan; write nothing.")
    parser.add_argument("--json", action="store_true",
                        help="Required for a real run: print one JSON object with the secrets to stdout "
                             "(refused when stdout is a terminal).")
    return parser


def _stdout_is_tty() -> bool:
    return os.isatty(1)


def _host_user() -> str | None:
    try:
        return getpass.getuser()
    except Exception:
        return None


def _emit(obj: dict, out) -> None:
    out.write(json.dumps(obj) + "\n")
    out.flush()


def main(argv=None, *, session_factory=None, stdout=None) -> int:
    args = build_parser().parse_args(argv)
    stdout = stdout if stdout is not None else sys.stdout

    if not args.dry_run:
        if not args.json:
            print("create_lakehouse_clients: a real run requires --json (secrets go to stdout only)",
                  file=sys.stderr)
            return EXIT_USAGE
        if _stdout_is_tty():
            print("create_lakehouse_clients: stdout is a terminal; redirect it into a new 0600 file",
                  file=sys.stderr)
            return EXIT_USAGE

    from app.services.lakehouse_client_service import (
        GRANT_TYPE,
        LakehouseClientConflict,
        LakehouseClientValidationError,
        create_lakehouse_clients,
        planned_clients,
    )

    if session_factory is None:
        from app.db.session import SessionLocal as session_factory

    db = session_factory()
    try:
        try:
            result = create_lakehouse_clients(
                db, org_id=args.org_id, actor_email=args.actor_email, host_user=_host_user(),
            )
        except LakehouseClientConflict as exc:
            db.rollback()
            print(f"create_lakehouse_clients: conflict: {exc}", file=sys.stderr)
            _emit({"org_id": args.org_id, "existing": exc.existing}, stdout)
            return EXIT_CONFLICT
        except LakehouseClientValidationError as exc:
            db.rollback()
            print(f"create_lakehouse_clients: refused: {exc}", file=sys.stderr)
            return EXIT_VALIDATION
        except Exception as exc:
            db.rollback()
            # Type only: an unexpected exception's text is not vetted.
            print(f"create_lakehouse_clients: unexpected error ({type(exc).__name__}); rolled back",
                  file=sys.stderr)
            return EXIT_UNEXPECTED

        if args.dry_run:
            db.rollback()
            _emit({"mode": "dry_run", "org_id": result.organization_id, "clients": planned_clients()}, stdout)
            return EXIT_OK

        out = {
            "org_id": result.organization_id,
            "clients": {
                key: {
                    "row_id": c.row_id, "client_id": c.client_id, "client_secret": c.client_secret,
                    "scopes": c.scopes, "name": c.name, "grant_type": GRANT_TYPE,
                }
                for key, c in result.clients.items()
            },
        }
        # Write before commit: if stdout fails nothing is created, so a
        # secret is never lost for a client that exists.
        try:
            _emit(out, stdout)
            db.commit()
        except Exception as exc:
            db.rollback()
            print(f"create_lakehouse_clients: failed ({type(exc).__name__}); rolled back, nothing created; "
                  "discard stdout", file=sys.stderr)
            return EXIT_UNEXPECTED
    finally:
        db.close()

    print("create_lakehouse_clients: created; list the client_ids in LAKEHOUSE_DELEGATE_CLIENT_IDS (workbench) "
          "and LAKEHOUSE_INTROSPECT_CLIENT_IDS (introspection)", file=sys.stderr)
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
