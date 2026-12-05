# Adding an org role to an existing user (#114)

`scripts/assign_role.py` adds org-scoped roles to an EXISTING user's ACTIVE
membership in one organization. It has no HTTP surface and takes no secret:
run it inside the Auth container, which already holds the DB connection.

The HTTP assignment routes refuse a self-grant of new permissions, even for a
platform admin (a stolen session must not escalate itself). This command is
the operator path for that case: the actor may be the target user, and the
audit rows say so.

## Usage

```bash
docker exec -i <auth container> python -m scripts.assign_role \
  --user-email <existing user> --org-id <id> --role <org role> [--role ...] \
  --actor-email <platform admin email> --dry-run     # check first

docker exec -i <auth container> python -m scripts.assign_role \
  --user-email <existing user> --org-id <id> --role <org role> [--role ...] \
  --actor-email <platform admin email>
```

Options are matched exactly (`allow_abbrev=False`); a usage error prints a
fixed message and never echoes argv.

Output (JSON): `mode` (`assigned`, `nothing_to_do` or `dry_run`), user and
membership ids, `self_grant`, roles added / already assigned / before /
after, and the membership's effective org permissions before and after. No
tokens or hashes.

## Checks (all before any write)

- The target user exists and is active, and has a membership in the org whose
  status is `active` (the command never creates a membership).
- The org exists and is active.
- The actor (`--actor-email`) is an active user holding `manage_all_orgs`.
  The identity is self-asserted: whoever can `docker exec` into Auth types it.
- Each role exists with `organization_id == --org-id`. Refused: unknown
  roles, another org's roles, platform-wide roles (e.g. `org_admin`,
  `platform_admin`), and any role carrying a platform-wide, service-only or
  unregistered permission (e.g. `lakehouse.admin`). No duplicate `--role`.
- #110: the membership's resulting effective permission set (existing roles
  plus the new ones) must not contain `lakehouse.write` without
  `workflow.execute`.

## What is written (one transaction)

It only adds: existing roles (including platform-wide ones) are kept, and
global roles are not touched. A role the membership already has is reported
as already assigned and skipped; if all of them are, nothing is written
(exit 0).

- the new rows in `membership_roles`;
- one `role_assigned` per added role (the shape `add_member_role` uses);
- one `organization_membership_changed` with `before_state`/`after_state`
  role names and reason `admin_cli_role_assigned`.

Every audit row carries `method: admin_cli`, `actor_assertion:
self_asserted_cli` and `self_grant` (true when actor == target), plus the
host user when known. `--dry-run` runs every check and rolls back.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | assigned, nothing to do, or dry run passed |
| 2 | usage error |
| 4 | refused (validation); nothing written |
| 1 | unexpected error; rolled back |

## Undo

Removing a role is never self-guarded:

```
DELETE /orgs/{org}/members/{user id}/roles/{role id}
```

The name-based `DELETE /organizations/{org}/members/{user id}/roles/{name}`
resolves platform-wide role names only and answers 404 for an org role.
