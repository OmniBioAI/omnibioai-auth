# Creating a local user without email (#111)

`scripts/create_local_user.py` creates a local account that is an **active**
member of one organization, with the given roles, for deployments where email
delivery (and therefore the invitation flow) is not available. It adds no HTTP
surface: it runs inside the Auth container, which already holds the DB
connection, and calls `app/services/local_user_service.py`.

## Usage

```bash
# password file: one line, mode 0600
docker exec -i <auth container> python -m scripts.create_local_user \
  --email <email> --org-id <id> --role <org role> [--role ...] \
  --actor-email <platform admin email> --password-stdin [--dry-run] \
  < <0600 password file>
```

- `--password-stdin` reads one line from stdin; one trailing newline is
  stripped. Without it, the command prompts (twice) when stdin is a TTY.
- There is no option that takes the password as an argument. The parser does
  not accept abbreviations, and a usage error prints a fixed message, never
  argv.
- `--dry-run` runs every check, prints what would be created and rolls back.

## Checks (all before any write)

| Refusal | Exit |
|---|---|
| `EMAIL_MFA_ENABLED` is true (login would need email delivery; use invitations) | 4 |
| Password fails the `/auth/register` policy (`validate_new_password`) | 4 |
| Email already exists (there is no update path) | 3 |
| Organization missing or not `active` | 4 |
| `--actor-email` is not an active user holding `manage_all_orgs` | 4 |
| Role unknown, owned by another org, or carrying a platform-wide, service-only or unregistered permission | 4 |
| Effective permissions contain `lakehouse.write` without `workflow.execute` (#110) | 4 |
| Usage error / no password source | 2 |
| Unexpected error (rolled back) | 1 |

The actor is **self-asserted**: whoever can `docker exec` into Auth names it,
and nothing authenticates it. That is why role resolution is stricter than
the API's platform-admin path, and why every audit row records
`actor_assertion: "self_asserted_cli"`.

## What is written (one transaction)

- `users`: email, password hash, status `active`, global role `user`.
- `organization_memberships`: status `active`, `joined_at`,
  `invited_by_user_id` = actor, with the requested roles.
- `audit_events`:
  - `user_created`: metadata `method: admin_cli`, `email`, `actor_assertion`,
    `host_user` (OS user, if available);
  - `organization_membership_changed`: after_state `{status: active, roles}`,
    metadata `reason: admin_created`, `actor_assertion`;
  - `role_assigned`, one per role.

No password or hash appears in output, errors or audit data. Output is JSON:
user id, membership id, roles and effective org permissions.

## Undo

- Suspend: `PATCH /platform/users/{id}` `{"status": "suspended", "reason": "..."}`
  (audited `user_disabled`; login requires `active`).
- Remove an org role: `DELETE /organizations/{org}/members/{id}/roles/{role}`.

There is no hard delete.
