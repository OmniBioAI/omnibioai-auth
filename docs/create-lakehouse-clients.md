# Creating the Lakehouse OAuth clients (#115)

`scripts/create_lakehouse_clients.py` creates the two OAuth clients that
Lakehouse delegation needs (see `docs/lakehouse-delegation.md`), in one
organization. It has no HTTP surface: run it inside the Auth container, which
already holds the DB connection.

| JSON key | Name (fixed) | Scopes (fixed) | Setting that must list its client_id |
|---|---|---|---|
| `workbench` | `lakehouse-workbench` | `lakehouse.delegate`, `lakehouse.read`, `lakehouse.write` | `LAKEHOUSE_DELEGATE_CLIENT_IDS` |
| `introspection` | `lakehouse-introspection` | `lakehouse.introspect` | `LAKEHOUSE_INTROSPECT_CLIENT_IDS` |

Both use grant type `client_credentials`, the only grant an OAuth client has.
There are no redirect URIs.

`POST /orgs/{org}/oauth-clients` grants only scopes the caller holds in that
org, plus the service-only scopes for a platform admin. This command
bypasses that rule **only** for the two fixed sets above. The HTTP route is
unchanged.

## Usage

```bash
docker exec <auth container> python -m scripts.create_lakehouse_clients \
  --org-id <id> --actor-email <platform admin email> --dry-run       # plan, no secrets

(umask 077; docker exec <auth container> python -m scripts.create_lakehouse_clients \
  --org-id <id> --actor-email <platform admin email> --json > <new file on the host>)
```

The only options are `--org-id`, `--actor-email`, `--dry-run` and `--json`,
matched exactly (`allow_abbrev=False`). A usage error prints a fixed message
and never echoes argv.

## Output

A real run **requires `--json`** and **refuses when stdout is a terminal**
(`os.isatty(1)`). Both refusals are exit 2 and happen before the database is
touched. The secrets therefore only ever go to a redirected stdout: on the
host, into a file created under `umask 077`, never into a file inside the
container.
Do not pass `docker exec -t`: inside the container, stdout would then be a
terminal, and the run is refused.

On exit 0, stdout is exactly one JSON object on one line:

```json
{"org_id": 1, "clients": {
  "introspection": {"row_id": 7, "client_id": "omni_client_…", "client_secret": "<redacted>",
                    "scopes": ["lakehouse.introspect"], "name": "lakehouse-introspection",
                    "grant_type": "client_credentials"},
  "workbench": {"row_id": 8, "client_id": "omni_client_…", "client_secret": "<redacted>",
                "scopes": ["lakehouse.delegate", "lakehouse.read", "lakehouse.write"],
                "name": "lakehouse-workbench", "grant_type": "client_credentials"}}}
```

- `row_id` is `oauth_clients.id`, the id used by `DELETE
  /orgs/{org}/oauth-clients/{row_id}`.
- `client_id` is the public `omni_client_…` value used at `/oauth/token`.
- Stdout is valid only with exit 0.
- Messages go to stderr and never contain a secret.

`--dry-run` (with or without `--json`, a terminal is fine) prints
`{"mode": "dry_run", "org_id": …, "clients": {key: {name, scopes,
grant_type}}}`. It contains no secrets and writes nothing.

## Checks (all before any write)

- The org exists and is active.
- The actor (`--actor-email`) is an active user holding `manage_all_orgs`.
  An org_admin is refused (#107 B-1: service-only scopes stay
  platform-admin only). The identity is self-asserted: whoever can
  `docker exec` into Auth types it. It is recorded as `actor_assertion:
  self_asserted_cli`.
- No client named `lakehouse-workbench` or `lakehouse-introspection` exists
  in the org, **whatever its status**. Otherwise the command exits 3, writes
  nothing, and stdout is `{"org_id": …, "existing": {key: {name, row_id,
  status}}}`, with no secrets. There is no rotate or overwrite path.

## What is written (one transaction)

Both client rows and one `oauth_client_created` audit row each:

- The audit rows use the existing shape, plus `method: admin_cli`,
  `actor_assertion: self_asserted_cli` and `lakehouse_client: workbench|introspection`.
- Secrets are stored as sha256, like every client. Neither the secret nor its
  hash is ever audited.
- The JSON is written and flushed **before** the commit. A failed write, or
  any failure creating either client, rolls everything back (exit 1, nothing
  created). If the commit itself fails, stderr says to discard stdout.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | created, or dry run passed |
| 2 | usage error, no `--json` on a real run, or stdout is a terminal |
| 3 | a client with one of the names exists in the org (any status) |
| 4 | refused (validation); nothing written |
| 1 | unexpected error; rolled back, nothing created |

## Afterwards

List the `workbench` client_id in `LAKEHOUSE_DELEGATE_CLIENT_IDS` and the
`introspection` one in `LAKEHOUSE_INTROSPECT_CLIENT_IDS`, then restart Auth.
Undo (revoke): `DELETE /orgs/{org}/oauth-clients/{row_id}`.
