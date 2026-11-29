# Workbench → Auth → Lakehouse API delegation

Implements ADR-LH-001 (accepted 2026-11-27, decisions D-1 to D-12), stage one. It adds a capability; no existing route, token type or contract changes.

**Status:** implemented and tested in isolation only. Not deployed. No production OAuth client is provisioned. Production integration is **not approved** (production freeze until 2026-12-15, and approval is needed after that).

## Actors

| Actor | Auth identity | Scopes on its OAuth client |
|---|---|---|
| Workbench (delegating client) | OAuth `client_credentials` client | `lakehouse.delegate` plus the delegable permissions it may pass on (`lakehouse.read`, `lakehouse.write`) |
| Lakehouse API (introspection client) | a **separate**, dedicated OAuth `client_credentials` client | `lakehouse.introspect` |
| User | platform user with an **active** membership in an **active** org whose roles grant `lakehouse.read` / `lakehouse.write` | n/a |

A client that holds both `lakehouse.delegate` and `lakehouse.introspect` is refused by both endpoints (D-12 credential separation). No default role grants any `lakehouse.*` permission. Real role grants need owner review (ADR C-2). `lakehouse.admin` is not registered (C-1).

## `POST /service/delegations/lakehouse`

- **Caller:** `Authorization: Bearer <Workbench client_credentials token>`.
- **Body** (unknown fields are rejected with 422):

```json
{"initiating_token": "<user platform access token>", "permissions": ["lakehouse.read"], "organization_id": 101}
```

`organization_id` is optional. When the initiating token carries an `org_id` (the session's org), that org is used, and a different `organization_id` is refused (`organization_mismatch`). When the token carries no org, `organization_id` is required, and the user's active membership in it is verified.

**200:**

```json
{"access_token": "...", "token_type": "bearer", "expires_in": 300, "delegation_id": "<uuid>",
 "audience": "lakehouse-api", "permissions": ["lakehouse.read"]}
```

Granted permissions = requested ∩ the user's live permissions (global roles plus the org membership's roles) ∩ (the client token's scopes ∩ the live client's scopes).

| Status | `detail.code` | When |
|---|---|---|
| 401 | `invalid_service_token` | caller bearer missing, malformed, expired or revoked; client revoked or expired; client/org mismatch |
| 403 | `service_not_allowed` | authenticated, but not a delegating client: a user token, a client without `lakehouse.delegate` (in its token **and** on the live client), or a client that also holds `lakehouse.introspect` |
| 400 | `invalid_permission` | a permission outside {`lakehouse.read`, `lakehouse.write`} (including `lakehouse.admin`) |
| 401 | `invalid_initiating_token` | the initiating token is not a currently usable user **access** token: refresh, service, ToolServer or Lakehouse delegation tokens, expired, revoked, or the user is not active |
| 400 | `organization_required` | no session org and no `organization_id` |
| 403 | `organization_mismatch` | `organization_id` differs from the session org |
| 403 | `delegation_context_unavailable` | the org is unknown or not active, or there is no active membership (one code for all, so nothing can be enumerated) |
| 403 | `permission_denied` | requested permission not held by the user or not in the client's scopes |
| 429 | `rate_limited` | per-client budget `LAKEHOUSE_DELEGATION_RATE_LIMIT` / `LAKEHOUSE_DELEGATION_RATE_WINDOW_SECONDS` (default 600 / 60 s) |
| 503 | — | revocation state (Redis) unavailable; fails closed |

Every error body is `{"detail": {"code": ..., "message": <fixed string>}}`.

## Token (type `lakehouse_delegation`)

| Claim | Value |
|---|---|
| `iss` | `omnibioai-auth` (explicit) |
| `aud` | `lakehouse-api` |
| `type` | `lakehouse_delegation` |
| `sub` | user id (string) |
| `client_id` | Workbench client id |
| `org_id` | verified org id (integer) |
| `permissions` | sorted subset of {`lakehouse.read`, `lakehouse.write`} |
| `delegation_id` = `jti` | uuid4; primary key of the grant row |
| `iat`, `exp` | `exp − iat` = `DELEGATED_EXECUTION_TOKEN_EXPIRE_MINUTES` × 60, **hard-capped at 300 s** |

There is no `email` or other personal data. Signing uses the existing Auth signing model (`app.core.jwt._sign`; stage one, D-3). The Lakehouse never verifies a signature itself and never holds `AUTH_SECRET_KEY`. The platform verifier (`decode_token`) and ToolServer introspection both reject this token, because the audience and type differ.

**Grant:** one `delegated_execution_grants` row per delegation, with `audience = 'lakehouse-api'`. It is the same table and the same revocation columns (`revoked_at`, `revoked_reason`) as ToolServer delegations, so no migration is needed. The grant's `expires_at` equals the token's `exp`.

## `POST /service/delegations/lakehouse/introspect`

- **Caller:** `Authorization: Bearer <Lakehouse API client_credentials token>` holding `lakehouse.introspect` and **not** `lakehouse.delegate`.
- **Body:** `{"token": "<delegation>"}` (1–8192 chars; unknown fields are rejected).

| Status | Meaning |
|---|---|
| 401 `invalid_service_token` | caller unauthenticated or invalid (same rules as issuance) |
| 403 `service_not_allowed` | an authenticated caller that is not the dedicated introspection client (the Workbench credential included) |
| 429 `rate_limited` | per-client budget `LAKEHOUSE_INTROSPECTION_RATE_LIMIT` / `..._WINDOW_SECONDS` (default 6000 / 60 s) |
| 503 | revocation state unavailable: the Lakehouse must answer 503, not fall back (D-12) |
| 200 `{"valid": false, ...nulls}` | the token is not a currently valid Lakehouse delegation. The reason is never disclosed. |
| 200 `{"valid": true, ...}` | see below |

```json
{"valid": true, "client_id": "...", "user_id": "42", "organization_id": "101",
 "permissions": ["lakehouse.read"], "delegation_id": "<uuid>", "audience": "lakehouse-api",
 "token_type": "lakehouse_delegation", "expires_at": 1795000000}
```

**Checks, all required and all live:**

- **Token:**
  - signature;
  - expiry;
  - `aud == lakehouse-api` (required, even though the decoder checks it only when present);
  - `iss == omnibioai-auth` (required);
  - `type`;
  - `jti == delegation_id`;
  - `sub` / `client_id` / `org_id` / `permissions` present and well-formed, with permissions ⊆ the accepted set;
  - no `email`;
  - lifetime ≤ 300 s;
  - jti not revoked (Redis blacklist and `revoked_tokens`).
- **Grant:**
  - the grant row exists, is unrevoked and unexpired, has the `lakehouse-api` audience, and matches the claims exactly.
- **Live authorization state:**
  - the delegating client is active, unexpired, still holds `lakehouse.delegate` (and not `lakehouse.introspect`), and still holds every granted permission;
  - the user is active;
  - the org is active and the membership is active;
  - the granted permissions are still within the user's live permissions.

Invalid answers are logged at INFO on `omnibioai.auth.lakehouse_delegation` with a category and the delegation id only. Tokens are never logged.

## Lakehouse-side contract (for the Lakehouse integration phase, 5-G.3; not implemented here)

- Authenticate to Auth with the dedicated Lakehouse API client (`client_credentials`, scope `lakehouse.introspect`), never with the Workbench credential.
- **Positive cache only:**
  - TTL ≤ 30 s and never beyond `expires_at`;
  - key = a hash of the token;
  - in memory only.
- **No negative cache.**
- **Auth unreachable, or Auth returns 5xx:** answer 503. There is no fallback authentication of any kind, and no static service token.
- Introspection does **not** replace Lakehouse authorization. The Lakehouse keeps:
  - its client-id allowlist (a non-allowlisted, authenticated delegation gets 403 `service_not_allowed`; ADR C-3);
  - the org-enabled check;
  - URL org == `organization_id`;
  - the route permission;
  - resource ownership;
  - published-only Gold export (`lakehouse.read`, 50,000-row cap; D-6).
- TLS with certificate validation on Workbench → Lakehouse and Lakehouse → Auth (D-11). This is not configured here.
- The Workbench's own cache of *issued delegations* is separate (ADR C-4) and belongs to the Workbench phase.

## Not in scope (ADR §6)

- RS256/JWKS and secret rotation
- provisioning production clients
- real org mapping (101, 202 and 303 are test fixtures only)
- cookie-only sessions
- background poller
- publish API
- `lakehouse.admin`
- submitter-only job scoping
- ToolServer introspection authentication (T-21)
- `/auth/validate` token-type remediation (F-1)
