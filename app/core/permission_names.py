"""PR3D: named constants for permissions consumed by IAM-backed
authorization checks outside this repo (starting with
omnibioai-control-center's require_iam_permission). Centralizing these
three here, rather than repeating the literal strings at each seed site,
keeps init_admin.py and any future seed/grant call sites from drifting on
spelling. Not yet a full permission registry (that consolidation, across
every existing ad hoc permission string in this file's callers, is
tracked separately) -- scoped to only the three names this PR introduces.

PR4 (Enterprise IAM Foundation): this module now also hosts the Permission
Registry -- the single source of truth for every permission name this repo
knows about, existing and future. It is a pure vocabulary layer: it does not
change what any route enforces, does not touch the `Permission`/`Role`
database schema, and does not seed any new DB rows. See PermissionDef's
docstring below for the stability guarantees a registered name carries.
"""

import re
from dataclasses import dataclass
from enum import Enum

PLATFORM_MANAGE_INFRA = "platform.manage_infra"
PLATFORM_MANAGE_CRON = "platform.manage_cron"
PLATFORM_MANAGE_CONTENT = "platform.manage_content"


class PermissionScope(str, Enum):
    """Where a permission is legal to assign. GLOBAL = checked via
    require_permission against the JWT permissions claim (app/rbac.py).
    ORG = checked live via require_org_permission against an
    OrganizationMembership's roles. BOTH is for permissions that are not
    inherently tied to how today's two legacy mechanisms happen to split --
    reserved for future entries so they aren't permanently pinned to one
    side before an enforcement decision is made."""

    GLOBAL = "global"
    ORG = "org"
    BOTH = "both"


class PermissionCategory(str, Enum):
    """Grouping for a future admin UI. Purely descriptive metadata -- never
    read by any enforcement path."""

    PLATFORM = "platform"
    ORGANIZATION = "organization"
    WORKFLOW = "workflow"
    WORKSPACE = "workspace"
    MODEL = "model"
    DATASET = "dataset"
    BILLING = "billing"
    MARKETPLACE = "marketplace"


@dataclass(frozen=True)
class PermissionDef:
    """One registered permission name.

    `name` is a permanent, versionless API identifier once released: it can
    appear in a deployed JWT `permissions` claim, a persisted
    `Role.permissions` row, or an external consumer's stored authorization
    decision (e.g. omnibioai-control-center's
    require_iam_permission("platform.manage_infra")). It must never be
    renamed and its semantic meaning must never change -- see this repo's
    PR4 design doc for the full stability policy. Evolution is additive
    only: a new capability gets a new entry; a sunsetting one gets
    `deprecated=True` + `deprecated_reason`, never a mutated `name`,
    `resource`, or `action`.
    """

    name: str

    resource: str
    action: str

    scope: PermissionScope
    category: PermissionCategory

    description: str

    legacy: bool = False

    deprecated: bool = False
    deprecated_reason: str | None = None

    def as_dict(self) -> dict:
        return {
            "name": self.name,
            "resource": self.resource,
            "action": self.action,
            "scope": self.scope.value,
            "category": self.category.value,
            "description": self.description,
            "legacy": self.legacy,
            "deprecated": self.deprecated,
            "deprecated_reason": self.deprecated_reason,
        }


# ---------------------------------------------------------------------------
# Registry contents.
#
# Legacy entries (legacy=True): every permission name that already exists in
# a deployed database/JWT today. Names are copied verbatim from their call
# sites (app/db/init_admin.py, app/services/org_service.py, and the various
# routes_*.py MANAGE_* constants) -- never reformatted, never renamed.
# `scope` reflects how each one is actually enforced today: GLOBAL for the
# ones gated by require_permission() (checked against the JWT claim), ORG
# for the ones gated by require_org_permission()/
# require_org_permission_or_platform_admin() (checked live against an
# OrganizationMembership's roles).
# ---------------------------------------------------------------------------

REGISTRY: dict[str, PermissionDef] = {}


def _register(perm: PermissionDef) -> None:
    REGISTRY[perm.name] = perm


_register(
    PermissionDef(
        name="toolserver.delegate", resource="toolserver", action="delegate",
        scope=PermissionScope.BOTH, category=PermissionCategory.WORKFLOW,
        description="Authorize a registered service identity to request narrowly scoped ToolServer execution delegations.",
        legacy=False,
    )
)

_register(
    PermissionDef(
        name="toolserver.register", resource="toolserver", action="register",
        scope=PermissionScope.BOTH, category=PermissionCategory.WORKFLOW,
        description=(
            "Authorize a registered service identity (TES) to obtain a short-lived, ToolServer-audience "
            "credential for POST /register_tools. Service-only: carries no user identity and grants no "
            "execution or run access."
        ),
        legacy=False,
    )
)

_register(
    PermissionDef(
        name="storage_ledger.write", resource="storage_ledger", action="write",
        scope=PermissionScope.GLOBAL, category=PermissionCategory.DATASET,
        description=(
            "Authorize an active TES service identity to provision tenant-owned "
            "Storage Ledger output allocations. Runtime workers receive only "
            "allocation-scoped capabilities minted by Workbench."
        ),
        legacy=False,
    )
)

# OmniBioAI BioRepository (Workbench app `biorepo`, docs/biorepo/DESIGN.md).
# Additive vocabulary only: no DB rows, and no default role (org_admin,
# scientist, viewer, platform seeds) receives them. Separate from
# dataset.read/dataset.write, which RAG already enforces for its own data, so
# a RAG grant never widens repository access. Workbench checks them against
# the JWT `permissions` claim; BOTH scope like dataset.read.
_register(
    PermissionDef(
        name="biorepo.read", resource="biorepo", action="read",
        scope=PermissionScope.BOTH, category=PermissionCategory.DATASET,
        description="Read BioRepository datasets visible to the caller in their organization, and resolve their DRS objects.",
        legacy=False,
    )
)

_register(
    PermissionDef(
        name="biorepo.write", resource="biorepo", action="write",
        scope=PermissionScope.BOTH, category=PermissionCategory.DATASET,
        description="Create and version BioRepository datasets, samples and files in the caller's organization.",
        legacy=False,
    )
)

_register(
    PermissionDef(
        name="biorepo.admin", resource="biorepo", action="admin",
        scope=PermissionScope.BOTH, category=PermissionCategory.DATASET,
        description="Administer BioRepository in the caller's organization: all datasets, backup class, storage moves, capacity view.",
        legacy=False,
    )
)

# Scientific Lakehouse (ADR-LH-001, accepted 2026-11-27). Additive vocabulary:
# no DB rows and no default role receives any of them (D-2, C-2: real role
# grants need owner review). `lakehouse.read`/`lakehouse.write` are the only
# delegable user permissions; `lakehouse.admin` is deliberately NOT registered
# in Phase 5-G (C-1), so it can be neither granted nor delegated.
# `lakehouse.delegate` / `lakehouse.introspect` are service-identity scopes
# (OAuth client scopes must be registered names): the Workbench client and the
# dedicated Lakehouse API client respectively, never both on one client
# (D-12). Both are privileged for the service-mint path.
_register(
    PermissionDef(
        name="lakehouse.read", resource="lakehouse", action="read",
        scope=PermissionScope.BOTH, category=PermissionCategory.DATASET,
        description=(
            "Read Scientific Lakehouse data and jobs visible to the caller's organization, "
            "including published Gold export."
        ),
        legacy=False,
    )
)

_register(
    PermissionDef(
        name="lakehouse.write", resource="lakehouse", action="write",
        scope=PermissionScope.BOTH, category=PermissionCategory.DATASET,
        description="Submit and requeue Scientific Lakehouse ingest jobs in the caller's organization.",
        legacy=False,
    )
)

_register(
    PermissionDef(
        name="lakehouse.delegate", resource="lakehouse", action="delegate",
        scope=PermissionScope.BOTH, category=PermissionCategory.DATASET,
        description=(
            "Authorize a registered service identity (Workbench) to request short-lived, user-delegated "
            "Lakehouse API credentials. Service-only; grants no data access by itself."
        ),
        legacy=False,
    )
)

_register(
    PermissionDef(
        name="lakehouse.introspect", resource="lakehouse", action="introspect",
        scope=PermissionScope.BOTH, category=PermissionCategory.DATASET,
        description=(
            "Authorize the dedicated Lakehouse API service identity to introspect Lakehouse delegations. "
            "Service-only; cannot be combined with lakehouse.delegate on one client."
        ),
        legacy=False,
    )
)

# Service-only names: never legal in an org custom role, never assignable by
# an org manager through a role that carries them, and grantable to an OAuth
# client only by a Platform Admin. Without this, an org manager could edit a
# role they hold to include lakehouse.delegate/introspect and then mint a
# client with it (#107 review, B-1). Kept separate from PermissionScope so the
# registry's scope metadata (and GET /platform/permissions) is unchanged.
SERVICE_ONLY_PERMISSIONS = frozenset({"lakehouse.delegate", "lakehouse.introspect"})


# --- Platform (global) permissions -- legacy -------------------------------

_register(
    PermissionDef(
        name="manage_roles",
        resource="roles",
        action="manage",
        scope=PermissionScope.GLOBAL,
        category=PermissionCategory.PLATFORM,
        description="Manage global roles and their permission assignments.",
        legacy=True,
    )
)
_register(
    PermissionDef(
        name="manage_licenses",
        resource="licenses",
        action="manage",
        scope=PermissionScope.GLOBAL,
        category=PermissionCategory.PLATFORM,
        description="Manage platform license validation and status.",
        legacy=True,
    )
)
_register(
    PermissionDef(
        name="manage_config",
        resource="config",
        action="manage",
        scope=PermissionScope.GLOBAL,
        category=PermissionCategory.PLATFORM,
        description="Manage platform-wide LLM/cloud/directory configuration.",
        legacy=True,
    )
)
_register(
    PermissionDef(
        name="override_sso_enforcement",
        resource="sso_enforcement",
        action="override",
        scope=PermissionScope.GLOBAL,
        category=PermissionCategory.PLATFORM,
        description="Break-glass override of an organization's enforced SSO login.",
        legacy=True,
    )
)
_register(
    PermissionDef(
        name="manage_all_orgs",
        resource="all_orgs",
        action="manage",
        scope=PermissionScope.GLOBAL,
        category=PermissionCategory.PLATFORM,
        description="Cross-tenant platform-admin access to every organization.",
        legacy=True,
    )
)
# #443: a deliberately SEPARATE, narrow permission -- not layered onto
# model.use/workflow.execute or any other capability the calling service
# (svc-bio-agent) already holds via its "scientist" role. Minting a real
# access token for an arbitrary other user is a strictly more powerful
# action than anything "scientist" grants (it produces a credential, not
# just a capability), so it gets its own permission, granted to its own
# dedicated role (app/db/init_admin.py::ensure_bio_agent_service_role),
# never folded into "scientist" -- same "never to scientist, so an
# ordinary [holder] does not incidentally gain it" discipline
# model.resolve_ownership's own comment above already established.
# GLOBAL-scoped like override_sso_enforcement: checked via require_permission
# against the JWT permissions claim, not tied to any one org's membership,
# since the calling service has no org-scoped relationship to the target
# user's organization at all.
#
# name="service_token.mint", not the "mint_user_service_token" shape
# override_sso_enforcement/manage_all_orgs use -- those are legacy=True,
# exempt from the resource.action format this entry (legacy=False) must
# satisfy (enforced at import time, below in this file).
_register(
    PermissionDef(
        name="license.issue",
        resource="license",
        action="issue",
        scope=PermissionScope.GLOBAL,
        category=PermissionCategory.PLATFORM,
        description=(
            "Issue license keys as a client_credentials service (e.g. the "
            "storefront checkout worker). Only a holder of manage_licenses "
            "can grant it to an OAuth client."
        ),
        legacy=False,
    )
)
_register(
    PermissionDef(
        name="service_token.mint",
        resource="service_token",
        action="mint",
        scope=PermissionScope.GLOBAL,
        category=PermissionCategory.PLATFORM,
        description=(
            "Mint a short-lived access token on behalf of an already-"
            "authenticated user, for a trusted internal service to use "
            "when forwarding that user's real identity to a downstream "
            "system (#443) instead of the service's own shared identity."
        ),
        legacy=False,
    )
)
# #96: mint-user-token refuses targets whose token would carry a
# privileged permission (any GLOBAL- or ORG-scoped one, or a service-
# identity one) unless the caller also holds this. Granted to no role by
# default.
_register(
    PermissionDef(
        name="service_token.mint_privileged",
        resource="service_token",
        action="mint_privileged",
        scope=PermissionScope.GLOBAL,
        category=PermissionCategory.PLATFORM,
        description=(
            "Additionally allow service_token.mint to mint for users whose "
            "token would carry administrative or service permissions."
        ),
        legacy=False,
    )
)
_register(
    PermissionDef(
        name=PLATFORM_MANAGE_INFRA,
        resource="platform",
        action="manage_infra",
        scope=PermissionScope.GLOBAL,
        category=PermissionCategory.PLATFORM,
        description="Manage Control Center's docker/services/summary/config surfaces.",
        legacy=True,
    )
)
_register(
    PermissionDef(
        name=PLATFORM_MANAGE_CRON,
        resource="platform",
        action="manage_cron",
        scope=PermissionScope.GLOBAL,
        category=PermissionCategory.PLATFORM,
        description="Manage Control Center's scheduled cron jobs.",
        legacy=True,
    )
)
_register(
    PermissionDef(
        name=PLATFORM_MANAGE_CONTENT,
        resource="platform",
        action="manage_content",
        scope=PermissionScope.GLOBAL,
        category=PermissionCategory.PLATFORM,
        description="Manage Control Center's known-issues/report/coverage content.",
        legacy=True,
    )
)

# --- Organization-scoped permissions -- legacy ------------------------------

_register(
    PermissionDef(
        name="manage_org",
        resource="org",
        action="manage",
        scope=PermissionScope.ORG,
        category=PermissionCategory.ORGANIZATION,
        description="Manage an organization's own settings and membership.",
        legacy=True,
    )
)
_register(
    PermissionDef(
        name="manage_teams",
        resource="teams",
        action="manage",
        scope=PermissionScope.ORG,
        category=PermissionCategory.ORGANIZATION,
        description="Manage an organization's teams and their members.",
        legacy=True,
    )
)
_register(
    PermissionDef(
        name="manage_api_keys",
        resource="api_keys",
        action="manage",
        scope=PermissionScope.ORG,
        category=PermissionCategory.ORGANIZATION,
        description="Manage an organization's API keys.",
        legacy=True,
    )
)
# Stripe-hosted payment-method management on the Studio Billing page
# (omnibioai-billing's POST .../payment-method/setup-session and
# .../portal-session). Same org-administration shape as manage_api_keys
# immediately above -- an org_admin-only, ORG-scoped, legacy-style grant --
# not the dot-notation, BOTH-scoped "billing.manage" reserved placeholder
# further below (that one's for a future platform-wide billing-support
# capability per its own FUTURE_NAMES comment; this one is real,
# immediately enforced, per-organization, and never granted globally).
_register(
    PermissionDef(
        name="manage_billing",
        resource="billing",
        action="manage",
        scope=PermissionScope.ORG,
        category=PermissionCategory.ORGANIZATION,
        description="Manage an organization's billing payment method (omnibioai-billing).",
        legacy=True,
    )
)
_register(
    PermissionDef(
        name="manage_oauth_clients",
        resource="oauth_clients",
        action="manage",
        scope=PermissionScope.ORG,
        category=PermissionCategory.ORGANIZATION,
        description="Manage an organization's OAuth2 service-identity clients.",
        legacy=True,
    )
)
_register(
    PermissionDef(
        name="manage_sso",
        resource="sso",
        action="manage",
        scope=PermissionScope.ORG,
        category=PermissionCategory.ORGANIZATION,
        # PR8 (SAML Organization Configuration CRUD): reused as-is for
        # OrganizationSAMLConfig too, same precedent PR11.5.5 already set
        # for OrganizationMFAPolicy -- one org-level "manage this org's
        # identity-provider configuration" permission, not a parallel
        # manage_saml.
        description="Manage an organization's SSO/OIDC/SAML identity provider configuration.",
        legacy=True,
    )
)

# --- Future enterprise permissions -- reserved, not yet enforced -----------
# All BOTH-scoped: none of these are inherently global- or org-only, and
# pinning one now would foreclose a legitimate future need (e.g. a
# platform-wide support-staff billing.read alongside a per-org one). No
# route enforces any of these yet.

_register(
    PermissionDef(
        name="workflow.execute",
        resource="workflow",
        action="execute",
        scope=PermissionScope.BOTH,
        category=PermissionCategory.WORKFLOW,
        description=(
            "Start or cancel a tool-execution run, and validate a run "
            "request before submission (omnibioai-tes)."
        ),
        legacy=False,
    )
)

# omnibioai-workflow-bundles IAM integration: three additional workflow
# capabilities, split from workflow.execute because reading the catalog,
# publishing a bundle version, and managing/deleting bundle definitions are
# distinct security boundaries in that service, not different names for the
# same one. BOTH-scoped like workflow.execute, for the same reason (not
# inherently global- or org-only).
_register(
    PermissionDef(
        name="workflow.read",
        resource="workflow",
        action="read",
        scope=PermissionScope.BOTH,
        category=PermissionCategory.WORKFLOW,
        description=(
            "List and view workflow bundle catalog entries/definitions "
            "(omnibioai-workflow-bundles)."
        ),
        legacy=False,
    )
)
_register(
    PermissionDef(
        name="workflow.publish",
        resource="workflow",
        action="publish",
        scope=PermissionScope.BOTH,
        category=PermissionCategory.WORKFLOW,
        description=(
            "Register/publish a new workflow bundle version "
            "(omnibioai-workflow-bundles)."
        ),
        legacy=False,
    )
)
_register(
    PermissionDef(
        name="workflow.manage",
        resource="workflow",
        action="manage",
        scope=PermissionScope.BOTH,
        category=PermissionCategory.WORKFLOW,
        description=(
            "Create/update/delete workflow bundle definitions; "
            "administrative lifecycle operations (omnibioai-workflow-bundles)."
        ),
        legacy=False,
    )
)

# omnibioai-tes's own execution runs (submit/status/logs/results/cancel)
# are a distinct resource from the workflow-bundles catalog above -- a
# run's an execution record, not a bundle definition -- so this gets its
# own `runs` resource rather than overloading `workflow.read`, whose
# description already specifically means the bundle catalog. Split from
# workflow.execute (which continues to gate submit/validate/cancel) for
# the same "reading vs. doing" reason workflow.read/execute/publish/
# manage were already split from each other above: viewing a run's
# status/logs/results is a fundamentally lower-privilege action than
# starting or cancelling one, and gating both identically (routes_runs.py
# did, until this PR) meant no role could see run history without also
# being able to submit/cancel runs.
_register(
    PermissionDef(
        name="runs.read",
        resource="runs",
        action="read",
        scope=PermissionScope.BOTH,
        category=PermissionCategory.WORKFLOW,
        description=(
            "List and view tool-execution run status, logs, and results "
            "(omnibioai-tes). Does not grant starting or cancelling a run "
            "-- see workflow.execute."
        ),
        legacy=False,
    )
)
_register(
    PermissionDef(
        name="model.use",
        resource="model",
        action="use",
        scope=PermissionScope.BOTH,
        category=PermissionCategory.MODEL,
        description="Reserved -- not yet enforced by any route.",
        legacy=False,
    )
)
# Read/use split for omnibioai-model-registry, same "reading vs. doing"
# shape workflow.read/workflow.execute and runs.read already established
# above -- catalog visibility (GET /v1/models and the other genuinely
# read-only routes an authorization audit confirmed: /v1/aliases,
# /v1/compare, /v1/metrics, /v1/runs/get, /v1/runs/list) is a materially
# lower-privilege action than resolving a model to a usable artifact path
# (GET /v1/resolve) or verifying one before use (POST /v1/verify), both
# of which stay model.use-only, same as every write route. BOTH-scoped
# for the same reason model.use is -- not inherently global- or org-only.
# Deliberately does NOT replace or narrow model.use anywhere: every
# existing model.use holder keeps every route they already had: model.use
# is still sufficient (checked as model.use OR model.read) for every read
# route below, this only adds a second, narrower way to reach them.
_register(
    PermissionDef(
        name="model.read",
        resource="model",
        action="read",
        scope=PermissionScope.BOTH,
        category=PermissionCategory.MODEL,
        description=(
            "List and view Model Registry catalog metadata -- registered "
            "models, versions, aliases, comparisons, metrics, and "
            "experiment-tracking runs (omnibioai-model-registry). Does not "
            "grant resolving a model to its artifact path (model.use) or "
            "any write/mutation route."
        ),
        legacy=False,
    )
)
# omnibioai-model-registry Phase 2E: a deliberately SEPARATE permission
# from model.use, not layered on top of it -- resolving a
# status="legacy_unowned" model's ownership (assigning it, once, to the
# resolver's own organization) is a narrower, more privileged
# administrative action than "use the registry", and Phase 2E's own
# design explicitly requires that holding model.use alone must not be
# sufficient to invoke it. Same enforcement shape as model.use itself
# (checked by that service against the JWT `permissions` claim, not a
# live call back into this repo) -- BOTH-scoped for the same reason
# model.use is. Granted to the platform-wide "org_admin" role (see
# org_service.py's ORG_ADMIN_PERMISSIONS) -- the existing "administer
# this org's own resources" role, the same one workflow.manage/
# runs.read/manage_teams/etc. already live on -- never to "scientist"
# (model.use's own role), so an ordinary model.use holder does not
# incidentally gain it. Deliberately NOT org_role/"org_admin" as a
# role-name check anywhere downstream -- this is the permission-based
# alternative that was chosen instead of that, in
# omnibioai-model-registry's own Phase 2E design.
_register(
    PermissionDef(
        name="model.resolve_ownership",
        resource="model",
        action="resolve_ownership",
        scope=PermissionScope.BOTH,
        category=PermissionCategory.MODEL,
        description=(
            "Resolve a legacy_unowned Model Registry model's ownership to "
            "the resolver's own organization (omnibioai-model-registry "
            "Phase 2E). Distinct from model.use -- does not grant, and is "
            "not granted by, ordinary model read/write access. Already-"
            "owned models can never be reassigned via this permission; "
            "authorization is enforced entirely in "
            "omnibioai-model-registry, which remains the sole source of "
            "truth for model ownership."
        ),
        legacy=False,
    )
)
_register(
    PermissionDef(
        name="dataset.read",
        resource="dataset",
        action="read",
        scope=PermissionScope.BOTH,
        category=PermissionCategory.DATASET,
        description="Reserved -- not yet enforced by any route.",
        legacy=False,
    )
)
_register(
    PermissionDef(
        name="dataset.write",
        resource="dataset",
        action="write",
        # BOTH, mirroring dataset.read directly above: RAG enforces this
        # purely against the JWT `permissions` claim today (GLOBAL-style,
        # via omnibioai-rag/ragbio/api/iam.py::require_permission), but an
        # org-scoped grant path (ORG) is equally legitimate for a
        # per-organization dataset-ingest capability, and nothing here
        # should pre-commit to one enforcement style before that's
        # decided. Pure vocabulary/registry addition only -- see this
        # module's own docstring: it does not touch the Permission/Role
        # DB schema, does not seed any row, and does not itself grant
        # this to any role. HIPAA-V2-001 RAG R1: this is the prerequisite
        # that makes "dataset.write" an assignable name at all via the
        # existing role-management APIs (role_service.py's
        # is_known_permission gate); which roles/organizations actually
        # receive it (e.g. whether the default "scientist" role should
        # include it, mirroring SCIENTIST_PERMISSIONS' existing
        # dataset.read) is a separate grant/product decision, deliberately
        # not made here.
        scope=PermissionScope.BOTH,
        category=PermissionCategory.DATASET,
        description="Ingest/write access to RAG-managed datasets/studies. Enforced by omnibioai-rag's /v1/ingest and /v1/embed.",
        legacy=False,
    )
)
_register(
    PermissionDef(
        name="usage.read",
        resource="usage",
        action="read",
        scope=PermissionScope.BOTH,
        category=PermissionCategory.BILLING,
        description="Reserved -- not yet enforced by any route.",
        legacy=False,
    )
)
_register(
    PermissionDef(
        name="provider_keys.manage",
        resource="provider_keys",
        action="manage",
        # M15: same posture usage.read already has -- the gateway sends
        # this as context on every /v1/provider-keys/* call (see
        # omnibioai-api-gateway's SERVICE_PERMISSION_MAP), but the actual
        # authorization decision is manage_org, enforced live and
        # independently by app/api/routes_organization_config.py's own
        # require_org_permission_or_platform_admin dependency -- not this
        # registry entry, and not the JWT permissions claim at all (org-
        # scoped permissions are never embedded in a token; they're
        # resolved fresh per request against the caller's live
        # membership). This vocabulary entry exists so the gateway has a
        # real, registered name to send, exactly like usage.read's own
        # "first real consumer" story at M1.
        scope=PermissionScope.BOTH,
        category=PermissionCategory.ORGANIZATION,
        description="Reserved -- not yet enforced by any route.",
        legacy=False,
    )
)
_register(
    PermissionDef(
        name="billing.read",
        resource="billing",
        action="read",
        scope=PermissionScope.BOTH,
        category=PermissionCategory.BILLING,
        description="Reserved -- not yet enforced by any route.",
        legacy=False,
    )
)
_register(
    PermissionDef(
        name="billing.manage",
        resource="billing",
        action="manage",
        scope=PermissionScope.BOTH,
        category=PermissionCategory.BILLING,
        description="Reserved -- not yet enforced by any route.",
        legacy=False,
    )
)
_register(
    PermissionDef(
        name="subscription.manage",
        resource="subscription",
        action="manage",
        scope=PermissionScope.BOTH,
        category=PermissionCategory.BILLING,
        description="Reserved -- not yet enforced by any route.",
        legacy=False,
    )
)
_register(
    PermissionDef(
        name="marketplace.install",
        resource="marketplace",
        action="install",
        scope=PermissionScope.BOTH,
        category=PermissionCategory.MARKETPLACE,
        description="Reserved -- not yet enforced by any route.",
        legacy=False,
    )
)
_register(
    PermissionDef(
        name="workspace.launch",
        resource="workspace",
        action="launch",
        scope=PermissionScope.BOTH,
        category=PermissionCategory.WORKSPACE,
        description=(
            "Start/stop a personal IDE workspace (Jupyter/RStudio/VSCode) "
            "and create/launch a profile-based workspace (omnibioai-launcher's "
            "server.js). Deliberately separate from platform.manage_infra -- "
            "launching your own dev workspace is a routine operator action, "
            "not platform-infrastructure administration, the same "
            "operator-vs-admin distinction workflow.execute already draws "
            "relative to org_admin's permissions (see SCIENTIST_PERMISSIONS "
            "in omnibioai-auth's own org_service.py). platform.manage_infra "
            "continues to satisfy the same launcher checks for an admin "
            "account, unchanged."
        ),
        legacy=False,
    )
)


# ---------------------------------------------------------------------------
# Validation helpers.
# ---------------------------------------------------------------------------

_PERMISSION_FORMAT_RE = re.compile(r"^[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*$")


def is_known_permission(name: str) -> bool:
    """True if `name` is registered -- legacy or not."""
    return name in REGISTRY


def is_valid_permission_format(name: str) -> bool:
    """`resource.action` shape check: lowercase, single-dot-separated,
    non-empty resource/action segments each starting with a letter. Only
    required of new (`legacy=False`) registry entries -- legacy names are
    exempt, since several (e.g. "manage_org") predate this format entirely."""
    return bool(_PERMISSION_FORMAT_RE.match(name))


def list_registry() -> list[PermissionDef]:
    """All registered permissions, sorted by name. Backs the read-only
    `GET /platform/permissions` endpoint (PR5)."""
    return sorted(REGISTRY.values(), key=lambda p: p.name)


def filter_registry(
    category: PermissionCategory | None = None,
    scope: PermissionScope | None = None,
    legacy: bool | None = None,
    deprecated: bool | None = None,
    search: str | None = None,
) -> list[PermissionDef]:
    """PR6: in-memory filtering over the registry -- backs `GET
    /platform/permissions`'s optional query parameters. No database access;
    operates entirely on `list_registry()`'s already-sorted output, so the
    result stays sorted by name. `search` matches case-insensitively
    against both `name` and `description`."""
    results = list_registry()
    if category is not None:
        results = [p for p in results if p.category == category]
    if scope is not None:
        results = [p for p in results if p.scope == scope]
    if legacy is not None:
        results = [p for p in results if p.legacy == legacy]
    if deprecated is not None:
        results = [p for p in results if p.deprecated == deprecated]
    if search:
        needle = search.lower()
        results = [
            p for p in results
            if needle in p.name.lower() or needle in p.description.lower()
        ]
    return results


def registry_stats() -> dict:
    """PR6: aggregate counts over the registry, computed directly from
    REGISTRY -- no database access. Backs `GET /platform/permissions/stats`."""
    all_perms = list(REGISTRY.values())
    by_scope: dict[str, int] = {}
    by_category: dict[str, int] = {}
    for p in all_perms:
        by_scope[p.scope.value] = by_scope.get(p.scope.value, 0) + 1
        by_category[p.category.value] = by_category.get(p.category.value, 0) + 1
    return {
        "total_permissions": len(all_perms),
        "legacy_permissions": sum(1 for p in all_perms if p.legacy),
        "future_permissions": sum(1 for p in all_perms if not p.legacy),
        "by_scope": by_scope,
        "by_category": by_category,
        "deprecated_permissions": sum(1 for p in all_perms if p.deprecated),
    }


# ---------------------------------------------------------------------------
# Registry invariant: every non-legacy entry must satisfy the resource.action
# format. Enforced at import time (not per-request) so a future entry added
# without following the format fails immediately, not silently.
# ---------------------------------------------------------------------------

for _perm in REGISTRY.values():
    if not _perm.legacy and not is_valid_permission_format(_perm.name):
        raise ValueError(
            f"Registry entry {_perm.name!r} is not legacy and does not "
            "satisfy resource.action format"
        )
del _perm
