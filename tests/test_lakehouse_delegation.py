"""Security contract tests for Workbench -> Auth -> Lakehouse API delegation (ADR-LH-001).

Everything here is synthetic: organizations 101 / 202 / 303 (suspended) are test fixtures only
(D-10), clients and secrets are generated per test, and the module runs against its own throwaway
SQLite database (so the fixed org ids cannot collide with ids other test modules autoincrement
into). Redis is the conftest in-process fake. No network, no live service.
"""
import hashlib
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from jose import jwt as jose_jwt
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.core.config import settings
from app.core.jwt import (
    create_access_token,
    create_delegated_execution_token,
    create_refresh_token,
    decode_token_for_audience,
)
from app.core.permission_names import REGISTRY, is_known_permission
from app.db.base import Base
from app.db.models import (
    AuditEvent,
    DelegatedExecutionGrant,
    OAuthClient,
    Organization,
    OrganizationMembership,
    RevokedToken,
    User,
)
from app.db.session import get_db
from app.main import app
from app.services import lakehouse_delegation_service as svc
from app.services.auth_service import build_user_claims
from app.services.role_service import get_or_create_role

ORG_A, ORG_B, ORG_SUSPENDED = 101, 202, 303
ISSUE_URL = "/service/delegations/lakehouse"
INTROSPECT_URL = "/service/delegations/lakehouse/introspect"
WB_SCOPES = ["lakehouse.delegate", "lakehouse.read", "lakehouse.write"]
LH_SCOPES = ["lakehouse.introspect"]


# --- isolated database --------------------------------------------------------------------------

@pytest.fixture(scope="module")
def lh_db(client, tmp_path_factory):
    path = tmp_path_factory.mktemp("lakehouse-delegation") / "lakehouse.db"
    engine = create_engine(f"sqlite:///{path}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    factory = sessionmaker(bind=engine, autoflush=False, autocommit=False)

    def _get_db():
        db = factory()
        try:
            yield db
        finally:
            db.close()

    previous = app.dependency_overrides.get(get_db)
    app.dependency_overrides[get_db] = _get_db
    db = factory()
    try:
        owner = User(email="lh-fixture-owner@test.invalid", hashed_password="x", status="active")
        db.add(owner)
        db.flush()
        for org_id, status in ((ORG_A, "active"), (ORG_B, "active"), (ORG_SUSPENDED, "suspended")):
            db.add(Organization(id=org_id, slug=f"synthetic-{org_id}", name=f"Synthetic {org_id}", status=status,
                                created_by_user_id=owner.id))
        db.commit()
        yield factory
    finally:
        db.close()
        app.dependency_overrides[get_db] = previous
        engine.dispose()


@pytest.fixture
def db(lh_db):
    session = lh_db()
    try:
        yield session
    finally:
        session.close()


# --- synthetic identities ------------------------------------------------------------------------

def header(token):
    return {"Authorization": f"Bearer {token}"}


def make_user(db, memberships, *, global_permissions=None, status="active"):
    """memberships: {org_id: [permission, ...]} -> active membership with one role per org."""
    user = User(email=f"lh-{uuid.uuid4().hex[:10]}@test.invalid", hashed_password="x", status=status)
    db.add(user)
    db.flush()
    if global_permissions:
        user.roles.append(get_or_create_role(db, f"lh-global-{uuid.uuid4().hex[:8]}", global_permissions))
    for org_id, perms in memberships.items():
        membership = OrganizationMembership(user_id=user.id, organization_id=org_id, status="active")
        db.add(membership)
        db.flush()
        if perms:
            membership.roles.append(get_or_create_role(db, f"lh-role-{uuid.uuid4().hex[:8]}", perms))
    db.commit()
    return user


def platform_token(db, user, org_id):
    """A real platform access token, built exactly as login builds it, for the session org."""
    membership = None
    if org_id is not None:
        membership = db.query(OrganizationMembership).filter_by(user_id=user.id, organization_id=org_id).first()
    claims = build_user_claims(db, user, membership=membership)
    if org_id is None:
        claims["org_id"] = None
    return create_access_token(claims)


def make_client(db, client, org_id, scopes):
    client_id, secret = f"svc-{uuid.uuid4().hex}", f"secret-{uuid.uuid4().hex}"
    owner = db.query(User).filter_by(email="lh-fixture-owner@test.invalid").first()
    db.add(OAuthClient(organization_id=org_id, created_by_user_id=owner.id, client_id=client_id,
                       client_secret_hash=hashlib.sha256(secret.encode()).hexdigest(), name="synthetic",
                       scopes=scopes, status="active"))
    db.commit()
    response = client.post("/oauth/token", data={"grant_type": "client_credentials", "client_id": client_id,
                                                  "client_secret": secret})
    assert response.status_code == 200, response.text
    return client_id, response.json()["access_token"]


@pytest.fixture
def world(client, db, monkeypatch):
    """A Workbench client, a dedicated Lakehouse introspection client, and a user with
    read+write in org 101 only. Fresh per test. The two clients are the configured service
    principals (LAKEHOUSE_DELEGATE_CLIENT_IDS / LAKEHOUSE_INTROSPECT_CLIENT_IDS); a test adds
    another client to `world["delegates"]` / `world["introspectors"]` to make it one too."""
    user = make_user(db, {ORG_A: ["lakehouse.read", "lakehouse.write"]})
    wb_id, wb = make_client(db, client, ORG_A, WB_SCOPES)
    lh_id, lh = make_client(db, client, ORG_A, LH_SCOPES)
    delegates, introspectors = {wb_id}, {lh_id}
    monkeypatch.setattr(settings, "LAKEHOUSE_DELEGATE_CLIENT_IDS", delegates)
    monkeypatch.setattr(settings, "LAKEHOUSE_INTROSPECT_CLIENT_IDS", introspectors)
    return {"user": user, "user_token": platform_token(db, user, ORG_A), "wb_id": wb_id, "wb": wb,
            "lh_id": lh_id, "lh": lh, "delegates": delegates, "introspectors": introspectors}


def issue(client, w, *, caller=None, **body):
    payload = {"initiating_token": w["user_token"], "permissions": ["lakehouse.read"]}
    payload.update(body)
    headers = header(caller if caller is not None else w["wb"]) if caller != "" else {}
    return client.post(ISSUE_URL, json=payload, headers=headers)


def introspect(client, w, token, *, caller=None):
    headers = header(caller if caller is not None else w["lh"]) if caller != "" else {}
    return client.post(INTROSPECT_URL, json={"token": token}, headers=headers)


def issued_token(client, w, **body):
    response = issue(client, w, **body)
    assert response.status_code == 200, response.text
    return response.json()["access_token"]


def code(response):
    return response.json()["detail"]["code"]


def valid(client, w, token):
    response = introspect(client, w, token)
    assert response.status_code == 200, response.text
    return response.json()["valid"]


def forged(**overrides):
    """A correctly signed token with a chosen claim set -- tests that introspection checks claims
    and live state, not just the signature. Uses the test-only signing key."""
    now = datetime.utcnow()
    claims = {"sub": "1", "client_id": "x", "org_id": ORG_A, "permissions": ["lakehouse.read"],
              "delegation_id": "d", "jti": "d", "type": "lakehouse_delegation", "iat": now,
              "exp": now + timedelta(minutes=5), "aud": "lakehouse-api", "iss": settings.JWT_ISSUER}
    claims.update(overrides)
    for key in [k for k, v in claims.items() if v is _DROP]:
        del claims[key]
    return _sign_exact(claims)


_DROP = object()


def _sign_exact(claims):
    """Sign exactly these claims with the test-only key (app.core.jwt._sign would setdefault iss/aud,
    which would hide a missing-claim case)."""
    return jose_jwt.encode(claims, settings.SECRET_KEY, algorithm=settings.ALGORITHM)


def from_valid(client, w, db, **overrides):
    """Re-sign a real delegation's claims with overrides (grant row stays the original)."""
    token = issued_token(client, w)
    claims = decode_token_for_audience(token, "lakehouse-api")
    claims.update(overrides)
    for key in [k for k, v in claims.items() if v is _DROP]:
        del claims[key]
    return _sign_exact(claims)


# --- permissions registry (D-2, C-1) -------------------------------------------------------------

def test_lakehouse_permissions_registered_and_admin_is_not():
    assert is_known_permission("lakehouse.read") and is_known_permission("lakehouse.write")
    assert is_known_permission("lakehouse.delegate") and is_known_permission("lakehouse.introspect")
    assert not is_known_permission("lakehouse.admin")
    assert sorted(n for n in REGISTRY if n.startswith("lakehouse.")) == [
        "lakehouse.delegate", "lakehouse.introspect", "lakehouse.read", "lakehouse.write"]


PRE_LAKEHOUSE_COUNT = 40  # origin/main 1f294eb7
PRE_LAKEHOUSE_DIGEST = "b238226b91af268a725fc5037ae211a73f56572c8aa1eda5aaf4af48bd729d2b"


def test_pre_existing_permissions_are_byte_for_byte_unchanged():
    import hashlib
    import json
    others = {n: p.as_dict() for n, p in REGISTRY.items() if not n.startswith("lakehouse.")}
    assert len(others) == PRE_LAKEHOUSE_COUNT
    assert hashlib.sha256(json.dumps(others, sort_keys=True).encode()).hexdigest() == PRE_LAKEHOUSE_DIGEST


def test_lakehouse_registry_entries_shape():
    from app.core.permission_names import PermissionCategory, PermissionScope
    for name in ("lakehouse.read", "lakehouse.write", "lakehouse.delegate", "lakehouse.introspect"):
        perm = REGISTRY[name]
        assert perm.scope == PermissionScope.BOTH and perm.category == PermissionCategory.DATASET
        assert perm.legacy is False and perm.deprecated is False


def test_no_default_role_or_seed_grants_lakehouse_permissions():
    from app.services import org_service
    defaults = (org_service.ORG_ADMIN_PERMISSIONS + org_service.SCIENTIST_PERMISSIONS
                + org_service.VIEWER_PERMISSIONS)
    assert not [p for p in defaults if p.startswith("lakehouse.")]


def test_service_capability_scopes_are_privileged_for_the_mint_path():
    from app.services.service_mint_service import is_privileged_permission
    assert is_privileged_permission("lakehouse.delegate")
    assert is_privileged_permission("lakehouse.introspect")


# --- issuance ------------------------------------------------------------------------------------

def test_valid_issuance_builds_the_contract_from_verified_state(client, db, world):
    response = issue(client, world, permissions=["lakehouse.read", "lakehouse.write"])
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["token_type"] == "bearer" and body["audience"] == "lakehouse-api"
    assert body["expires_in"] == 300 and body["permissions"] == ["lakehouse.read", "lakehouse.write"]
    claims = decode_token_for_audience(body["access_token"], "lakehouse-api")
    assert claims["iss"] == "omnibioai-auth" and claims["aud"] == "lakehouse-api"
    assert claims["type"] == "lakehouse_delegation"
    assert claims["sub"] == str(world["user"].id) and claims["client_id"] == world["wb_id"]
    assert claims["org_id"] == ORG_A
    assert claims["jti"] == claims["delegation_id"] == body["delegation_id"]
    assert claims["exp"] - claims["iat"] == 300
    assert set(claims) == {"sub", "client_id", "org_id", "permissions", "delegation_id", "type", "iat", "exp",
                           "jti", "aud", "iss"}  # no email or other personal data
    grant = db.query(DelegatedExecutionGrant).filter_by(delegation_id=body["delegation_id"]).one()
    assert grant.audience == "lakehouse-api" and grant.organization_id == ORG_A
    assert grant.client_id == world["wb_id"] and grant.user_id == world["user"].id
    token_exp = datetime.fromtimestamp(claims["exp"], tz=timezone.utc).replace(tzinfo=None)
    assert abs((grant.expires_at - token_exp).total_seconds()) < 1  # grant and token expire together


def test_delegation_ids_are_unique(client, world):
    ids = {issue(client, world).json()["delegation_id"] for _ in range(5)}
    assert len(ids) == 5


def test_missing_and_invalid_caller_authentication_is_401(client, world):
    for caller in ("", "not-a-jwt", forged()):
        response = issue(client, world, caller=caller)
        assert response.status_code == 401 and code(response) == "invalid_service_token"
        assert response.headers.get("www-authenticate") == "Bearer"


def test_user_token_as_caller_is_service_not_allowed(client, world):
    response = issue(client, world, caller=world["user_token"])
    assert response.status_code == 403 and code(response) == "service_not_allowed"


def test_client_without_delegation_scope_is_service_not_allowed(client, db, world):
    _, other = make_client(db, client, ORG_A, ["lakehouse.read", "lakehouse.write"])
    response = issue(client, world, caller=other)
    assert response.status_code == 403 and code(response) == "service_not_allowed"
    assert set(response.json()["detail"]) == {"code", "message"}  # nothing sensitive


def test_toolserver_client_cannot_request_lakehouse_delegation(client, db, world):
    _, tes = make_client(db, client, ORG_A, ["toolserver.delegate", "workflow.execute", "runs.read"])
    response = issue(client, world, caller=tes)
    assert response.status_code == 403 and code(response) == "service_not_allowed"


def test_introspection_client_cannot_request_delegations(client, world):
    response = issue(client, world, caller=world["lh"])
    assert response.status_code == 403 and code(response) == "service_not_allowed"


def test_client_holding_both_capabilities_is_refused(client, db, world):
    _, both = make_client(db, client, ORG_A, WB_SCOPES + LH_SCOPES)
    assert code(issue(client, world, caller=both)) == "service_not_allowed"
    token = issued_token(client, world)
    response = introspect(client, world, token, caller=both)
    assert response.status_code == 403 and code(response) == "service_not_allowed"


def test_disabled_or_expired_client_is_401(client, db, world):
    row = db.query(OAuthClient).filter_by(client_id=world["wb_id"]).one()
    row.status = "revoked"
    db.commit()
    assert issue(client, world).status_code == 401
    row.status, row.expires_at = "active", datetime.utcnow() - timedelta(seconds=1)
    db.commit()
    assert issue(client, world).status_code == 401


def test_scope_removed_from_live_client_is_refused_even_with_old_token(client, db, world):
    row = db.query(OAuthClient).filter_by(client_id=world["wb_id"]).one()
    row.scopes = ["lakehouse.read", "lakehouse.write"]
    db.commit()
    response = issue(client, world)
    assert response.status_code == 403 and code(response) == "service_not_allowed"


def test_permission_outside_client_scope_is_denied(client, db, world):
    read_only_id, read_only_client = make_client(db, client, ORG_A, ["lakehouse.delegate", "lakehouse.read"])
    world["delegates"].add(read_only_id)
    response = issue(client, world, caller=read_only_client, permissions=["lakehouse.write"])
    assert response.status_code == 403 and code(response) == "permission_denied"


def test_permission_outside_user_authorization_is_denied(client, db, world):
    reader = make_user(db, {ORG_A: ["lakehouse.read"]})
    w = {**world, "user_token": platform_token(db, reader, ORG_A)}
    assert issue(client, w, permissions=["lakehouse.read"]).status_code == 200
    response = issue(client, w, permissions=["lakehouse.read", "lakehouse.write"])
    assert response.status_code == 403 and code(response) == "permission_denied"


def test_user_with_no_lakehouse_permission_is_denied(client, db, world):
    member = make_user(db, {ORG_A: ["workflow.read"]})
    response = issue(client, {**world, "user_token": platform_token(db, member, ORG_A)})
    assert response.status_code == 403 and code(response) == "permission_denied"


@pytest.mark.parametrize("permissions", [["lakehouse.admin"], ["lakehouse.read", "lakehouse.admin"],
                                         ["workflow.execute"], ["toolserver.delegate"], ["lakehouse.delegate"],
                                         ["lakehouse.introspect"], ["manage_org"], ["lakehouse.nope"]])
def test_unsupported_permissions_and_admin_are_rejected(client, db, world, permissions):
    before = db.query(DelegatedExecutionGrant).count()
    response = issue(client, world, permissions=permissions)
    assert response.status_code == 400 and code(response) == "invalid_permission"
    assert db.query(DelegatedExecutionGrant).count() == before


def test_empty_permissions_rejected(client, world):
    assert issue(client, world, permissions=[]).status_code == 422


def test_refresh_token_and_other_types_cannot_initiate(client, db, world):
    user = world["user"]
    candidates = [
        create_refresh_token({"sub": str(user.id)}),
        world["wb"],  # a service token is not a user
        create_delegated_execution_token(client_id="x", user_id=user.id, organization_id=ORG_A,
                                         permissions=["workflow.execute"], delegation_id=str(uuid.uuid4())),
        issued_token(client, world),  # a Lakehouse delegation cannot be re-delegated
        "not-a-jwt",
    ]
    for token in candidates:
        response = issue(client, world, initiating_token=token)
        assert response.status_code == 401 and code(response) == "invalid_initiating_token", token[:12]


def test_revoked_or_expired_initiating_token_is_refused(client, db, world):
    claims = decode_token_for_audience(world["user_token"], settings.JWT_AUDIENCE)
    db.add(RevokedToken(token_jti=claims["jti"]))
    db.commit()
    assert code(issue(client, world)) == "invalid_initiating_token"
    expired = create_access_token(build_user_claims(db, world["user"]), expires_seconds=-5)
    assert code(issue(client, world, initiating_token=expired)) == "invalid_initiating_token"


def test_disabled_user_cannot_initiate(client, db, world):
    world["user"].status = "suspended"
    db.commit()
    assert code(issue(client, world)) == "invalid_initiating_token"


# --- organization handling (D-10) ----------------------------------------------------------------

def test_org_is_taken_from_the_verified_session(client, world):
    token = issued_token(client, world)  # no organization_id in the request
    assert decode_token_for_audience(token, "lakehouse-api")["org_id"] == ORG_A
    assert issue(client, world, organization_id=ORG_A).status_code == 200


def test_org_101_session_cannot_be_steered_to_202_even_for_a_member_of_both(client, db, world):
    both = make_user(db, {ORG_A: ["lakehouse.read"], ORG_B: ["lakehouse.read"]})
    w = {**world, "user_token": platform_token(db, both, ORG_A)}
    response = issue(client, w, organization_id=ORG_B)
    assert response.status_code == 403 and code(response) == "organization_mismatch"


def test_non_member_cannot_obtain_a_delegation_for_another_org(client, db, world):
    w = {**world, "user_token": platform_token(db, world["user"], None)}  # no session org
    response = issue(client, w, organization_id=ORG_B)
    assert response.status_code == 403 and code(response) == "delegation_context_unavailable"
    assert issue(client, w, organization_id=ORG_A).status_code == 200
    assert code(issue(client, w)) == "organization_required"


def test_membership_in_202_does_not_authorize_101_permissions(client, db, world):
    split = make_user(db, {ORG_A: ["lakehouse.read"], ORG_B: ["lakehouse.read", "lakehouse.write"]})
    w = {**world, "user_token": platform_token(db, split, ORG_A)}
    response = issue(client, w, permissions=["lakehouse.write"])
    assert response.status_code == 403 and code(response) == "permission_denied"


def test_suspended_org_303_is_rejected(client, db, world):
    member = make_user(db, {ORG_SUSPENDED: ["lakehouse.read"]})
    w = {**world, "user_token": platform_token(db, member, ORG_SUSPENDED)}
    response = issue(client, w)
    assert response.status_code == 403 and code(response) == "delegation_context_unavailable"


def test_unknown_org_and_inactive_membership_are_rejected(client, db, world):
    w = {**world, "user_token": platform_token(db, world["user"], None)}
    assert code(issue(client, w, organization_id=999_999)) == "delegation_context_unavailable"
    membership = db.query(OrganizationMembership).filter_by(user_id=world["user"].id, organization_id=ORG_A).one()
    membership.status = "invited"
    db.commit()
    assert code(issue(client, w, organization_id=ORG_A)) == "delegation_context_unavailable"


@pytest.mark.parametrize("smuggled", [{"user_id": 1}, {"sub": "1"}, {"audience": "lakehouse-api"},
                                      {"org_id": ORG_B}, {"roles": ["org_admin"]}, {"expires_in": 86400}])
def test_caller_cannot_supply_identity_or_authorization_fields(client, world, smuggled):
    assert issue(client, world, **smuggled).status_code == 422


def test_lifetime_is_capped_at_five_minutes(client, world, monkeypatch):
    monkeypatch.setattr(settings, "DELEGATED_EXECUTION_TOKEN_EXPIRE_MINUTES", 60)
    body = issue(client, world).json()
    claims = decode_token_for_audience(body["access_token"], "lakehouse-api")
    assert body["expires_in"] == 300 and claims["exp"] - claims["iat"] == 300
    monkeypatch.setattr(settings, "DELEGATED_EXECUTION_TOKEN_EXPIRE_MINUTES", 2)
    assert issue(client, world).json()["expires_in"] == 120


# --- introspection: caller authentication (D-12) -------------------------------------------------

def test_unauthenticated_introspection_is_401(client, world):
    token = issued_token(client, world)
    for caller in ("", "garbage", forged()):
        response = introspect(client, world, token, caller=caller)
        assert response.status_code == 401 and code(response) == "invalid_service_token"
        assert "valid" not in response.json()


def test_workbench_delegation_credential_cannot_introspect(client, world):
    token = issued_token(client, world)
    response = introspect(client, world, token, caller=world["wb"])
    assert response.status_code == 403 and code(response) == "service_not_allowed"


def test_user_token_and_unscoped_client_cannot_introspect(client, db, world):
    token = issued_token(client, world)
    assert code(introspect(client, world, token, caller=world["user_token"])) == "service_not_allowed"
    _, plain = make_client(db, client, ORG_A, ["lakehouse.read"])
    assert code(introspect(client, world, token, caller=plain)) == "service_not_allowed"


def test_revoked_introspection_client_is_401(client, db, world):
    token = issued_token(client, world)
    row = db.query(OAuthClient).filter_by(client_id=world["lh_id"]).one()
    row.status = "revoked"
    db.commit()
    assert introspect(client, world, token).status_code == 401


def test_valid_introspection_returns_the_verified_identity(client, world):
    token = issued_token(client, world, permissions=["lakehouse.write", "lakehouse.read"])
    body = introspect(client, world, token).json()
    claims = decode_token_for_audience(token, "lakehouse-api")
    assert body == {"valid": True, "client_id": world["wb_id"], "user_id": str(world["user"].id),
                    "organization_id": str(ORG_A), "permissions": ["lakehouse.read", "lakehouse.write"],
                    "delegation_id": claims["delegation_id"], "audience": "lakehouse-api",
                    "token_type": "lakehouse_delegation", "expires_at": claims["exp"]}


# --- introspection: token validation -------------------------------------------------------------

def test_invalid_answers_are_uniform(client, world):
    body = introspect(client, world, "not-a-jwt").json()
    assert body == {"valid": False, "client_id": None, "user_id": None, "organization_id": None,
                    "permissions": [], "delegation_id": None, "audience": None, "token_type": None,
                    "expires_at": None}


@pytest.mark.parametrize("token", ["", "a" * 9000])
def test_empty_or_oversized_token_is_rejected_by_schema(client, world, token):
    assert introspect(client, world, token).status_code == 422


def test_malformed_and_bad_signature_tokens_are_invalid(client, world):
    good = issued_token(client, world)
    head, payload, sig = good.split(".")
    tampered_sig = f"{head}.{payload}.{sig[:-2]}{'AA' if sig[-2:] != 'AA' else 'BB'}"
    other_key = jose_jwt.encode(decode_token_for_audience(good, "lakehouse-api"), "x" * 40, algorithm="HS256")
    for token in ("not-a-jwt", "a.b.c", tampered_sig, other_key):
        assert valid(client, world, token) is False


def test_expired_token_is_invalid(client, world, db):
    token = from_valid(client, world, db, exp=datetime.utcnow() - timedelta(seconds=1))
    assert valid(client, world, token) is False
    token = issued_token(client, world)
    grant_id = decode_token_for_audience(token, "lakehouse-api")["delegation_id"]
    grant = db.query(DelegatedExecutionGrant).filter_by(delegation_id=grant_id).one()
    grant.expires_at = datetime.utcnow() - timedelta(seconds=1)
    db.commit()
    assert valid(client, world, token) is False


@pytest.mark.parametrize("overrides", [
    {"iss": "someone-else"}, {"iss": _DROP},
    {"aud": "omnibioai-platform"}, {"aud": "omnibioai-toolserver"}, {"aud": _DROP},
    {"type": "delegated_execution"}, {"type": "access"}, {"type": _DROP},
    {"jti": "other"}, {"jti": _DROP}, {"delegation_id": _DROP},
    {"sub": _DROP}, {"client_id": _DROP}, {"org_id": _DROP}, {"org_id": str(ORG_A)},
    {"permissions": _DROP}, {"permissions": []}, {"permissions": "lakehouse.read"},
    {"permissions": ["lakehouse.read", "lakehouse.admin"]}, {"permissions": ["lakehouse.admin"]},
    {"email": "someone@test.invalid"},
    {"iat": _DROP},
])
def test_wrong_or_missing_claims_are_invalid(client, world, db, overrides):
    assert valid(client, world, from_valid(client, world, db, **overrides)) is False


def test_excessive_lifetime_claim_is_invalid(client, world, db):
    now = datetime.utcnow()
    token = from_valid(client, world, db, iat=now, exp=now + timedelta(seconds=301))
    assert valid(client, world, token) is False


def test_claims_must_match_the_grant(client, world, db):
    other = make_user(db, {ORG_A: ["lakehouse.read", "lakehouse.write"]})
    for overrides in ({"sub": str(other.id)}, {"org_id": ORG_B}, {"client_id": world["lh_id"]},
                      {"permissions": ["lakehouse.read", "lakehouse.write"]}):
        assert valid(client, world, from_valid(client, world, db, **overrides)) is False


def test_unknown_delegation_id_is_invalid(client, world):
    delegation_id = str(uuid.uuid4())
    token = forged(sub=str(world["user"].id), client_id=world["wb_id"], delegation_id=delegation_id,
                   jti=delegation_id)
    assert valid(client, world, token) is False


def test_other_token_types_are_never_valid_here(client, db, world):
    from app.services import delegated_execution_service
    _, tes = make_client(db, client, ORG_A, ["toolserver.delegate", "workflow.execute"])
    membership = db.query(OrganizationMembership).filter_by(user_id=world["user"].id, organization_id=ORG_A).one()
    membership.roles.append(get_or_create_role(db, f"lh-tes-{uuid.uuid4().hex[:8]}", ["workflow.execute"]))
    db.commit()
    toolserver_token, _ = delegated_execution_service.issue(
        db, service_token=tes, initiating_token=world["user_token"], organization_id=ORG_A,
        permissions=["workflow.execute"], audience="omnibioai-toolserver")
    for token in (world["user_token"], world["wb"], create_refresh_token({"sub": str(world["user"].id)}),
                  toolserver_token):
        assert valid(client, world, token) is False


def test_lakehouse_delegation_is_not_accepted_elsewhere(client, world):
    token = issued_token(client, world)
    assert client.post("/auth/validate", json={"token": token}).json()["valid"] is False
    assert client.post("/service/delegations/toolserver/introspect", json={"token": token}).json()["valid"] is False
    assert client.get("/auth/me", headers=header(token)).status_code in (401, 403, 404)
    assert issue(client, world, caller=token).status_code == 401


# --- only the configured service principals (#107 review, B-1) ----------------------------------

def test_scoped_client_that_is_not_the_configured_delegator_cannot_request(client, db, world):
    """Holding lakehouse.delegate is not enough: an org-created client with the Workbench scopes,
    in the user's own org, is refused unless it is the configured delegating client."""
    _, rogue = make_client(db, client, ORG_A, WB_SCOPES)
    response = issue(client, world, caller=rogue)
    assert response.status_code == 403 and code(response) == "service_not_allowed"
    assert issue(client, world).status_code == 200  # the configured Workbench client still works


def test_scoped_client_that_is_not_the_configured_introspector_cannot_introspect(client, db, world):
    _, rogue = make_client(db, client, ORG_B, LH_SCOPES)
    token = issued_token(client, world)
    response = introspect(client, world, token, caller=rogue)
    assert response.status_code == 403 and code(response) == "service_not_allowed"
    assert valid(client, world, token) is True


def test_unconfigured_deployment_refuses_every_caller(client, world, monkeypatch):
    """Default config (no client ids listed): both endpoints are inert, whatever scopes exist."""
    token = issued_token(client, world)
    monkeypatch.setattr(settings, "LAKEHOUSE_DELEGATE_CLIENT_IDS", frozenset())
    monkeypatch.setattr(settings, "LAKEHOUSE_INTROSPECT_CLIENT_IDS", frozenset())
    assert code(issue(client, world)) == "service_not_allowed"
    assert code(introspect(client, world, token)) == "service_not_allowed"


def _config_in_subprocess(env_overrides):
    """Import app.core.config in a fresh interpreter (no reload of the shared module)."""
    import os
    import subprocess
    import sys
    env = {k: v for k, v in os.environ.items() if not k.startswith("LAKEHOUSE_")}
    env.update(env_overrides)
    return subprocess.run(
        [sys.executable, "-c", "from app.core.config import settings as s; "
         "print(sorted(s.LAKEHOUSE_DELEGATE_CLIENT_IDS), sorted(s.LAKEHOUSE_INTROSPECT_CLIENT_IDS))"],
        env=env, capture_output=True, text=True, timeout=60)


def test_default_config_lists_no_service_principal():
    result = _config_in_subprocess({})
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "[] []"
    listed = _config_in_subprocess({"LAKEHOUSE_DELEGATE_CLIENT_IDS": " wb , ",
                                    "LAKEHOUSE_INTROSPECT_CLIENT_IDS": "lh"})
    assert listed.stdout.strip() == "['wb'] ['lh']", listed.stderr


def test_one_client_cannot_be_configured_as_both_principals():
    result = _config_in_subprocess({"LAKEHOUSE_DELEGATE_CLIENT_IDS": "wb,shared",
                                    "LAKEHOUSE_INTROSPECT_CLIENT_IDS": "shared"})
    assert result.returncode != 0 and "D-12" in result.stderr


def test_delegation_from_a_client_no_longer_configured_is_invalid(client, world):
    token = issued_token(client, world)
    world["delegates"].discard(world["wb_id"])
    assert valid(client, world, token) is False


def test_rogue_delegator_cannot_be_used_even_with_an_allowlisted_introspector(client, db, world, monkeypatch):
    """A delegation minted by a client that is later dropped from the list never validates,
    even though it was issued while listed."""
    rogue_id, rogue = make_client(db, client, ORG_B, WB_SCOPES)
    world["delegates"].add(rogue_id)
    token = issued_token(client, world, caller=rogue)
    world["delegates"].discard(rogue_id)
    assert valid(client, world, token) is False


def test_signing_failure_leaves_no_grant_row(client, db, world, monkeypatch):
    """N-5: the grant is committed only after the token is signed."""
    before = db.query(DelegatedExecutionGrant).count()

    def boom(**_):
        raise RuntimeError("signing unavailable")

    monkeypatch.setattr(svc, "create_lakehouse_delegation_token", boom)
    with pytest.raises(RuntimeError):
        issue(client, world)
    db.expire_all()
    assert db.query(DelegatedExecutionGrant).count() == before


# --- revocation and current authorization (§12) --------------------------------------------------

def _grant(db, token):
    delegation_id = decode_token_for_audience(token, "lakehouse-api")["delegation_id"]
    return db.query(DelegatedExecutionGrant).filter_by(delegation_id=delegation_id).one()


def test_revoked_grant_is_invalid(client, world, db):
    token = issued_token(client, world)
    assert valid(client, world, token) is True
    grant = _grant(db, token)
    grant.revoked_at, grant.revoked_reason = datetime.utcnow(), "test"
    db.commit()
    assert valid(client, world, token) is False


def test_jti_revocation_is_honoured(client, world, db):
    token = issued_token(client, world)
    db.add(RevokedToken(token_jti=_grant(db, token).delegation_id))
    db.commit()
    assert valid(client, world, token) is False


def test_user_disabled_after_issuance(client, world, db):
    token = issued_token(client, world)
    world["user"].status = "suspended"
    db.commit()
    assert valid(client, world, token) is False


def test_delegating_client_disabled_after_issuance(client, world, db):
    token = issued_token(client, world)
    row = db.query(OAuthClient).filter_by(client_id=world["wb_id"]).one()
    row.status = "revoked"
    db.commit()
    assert valid(client, world, token) is False


def test_delegating_client_expired_after_issuance(client, world, db):
    token = issued_token(client, world)
    row = db.query(OAuthClient).filter_by(client_id=world["wb_id"]).one()
    row.expires_at = datetime.utcnow() - timedelta(seconds=1)
    db.commit()
    assert valid(client, world, token) is False


@pytest.mark.parametrize("scopes", [["lakehouse.read", "lakehouse.write"], ["lakehouse.delegate"],
                                    WB_SCOPES + LH_SCOPES])
def test_client_scope_changed_after_issuance(client, world, db, scopes):
    token = issued_token(client, world)
    row = db.query(OAuthClient).filter_by(client_id=world["wb_id"]).one()
    row.scopes = scopes
    db.commit()
    assert valid(client, world, token) is False


def test_membership_removed_after_issuance(client, world, db):
    token = issued_token(client, world)
    db.query(OrganizationMembership).filter_by(user_id=world["user"].id, organization_id=ORG_A).delete()
    db.commit()
    assert valid(client, world, token) is False


def test_user_authorization_changed_after_issuance(client, world, db):
    token = issued_token(client, world, permissions=["lakehouse.write"])
    membership = db.query(OrganizationMembership).filter_by(user_id=world["user"].id, organization_id=ORG_A).one()
    membership.roles = [get_or_create_role(db, f"lh-ro-{uuid.uuid4().hex[:8]}", ["lakehouse.read"])]
    db.commit()
    assert valid(client, world, token) is False


def test_org_suspended_after_issuance(client, world, db):
    token = issued_token(client, world)
    org = db.get(Organization, ORG_A)
    org.status = "suspended"
    db.commit()
    try:
        assert valid(client, world, token) is False
    finally:
        org.status = "active"
        db.commit()


# --- failure semantics ---------------------------------------------------------------------------

def test_revocation_state_outage_fails_closed_with_503(client, world, monkeypatch):
    token = issued_token(client, world)
    import app.core.token_revocation as token_revocation

    def _down(*_args, **_kwargs):
        raise ConnectionError("redis down")
    monkeypatch.setattr(token_revocation._blacklist, "exists", _down)
    assert introspect(client, world, token).status_code == 503
    assert issue(client, world).status_code == 503


def test_outage_during_token_revocation_check_is_503_not_invalid(client, world, monkeypatch):
    """Caller authentication succeeds; only the delegation's own revocation lookup is unavailable.
    Introspection must answer 503 (Lakehouse fails closed), never {"valid": false} or true."""
    token = issued_token(client, world)
    jti = decode_token_for_audience(token, "lakehouse-api")["jti"]
    import app.core.token_revocation as token_revocation
    real_exists = token_revocation._blacklist.exists

    def _partial(key):
        if key.endswith(jti):
            raise ConnectionError("redis down")
        return real_exists(key)
    monkeypatch.setattr(token_revocation._blacklist, "exists", _partial)
    assert introspect(client, world, token).status_code == 503


def test_rate_limit_applies_per_authenticated_client(client, world, monkeypatch, db):
    monkeypatch.setattr(settings, "LAKEHOUSE_INTROSPECTION_RATE_LIMIT", 3)
    token = issued_token(client, world)
    statuses = [introspect(client, world, token).status_code for _ in range(5)]
    assert statuses == [200, 200, 200, 429, 429]
    assert introspect(client, world, token).json()["detail"]["code"] == "rate_limited"
    # a different (legitimate) introspection client is unaffected
    other_id, other = make_client(db, client, ORG_B, LH_SCOPES)
    world["introspectors"].add(other_id)
    assert introspect(client, world, token, caller=other).status_code == 200
    events = db.query(AuditEvent).filter(
        AuditEvent.event_type == "lakehouse_delegation_introspection_denied").all()
    assert len([e for e in events if (e.event_metadata or {}).get("code") == "rate_limited"]) == 1


def test_issuance_rate_limit(client, world, monkeypatch):
    monkeypatch.setattr(settings, "LAKEHOUSE_DELEGATION_RATE_LIMIT", 2)
    assert [issue(client, world).status_code for _ in range(3)] == [200, 200, 429]


# --- audit and logging hygiene (§13) -------------------------------------------------------------

def test_audit_records_metadata_but_never_tokens(client, world, db, caplog):
    caplog.set_level("INFO")
    response = issue(client, world)
    token = response.json()["access_token"]
    denied = issue(client, world, permissions=["lakehouse.admin"])
    assert denied.status_code == 400
    introspect(client, world, "garbage-token-value")
    issued = db.query(AuditEvent).filter_by(event_type="lakehouse_delegation_token_issued",
                                            resource_id=response.json()["delegation_id"]).one()
    assert issued.event_metadata["client_id"] == world["wb_id"]
    assert issued.organization_id == ORG_A and issued.actor_user_id == world["user"].id
    rows = db.query(AuditEvent).filter(AuditEvent.event_type.like("lakehouse_delegation%")).all()
    blob = " ".join(str(r.event_metadata) for r in rows) + caplog.text
    for secret in (token, world["user_token"], world["wb"], world["lh"], "garbage-token-value"):
        assert secret not in blob
    assert "category=malformed" in caplog.text or "category=signature_or_claims" in caplog.text


# --- ToolServer compatibility (§13) --------------------------------------------------------------

def test_toolserver_routes_unchanged_and_lakehouse_routes_additive():
    paths = {(route.path, tuple(sorted(route.methods))) for route in app.routes if hasattr(route, "methods")}
    for path in ("/service/delegations/toolserver", "/service/delegations/toolserver/introspect",
                 "/service/delegations/toolserver/registration",
                 "/service/delegations/toolserver/registration/introspect", ISSUE_URL, INTROSPECT_URL):
        assert (path, ("POST",)) in paths


def test_toolserver_introspection_contract_unchanged(client, db, world):
    from app.services import delegated_execution_service
    assert delegated_execution_service.TOOLSERVER_AUDIENCE == "omnibioai-toolserver"
    assert delegated_execution_service.DELEGATION_SCOPE == "toolserver.delegate"
    assert delegated_execution_service.ACCEPTED_PERMISSIONS == {"workflow.execute", "runs.read"}
    # an unauthenticated ToolServer introspection still answers (existing behaviour, T-21 deferred)
    assert client.post("/service/delegations/toolserver/introspect", json={"token": "x"}).json() == {
        "valid": False, "client_id": None, "user_id": None, "organization_id": None, "permissions": [],
        "delegation_id": None}


def test_lakehouse_grant_is_never_valid_for_toolserver_introspection(db, world, client):
    token = issued_token(client, world)
    grant = _grant(db, token)
    toolserver_shaped = create_delegated_execution_token(
        client_id=grant.client_id, user_id=grant.user_id, organization_id=grant.organization_id,
        permissions=grant.permissions, delegation_id=grant.delegation_id)
    from app.services import delegated_execution_service
    assert delegated_execution_service.introspect(db, toolserver_shaped) is None


def test_issue_function_signature_requires_pre_authenticated_client():
    import inspect
    params = inspect.signature(svc.issue).parameters
    assert {"service_payload", "client"} <= set(params) and "service_token" not in params
