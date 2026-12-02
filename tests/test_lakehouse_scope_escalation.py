"""#107 review, B-1: an org manager must not be able to obtain the Lakehouse service scopes
(lakehouse.delegate / lakehouse.introspect) for themselves or for an OAuth client.

The escalation path being closed: an org admin (manage_org + manage_oauth_clients) edits a custom
org role they already hold to add lakehouse.delegate, then creates an OAuth client with the
Workbench scopes, which then passes every scope check on the delegation endpoint. Each test here
fails on 4a9245a3 (the #107 merge).
"""
import uuid

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.db.models import OAuthClient, OrganizationMembership, Role, User
from app.services.org_service import ORG_ADMIN_ROLE
from app.services.role_service import get_or_create_role

_direct_engine = create_engine("sqlite:///./test.db")
_DirectSession = sessionmaker(bind=_direct_engine)

WB_SCOPES = ["lakehouse.delegate", "lakehouse.read", "lakehouse.write"]
SERVICE_SCOPES = ["lakehouse.delegate", "lakehouse.introspect"]


def _auth_header(token):
    return {"Authorization": f"Bearer {token}"}


def _register_and_login(client):
    email = f"lh-esc-{uuid.uuid4().hex[:8]}@omnibioai.test"
    password = "TestPassword123!"
    client.post("/auth/register", json={"email": email, "password": password})
    login = client.post("/auth/login", json={"email": email, "password": password}).json()
    return {"email": email, "password": password, **login, "headers": _auth_header(login["access_token"])}


def _user_id(client, access_token):
    return int(client.post("/auth/validate", json={"token": access_token}).json()["user_id"])


def _platform_admin(client):
    admin = _register_and_login(client)
    db = _DirectSession()
    try:
        user = db.query(User).filter(User.email == admin["email"]).first()
        user.roles.append(db.query(Role).filter(Role.name == "platform_admin").first())
        db.commit()
    finally:
        db.close()
    relogged = client.post("/auth/login", json={"email": admin["email"], "password": admin["password"]}).json()
    return {**admin, **relogged, "headers": _auth_header(relogged["access_token"])}


def _org_manager(client):
    """An org owner: org_admin in a fresh org (manage_org, manage_oauth_clients)."""
    owner = _register_and_login(client)
    slug = f"lh-esc-{uuid.uuid4().hex[:8]}"
    org_id = client.post("/orgs", json={"name": "LH Escalation Org", "slug": slug}, headers=owner["headers"]).json()["id"]
    return {**owner, "org_id": org_id, "user_id": _user_id(client, owner["access_token"])}


def _membership_permissions(org_id, user_id):
    db = _DirectSession()
    try:
        membership = db.query(OrganizationMembership).filter_by(organization_id=org_id, user_id=user_id).one()
        return {p.name for role in membership.roles for p in role.permissions}
    finally:
        db.close()


def _hold_empty_custom_role(client, mgr):
    """The manager creates an empty custom role and assigns it to themselves alongside org_admin
    (allowed: it adds no permission)."""
    role = client.post(
        f"/organizations/{mgr['org_id']}/roles",
        json={"name": f"lh-esc-{uuid.uuid4().hex[:8]}", "permissions": []}, headers=mgr["headers"],
    )
    assert role.status_code == 201, role.text
    assigned = client.post(
        f"/organizations/{mgr['org_id']}/members/{mgr['user_id']}/roles",
        json={"roles": [ORG_ADMIN_ROLE, role.json()["name"]]}, headers=mgr["headers"],
    )
    assert assigned.status_code == 201, assigned.text
    return role.json()["id"]


# --- org roles ----------------------------------------------------------------------------------

def test_org_manager_cannot_self_grant_service_scopes_by_editing_a_held_role(client):
    mgr = _org_manager(client)
    role_id = _hold_empty_custom_role(client, mgr)
    before = _membership_permissions(mgr["org_id"], mgr["user_id"])

    for perms in (WB_SCOPES, ["lakehouse.introspect"]):
        edit = client.put(f"/organizations/{mgr['org_id']}/roles/{role_id}", json={"permissions": perms},
                          headers=mgr["headers"])
        assert edit.status_code in (400, 403), edit.text

    after = _membership_permissions(mgr["org_id"], mgr["user_id"])
    assert after == before and not after & set(SERVICE_SCOPES)


def test_org_manager_cannot_add_any_unheld_permission_to_a_role_they_hold(client):
    """The self-escalation guard on role edits is general, not Lakehouse-specific."""
    mgr = _org_manager(client)
    role_id = _hold_empty_custom_role(client, mgr)
    edit = client.put(f"/organizations/{mgr['org_id']}/roles/{role_id}", json={"permissions": ["lakehouse.read"]},
                      headers=mgr["headers"])
    assert edit.status_code == 403
    assert "lakehouse.read" not in _membership_permissions(mgr["org_id"], mgr["user_id"])
    # A permission they already hold is fine.
    ok = client.put(f"/organizations/{mgr['org_id']}/roles/{role_id}", json={"permissions": ["workflow.read"]},
                    headers=mgr["headers"])
    assert ok.status_code == 200, ok.text


def test_org_manager_can_still_edit_a_role_they_do_not_hold(client):
    """Unchanged behaviour: a role the caller does not hold may carry ORG/BOTH permissions they lack."""
    mgr = _org_manager(client)
    role = client.post(f"/organizations/{mgr['org_id']}/roles",
                       json={"name": f"lh-esc-{uuid.uuid4().hex[:8]}", "permissions": []}, headers=mgr["headers"])
    edit = client.put(f"/organizations/{mgr['org_id']}/roles/{role.json()['id']}",
                      json={"permissions": ["lakehouse.read", "lakehouse.write"]}, headers=mgr["headers"])
    assert edit.status_code == 200, edit.text


def test_service_scopes_are_never_legal_in_an_org_custom_role(client):
    mgr = _org_manager(client)
    for perms in (["lakehouse.delegate"], ["lakehouse.introspect"]):
        create = client.post(f"/organizations/{mgr['org_id']}/roles",
                             json={"name": f"lh-esc-{uuid.uuid4().hex[:8]}", "permissions": perms},
                             headers=mgr["headers"])
        assert create.status_code == 400, create.text
    # Not even a Platform Admin can put them in an org custom role: service scopes go on clients.
    admin = _platform_admin(client)
    create = client.post(f"/organizations/{mgr['org_id']}/roles",
                         json={"name": f"lh-esc-{uuid.uuid4().hex[:8]}", "permissions": ["lakehouse.delegate"]},
                         headers=admin["headers"])
    assert create.status_code == 400


def test_org_permission_picker_does_not_offer_service_scopes(client):
    mgr = _org_manager(client)
    names = {p["name"] for p in client.get(f"/organizations/{mgr['org_id']}/permissions",
                                           headers=mgr["headers"]).json()}
    assert {"lakehouse.read", "lakehouse.write"} <= names
    assert not names & set(SERVICE_SCOPES)


def test_org_manager_cannot_assign_a_platform_role_carrying_a_service_scope_to_a_member(client):
    admin = _platform_admin(client)
    name = f"lh-svc-{uuid.uuid4().hex[:8]}"
    created = client.post("/platform/roles", json={"name": name, "permissions": ["lakehouse.delegate"]},
                          headers=admin["headers"])
    assert created.status_code == 201, created.text
    mgr = _org_manager(client)
    # Another member (an accomplice account): the self-escalation guard does not apply here.
    other = _register_and_login(client)
    other_id = _user_id(client, other["access_token"])
    client.post(f"/orgs/{mgr['org_id']}/invite", json={"email": other["email"]}, headers=mgr["headers"])
    db = _DirectSession()
    try:
        db.query(OrganizationMembership).filter_by(organization_id=mgr["org_id"], user_id=other_id).one().status = "active"
        db.commit()
    finally:
        db.close()
    assigned = client.post(f"/organizations/{mgr['org_id']}/members/{other_id}/roles",
                           json={"roles": [name]}, headers=mgr["headers"])
    assert assigned.status_code == 403, assigned.text
    assert "lakehouse.delegate" not in _membership_permissions(mgr["org_id"], other_id)


# --- OAuth clients ------------------------------------------------------------------------------

def test_org_manager_cannot_create_a_delegating_or_introspecting_client(client):
    mgr = _org_manager(client)
    for scopes in (WB_SCOPES, ["lakehouse.delegate"], ["lakehouse.introspect"]):
        resp = client.post(f"/orgs/{mgr['org_id']}/oauth-clients", json={"name": "rogue", "scopes": scopes},
                           headers=mgr["headers"])
        assert resp.status_code == 400, resp.text


def test_org_membership_holding_a_service_scope_still_cannot_mint_a_client(client):
    """Defence in depth: even if a membership role carries lakehouse.delegate (legacy data, or a
    future path that misses the role guards), org membership never covers a service-only scope."""
    mgr = _org_manager(client)
    db = _DirectSession()
    try:
        membership = db.query(OrganizationMembership).filter_by(
            organization_id=mgr["org_id"], user_id=mgr["user_id"]).one()
        membership.roles.append(get_or_create_role(db, f"lh-legacy-{uuid.uuid4().hex[:8]}", WB_SCOPES))
        db.commit()
    finally:
        db.close()
    resp = client.post(f"/orgs/{mgr['org_id']}/oauth-clients", json={"name": "rogue", "scopes": WB_SCOPES},
                       headers=mgr["headers"])
    assert resp.status_code == 400, resp.text
    ok = client.post(f"/orgs/{mgr['org_id']}/oauth-clients",
                     json={"name": "reader", "scopes": ["lakehouse.read"]}, headers=mgr["headers"])
    assert ok.status_code == 201, ok.text  # non-service scopes they hold are unaffected


def test_full_escalation_chain_is_closed(client):
    """The review's path end to end: edit a held role, then mint a Workbench-scoped client."""
    mgr = _org_manager(client)
    role_id = _hold_empty_custom_role(client, mgr)
    client.put(f"/organizations/{mgr['org_id']}/roles/{role_id}", json={"permissions": WB_SCOPES},
               headers=mgr["headers"])
    resp = client.post(f"/orgs/{mgr['org_id']}/oauth-clients", json={"name": "rogue", "scopes": WB_SCOPES},
                       headers=mgr["headers"])
    assert resp.status_code == 400
    db = _DirectSession()
    try:
        clients = db.query(OAuthClient).filter_by(organization_id=mgr["org_id"]).all()
        assert not [c for c in clients if set(c.scopes or []) & set(SERVICE_SCOPES)]
    finally:
        db.close()


def test_platform_admin_can_provision_a_service_scoped_client(client):
    mgr = _org_manager(client)
    admin = _platform_admin(client)
    resp = client.post(f"/orgs/{mgr['org_id']}/oauth-clients",
                       json={"name": "lakehouse-api", "scopes": ["lakehouse.introspect"]}, headers=admin["headers"])
    assert resp.status_code == 201, resp.text
    assert resp.json()["scopes"] == ["lakehouse.introspect"]
