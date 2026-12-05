"""#114: scripts/assign_role.py -- an operator command that adds org-scoped
roles to an existing user's ACTIVE membership, with no HTTP surface.
Covers every point in the issue's test plan.

Developer: Manish Kumar <manish@omnibioai.org>
"""
import hashlib
import uuid
from datetime import datetime

import pytest

import app.db.session as db_session
from app.db.models import (
    AuditEvent, OAuthClient, Organization, OrganizationMembership, Permission, Role, User, membership_roles,
)
from app.services import lakehouse_delegation_service, org_service, role_service
from app.services.audit_service import AuditEventType
from app.services.lakehouse_delegation_service import LakehouseDelegationError
from scripts import assign_role as cli

PASSWORD = "Assign-Role-Test-Pw-47!"


# ── fixtures ────────────────────────────────────────────────────────────────


@pytest.fixture
def db(client):
    # `client` guarantees app startup ran (platform_admin role, schema).
    session = db_session.SessionLocal()
    try:
        yield session
    finally:
        session.close()


def _uid():
    return uuid.uuid4().hex[:8]


def _make_org(db, status="active"):
    org = Organization(slug=f"ar-{_uid()}", name=f"AR {_uid()}", status=status)
    db.add(org)
    db.commit()
    return org


def _make_user(db, *, platform_admin=False, status="active", prefix="ar-user"):
    user = User(email=f"{prefix}-{_uid()}@omnibioai.test", hashed_password="x", status=status)
    if platform_admin:
        user.roles.append(db.query(Role).filter(Role.name == "platform_admin").one())
    db.add(user)
    db.commit()
    return user


def _member(db, org, user, *roles, status="active"):
    membership = OrganizationMembership(
        organization_id=org.id, user_id=user.id, status=status, joined_at=datetime.utcnow(), roles=list(roles),
    )
    db.add(membership)
    db.commit()
    return membership


def _perm(db, name):
    perm = db.query(Permission).filter_by(name=name).first()
    if perm is None:
        perm = Permission(name=name)
        db.add(perm)
        db.flush()
    return perm


def _org_role(db, org, permissions):
    return role_service.create_role(db, f"ar-role-{_uid()}", permissions, organization_id=org.id)


@pytest.fixture
def world(db):
    org = _make_org(db)
    base = _org_role(db, org, ["dataset.read"])
    target = _make_user(db)
    return {
        "org": org,
        "actor": _make_user(db, platform_admin=True, prefix="ar-actor"),
        "target": target,
        "base_role": base,
        "membership": _member(db, org, target, base),
        "read_role": _org_role(db, org, ["lakehouse.read"]),
    }


def _counts(db):
    db.expire_all()
    return (
        db.query(User).count(),
        db.query(OrganizationMembership).count(),
        db.query(AuditEvent).count(),
        len(db.execute(membership_roles.select()).fetchall()),
    )


def _role_names(db, membership_id):
    db.expire_all()
    return sorted(r.name for r in db.query(OrganizationMembership).filter_by(id=membership_id).one().roles)


def run(capsys, argv):
    code = cli.main(argv)
    out, err = capsys.readouterr()
    return code, out, err


def argv_for(w, *roles, extra=(), target=None, actor=None):
    roles = roles or (w["read_role"].name,)
    argv = ["--user-email", (target or w["target"]).email, "--org-id", str(w["org"].id),
            "--actor-email", (actor or w["actor"]).email, *extra]
    for r in roles:
        argv += ["--role", r]
    return argv


def _events_for(db, user_id, since_id=0):
    db.expire_all()
    return (
        db.query(AuditEvent)
        .filter(AuditEvent.target_user_id == user_id, AuditEvent.id > since_id)
        .order_by(AuditEvent.id)
        .all()
    )


def _max_event_id(db):
    db.expire_all()
    return db.query(AuditEvent.id).order_by(AuditEvent.id.desc()).limit(1).scalar() or 0


def _refused(db, capsys, argv, membership_id=None):
    before = _counts(db)
    roles_before = _role_names(db, membership_id) if membership_id else None
    code, out, err = run(capsys, argv)
    assert code == 4, err
    assert out == ""
    assert "assign_role: refused:" in err
    assert _counts(db) == before
    if membership_id:
        assert _role_names(db, membership_id) == roles_before
    return err


# ── happy path ──────────────────────────────────────────────────────────────


def test_adds_roles_and_audits(db, world, capsys):
    """Roles after = before ∪ new; one role_assigned per added role + one
    organization_membership_changed with before/after; all self_asserted_cli."""
    second = _org_role(db, world["org"], ["workflow.execute"])
    since = _max_event_id(db)
    code, out, err = run(capsys, argv_for(world, world["read_role"].name, second.name))
    assert code == 0, err
    assert '"mode": "assigned"' in out

    m = world["membership"]
    expected = sorted([world["base_role"].name, world["read_role"].name, second.name])
    assert _role_names(db, m.id) == expected

    events = _events_for(db, world["target"].id, since)
    assert [e.event_type for e in events].count(AuditEventType.ROLE_ASSIGNED) == 2
    assert [e.event_type for e in events].count(AuditEventType.ORG_MEMBERSHIP_CHANGED) == 1
    assigned = sorted(e.after_state["role"] for e in events if e.event_type == AuditEventType.ROLE_ASSIGNED)
    assert assigned == sorted([world["read_role"].name, second.name])
    changed = next(e for e in events if e.event_type == AuditEventType.ORG_MEMBERSHIP_CHANGED)
    assert changed.before_state == {"roles": [world["base_role"].name]}
    assert changed.after_state == {"roles": expected}
    assert changed.event_metadata["reason"] == "admin_cli_role_assigned"
    for e in events:
        assert e.actor_user_id == world["actor"].id
        assert e.organization_id == world["org"].id
        assert str(e.resource_id) == str(m.id)
        assert e.event_metadata["actor_assertion"] == "self_asserted_cli"
        assert e.event_metadata["method"] == "admin_cli"
        assert e.event_metadata["self_grant"] is False

    assert f'"membership_id": {m.id}' in out
    assert '"self_grant": false' in out
    assert "lakehouse.read" in out and "workflow.execute" in out


def test_self_grant_allowed_and_flagged(db, world, capsys):
    """A platform admin may grant an org role to themselves (the HTTP routes refuse this)."""
    actor = world["actor"]
    m = _member(db, world["org"], actor)
    since = _max_event_id(db)
    code, out, err = run(capsys, argv_for(world, target=actor))
    assert code == 0, err
    assert '"self_grant": true' in out
    assert _role_names(db, m.id) == [world["read_role"].name]
    events = _events_for(db, actor.id, since)
    assert len(events) == 2
    for e in events:
        assert e.actor_user_id == actor.id
        assert e.event_metadata["self_grant"] is True
        assert e.event_metadata["actor_assertion"] == "self_asserted_cli"


def test_never_removes_existing_roles_including_platform_wide(db, world, capsys):
    """The add-only contract: a platform-wide role already on the membership stays."""
    org_admin = role_service.get_or_create_role(db, org_service.ORG_ADMIN_ROLE, org_service.ORG_ADMIN_PERMISSIONS)
    db.commit()
    assert org_admin.organization_id is None
    m = db.query(OrganizationMembership).filter_by(id=world["membership"].id).one()
    m.roles.append(org_admin)
    db.commit()
    code, _, err = run(capsys, argv_for(world))
    assert code == 0, err
    assert _role_names(db, m.id) == sorted([world["base_role"].name, org_admin.name, world["read_role"].name])
    # Global roles are untouched.
    db.expire_all()
    assert [r.name for r in db.query(User).filter_by(id=world["target"].id).one().roles] == []


def test_already_assigned_is_noop(db, world, capsys):
    before = _counts(db)
    code, out, err = run(capsys, argv_for(world, world["base_role"].name))
    assert code == 0, err
    assert '"mode": "nothing_to_do"' in out
    assert '"roles_added": []' in out
    assert world["base_role"].name in out
    assert _counts(db) == before


def test_partly_assigned_adds_only_the_missing_role(db, world, capsys):
    since = _max_event_id(db)
    code, out, err = run(capsys, argv_for(world, world["base_role"].name, world["read_role"].name))
    assert code == 0, err
    events = _events_for(db, world["target"].id, since)
    assert [e.after_state.get("role") for e in events if e.event_type == AuditEventType.ROLE_ASSIGNED] == [
        world["read_role"].name
    ]


def test_second_run_is_idempotent(db, world, capsys):
    assert run(capsys, argv_for(world))[0] == 0
    before = _counts(db)
    code, out, _ = run(capsys, argv_for(world))
    assert code == 0
    assert '"mode": "nothing_to_do"' in out
    assert _counts(db) == before


def test_dry_run_writes_nothing(db, world, capsys):
    m = world["membership"]
    before = _counts(db)
    code, out, err = run(capsys, argv_for(world, extra=["--dry-run"]))
    assert code == 0, err
    assert '"mode": "dry_run"' in out
    assert world["read_role"].name in out
    assert _counts(db) == before
    assert _role_names(db, m.id) == [world["base_role"].name]


# ── refusals: target / membership / org ─────────────────────────────────────


def test_unknown_user_refused(db, world, capsys):
    ghost = type("U", (), {"email": f"nobody-{_uid()}@omnibioai.test"})()
    _refused(db, capsys, argv_for(world, target=ghost))


def test_inactive_user_refused(db, world, capsys):
    world["target"].status = "suspended"
    db.commit()
    _refused(db, capsys, argv_for(world), world["membership"].id)


def test_no_membership_in_org_refused(db, world, capsys):
    outsider = _make_user(db)
    _member(db, _make_org(db), outsider)  # a membership, but in another org
    err = _refused(db, capsys, argv_for(world, target=outsider))
    assert "no membership" in err
    db.expire_all()
    assert db.query(OrganizationMembership).filter_by(user_id=outsider.id, organization_id=world["org"].id).count() == 0


@pytest.mark.parametrize("status", ["invited", "suspended"])
def test_non_active_membership_refused(db, world, capsys, status):
    world["membership"].status = status
    db.commit()
    err = _refused(db, capsys, argv_for(world), world["membership"].id)
    assert "not active" in err


def test_unknown_org_refused(db, world, capsys):
    world["org"] = type("O", (), {"id": 999999})()
    _refused(db, capsys, argv_for(world))


def test_inactive_org_refused(db, world, capsys):
    world["org"].status = "suspended"
    db.commit()
    _refused(db, capsys, argv_for(world), world["membership"].id)


# ── refusals: roles ─────────────────────────────────────────────────────────


def test_unknown_role_refused(db, world, capsys):
    _refused(db, capsys, argv_for(world, f"no-such-role-{_uid()}"), world["membership"].id)


def test_role_from_another_org_refused(db, world, capsys):
    foreign = _org_role(db, _make_org(db), ["lakehouse.read"])
    _refused(db, capsys, argv_for(world, foreign.name), world["membership"].id)


def test_platform_wide_role_refused_even_with_harmless_permissions(db, world, capsys):
    """org_scoped_only: a platform-wide role is refused by scope, not only by its permissions."""
    role = role_service.get_or_create_role(db, f"ar-pw-{_uid()}", ["lakehouse.read"])
    db.commit()
    assert role.organization_id is None
    err = _refused(db, capsys, argv_for(world, role.name), world["membership"].id)
    assert "platform-wide" in err


@pytest.mark.parametrize("name", ["platform_admin", "org_admin"])
def test_builtin_platform_wide_roles_refused(db, world, capsys, name):
    _refused(db, capsys, argv_for(world, name), world["membership"].id)


def test_role_with_global_permission_refused(db, world, capsys):
    role = _org_role(db, world["org"], ["lakehouse.read"])
    role.permissions.append(_perm(db, "manage_all_orgs"))
    db.commit()
    err = _refused(db, capsys, argv_for(world, role.name), world["membership"].id)
    assert "manage_all_orgs" in err


def test_role_with_service_only_permission_refused(db, world, capsys):
    role = _org_role(db, world["org"], ["lakehouse.read"])
    role.permissions.append(_perm(db, "lakehouse.delegate"))
    db.commit()
    err = _refused(db, capsys, argv_for(world, role.name), world["membership"].id)
    assert "lakehouse.delegate" in err


def test_role_with_lakehouse_admin_refused(db, world, capsys):
    """lakehouse.admin is unregistered, so no API can create such a role; plant one directly."""
    perm_existed = db.query(Permission).filter_by(name="lakehouse.admin").first() is not None
    role = _org_role(db, world["org"], ["lakehouse.read"])
    role.permissions.append(_perm(db, "lakehouse.admin"))
    db.commit()
    try:
        err = _refused(db, capsys, argv_for(world, role.name), world["membership"].id)
        assert "lakehouse.admin" in err
    finally:
        # Leave the shared test DB free of unregistered permission rows.
        db.expire_all()
        db.delete(db.query(Role).filter_by(id=role.id).one())
        db.flush()
        if not perm_existed:
            db.query(Permission).filter_by(name="lakehouse.admin").delete()
        db.commit()


def test_duplicate_role_refused(db, world, capsys):
    name = world["read_role"].name
    _refused(db, capsys, argv_for(world, name, name), world["membership"].id)


# ── write => execute over the EFFECTIVE set ────────────────────────────────


def test_write_without_execute_in_one_role_refused(db, world, capsys):
    role = _org_role(db, world["org"], ["lakehouse.read", "lakehouse.write"])
    err = _refused(db, capsys, argv_for(world, role.name), world["membership"].id)
    assert "workflow.execute" in err


def test_write_refused_when_execute_missing_from_whole_effective_set(db, world, capsys):
    """Neither the existing roles nor the new ones carry workflow.execute."""
    write = _org_role(db, world["org"], ["lakehouse.write"])
    read = _org_role(db, world["org"], ["lakehouse.read"])
    _refused(db, capsys, argv_for(world, write.name, read.name), world["membership"].id)


def test_write_allowed_when_execute_comes_from_existing_role(db, world, capsys):
    execute = _org_role(db, world["org"], ["workflow.execute"])
    m = db.query(OrganizationMembership).filter_by(id=world["membership"].id).one()
    m.roles.append(execute)
    db.commit()
    write = _org_role(db, world["org"], ["lakehouse.write"])
    code, out, err = run(capsys, argv_for(world, write.name))
    assert code == 0, err
    assert write.name in _role_names(db, m.id)


def test_write_allowed_when_execute_comes_from_another_new_role(db, world, capsys):
    write = _org_role(db, world["org"], ["lakehouse.write"])
    execute = _org_role(db, world["org"], ["workflow.execute"])
    code, _, err = run(capsys, argv_for(world, write.name, execute.name))
    assert code == 0, err


def test_existing_write_without_execute_is_not_blessed(db, world, capsys):
    """A membership that already violates write => execute: adding an unrelated role is refused."""
    write = _org_role(db, world["org"], ["lakehouse.write"])
    m = db.query(OrganizationMembership).filter_by(id=world["membership"].id).one()
    m.roles.append(write)
    db.commit()
    _refused(db, capsys, argv_for(world), m.id)


# ── refusals: actor ─────────────────────────────────────────────────────────


def test_actor_not_platform_admin_refused(db, world, capsys):
    _refused(db, capsys, argv_for(world, actor=_make_user(db)), world["membership"].id)


def test_actor_not_platform_admin_cannot_self_grant(db, world, capsys):
    """An org member without manage_all_orgs naming themselves is still refused."""
    _refused(db, capsys, argv_for(world, actor=world["target"]), world["membership"].id)


def test_actor_inactive_refused(db, world, capsys):
    actor = _make_user(db, platform_admin=True, status="suspended")
    _refused(db, capsys, argv_for(world, actor=actor), world["membership"].id)


def test_actor_unknown_refused(db, world, capsys):
    ghost = type("A", (), {"email": f"nobody-{_uid()}@omnibioai.test"})()
    _refused(db, capsys, argv_for(world, actor=ghost), world["membership"].id)


# ── parser ──────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("extra", [["--password", "s3cr3t-XYZ"], ["--password=s3cr3t-XYZ"], ["--pass", "s3cr3t-XYZ"],
                                   ["--user", "s3cr3t-XYZ"], ["--dry", "s3cr3t-XYZ"]])
def test_unknown_or_abbreviated_options_rejected_without_echo(db, world, capsys, extra):
    before = _counts(db)
    with pytest.raises(SystemExit) as exc:
        cli.main(argv_for(world) + extra)
    out, err = capsys.readouterr()
    assert exc.value.code == 2
    assert "s3cr3t-XYZ" not in out + err
    assert "usage error" in err
    assert _counts(db) == before


def test_parser_disallows_abbreviations_and_takes_no_secret():
    parser = cli.build_parser()
    assert parser.allow_abbrev is False
    options = {o for a in parser._actions for o in a.option_strings}
    assert options == {"-h", "--help", "--user-email", "--org-id", "--role", "--actor-email", "--dry-run"}


def test_other_usage_errors_do_not_echo_argv(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["--org-id", "not-a-number-xyz", "--user-email", "a@b"])
    _, err = capsys.readouterr()
    assert exc.value.code == 2
    assert "not-a-number-xyz" not in err


def test_reads_nothing_from_stdin(db, world, capsys, monkeypatch):
    class _Boom:
        def __getattr__(self, name):
            raise AssertionError("stdin must not be touched")

    monkeypatch.setattr("sys.stdin", _Boom())
    assert run(capsys, argv_for(world, extra=["--dry-run"]))[0] == 0


# ── atomicity ───────────────────────────────────────────────────────────────


def test_audit_failure_rolls_back_everything(db, world, capsys, monkeypatch):
    from app.services import audit_service

    real = audit_service.log_event

    def failing(db_, event_type, *a, **kw):
        if event_type == AuditEventType.ORG_MEMBERSHIP_CHANGED:
            raise RuntimeError("boom")
        return real(db_, event_type, *a, **kw)

    monkeypatch.setattr(audit_service, "log_event", failing)
    m = world["membership"]
    before = _counts(db)
    code, out, err = run(capsys, argv_for(world))
    assert code == 1
    assert "boom" not in err
    assert out == ""
    assert _counts(db) == before
    assert _role_names(db, m.id) == [world["base_role"].name]


def test_commit_failure_rolls_back(db, world, capsys):
    class _FailingCommit:
        def __init__(self):
            self._s = db_session.SessionLocal()

        def __getattr__(self, name):
            return getattr(self._s, name)

        def commit(self):
            raise RuntimeError("commit-boom")

    before = _counts(db)
    code, out, err = run_with_factory(capsys, argv_for(world), _FailingCommit)
    assert code == 1
    assert "commit-boom" not in err
    assert _counts(db) == before


def run_with_factory(capsys, argv, factory):
    code = cli.main(argv, session_factory=factory)
    out, err = capsys.readouterr()
    return code, out, err


# ── the assignment is honoured downstream ───────────────────────────────────


def test_assigned_write_role_enables_lakehouse_write_delegation(client, db, world, capsys):
    """Before: a lakehouse.write delegation is refused; after the CLI assigns a
    write+execute org role, the same request is issued."""
    email = f"ar-login-{_uid()}@omnibioai.test"
    assert client.post("/auth/register", json={"email": email, "password": PASSWORD}).status_code in (200, 201)
    db.expire_all()
    user = db.query(User).filter(User.email == email).one()
    _member(db, world["org"], user, world["read_role"])
    write = _org_role(db, world["org"], ["lakehouse.write", "workflow.execute"])

    client_id, secret = f"ar-svc-{uuid.uuid4().hex}", uuid.uuid4().hex
    oauth_client = OAuthClient(
        organization_id=world["org"].id, created_by_user_id=world["actor"].id, client_id=client_id,
        client_secret_hash=hashlib.sha256(secret.encode()).hexdigest(), name="ar-synthetic",
        scopes=["lakehouse.delegate", "lakehouse.read", "lakehouse.write"], status="active",
    )
    db.add(oauth_client)
    db.commit()
    payload = {"scopes": ["lakehouse.delegate", "lakehouse.read", "lakehouse.write"]}

    def issue():
        token = client.post("/auth/login", json={"email": email, "password": PASSWORD}).json()["access_token"]
        db.expire_all()
        return lakehouse_delegation_service.issue(
            db, service_payload=payload, client=oauth_client, initiating_token=token,
            organization_id=world["org"].id, permissions=["lakehouse.write"],
        )

    with pytest.raises(LakehouseDelegationError):
        issue()

    target = type("U", (), {"email": email})()
    code, _, err = run(capsys, argv_for(world, write.name, target=target))
    assert code == 0, err
    issued = issue()
    assert issued.grant.permissions == ["lakehouse.write"]
    assert issued.grant.organization_id == world["org"].id


def test_documented_undo_removes_the_role(client, db, world, capsys):
    """DELETE /organizations/{org}/members/{id}/roles/{role} (removal is never self-guarded)."""
    actor_email, actor_pw = f"ar-pa-{_uid()}@omnibioai.test", "TestPassword123!"
    client.post("/auth/register", json={"email": actor_email, "password": actor_pw})
    db.expire_all()
    actor = db.query(User).filter(User.email == actor_email).one()
    actor.roles.append(db.query(Role).filter(Role.name == "platform_admin").one())
    db.commit()

    assert run(capsys, argv_for(world))[0] == 0
    m = world["membership"]
    assert world["read_role"].name in _role_names(db, m.id)

    token = client.post("/auth/login", json={"email": actor_email, "password": actor_pw}).json()["access_token"]
    response = client.delete(
        f"/orgs/{world['org'].id}/members/{world['target'].id}/roles/{world['read_role'].id}",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert response.status_code in (200, 204), response.text
    assert world["read_role"].name not in _role_names(db, m.id)
