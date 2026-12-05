"""#111: scripts/create_local_user.py -- an operator command that creates a
local account with an ACTIVE membership in one org, with no email and no
HTTP surface. Covers every point in the issue's test plan.

Developer: Manish Kumar <manish@omnibioai.org>
"""
import hashlib
import io
import uuid

import pytest

import app.db.session as db_session
from app.core.config import settings
from app.db.models import AuditEvent, OAuthClient, Organization, OrganizationMembership, Permission, Role, User
from app.services import lakehouse_delegation_service, role_service
from app.services.audit_service import AuditEventType
from scripts import create_local_user as cli

PASSWORD = "Create-Local-User-Pw-91!"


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
    org = Organization(slug=f"clu-{_uid()}", name=f"CLU {_uid()}", status=status)
    db.add(org)
    db.commit()
    return org


def _make_actor(db, *, platform_admin=True, status="active"):
    user = User(email=f"clu-actor-{_uid()}@omnibioai.test", hashed_password="x", status=status)
    if platform_admin:
        user.roles.append(db.query(Role).filter(Role.name == "platform_admin").one())
    db.add(user)
    db.commit()
    return user


def _org_role(db, org, permissions):
    return role_service.create_role(db, f"clu-role-{_uid()}", permissions, organization_id=org.id)


@pytest.fixture
def world(db):
    org = _make_org(db)
    return {
        "org": org,
        "actor": _make_actor(db),
        "read_role": _org_role(db, org, ["lakehouse.read"]),
        "email": f"clu-new-{_uid()}@omnibioai.test",
    }


def _counts(db):
    db.expire_all()
    return (
        db.query(User).count(),
        db.query(OrganizationMembership).count(),
        db.query(AuditEvent).count(),
    )


def run(capsys, argv, stdin_text=PASSWORD + "\n"):
    code = cli.main(argv, stdin=io.StringIO(stdin_text))
    out, err = capsys.readouterr()
    return code, out, err


def argv_for(w, *roles, extra=()):
    roles = roles or (w["read_role"].name,)
    argv = ["--email", w["email"], "--org-id", str(w["org"].id), "--actor-email", w["actor"].email,
            "--password-stdin", *extra]
    for r in roles:
        argv += ["--role", r]
    return argv


def _events_for(db, user_id):
    db.expire_all()
    return db.query(AuditEvent).filter(AuditEvent.target_user_id == user_id).order_by(AuditEvent.id).all()


def _assert_no_secret(text, password=PASSWORD):
    assert password not in text


# ── happy path ──────────────────────────────────────────────────────────────


def test_creates_active_user_membership_roles_and_audit(db, world, capsys):
    """User is active with the global `user` role; the membership is ACTIVE with exactly the
    requested roles; user_created, organization_membership_changed (admin_created) and one
    role_assigned per role are written, all marked self_asserted_cli, with no secret anywhere."""
    second = _org_role(db, world["org"], ["dataset.read"])
    code, out, err = run(capsys, argv_for(world, world["read_role"].name, second.name))
    assert code == 0, err

    db.expire_all()
    user = db.query(User).filter(User.email == world["email"]).one()
    assert user.status == "active"
    assert [r.name for r in user.roles] == ["user"]
    membership = db.query(OrganizationMembership).filter_by(user_id=user.id).one()
    assert membership.organization_id == world["org"].id
    assert membership.status == "active"
    assert membership.invited_by_user_id == world["actor"].id
    assert membership.joined_at is not None
    assert sorted(r.name for r in membership.roles) == sorted([world["read_role"].name, second.name])

    events = _events_for(db, user.id)
    types = [e.event_type for e in events]
    assert types.count(AuditEventType.USER_CREATED) == 1
    assert types.count(AuditEventType.ORG_MEMBERSHIP_CHANGED) == 1
    assert types.count(AuditEventType.ROLE_ASSIGNED) == 2
    created = next(e for e in events if e.event_type == AuditEventType.USER_CREATED)
    assert created.event_metadata["method"] == "admin_cli"
    assert created.event_metadata["email"] == world["email"]
    changed = next(e for e in events if e.event_type == AuditEventType.ORG_MEMBERSHIP_CHANGED)
    assert changed.after_state == {"status": "active", "roles": sorted([world["read_role"].name, second.name])}
    assert changed.event_metadata["reason"] == "admin_created"
    for e in events:
        assert e.actor_user_id == world["actor"].id
        assert e.event_metadata["actor_assertion"] == "self_asserted_cli"
        blob = repr((e.before_state, e.after_state, e.event_metadata))
        _assert_no_secret(blob)
        assert user.hashed_password not in blob

    assert f'"user_id": {user.id}' in out
    assert "lakehouse.read" in out
    _assert_no_secret(out + err)
    assert user.hashed_password not in out + err


def test_dry_run_writes_nothing(db, world, capsys):
    before = _counts(db)
    code, out, err = run(capsys, argv_for(world, extra=["--dry-run"]))
    assert code == 0, err
    assert '"mode": "dry_run"' in out
    assert _counts(db) == before
    _assert_no_secret(out + err)


def test_existing_email_is_conflict(db, world, capsys):
    world["email"] = world["actor"].email
    before = _counts(db)
    code, out, err = run(capsys, argv_for(world))
    assert code == 3
    assert _counts(db) == before


def test_weak_password_refused_without_echo(db, world, capsys):
    weak = "Wk9-xq"  # under the minimum length
    before = _counts(db)
    code, out, err = run(capsys, argv_for(world), stdin_text=weak + "\n")
    assert code == 4
    assert _counts(db) == before
    assert weak not in out + err


def test_password_equal_to_email_refused(db, world, capsys):
    code, out, err = run(capsys, argv_for(world), stdin_text=world["email"] + "\n")
    assert code == 4
    assert "matches_email" in err
    assert out == ""


def test_stdin_trailing_newline_stripped_once(db, world, capsys):
    """One trailing newline is stripped; the stored hash is of the exact line."""
    code, _, err = run(capsys, argv_for(world), stdin_text=PASSWORD + "\n")
    assert code == 0, err
    from app.core.security import verify_password

    db.expire_all()
    user = db.query(User).filter(User.email == world["email"]).one()
    assert verify_password(PASSWORD, user.hashed_password)
    assert cli.read_password(True, io.StringIO("pw\n\n")) == "pw"
    assert cli.read_password(True, io.StringIO("pw \n")) == "pw "
    assert cli.read_password(True, io.StringIO("pw\r\n")) == "pw"


def test_no_password_source_is_usage_error(db, world, capsys):
    argv = [a for a in argv_for(world) if a != "--password-stdin"]
    before = _counts(db)
    code, _, err = run(capsys, argv)  # StringIO is not a TTY
    assert code == 2
    assert _counts(db) == before


# ── org / role / actor validation ───────────────────────────────────────────


def test_unknown_org_refused(db, world, capsys):
    world["org"] = type("O", (), {"id": 999999})()
    before = _counts(db)
    assert run(capsys, argv_for(world))[0] == 4
    assert _counts(db) == before


def test_inactive_org_refused(db, world, capsys):
    suspended = _make_org(db, status="suspended")
    role = _org_role(db, suspended, ["lakehouse.read"])
    world["org"] = suspended
    before = _counts(db)
    assert run(capsys, argv_for(world, role.name))[0] == 4
    assert _counts(db) == before


def test_unknown_role_refused(db, world, capsys):
    before = _counts(db)
    assert run(capsys, argv_for(world, f"no-such-role-{_uid()}"))[0] == 4
    assert _counts(db) == before


def test_role_from_another_org_refused(db, world, capsys):
    other = _make_org(db)
    foreign = _org_role(db, other, ["lakehouse.read"])
    before = _counts(db)
    assert run(capsys, argv_for(world, foreign.name))[0] == 4
    assert _counts(db) == before


def test_role_with_global_permission_refused(db, world, capsys):
    """Stricter than the API's platform-admin path: the actor is self-asserted."""
    before = _counts(db)
    assert run(capsys, argv_for(world, "platform_admin"))[0] == 4
    assert _counts(db) == before


def test_role_with_service_only_permission_refused(db, world, capsys):
    role = role_service.get_or_create_role(db, f"clu-svc-{_uid()}", ["lakehouse.delegate"])
    db.commit()
    before = _counts(db)
    assert run(capsys, argv_for(world, role.name))[0] == 4
    assert _counts(db) == before


def test_role_with_lakehouse_admin_refused(db, world, capsys):
    """lakehouse.admin is unregistered, so no API can create such a role; plant one directly."""
    name = f"clu-lhadmin-{_uid()}"
    perm_existed = db.query(Permission).filter_by(name="lakehouse.admin").first() is not None
    role = role_service.get_or_create_role(db, name, ["lakehouse.admin"])
    db.commit()
    try:
        before = _counts(db)
        code, _, err = run(capsys, argv_for(world, name))
        assert code == 4
        assert "lakehouse.admin" in err
        assert _counts(db) == before
    finally:
        # Leave the shared test DB free of unregistered permission rows.
        db.expire_all()
        db.delete(db.query(Role).filter_by(id=role.id).one())
        db.flush()
        if not perm_existed:
            db.query(Permission).filter_by(name="lakehouse.admin").delete()
        db.commit()


@pytest.mark.parametrize("split", [False, True])
def test_lakehouse_write_without_execute_refused(db, world, capsys, split):
    if split:
        names = [_org_role(db, world["org"], ["lakehouse.write"]).name,
                 _org_role(db, world["org"], ["lakehouse.read"]).name]
    else:
        names = [_org_role(db, world["org"], ["lakehouse.read", "lakehouse.write"]).name]
    before = _counts(db)
    code, _, err = run(capsys, argv_for(world, *names))
    assert code == 4
    assert "workflow.execute" in err
    assert _counts(db) == before


@pytest.mark.parametrize("split", [False, True])
def test_lakehouse_write_with_execute_created(db, world, capsys, split):
    if split:
        names = [_org_role(db, world["org"], ["lakehouse.write"]).name,
                 _org_role(db, world["org"], ["workflow.execute"]).name]
    else:
        names = [_org_role(db, world["org"], ["lakehouse.write", "workflow.execute"]).name]
    code, out, err = run(capsys, argv_for(world, *names))
    assert code == 0, err
    assert "lakehouse.write" in out and "workflow.execute" in out


def test_actor_not_platform_admin_refused(db, world, capsys):
    world["actor"] = _make_actor(db, platform_admin=False)
    before = _counts(db)
    assert run(capsys, argv_for(world))[0] == 4
    assert _counts(db) == before


def test_actor_inactive_refused(db, world, capsys):
    world["actor"] = _make_actor(db, status="suspended")
    before = _counts(db)
    assert run(capsys, argv_for(world))[0] == 4
    assert _counts(db) == before


def test_actor_unknown_refused(db, world, capsys):
    world["actor"] = type("A", (), {"email": f"nobody-{_uid()}@omnibioai.test"})()
    assert run(capsys, argv_for(world))[0] == 4


# ── argv never carries a password ───────────────────────────────────────────


@pytest.mark.parametrize("form", ["split", "equals"])
def test_password_option_rejected_without_echo(db, world, capsys, form):
    secret = f"s3cr3t-{_uid()}"
    extra = ["--password", secret] if form == "split" else [f"--password={secret}"]
    argv = [a for a in argv_for(world) if a != "--password-stdin"] + extra
    before = _counts(db)
    with pytest.raises(SystemExit) as exc:
        cli.main(argv, stdin=io.StringIO(""))
    out, err = capsys.readouterr()
    assert exc.value.code == 2
    assert secret not in out + err
    assert "no password option exists" in err
    assert _counts(db) == before


def test_parser_disallows_abbreviations():
    parser = cli.build_parser()
    assert parser.allow_abbrev is False
    assert not any(o == "--password" for a in parser._actions for o in a.option_strings)


def test_other_usage_errors_do_not_echo_argv(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["--org-id", "not-a-number-xyz", "--email", "a@b"], stdin=io.StringIO(""))
    _, err = capsys.readouterr()
    assert exc.value.code == 2
    assert "not-a-number-xyz" not in err


# ── EMAIL_MFA_ENABLED ───────────────────────────────────────────────────────


def test_email_mfa_enabled_refused(db, world, capsys, monkeypatch):
    monkeypatch.setattr(settings, "EMAIL_MFA_ENABLED", True)
    before = _counts(db)
    code, _, err = run(capsys, argv_for(world))
    assert code == 4
    assert "EMAIL_MFA_ENABLED" in err
    assert _counts(db) == before


def test_email_mfa_disabled_created(db, world, capsys, monkeypatch):
    monkeypatch.setattr(settings, "EMAIL_MFA_ENABLED", False)
    assert run(capsys, argv_for(world))[0] == 0


# ── atomicity ───────────────────────────────────────────────────────────────


def test_audit_failure_rolls_back_everything(db, world, capsys, monkeypatch):
    from app.services import audit_service

    real = audit_service.log_event

    def failing(db_, event_type, *a, **kw):
        if event_type == AuditEventType.ROLE_ASSIGNED:
            raise RuntimeError("boom")
        return real(db_, event_type, *a, **kw)

    monkeypatch.setattr(audit_service, "log_event", failing)
    before = _counts(db)
    code, _, err = run(capsys, argv_for(world))
    assert code == 1
    assert "boom" not in err
    assert _counts(db) == before


# ── the created account works end to end ────────────────────────────────────


def test_created_user_can_log_in_and_get_lakehouse_delegation(client, db, world, capsys):
    assert run(capsys, argv_for(world))[0] == 0
    login = client.post("/auth/login", json={"email": world["email"], "password": PASSWORD})
    assert login.status_code == 200, login.text
    token = login.json()["access_token"]

    db.expire_all()
    user = db.query(User).filter(User.email == world["email"]).one()
    assert lakehouse_delegation_service._active_membership(db, user.id, world["org"].id) is not None

    client_id, secret = f"clu-svc-{uuid.uuid4().hex}", uuid.uuid4().hex
    oauth_client = OAuthClient(
        organization_id=world["org"].id, created_by_user_id=world["actor"].id, client_id=client_id,
        client_secret_hash=hashlib.sha256(secret.encode()).hexdigest(), name="clu-synthetic",
        scopes=["lakehouse.delegate", "lakehouse.read"], status="active",
    )
    db.add(oauth_client)
    db.commit()
    issued = lakehouse_delegation_service.issue(
        db, service_payload={"scopes": ["lakehouse.delegate", "lakehouse.read"]}, client=oauth_client,
        initiating_token=token, organization_id=world["org"].id, permissions=["lakehouse.read"],
    )
    assert issued.grant.permissions == ["lakehouse.read"]
    assert issued.grant.organization_id == world["org"].id


def test_suspend_via_platform_api_blocks_login(client, db, world, capsys):
    """The documented undo path: PATCH /platform/users/{id} suspended -> login refused."""
    assert run(capsys, argv_for(world))[0] == 0
    db.expire_all()
    user = db.query(User).filter(User.email == world["email"]).one()

    admin_email, admin_pw = f"clu-pa-{_uid()}@omnibioai.test", "TestPassword123!"
    client.post("/auth/register", json={"email": admin_email, "password": admin_pw})
    admin = db.query(User).filter(User.email == admin_email).one()
    admin.roles.append(db.query(Role).filter(Role.name == "platform_admin").one())
    db.commit()
    admin_token = client.post("/auth/login", json={"email": admin_email, "password": admin_pw}).json()["access_token"]

    response = client.patch(
        f"/platform/users/{user.id}", json={"status": "suspended", "reason": "clu undo test"},
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert response.status_code == 200, response.text
    login = client.post("/auth/login", json={"email": world["email"], "password": PASSWORD})
    assert login.status_code in (401, 403)
