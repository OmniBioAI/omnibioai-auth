"""#115: scripts/create_lakehouse_clients.py -- an operator command that
creates the Lakehouse Workbench (delegating) and introspection OAuth
clients, printing the secrets once as a single JSON object on a redirected
stdout. Covers every point in the issue's test plan.

Developer: Manish Kumar <manish@omnibioai.org>
"""
import hashlib
import io
import json
import logging
import uuid
from datetime import datetime

import pytest

import app.db.session as db_session
from app.core.config import settings
from app.db.models import AuditEvent, OAuthClient, Organization, OrganizationMembership, Role, User
from app.services import lakehouse_delegation_service, oauth_client_service, org_service, role_service
from app.services.audit_service import AuditEventType
from scripts import create_lakehouse_clients as cli

WORKBENCH = ("lakehouse-workbench", ["lakehouse.delegate", "lakehouse.read", "lakehouse.write"])
INTROSPECTION = ("lakehouse-introspection", ["lakehouse.introspect"])
_REAL_STDOUT_IS_TTY = cli._stdout_is_tty  # before the autouse patch below
CLIENT_KEYS = {"row_id", "client_id", "client_secret", "scopes", "name", "grant_type"}


# ── fixtures ────────────────────────────────────────────────────────────────


@pytest.fixture
def db(client):
    # `client` guarantees app startup ran (platform_admin role, schema).
    session = db_session.SessionLocal()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture(autouse=True)
def not_a_tty(monkeypatch):
    # pytest's fd 1 may be a terminal; each test that cares sets it explicitly.
    monkeypatch.setattr(cli, "_stdout_is_tty", lambda: False)


def _uid():
    return uuid.uuid4().hex[:8]


def _make_org(db, status="active"):
    org = Organization(slug=f"lhc-{_uid()}", name=f"LHC {_uid()}", status=status)
    db.add(org)
    db.commit()
    return org


def _make_actor(db, *, platform_admin=True, status="active"):
    user = User(email=f"lhc-actor-{_uid()}@omnibioai.test", hashed_password="x", status=status)
    if platform_admin:
        user.roles.append(db.query(Role).filter(Role.name == "platform_admin").one())
    db.add(user)
    db.commit()
    return user


@pytest.fixture
def world(db):
    # The actor is a platform admin with NO membership in the org, so it
    # holds none of the Lakehouse scopes there: every success is the bypass.
    return {"org": _make_org(db), "actor": _make_actor(db)}


def argv_for(w, *extra, json_flag=True):
    return ["--org-id", str(w["org"].id), "--actor-email", w["actor"].email, *(["--json"] if json_flag else []),
            *extra]


def run(capsys, argv, **kw):
    code = cli.main(argv, **kw)
    out, err = capsys.readouterr()
    return code, out, err


def _one_json_object(out):
    """stdout is exactly one JSON object and nothing else."""
    assert out.endswith("\n") and out.count("\n") == 1, out
    obj, end = json.JSONDecoder().raw_decode(out)
    assert out[end:] == "\n"
    assert isinstance(obj, dict)
    return obj


def _counts(db):
    db.expire_all()
    return db.query(OAuthClient).count(), db.query(AuditEvent).count()


def _clients(db, w):
    db.expire_all()
    return {c.name: c for c in db.query(OAuthClient).filter(OAuthClient.organization_id == w["org"].id).all()}


def _refused(db, capsys, argv, code):
    before = _counts(db)
    rc, out, err = run(capsys, argv)
    assert rc == code, err
    assert _counts(db) == before
    return out, err


# ── happy path ──────────────────────────────────────────────────────────────


def test_json_shape_and_rows(db, world, capsys):
    code, out, err = run(capsys, argv_for(world))
    assert code == 0, err
    obj = _one_json_object(out)
    assert set(obj) == {"org_id", "clients"}
    assert obj["org_id"] == world["org"].id
    assert set(obj["clients"]) == {"introspection", "workbench"}

    rows = _clients(db, world)
    assert set(rows) == {WORKBENCH[0], INTROSPECTION[0]}
    for key, (name, scopes) in (("workbench", WORKBENCH), ("introspection", INTROSPECTION)):
        c = obj["clients"][key]
        assert set(c) == CLIENT_KEYS
        assert c["name"] == name
        assert c["grant_type"] == "client_credentials"
        assert sorted(c["scopes"]) == sorted(scopes)
        row = rows[name]
        assert c["row_id"] == row.id and c["client_id"] == row.client_id
        assert sorted(row.scopes) == sorted(scopes)
        assert row.status == "active" and row.created_by_user_id == world["actor"].id
        # Hashed at rest like every client; the printed secret is the real one.
        assert hashlib.sha256(c["client_secret"].encode()).hexdigest() == row.client_secret_hash
        assert oauth_client_service.verify_client_credentials(db, c["client_id"], c["client_secret"]) is not None
    assert "redirect" not in out
    assert lakehouse_delegation_service.INTROSPECTION_SCOPE in obj["clients"]["introspection"]["scopes"]
    assert lakehouse_delegation_service.DELEGATION_SCOPE in obj["clients"]["workbench"]["scopes"]


def test_no_secret_in_stderr_audit_or_logs(db, world, capsys, caplog):
    caplog.set_level(logging.DEBUG)
    code, out, err = run(capsys, argv_for(world))
    assert code == 0, err
    obj = _one_json_object(out)
    rows = _clients(db, world)
    events = db.query(AuditEvent).filter(
        AuditEvent.resource_type == "oauth_client", AuditEvent.organization_id == world["org"].id).all()
    assert len(events) == 2
    blob = repr([(e.before_state, e.after_state, e.event_metadata) for e in events])
    logs = "\n".join(r.getMessage() for r in caplog.records)
    for c in obj["clients"].values():
        assert c["client_secret"] not in err + blob + logs
    for row in rows.values():
        assert row.client_secret_hash not in out + err + blob + logs


def test_audit_rows_are_self_asserted_cli(db, world, capsys):
    assert run(capsys, argv_for(world))[0] == 0
    rows = _clients(db, world)
    for key, (name, scopes) in (("workbench", WORKBENCH), ("introspection", INTROSPECTION)):
        row = rows[name]
        e = db.query(AuditEvent).filter(
            AuditEvent.event_type == AuditEventType.OAUTH_CLIENT_CREATED, AuditEvent.resource_type == "oauth_client",
            AuditEvent.organization_id == world["org"].id, AuditEvent.after_state["name"].as_string() == name,
        ).one()
        assert e.actor_user_id == world["actor"].id
        assert str(e.resource_id) == str(row.id)
        assert e.event_metadata["actor_assertion"] == "self_asserted_cli"
        assert e.event_metadata["method"] == "admin_cli"
        assert e.event_metadata["lakehouse_client"] == key
        assert e.event_metadata["client_id"] == row.client_id
        assert sorted(e.event_metadata["scopes"]) == sorted(scopes)


@pytest.mark.parametrize("json_flag", [True, False])
@pytest.mark.parametrize("tty", [True, False])
def test_dry_run_writes_nothing_and_prints_no_secret(db, world, capsys, monkeypatch, json_flag, tty):
    monkeypatch.setattr(cli, "_stdout_is_tty", lambda: tty)
    before = _counts(db)
    code, out, err = run(capsys, argv_for(world, "--dry-run", json_flag=json_flag))
    assert code == 0, err
    obj = _one_json_object(out)
    assert set(obj) == {"mode", "org_id", "clients"}
    assert obj["mode"] == "dry_run" and obj["org_id"] == world["org"].id
    assert obj["clients"] == {
        "workbench": {"name": WORKBENCH[0], "scopes": WORKBENCH[1], "grant_type": "client_credentials"},
        "introspection": {"name": INTROSPECTION[0], "scopes": INTROSPECTION[1], "grant_type": "client_credentials"},
    }
    assert "secret" not in out + err
    assert _counts(db) == before


def test_clients_authenticate_as_lakehouse_principals(client, db, world, capsys, monkeypatch):
    """The created pair is what the delegation service accepts, once listed in the settings."""
    code, out, _ = run(capsys, argv_for(world))
    assert code == 0
    obj = _one_json_object(out)["clients"]
    wb, intro = obj["workbench"], obj["introspection"]
    monkeypatch.setattr(settings, "LAKEHOUSE_DELEGATE_CLIENT_IDS", frozenset({wb["client_id"]}))
    monkeypatch.setattr(settings, "LAKEHOUSE_INTROSPECT_CLIENT_IDS", frozenset({intro["client_id"]}))

    def token(c):
        response = client.post("/oauth/token", data={"grant_type": "client_credentials", "client_id": c["client_id"],
                                                      "client_secret": c["client_secret"]})
        assert response.status_code == 200, response.text
        return response.json()["access_token"]

    _, authed = lakehouse_delegation_service.authenticate_delegating_client(db, token(wb))
    assert authed.client_id == wb["client_id"]
    _, authed = lakehouse_delegation_service.authenticate_introspection_client(db, token(intro))
    assert authed.client_id == intro["client_id"]
    # D-12: neither can act as the other.
    with pytest.raises(lakehouse_delegation_service.LakehouseDelegationError):
        lakehouse_delegation_service.authenticate_introspection_client(db, token(wb))


def test_http_route_rule_is_unchanged(db, world):
    """The bypass is the CLI's only: the service still refuses scopes outside caller_permissions."""
    with pytest.raises(ValueError, match="don't hold"):
        oauth_client_service.create_oauth_client(
            db, world["org"].id, world["actor"].id, f"x-{_uid()}", WORKBENCH[1],
            {"lakehouse.delegate", "lakehouse.read"},
        )
    db.rollback()


# ── secrets never reach a terminal ──────────────────────────────────────────


def test_real_run_without_json_refused(db, world, capsys):
    out, err = _refused(db, capsys, argv_for(world, json_flag=False), 2)
    assert out == "" and "--json" in err


def test_real_run_to_a_tty_refused(db, world, capsys, monkeypatch):
    monkeypatch.setattr(cli, "_stdout_is_tty", lambda: True)
    out, err = _refused(db, capsys, argv_for(world), 2)
    assert out == "" and "terminal" in err


def test_tty_check_is_fd_1(monkeypatch):
    calls = []
    monkeypatch.setattr(cli.os, "isatty", lambda fd: calls.append(fd) or True)
    assert _REAL_STDOUT_IS_TTY() is True
    assert calls == [1]


# ── idempotence (any status) ────────────────────────────────────────────────


def test_rerun_is_exit_3_with_names_row_ids_and_status_only(db, world, capsys):
    code, out, _ = run(capsys, argv_for(world))
    assert code == 0
    first = _one_json_object(out)["clients"]
    out, err = _refused(db, capsys, argv_for(world), 3)
    obj = _one_json_object(out)
    assert obj == {"org_id": world["org"].id, "existing": {
        key: {"name": first[key]["name"], "row_id": first[key]["row_id"], "status": "active"}
        for key in ("workbench", "introspection")
    }}
    for c in first.values():
        assert c["client_secret"] not in out + err


@pytest.mark.parametrize("key,name", [("workbench", WORKBENCH[0]), ("introspection", INTROSPECTION[0])])
@pytest.mark.parametrize("status", ["active", "revoked"])
def test_one_name_taken_any_status_is_exit_3(db, world, capsys, key, name, status):
    client, _ = oauth_client_service.create_oauth_client(
        db, world["org"].id, world["actor"].id, name, ["lakehouse.read"], {"lakehouse.read"})
    client.status = status
    db.commit()
    out, _ = _refused(db, capsys, argv_for(world), 3)
    assert _one_json_object(out)["existing"] == {key: {"name": name, "row_id": client.id, "status": status}}
    assert set(_clients(db, world)) == {name}


def test_names_in_another_org_do_not_conflict(db, world, capsys):
    other = {"org": _make_org(db), "actor": world["actor"]}
    assert run(capsys, argv_for(other))[0] == 0
    assert run(capsys, argv_for(world))[0] == 0


# ── actor / org ─────────────────────────────────────────────────────────────


def test_non_admin_actor_refused(db, world, capsys):
    world["actor"] = _make_actor(db, platform_admin=False)
    out, _ = _refused(db, capsys, argv_for(world), 4)
    assert out == ""


def test_org_admin_of_that_org_refused(db, world, capsys):
    """#107 B-1: service-only scopes stay platform-admin only."""
    actor = _make_actor(db, platform_admin=False)
    org_admin = role_service.get_or_create_role(db, org_service.ORG_ADMIN_ROLE, org_service.ORG_ADMIN_PERMISSIONS)
    db.add(OrganizationMembership(organization_id=world["org"].id, user_id=actor.id, status="active",
                                  joined_at=datetime.utcnow(), roles=[org_admin]))
    db.commit()
    world["actor"] = actor
    out, err = _refused(db, capsys, argv_for(world), 4)
    assert out == "" and "manage_all_orgs" in err


def test_actor_inactive_refused(db, world, capsys):
    world["actor"] = _make_actor(db, status="suspended")
    _refused(db, capsys, argv_for(world), 4)


def test_actor_unknown_refused(db, world, capsys):
    world["actor"] = type("A", (), {"email": f"nobody-{_uid()}@omnibioai.test"})()
    _refused(db, capsys, argv_for(world), 4)


def test_unknown_org_refused(db, world, capsys):
    world["org"] = type("O", (), {"id": 999999})()
    _refused(db, capsys, argv_for(world), 4)


def test_inactive_org_refused(db, world, capsys):
    world["org"] = _make_org(db, status="suspended")
    _refused(db, capsys, argv_for(world), 4)


# ── atomicity ───────────────────────────────────────────────────────────────


def test_second_client_failure_rolls_back_both(db, world, capsys, monkeypatch):
    from app.services import lakehouse_client_service

    real = oauth_client_service.create_oauth_client
    calls = []

    def flaky(*a, **kw):
        calls.append(1)
        if len(calls) == 2:
            raise RuntimeError("second-boom")
        return real(*a, **kw)

    monkeypatch.setattr(lakehouse_client_service.oauth_client_service, "create_oauth_client", flaky)
    before = _counts(db)
    code, out, err = run(capsys, argv_for(world))
    assert code == 1
    assert out == "" and "second-boom" not in err
    assert _counts(db) == before


def test_audit_failure_rolls_back_both(db, world, capsys, monkeypatch):
    from app.services import audit_service

    real = audit_service.log_event
    seen = []

    def failing(db_, event_type, *a, **kw):
        if event_type == AuditEventType.OAUTH_CLIENT_CREATED:
            seen.append(1)
            if len(seen) == 2:
                raise RuntimeError("boom")
        return real(db_, event_type, *a, **kw)

    monkeypatch.setattr(audit_service, "log_event", failing)
    before = _counts(db)
    code, out, err = run(capsys, argv_for(world))
    assert code == 1 and out == "" and "boom" not in err
    assert _counts(db) == before


def test_stdout_failure_creates_nothing(db, world, capsys):
    class _BrokenStdout(io.StringIO):
        def write(self, s):
            raise BrokenPipeError("pipe-boom")

    before = _counts(db)
    code, _, err = run(capsys, argv_for(world), stdout=_BrokenStdout())
    assert code == 1 and "pipe-boom" not in err
    assert _counts(db) == before


def test_commit_failure_creates_nothing(db, world, capsys):
    class _FailingCommit:
        def __init__(self):
            self._s = db_session.SessionLocal()

        def __getattr__(self, name):
            return getattr(self._s, name)

        def commit(self):
            raise RuntimeError("commit-boom")

    before = _counts(db)
    code, _, err = run(capsys, argv_for(world), session_factory=_FailingCommit)
    assert code == 1
    assert "commit-boom" not in err and "discard stdout" in err
    assert _counts(db) == before


# ── parser ──────────────────────────────────────────────────────────────────


def test_help_lists_the_four_flags(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["--help"])
    out, _ = capsys.readouterr()
    assert exc.value.code == 0
    for flag in ("--org-id", "--actor-email", "--dry-run", "--json"):
        assert flag in out


def test_parser_options_are_exactly_the_contract():
    parser = cli.build_parser()
    assert parser.allow_abbrev is False
    options = {o for a in parser._actions for o in a.option_strings}
    assert options == {"-h", "--help", "--org-id", "--actor-email", "--dry-run", "--json"}


@pytest.mark.parametrize("extra", [["--secret", "s3cr3t-XYZ"], ["--client-secret=s3cr3t-XYZ"],
                                   ["--actor", "s3cr3t-XYZ"], ["--scope", "s3cr3t-XYZ"], ["--js"], ["--dry"]])
def test_unknown_or_abbreviated_options_rejected_without_echo(db, world, capsys, extra):
    before = _counts(db)
    with pytest.raises(SystemExit) as exc:
        cli.main(argv_for(world, json_flag=False) + extra)
    out, err = capsys.readouterr()
    assert exc.value.code == 2
    assert "s3cr3t-XYZ" not in out + err
    assert "usage error" in err
    assert _counts(db) == before


def test_other_usage_errors_do_not_echo_argv(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["--org-id", "not-a-number-xyz"])
    _, err = capsys.readouterr()
    assert exc.value.code == 2
    assert "not-a-number-xyz" not in err
