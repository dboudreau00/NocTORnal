"""A sign-in that a credential change overtakes opens no session.

A password reset, a TOTP re-enrolment and a deactivation each revoke every live session in the
transaction that makes the change, so the old password or authenticator stops working at once. A sign-in
already past its credential check when one of them commits would otherwise go on to mint a session after
the revocation, authenticated by credentials that no longer exist, and nothing would revoke it. The
sign-in reads the account's credential state before it checks the credentials and opens the session only
if that state is unchanged, holding the account's row while it does, so either the change sees the new
session and revokes it or the sign-in sees the change and refuses with the generic 401.

Email prefix `ovt-`, unique to this file. Env-gated on DATABASE_URL.
"""
from __future__ import annotations

import os
import time
from uuid import uuid4

import pytest

DATABASE_URL = os.environ.get("DATABASE_URL", "")
pytestmark = pytest.mark.skipif(
    not DATABASE_URL, reason="DATABASE_URL not set; sign-in races are gated")

os.environ.setdefault("NOCTORNAL_TOTP_KEK", "A" * 43 + "=")

PASSWORD = "correct-horse-battery-staple-7"


@pytest.fixture
def conn():
    from noctornal_api.db import connect
    c = connect()
    yield c
    sub = "(SELECT id FROM iam.app_user WHERE email LIKE 'ovt-%@noctornal.test')"
    with c.transaction():
        c.execute(f"DELETE FROM iam.session WHERE user_id IN {sub}")
        c.execute(f"DELETE FROM iam.user_role WHERE user_id IN {sub}")
        c.execute("DELETE FROM iam.app_user WHERE email LIKE 'ovt-%@noctornal.test'")
    c.close()


@pytest.fixture
def client():
    from fastapi.testclient import TestClient

    from noctornal_api.http.app import create_app
    from noctornal_api.ratelimit import LIMITS, InProcessBackend, RateLimiter
    app = create_app()
    app.state.limiter = RateLimiter(InProcessBackend(), limits=dict(LIMITS))
    return TestClient(app)


def _user(conn, roles=("ANALYST",)):
    from noctornal_api.security import totp
    from noctornal_api.stores import PgUserStore
    email = f"ovt-{uuid4().hex[:8]}@noctornal.test"
    store = PgUserStore(conn)
    uid = store.create_user(email, "Ovt", PASSWORD)
    secret = totp.generate_secret()
    store.enroll_totp(uid, secret)
    for role in roles:
        conn.execute("INSERT INTO iam.user_role (user_id, role_key) VALUES (%s, %s)",
                     (uid, role))
    return uid, email, secret


def _code(conn, uid, secret) -> str:
    from noctornal_api.security import totp
    conn.execute("UPDATE iam.app_user SET totp_last_counter = NULL WHERE id = %s", (uid,))
    return totp.code_at(secret, int(time.time()))


def _live(conn, uid) -> int:
    return conn.execute(
        "SELECT count(*) FROM iam.session WHERE user_id = %s AND revoked_at IS NULL",
        (uid,)).fetchone()[0]


def _overtake(monkeypatch, change):
    """Run `change` on another connection, committed, once the credentials have verified and the
    must-change rule has passed: the last step before the session is minted."""
    from noctornal_api.http.routers import auth
    real = auth._password_change_due

    def password_change_due(*a, **kw):
        due = real(*a, **kw)
        change()
        return due
    monkeypatch.setattr(auth, "_password_change_due", password_change_due)


def _admin_change(name, uid, admin):
    """One administrator action, on its own connection, committed."""
    from noctornal_api.db import connect
    from noctornal_api.iam_admin import IamAdminService

    def run():
        c = connect()
        try:
            svc = IamAdminService(c)
            if name == "deactivate":
                svc.set_active(uid, active=False, actor_id=admin)
            else:
                getattr(svc, name)(uid, actor_id=admin)
        finally:
            c.close()
    return run


@pytest.mark.parametrize("change", ["reset_password", "reenrol_totp", "deactivate"])
def test_a_change_committed_after_the_credential_check_refuses_the_sign_in(
        conn, client, monkeypatch, change):
    admin, _, _ = _user(conn, roles=("SYS_ADMIN",))
    uid, email, secret = _user(conn)
    code = _code(conn, uid, secret)
    _overtake(monkeypatch, _admin_change(change, uid, admin))

    r = client.post("/api/v1/auth/login",
                    json={"email": email, "password": PASSWORD, "totp_code": code})
    assert r.status_code == 401, (r.status_code, r.text)
    assert "__Host-session" not in r.headers.get("set-cookie", "")
    assert _live(conn, uid) == 0, "a session outlived the change that revoked every session"
    reason = conn.execute(
        """SELECT detail->>'reason' FROM audit.event
            WHERE actor_id = %s AND action = 'AUTH_FAILED' ORDER BY seq DESC LIMIT 1""",
        (uid,)).fetchone()
    assert reason and reason[0] == "credentials_changed"


def test_an_unchanged_account_still_signs_in(conn, client):
    uid, email, secret = _user(conn)
    r = client.post("/api/v1/auth/login",
                    json={"email": email, "password": PASSWORD,
                          "totp_code": _code(conn, uid, secret)})
    assert r.status_code == 204, r.text
    assert _live(conn, uid) == 1
