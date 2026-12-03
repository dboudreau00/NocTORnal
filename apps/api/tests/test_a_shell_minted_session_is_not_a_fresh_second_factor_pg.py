"""A session `scripts/bootstrap.py session` mints from a shell is not a fresh second factor.

The command opens a session for a machine whose clock no authenticator can match, and checks no second
factor: its audit row says the factor was bypassed. The session still lets the analyst in, but it must
not stand as a factor proved a moment ago, or every step-up gate (export, purge, merge, user management)
would open for fifteen minutes without one, and the records that copy the session's
`mfa_satisfied_at` would say a factor was proved when none was. A step-up from it is a real sign-in.

Email prefix `shm-`, unique to this file. Env-gated on DATABASE_URL.
"""
from __future__ import annotations

import importlib.util
import io
import os
from contextlib import redirect_stdout
from pathlib import Path
from uuid import uuid4

import pytest

DATABASE_URL = os.environ.get("DATABASE_URL", "")
pytestmark = pytest.mark.skipif(
    not DATABASE_URL, reason="DATABASE_URL not set; the shell session is gated")

os.environ.setdefault("NOCTORNAL_TOTP_KEK", "A" * 43 + "=")


@pytest.fixture
def conn():
    from noctornal_api.db import connect
    c = connect()
    yield c
    sub = "(SELECT id FROM iam.app_user WHERE email LIKE 'shm-%@noctornal.test')"
    with c.transaction():
        c.execute(f"DELETE FROM iam.session WHERE user_id IN {sub}")
        c.execute("DELETE FROM iam.app_user WHERE email LIKE 'shm-%@noctornal.test'")
    c.close()


def _bootstrap(monkeypatch):
    script = Path(__file__).resolve().parents[3] / "scripts" / "bootstrap.py"
    monkeypatch.syspath_prepend(str(script.parent))
    spec = importlib.util.spec_from_file_location("bootstrap_shell_session", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_a_shell_minted_session_opens_no_step_up_gate(conn, monkeypatch):
    from noctornal_api.security.sessions import SessionService
    from noctornal_api.stores import PgSessionStore, PgUserStore
    email = f"shm-{uuid4().hex[:8]}@noctornal.test"
    uid = PgUserStore(conn).create_user(email, "Shm", "correct-horse-battery-staple-6")
    out = io.StringIO()
    with redirect_stdout(out):
        assert _bootstrap(monkeypatch).main(["session", "--email", email]) == 0
    token = next(line.split("#token=", 1)[1].strip()
                 for line in out.getvalue().splitlines() if "#token=" in line)

    stored = conn.execute(
        "SELECT mfa_satisfied_at FROM iam.session WHERE user_id = %s", (uid,)).fetchone()
    assert stored is not None, "no session was minted"
    assert stored[0] is None, "a session that checked no second factor records one as proved"

    service = SessionService(PgSessionStore(conn))
    checked = service.validate(token, touch=False)
    assert checked.ok, "the recovery session no longer lets the analyst in"
    assert service.is_step_up_fresh(checked.session) is False

    detail = conn.execute(
        """SELECT detail FROM audit.event
            WHERE actor_id = %s AND action = 'AUTH_SUCCEEDED'""", (uid,)).fetchone()[0]
    assert detail["mfa"] == "bypassed"
