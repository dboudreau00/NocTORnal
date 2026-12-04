"""A request sent for one account is refused when the browser's session is another's.

The cookie pair is per browser and a sign-in in any tab replaces it, while the server binds a request to
whoever the pair names. The console asks /auth/me before it sends when the pair has moved
(`test_a_tab_never_acts_as_an_account_it_does_not_show.py`); this is the server's half, which holds
whether the console asked or not. A request names the analyst it was sent for in `x-expected-user`, and
`deps.current_user` refuses it with 409 when the session is anyone else's, before the idle window
slides and without revoking that session, which is the other account's own. An unsafe cookie request
must name somebody (`deps.session_token`), as it must carry the CSRF header; a read and a Bearer
request need not, and are held to the name when they give one.

Logout is the unsafe request used here: its effect, a revoked session, is visible from outside, and it
is the request a lapsed tab sends on its own (`revokeIfStillOurs`). Every route resolves its caller
through `current_user`, so what holds for it holds for every write.

Cookies are passed as an explicit `cookie` header, as in `test_auth_cookie_http_pg.py`: httpx will not
send a `Secure` cookie over the test client's plain-http base URL.

Env-gated on DATABASE_URL. Email prefix `xu-`, unique to this file.
"""
from __future__ import annotations

import os
import time
from uuid import uuid4

import pytest

DATABASE_URL = os.environ.get("DATABASE_URL", "")
pytestmark = pytest.mark.skipif(
    not DATABASE_URL, reason="DATABASE_URL not set; the expected-user check is gated"
)

os.environ.setdefault("NOCTORNAL_TOTP_KEK", "A" * 43 + "=")

PASSWORD = "correct-horse-battery-staple-9"


@pytest.fixture
def conn():
    from noctornal_api.db import connect
    c = connect()
    yield c
    sub = "(SELECT id FROM iam.app_user WHERE email LIKE 'xu-%@noctornal.test')"
    with c.transaction():
        c.execute(f"DELETE FROM iam.session WHERE user_id IN {sub}")
        c.execute(f"DELETE FROM iam.user_role WHERE user_id IN {sub}")
        c.execute("DELETE FROM iam.app_user WHERE email LIKE 'xu-%@noctornal.test'")
    c.close()


@pytest.fixture
def client():
    from fastapi.testclient import TestClient

    from noctornal_api.http.app import create_app
    from noctornal_api.ratelimit import LIMITS, InProcessBackend, RateLimiter
    app = create_app()
    app.state.limiter = RateLimiter(InProcessBackend(), limits=dict(LIMITS))
    return TestClient(app)


def _signed_in(conn, client) -> tuple[str, str, str]:
    """A fresh analyst signed in: (user id, session cookie, readable CSRF cookie)."""
    from noctornal_api.http.deps import CSRF_COOKIE, SESSION_COOKIE
    from noctornal_api.security import totp
    from noctornal_api.stores import PgUserStore
    email = f"xu-{uuid4().hex[:8]}@noctornal.test"
    store = PgUserStore(conn)
    uid = store.create_user(email, "Expected Exemplar", PASSWORD)
    secret = totp.generate_secret()
    store.enroll_totp(uid, secret)
    r = client.post("/api/v1/auth/login", json={
        "email": email, "password": PASSWORD,
        "totp_code": totp.code_at(secret, int(time.time()))})
    assert r.status_code == 204, r.text
    pair = {}
    for raw in r.headers.get_list("set-cookie"):
        name, _, value = raw.split(";", 1)[0].partition("=")
        pair[name.strip()] = value.strip().strip('"')
    return str(uid), pair[SESSION_COOKIE], pair[CSRF_COOKIE]


def _cookie(session: str, csrf: str) -> str:
    from noctornal_api.http.deps import CSRF_COOKIE, SESSION_COOKIE
    return f"{SESSION_COOKIE}={session}; {CSRF_COOKIE}={csrf}"


def _write(session: str, csrf: str, expected: str | None) -> dict[str, str]:
    from noctornal_api.http.deps import CSRF_HEADER, EXPECTED_USER_HEADER
    headers = {"cookie": _cookie(session, csrf), CSRF_HEADER: csrf}
    if expected is not None:
        headers[EXPECTED_USER_HEADER] = expected
    return headers


def _last_seen(conn, session: str):
    from noctornal_api.security.tokens import hash_token
    return conn.execute("SELECT last_seen_at, revoked_at FROM iam.session WHERE token_hash = %s",
                        (hash_token(session),)).fetchone()


def test_a_request_sent_for_another_account_is_refused_and_does_nothing(conn, client):
    """Analyst A's tab still shows A; another tab signed the browser in as B, so the pair is B's. A's
    sign-out, sent with B's pair and B's CSRF value and naming A, is refused with 409: B stays signed
    in, B's idle window does not slide, and nothing is revoked. Named for B, the same request signs B
    out."""
    from noctornal_api.http.deps import ANOTHER_ACCOUNT_TITLE, EXPECTED_USER_HEADER
    analyst_a, _, _ = _signed_in(conn, client)
    analyst_b, session_b, csrf_b = _signed_in(conn, client)
    before = _last_seen(conn, session_b)

    r = client.post("/api/v1/auth/logout", headers=_write(session_b, csrf_b, analyst_a))
    assert r.status_code == 409, r.text
    assert r.json()["title"] == ANOTHER_ACCOUNT_TITLE
    assert _last_seen(conn, session_b) == before, (
        "a request refused as another account's slid that account's idle window or revoked it")

    # A read that names A is held to the name too.
    r = client.get("/api/v1/auth/me", headers={"cookie": _cookie(session_b, csrf_b),
                                               EXPECTED_USER_HEADER: analyst_a})
    assert r.status_code == 409, r.text
    assert _last_seen(conn, session_b) == before

    me = client.get("/api/v1/auth/me", headers={"cookie": _cookie(session_b, csrf_b)})
    assert me.status_code == 200 and me.json()["user_id"] == analyst_b, me.text

    r = client.post("/api/v1/auth/logout", headers=_write(session_b, csrf_b, analyst_b))
    assert r.status_code == 204, r.text
    assert _last_seen(conn, session_b)[1] is not None, "the sign-out named for B did not revoke"


def test_an_unsafe_cookie_request_must_name_the_account_it_is_for(conn, client):
    """With the CSRF header and no name, or a name that is not an account id: 403, and the session
    stays alive, as for a refused CSRF header."""
    analyst, session, csrf = _signed_in(conn, client)
    r = client.post("/api/v1/auth/logout", headers=_write(session, csrf, None))
    assert r.status_code == 403, r.text
    assert r.json()["detail"] == "missing expected user"
    r = client.post("/api/v1/auth/logout", headers=_write(session, csrf, "analyst-a"))
    assert r.status_code == 403, r.text
    assert r.json()["detail"] == "invalid expected user"
    assert _last_seen(conn, session)[1] is None, "a refused request signed the analyst out"
    me = client.get("/api/v1/auth/me", headers={"cookie": _cookie(session, csrf)})
    assert me.status_code == 200 and me.json()["user_id"] == analyst, me.text


def test_a_bearer_request_needs_no_name_and_is_held_to_one_it_gives(conn, client):
    """A Bearer token is its own account, whatever any tab does to the cookies, so it is not asked
    to name one. One that does is still held to it."""
    from noctornal_api.http.deps import EXPECTED_USER_HEADER
    analyst_a, _, _ = _signed_in(conn, client)
    _, token_b, _ = _signed_in(conn, client)       # the cookie is the token
    bearer = {"authorization": f"Bearer {token_b}"}

    r = client.post("/api/v1/auth/logout", headers={**bearer, EXPECTED_USER_HEADER: analyst_a})
    assert r.status_code == 409, r.text
    assert _last_seen(conn, token_b)[1] is None
    r = client.post("/api/v1/auth/logout", headers=bearer)
    assert r.status_code == 204, r.text
    assert _last_seen(conn, token_b)[1] is not None
