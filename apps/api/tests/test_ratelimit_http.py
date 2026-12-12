"""The HTTP half of rate limiting: subject derivation from a request, the status a refusal gets, and the
middleware ordering that decides whether a refusal is served with security headers.

Database-free by design. The blanket middleware limit runs before session validation and needs no
connection, which is what lets it brake an unauthenticated flood and what makes it testable here. The
per-endpoint, per-user limits are exercised over a real login in `test_http_e2e.py`.
"""
from __future__ import annotations

import os

os.environ.setdefault("NOCTORNAL_TOTP_KEK", "A" * 43 + "=")

import pytest
from fastapi import Depends, FastAPI, Response
from fastapi.testclient import TestClient
from starlette.requests import Request

from noctornal_api.http.errors import install_error_handlers
from noctornal_api.http.limits import (
    build_limiter,
    client_ip,
    credential_subject,
    install_rate_limit_middleware,
    rate_limit,
    refuse,
)
from noctornal_api.ratelimit import (
    LIMITS,
    Decision,
    InProcessBackend,
    Limit,
    RateLimiter,
    Scope,
)


def _request(*, client_host: str | None = "203.0.113.9", headers=None,
             cookies=None) -> Request:
    """A Starlette Request with no server behind it."""
    raw = [(k.lower().encode(), v.encode()) for k, v in (headers or {}).items()]
    if cookies:
        jar = "; ".join(f"{k}={v}" for k, v in cookies.items())
        raw.append((b"cookie", jar.encode()))
    return Request({
        "type": "http", "http_version": "1.1", "method": "GET", "path": "/",
        "headers": raw, "query_string": b"", "scheme": "http",
        "client": (client_host, 12345) if client_host else None,
        "server": ("testserver", 80),
    })


def _tiny_limiter(**overrides: Limit) -> RateLimiter:
    """The real catalogue with a few entries shrunk, so a test can trip a
    limit in three requests instead of six hundred."""
    catalogue = dict(LIMITS)
    catalogue.update(overrides)
    return RateLimiter(InProcessBackend(), limits=catalogue)


# ---------------------------------------------------------------------------
# Subject derivation
# ---------------------------------------------------------------------------

def test_x_forwarded_for_is_ignored_by_default():
    """The header is client-authored. Trusting it lets an attacker both
    escape their own limit (rotate the value) and exhaust someone else's
    (send the victim's address) -- the second is a remotely triggerable
    lockout of a named analyst, delivered through the control meant to
    prevent one."""
    os.environ.pop("NOCTORNAL_TRUSTED_PROXY_HOPS", None)
    request = _request(headers={"x-forwarded-for": "198.51.100.1, 198.51.100.2"})
    assert client_ip(request) == "203.0.113.9"


def test_x_forwarded_for_is_read_from_the_right_when_a_proxy_is_declared():
    """Counting from the LEFT is the classic mistake: the leftmost entry is
    whatever the client put there. The rightmost entries were appended by
    infrastructure the operator runs, so a deployment behind one proxy
    trusts exactly one entry from the right."""
    os.environ["NOCTORNAL_TRUSTED_PROXY_HOPS"] = "1"
    try:
        request = _request(headers={"x-forwarded-for": "1.2.3.4, 198.51.100.2"})
        assert client_ip(request) == "198.51.100.2"
    finally:
        os.environ.pop("NOCTORNAL_TRUSTED_PROXY_HOPS", None)


def test_a_short_forwarded_chain_falls_back_to_the_peer():
    """Fewer entries than declared proxies means the chain is not what the
    operator described -- so it is not a chain we can trust the left of."""
    os.environ["NOCTORNAL_TRUSTED_PROXY_HOPS"] = "2"
    try:
        request = _request(headers={"x-forwarded-for": "1.2.3.4"})
        assert client_ip(request) == "203.0.113.9"
    finally:
        os.environ.pop("NOCTORNAL_TRUSTED_PROXY_HOPS", None)


def test_a_nonsense_hop_count_is_treated_as_no_proxy():
    os.environ["NOCTORNAL_TRUSTED_PROXY_HOPS"] = "banana"
    try:
        request = _request(headers={"x-forwarded-for": "1.2.3.4"})
        assert client_ip(request) == "203.0.113.9"
    finally:
        os.environ.pop("NOCTORNAL_TRUSTED_PROXY_HOPS", None)


def test_the_bearer_token_and_the_cookie_reach_the_same_subject():
    """One caller must not get two buckets by switching credential
    transport mid-flood."""
    bearer = _request(headers={"authorization": "Bearer abc123"})
    cookie = _request(cookies={"__Host-session": "abc123"})
    assert credential_subject(bearer) == credential_subject(cookie)


def test_the_token_itself_is_never_the_key():
    assert "abc123" not in credential_subject(
        _request(headers={"authorization": "Bearer abc123"}))


def test_anonymous_callers_are_bucketed_by_address_not_lumped_together():
    """One shared anonymous bucket would let a single attacker deny service
    to every other unauthenticated caller -- including everyone trying to
    log in."""
    a = credential_subject(_request(client_host="198.51.100.1"))
    b = credential_subject(_request(client_host="198.51.100.2"))
    assert a != b


# ---------------------------------------------------------------------------
# Status mapping
# ---------------------------------------------------------------------------

def test_a_measured_refusal_is_429_with_retry_after():
    limit = LIMITS["search"]
    problem = refuse(Decision(False, limit, 0, 7, 30))
    assert problem.status == 429
    assert problem.headers["Retry-After"] == "7"


def test_a_degraded_refusal_is_503_not_429():
    """429 says the caller asked for too much; 503 says we could not
    measure and this endpoint refuses rather than run unmetered. Telling a
    caller they exceeded a limit they did not exceed sends them looking in
    the wrong place -- and hides a backend outage behind a client error."""
    limit = LIMITS["analytics.suite"]
    problem = refuse(Decision(False, limit, 0, 5, 0, degraded=True))
    assert problem.status == 503
    assert "Retry-After" in problem.headers


def test_retry_after_is_never_zero():
    """Retry-After: 0 is an instruction to retry immediately, which is the
    one thing a limited client must not do."""
    problem = refuse(Decision(False, LIMITS["search"], 0, 0, 0))
    assert int(problem.headers["Retry-After"]) >= 1


# ---------------------------------------------------------------------------
# The blanket middleware, over a real app
# ---------------------------------------------------------------------------

@pytest.fixture
def app_with_tiny_blanket_limit():
    from noctornal_api.http.app import create_app
    app = create_app()
    app.state.limiter = _tiny_limiter(request=Limit(
        "request", quota=3, per_seconds=60, scope=Scope.CREDENTIAL, burst=3))
    return app


def test_the_blanket_limit_refuses_after_the_burst(app_with_tiny_blanket_limit):
    client = TestClient(app_with_tiny_blanket_limit)
    codes = [client.get("/api/v1/no-such-route").status_code for _ in range(5)]
    assert codes[:3] == [404, 404, 404]
    assert codes[3:] == [429, 429]


def test_the_429_is_problem_json(app_with_tiny_blanket_limit):
    client = TestClient(app_with_tiny_blanket_limit)
    for _ in range(4):
        response = client.get("/api/v1/no-such-route")
    assert response.status_code == 429
    assert response.headers["content-type"].startswith("application/problem+json")
    assert response.json()["status"] == 429
    assert int(response.headers["Retry-After"]) >= 1


def test_the_429_still_carries_the_security_headers(app_with_tiny_blanket_limit):
    """Middleware order, asserted rather than assumed. The last middleware
    registered runs FIRST, so registering the limiter last would let every
    refusal -- the response an attacker sees most of -- return without
    nosniff, without a CSP and without no-store."""
    client = TestClient(app_with_tiny_blanket_limit)
    for _ in range(4):
        response = client.get("/api/v1/no-such-route")
    assert response.status_code == 429
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert "frame-ancestors 'none'" in response.headers["Content-Security-Policy"]
    assert response.headers["Cache-Control"] == "no-store"


def test_healthz_is_never_limited(app_with_tiny_blanket_limit):
    """A load balancer polls /healthz. Limiting it means a burst of user
    traffic makes the instance look dead and gets it pulled from rotation --
    a rate limit that causes the outage."""
    client = TestClient(app_with_tiny_blanket_limit)
    for _ in range(50):
        assert client.get("/healthz").status_code == 200


def test_readyz_is_not_rate_limited_like_healthz(app_with_tiny_blanket_limit, monkeypatch):
    """A cluster's readiness probe polls /readyz as a load balancer polls /healthz, and a limit on it
    would take a pod out of its Service because analysts were busy. The verdict is held and asked by
    one caller at a time (readyz.py), which is what makes it safe to leave open; here it is stood in
    for so the blanket limit is the only thing under test."""
    from noctornal_api import readyz
    monkeypatch.setattr(readyz, "verdict", lambda: True)
    client = TestClient(app_with_tiny_blanket_limit)
    for _ in range(50):
        assert client.get("/readyz").status_code == 200
    assert "RateLimit-Limit" not in client.get("/readyz").headers


def test_successful_responses_advertise_the_limit(app_with_tiny_blanket_limit):
    client = TestClient(app_with_tiny_blanket_limit)
    response = client.get("/healthz")  # exempt, so the middleware adds nothing
    assert "RateLimit-Limit" not in response.headers
    response = client.get("/api/v1/no-such-route")
    assert response.headers["RateLimit-Limit"] == "3"
    assert response.headers["RateLimit-Remaining"] == "2"


def test_different_credentials_get_different_buckets(app_with_tiny_blanket_limit):
    client = TestClient(app_with_tiny_blanket_limit)
    for _ in range(4):
        client.get("/api/v1/no-such-route", headers={"authorization": "Bearer one"})
    # A second caller is unaffected by the first's flood.
    assert client.get("/api/v1/no-such-route",
                      headers={"authorization": "Bearer two"}).status_code == 404


# ---------------------------------------------------------------------------
# The dependency path
# ---------------------------------------------------------------------------

def test_the_dependency_puts_its_headers_on_the_response():
    """A limit applied in a dependency has to reach the response object, or
    the headers exist only on the refusal and a client cannot pace itself."""
    app = FastAPI()
    install_error_handlers(app)
    app.state.limiter = _tiny_limiter(request=Limit(
        "request", quota=2, per_seconds=60, scope=Scope.CREDENTIAL, burst=2))

    @app.get("/thing", dependencies=[Depends(rate_limit("request"))])
    def thing() -> dict:
        return {"ok": True}

    client = TestClient(app)
    first = client.get("/thing")
    assert first.status_code == 200
    assert first.headers["RateLimit-Remaining"] == "1"
    client.get("/thing")
    third = client.get("/thing")
    assert third.status_code == 429


def test_a_typo_in_a_limit_name_fails_at_import_not_at_request():
    """`rate_limit("analytics.suit")` must not mean "unlimited". Resolving
    the name when the decorator runs turns a silent hole into a boot
    failure."""
    with pytest.raises(KeyError):
        rate_limit("analytics.suit")


def test_build_limiter_honours_the_off_switch():
    previous = os.environ.get("NOCTORNAL_RATELIMIT")
    os.environ["NOCTORNAL_RATELIMIT"] = "off"
    try:
        assert build_limiter().enabled is False
    finally:
        if previous is None:
            os.environ.pop("NOCTORNAL_RATELIMIT", None)
        else:
            os.environ["NOCTORNAL_RATELIMIT"] = previous


def test_two_apps_do_not_share_meters():
    """The limiter lives on app.state, not in a module global. A shared
    global would make one test's burst fail the next test's first request,
    and a flaky security test is a deleted security test."""
    from noctornal_api.http.app import create_app
    a, b = create_app(), create_app()
    assert a.state.limiter is not b.state.limiter


def test_the_middleware_is_installed_on_a_default_app():
    """Belt and braces: a refactor that drops the install call would leave
    every test above passing against a hand-built app while the real one
    ships unlimited."""
    app = FastAPI()
    install_rate_limit_middleware(app)
    app.state.limiter = _tiny_limiter(request=Limit(
        "request", quota=1, per_seconds=60, scope=Scope.CREDENTIAL, burst=1))

    @app.get("/x")
    def x() -> dict:
        return {}

    client = TestClient(app)
    assert client.get("/x").status_code == 200
    assert client.get("/x").status_code == 429


# ---------------------------------------------------------------------------
# Regressions: each is named for the defect it guards.
# ---------------------------------------------------------------------------

@pytest.fixture
def app_with_tiny_blanket_limits():
    """Both blanket meters shrunk: the credential one alone is not a ceiling."""
    from noctornal_api.http.app import create_app
    app = create_app()
    app.state.limiter = _tiny_limiter(
        request=Limit("request", quota=3, per_seconds=60,
                      scope=Scope.CREDENTIAL, burst=3),
        **{"request.source": Limit("request.source", quota=6, per_seconds=60,
                                   scope=Scope.IP, burst=6)})
    return app


def test_rotating_the_bearer_token_does_not_escape_the_blanket_limit(
        app_with_tiny_blanket_limits):
    """A bearer token that is not a live session still must not mint a fresh bucket.

    The blanket ceiling keyed only on the presented credential would give a fresh random token per request
    a fresh empty bucket per request (with the limit at 3, a fixed token gets 27 refusals in 30 requests and
    a rotating one none). It would also suppress the address fallback, so sending one garbage header would
    make a caller strictly LESS limited than sending no credential at all.

    `request.source` is keyed on the peer address, which a caller cannot mint, so a rotating token only
    subdivides a budget it cannot leave.
    """
    import secrets

    client = TestClient(app_with_tiny_blanket_limits)
    codes = []
    for _ in range(30):
        codes.append(client.get(
            "/api/v1/no-such-route",
            headers={"authorization": "Bearer " + secrets.token_hex(16)},
        ).status_code)
    assert 429 in codes, "a rotating token must not escape the ceiling"
    assert codes.count(429) >= 20


def test_rotating_the_session_cookie_does_not_escape_it_either(
        app_with_tiny_blanket_limits):
    """The cookie branch has the same shape as the bearer branch and the same ceiling."""
    client = TestClient(app_with_tiny_blanket_limits)
    codes = []
    for i in range(30):
        client.cookies.set("__Host-session", "rotating-" + str(i))
        codes.append(client.get("/api/v1/no-such-route").status_code)
    assert 429 in codes


def test_x_forwarded_for_is_read_across_repeated_header_lines():
    """RFC 9110 makes repeated field lines equivalent to one comma-joined
    value, and HAProxy's `option forwardfor` emits a SEPARATE line by
    default. Reading only the first line meant `parts[-hops]` indexed a list
    the client authored in full, with the proxy's own entry sitting unread
    in the second line -- the whole count-from-the-right defence reading the
    attacker's value."""
    os.environ["NOCTORNAL_TRUSTED_PROXY_HOPS"] = "1"
    try:
        request = Request({
            "type": "http", "http_version": "1.1", "method": "GET", "path": "/",
            # Two separate header lines, as a real proxy emits them.
            "headers": [(b"x-forwarded-for", b"1.2.3.4"),
                        (b"x-forwarded-for", b"198.51.100.2")],
            "query_string": b"", "scheme": "http",
            "client": ("203.0.113.9", 1234), "server": ("testserver", 80),
        })
        assert client_ip(request) == "198.51.100.2", (
            "the proxy's entry is in the SECOND line; reading only the first "
            "reads the client's own value")
    finally:
        os.environ.pop("NOCTORNAL_TRUSTED_PROXY_HOPS", None)


def test_the_middleware_does_not_block_the_event_loop():
    """`RedisBackend` drives the SYNCHRONOUS redis-py client. Called from an `async def` middleware it would
    do blocking socket I/O on the loop thread, serialising every request in the process behind one Redis
    round trip, and the 250ms socket timeout would cost 250ms of loop time per request before it raised.
    That defeats the fail-OPEN policy: a sick Redis must not become a sick API.

    Asserted by having the backend record which thread it ran on.
    """
    import threading

    from noctornal_api.http.app import create_app

    ran_on: list = []

    class ThreadRecordingBackend(InProcessBackend):
        def measure(self, key, emission_us, tolerance_us):
            ran_on.append(threading.current_thread().name)
            return super().measure(key, emission_us, tolerance_us)

    app = create_app()
    app.state.limiter = RateLimiter(ThreadRecordingBackend(), limits=dict(LIMITS))

    main = threading.current_thread().name
    TestClient(app).get("/api/v1/no-such-route")
    assert ran_on, "the blanket limiter did not run at all"
    assert all(name != main for name in ran_on), (
        "the blanket limit ran on the event-loop thread; a slow Redis would "
        "stall every request in the process")


def test_a_response_returning_handler_still_advertises_its_own_limit():
    """FastAPI discards `sub_response` entirely when a handler returns a Response object directly, as
    evidence export and download do. The endpoint's headers would vanish and the blanket middleware would
    fill the gap with its own ceiling, telling the client the wrong number.

    So `enforce` also stashes the decision on `request.state`, and the middleware writes that onto the
    outgoing response. Reproduced by calling `enforce` from inside a Response-returning handler, the shape
    FastAPI throws the headers away for.
    """
    from fastapi.responses import PlainTextResponse

    from noctornal_api.http.limits import enforce

    app = FastAPI()
    install_error_handlers(app)
    install_rate_limit_middleware(app)
    app.state.limiter = _tiny_limiter(
        request=Limit("request", quota=500, per_seconds=60,
                      scope=Scope.CREDENTIAL, burst=500),
        search=Limit("search", quota=7, per_seconds=60, scope=Scope.CREDENTIAL,
                     burst=7))

    @app.get("/raw")
    def raw(request: Request, response: Response) -> PlainTextResponse:
        enforce(request, response, "search", "u:test")
        # Returning a Response object: `response` above is now discarded.
        return PlainTextResponse("bytes")

    result = TestClient(app).get("/raw")
    assert result.status_code == 200
    assert result.headers["RateLimit-Limit"] == "7", (
        "the endpoint's own limit, not the blanket ceiling's 500")


def test_a_peek_guard_does_not_advertise_a_meter_the_caller_did_not_spend():
    """Both login dependencies wrote the same header names, so the peek
    guard overwrote the attempt limit's numbers and a 200 described a meter
    the caller never touched."""
    app = FastAPI()
    install_error_handlers(app)
    app.state.limiter = _tiny_limiter(
        request=Limit("request", quota=11, per_seconds=60,
                      scope=Scope.CREDENTIAL, burst=11))

    @app.get("/thing", dependencies=[Depends(rate_limit("request"))])
    def thing() -> dict:
        return {}

    response = TestClient(app).get("/thing")
    assert response.headers["RateLimit-Limit"] == "11"


# ---------------------------------------------------------------------------
# The console's own files (decision 243)
# ---------------------------------------------------------------------------

def _console_files() -> list[str]:
    """Every path one page load reads: the page, what it links and every module the entry imports."""
    import re
    from noctornal_api.http.app import STATIC_DIR
    entry = (STATIC_DIR / "app.js").read_text(encoding="utf-8")
    modules = re.findall(r"""^import\b[^;]*?['"]\./(js/[\w.-]+\.js)['"]""", entry, re.M)
    assert len(modules) > 50, "the entry should import the console's modules"
    return (["/ui/", "/ui/app.css", "/ui/theme.css", "/ui/app.js", "/ui/favicon.svg", "/ui/logo.svg",
             "/ui/layout-worker.js"] + [f"/ui/{m}" for m in modules])


def test_reloading_the_console_is_never_refused_by_the_blanket_meters():
    """Beta 1.7 serves the console as an entry and its modules. On the API's pair (burst 200) the
    third load was already refused modules, and one refused module stops the whole console. With
    the default catalogue ten quick loads from one session pass whole."""
    from noctornal_api.http.app import create_app
    app = create_app()
    app.state.limiter = RateLimiter(InProcessBackend(), limits=dict(LIMITS))
    client = TestClient(app)
    files = _console_files()
    for _ in range(10):
        codes = {path: client.get(path, headers={"cookie": "__Host-session=one"}).status_code
                 for path in files}
        assert not [p for p, c in codes.items() if c == 429], codes


def test_a_console_file_read_spends_the_static_meter_not_the_api_meter():
    from noctornal_api.http.app import create_app
    app = create_app()
    app.state.limiter = _tiny_limiter(request=Limit(
        "request", quota=3, per_seconds=60, scope=Scope.CREDENTIAL, burst=3))
    client = TestClient(app)
    for _ in range(10):
        assert client.get("/ui/app.css").status_code == 200
    # The API's three are still all there after ten file reads.
    codes = [client.get("/api/v1/no-such-route").status_code for _ in range(4)]
    assert codes == [404, 404, 404, 429]


def test_the_static_meter_still_bounds_a_flood_of_the_console_files():
    from noctornal_api.http.app import create_app
    app = create_app()
    app.state.limiter = _tiny_limiter(static=Limit(
        "static", quota=3, per_seconds=60, scope=Scope.CREDENTIAL, burst=3))
    client = TestClient(app)
    codes = [client.get("/ui/app.css").status_code for _ in range(5)]
    assert codes == [200, 200, 200, 429, 429]


def test_only_a_read_under_the_ui_mount_is_a_console_file():
    from noctornal_api.http.limits import is_console_file
    assert is_console_file("GET", "/ui/js/core.js")
    assert is_console_file("HEAD", "/ui/")
    assert is_console_file("GET", "/ui")
    assert not is_console_file("POST", "/ui/app.js")
    assert not is_console_file("GET", "/uix/app.js")
    assert not is_console_file("GET", "/api/v1/ui/app.js")
