"""`deps.session_token`'s CSRF double-submit, without a database.

The comparison is constant-time and total: `hmac.compare_digest` the way `security/totp.py` compares a
code, over bytes, so a header the caller filled with non-ASCII text is the same 403 as any other mismatch
and not a TypeError, which would be a client-triggerable 500 on every cookie-authenticated write.

The request is a Starlette `Request` built from raw ASGI headers, which is the decoding path a real
request takes; `session_token` reads no database.
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src" / "noctornal_api"


def _request(method: str, headers: dict[bytes, bytes]):
    from starlette.requests import Request
    scope = {
        "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1",
        "method": method, "scheme": "http", "path": "/api/v1/x",
        "raw_path": b"/api/v1/x", "query_string": b"", "root_path": "",
        "server": ("testserver", 80), "client": ("203.0.113.9", 41000),
        "headers": list(headers.items()),
    }
    return Request(scope)


def _cookie(session: str, csrf: str) -> bytes:
    from noctornal_api.http.deps import CSRF_COOKIE, SESSION_COOKIE
    return f"{SESSION_COOKIE}={session}; {CSRF_COOKIE}={csrf}".encode()


#: The account the requests below are sent for. `session_token` only requires one on an unsafe cookie
#: request; `current_user` compares it with the session (`test_a_request_sent_for_another_account_pg.py`).
ANALYST = b"6f1c3f0e-5d0a-4c49-9d6e-2b7a8f1e4c21"


def _token(method: str, *, csrf_cookie: str, header: bytes | None,
           expected: bytes | None = ANALYST) -> str:
    from noctornal_api.http.deps import CSRF_HEADER, EXPECTED_USER_HEADER, session_token
    headers = {b"cookie": _cookie("session-token", csrf_cookie)}
    if header is not None:
        headers[CSRF_HEADER.encode()] = header
    if expected is not None:
        headers[EXPECTED_USER_HEADER.encode()] = expected
    return session_token(_request(method, headers), authorization=None)


def test_the_double_submit_compares_in_constant_time():
    """The source, read: the comparison inside `session_token` is `hmac.compare_digest`, not `!=`."""
    src = (SRC / "http" / "deps.py").read_text(encoding="utf-8")
    body = src[src.index("def session_token("):src.index("def current_user(")]
    assert "hmac.compare_digest(" in body
    assert re.search(r"sent\s*!=\s*expected", body) is None


def test_a_matching_header_passes_and_a_near_miss_is_refused():
    from noctornal_api.http.errors import Problem
    assert _token("POST", csrf_cookie="abc123", header=b"abc123") == "session-token"
    for near_miss in (b"abc124", b"abc12", b"abc1234", b""):
        with pytest.raises(Problem) as info:
            _token("POST", csrf_cookie="abc123", header=near_miss)
        assert info.value.status == 403
    with pytest.raises(Problem) as info:
        _token("POST", csrf_cookie="abc123", header=None)
    assert info.value.status == 403
    # A safe method needs no header at all.
    assert _token("GET", csrf_cookie="abc123", header=None) == "session-token"


def test_a_non_ascii_header_is_the_same_refusal_and_not_a_crash():
    """`hmac.compare_digest("caf\u00e9", ...)` raises TypeError; Starlette
    decodes header bytes as latin-1, so any byte over 0x7f in the header
    reached the comparison as non-ASCII text. Compared as bytes it is a
    mismatch like any other."""
    from noctornal_api.http.errors import Problem
    for header in (b"caf\xe9", b"\xff\xfe", "abc12\u00e9".encode("latin-1")):
        with pytest.raises(Problem) as info:
            _token("POST", csrf_cookie="abc123", header=header)
        assert info.value.status == 403


def test_an_unsafe_cookie_request_names_the_account_it_was_sent_for():
    """The cookie pair belongs to whoever signed the browser in last, in any tab; only the page knows
    which analyst it shows. An unsafe cookie request that names nobody, or names something that is not
    an account id, is refused like a bad CSRF header, before a connection is opened. A read and a
    Bearer request need no name."""
    from noctornal_api.http.deps import EXPECTED_USER_HEADER, expected_user, session_token
    from noctornal_api.http.errors import Problem
    assert _token("POST", csrf_cookie="abc123", header=b"abc123") == "session-token"
    with pytest.raises(Problem) as info:
        _token("POST", csrf_cookie="abc123", header=b"abc123", expected=None)
    assert (info.value.status, info.value.detail) == (403, "missing expected user")
    for bad in (b"", b"   ", b"analyst-a", b"6f1c3f0e", b"caf\xe9"):
        with pytest.raises(Problem) as info:
            _token("POST", csrf_cookie="abc123", header=b"abc123", expected=bad)
        assert (info.value.status, info.value.detail) == (403, "invalid expected user"), bad
    # The CSRF check still comes first, and still words its own refusal.
    with pytest.raises(Problem) as info:
        _token("POST", csrf_cookie="abc123", header=None, expected=None)
    assert info.value.detail == "missing or invalid CSRF token"
    assert _token("GET", csrf_cookie="abc123", header=None, expected=None) == "session-token"
    assert session_token(_request("POST", {}), authorization="Bearer tok") == "tok"
    # Named on a read, it must still be an account id, since `current_user` compares it there too.
    assert expected_user(_request("GET", {})) is None
    assert str(expected_user(_request("GET", {EXPECTED_USER_HEADER.encode(): ANALYST}))) \
        == ANALYST.decode()
    with pytest.raises(Problem) as info:
        expected_user(_request("GET", {EXPECTED_USER_HEADER.encode(): b"nobody"}))
    assert info.value.status == 403
