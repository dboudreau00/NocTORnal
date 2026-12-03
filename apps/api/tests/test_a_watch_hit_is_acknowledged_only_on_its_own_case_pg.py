"""A watch hit is acknowledged only under the case its watch belongs to.

`POST /cases/{case_id}/collection/watch-hits/{hit_id}/acknowledge` authorises `collection.read` on
the case in the path. The hit must be on that case: a caller who holds the verb on case A and only
READ_ONLY on case B (no `collection.read`) is refused B's own route, and must not reach B's hit
through A's, neither stamping who first looked at it nor reading back who did. Row security does not
hold this by itself: the request role's policy on `collect.watch_hit` admits a hit in any case the
caller is assigned to, whatever the role. A hit on another case and a hit that does not exist get the
same 404, as suppressing one does.

Run as the request role over HTTP in production's shape (NOCTORNAL_TEST_ASSUME_ROLE). Account prefix
`rlswa-`.
"""
from __future__ import annotations

from uuid import uuid4

import pytest

import rls_support as s

pytestmark = s.GATED

P = "rlswa-"
API = "/api/v1"


@pytest.fixture
def owner():
    c = s.owner_conn()
    sources: list = []
    try:
        yield c, sources
    finally:
        with c.transaction():
            for src in sources:
                c.execute("DELETE FROM collect.watch_hit WHERE watch_id IN "
                          "(SELECT id FROM collect.watch WHERE source_id = %s)", (src,))
                c.execute("DELETE FROM collect.watch WHERE source_id = %s", (src,))
                c.execute("DELETE FROM collect.document WHERE source_id = %s", (src,))
                c.execute("DELETE FROM collect.source WHERE id = %s", (src,))
        s.cleanup(c, P)
        c.close()


@pytest.fixture
def client(monkeypatch):
    from fastapi.testclient import TestClient

    from noctornal_api.db import ASSUME_ROLE_ENV
    from noctornal_api.http.app import create_app
    from noctornal_api.ratelimit import LIMITS, InProcessBackend, RateLimiter
    monkeypatch.setenv(ASSUME_ROLE_ENV, "1")
    app = create_app()
    app.state.limiter = RateLimiter(InProcessBackend(), limits=dict(LIMITS))
    return TestClient(app, raise_server_exceptions=False)


def _hit(conn, sources, case_id, actor) -> object:
    src = conn.execute(
        """INSERT INTO collect.source
               (kind, name, base_url, default_reliability, poll_interval_s,
                jitter_pct, max_rps, parser_key, classification)
           VALUES ('RSS', %s, 'https://forum.test/feed', 'C', 300, 0, 1, 'rss', 'AMBER')
           RETURNING id""", (f"{P}src-{uuid4().hex[:6]}",)).fetchone()[0]
    sources.append(src)
    doc = conn.execute(
        """INSERT INTO collect.document
               (source_id, external_id, external_url, title, body_text,
                author_handle, posted_at, content_sha256, classification)
           VALUES (%s, %s, 'https://forum.test/t/1', 'A thread', 'ransom',
                   'vendor01', now(), decode(md5(%s), 'hex'), 'AMBER')
           RETURNING id""", (src, uuid4().hex, uuid4().hex)).fetchone()[0]
    watch = conn.execute(
        """INSERT INTO collect.watch
               (case_id, source_id, name, target_kind, target_ref, keywords, owner_user_id)
           VALUES (%s, %s, %s, 'BOARD', 'https://forum.test/b/1', ARRAY['ransom'], %s)
           RETURNING id""", (case_id, src, f"{P}{uuid4().hex[:6]}", actor)).fetchone()[0]
    return conn.execute(
        """INSERT INTO collect.watch_hit (watch_id, document_id, matched_on, score)
           VALUES (%s, %s, '["keyword:ransom"]'::jsonb, 0.5) RETURNING id""",
        (watch, doc)).fetchone()[0]


def _stamp(conn, hit):
    return conn.execute("SELECT acknowledged_by, acknowledged_at FROM collect.watch_hit "
                        "WHERE id = %s", (hit,)).fetchone()


def _ack(client, case_id, hit, headers):
    return client.post(f"{API}/cases/{case_id}/collection/watch-hits/{hit}/acknowledge",
                       headers=headers)


def test_a_hit_on_a_case_the_caller_only_reads_is_not_acknowledged_through_another_case(
        owner, client):
    conn, sources = owner
    lead = s.user(conn, clearance="RED", prefix=P)
    case_a, case_b = s.case(conn, lead), s.case(conn, lead)
    caller = s.user(conn, clearance="RED", prefix=P)
    s.assign(conn, case_a, caller, "ANALYST")
    s.assign(conn, case_b, caller, "READ_ONLY")
    _sid, raw = s.session(conn, caller)
    headers = {"Authorization": f"Bearer {raw}"}
    hit_a = _hit(conn, sources, case_a, lead)
    hit_b = _hit(conn, sources, case_b, lead)

    # B's own route refuses the caller: READ_ONLY does not hold collection.read.
    r = _ack(client, case_b, hit_b, headers)
    assert r.status_code == 403, r.text
    assert _stamp(conn, hit_b) == (None, None)

    # Nor may A's route reach B's hit: the same 404 a random id gets, and nothing is stamped.
    r = _ack(client, case_a, hit_b, headers)
    assert r.status_code == 404, r.text
    assert _stamp(conn, hit_b) == (None, None), (
        "acknowledged a hit on case B under a permission held only on case A")
    assert _ack(client, case_a, uuid4(), headers).status_code == 404

    # A's own hit is the caller's to acknowledge.
    r = _ack(client, case_a, hit_a, headers)
    assert r.status_code == 200, r.text
    assert r.json()["acknowledged_by"] == str(caller)
    assert _stamp(conn, hit_a)[0] == caller


def test_another_cases_acknowledgement_is_not_read_back_through_this_case(owner, client):
    conn, sources = owner
    lead = s.user(conn, clearance="RED", prefix=P)
    case_a, case_b = s.case(conn, lead), s.case(conn, lead)
    caller = s.user(conn, clearance="RED", prefix=P)
    s.assign(conn, case_a, caller, "ANALYST")
    s.assign(conn, case_b, caller, "READ_ONLY")
    hit_b = _hit(conn, sources, case_b, lead)
    conn.execute("UPDATE collect.watch_hit SET acknowledged_by = %s, acknowledged_at = now() "
                 "WHERE id = %s", (lead, hit_b))
    before = _stamp(conn, hit_b)
    _sid, raw = s.session(conn, caller)

    r = _ack(client, case_a, hit_b, {"Authorization": f"Bearer {raw}"})
    assert r.status_code == 404, r.text
    assert str(lead) not in r.text
    assert _stamp(conn, hit_b) == before
