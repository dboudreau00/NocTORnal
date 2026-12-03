"""A post edited from A to B and back to A is captured three times, and a watch hit names the version it matched.

Versions are what the post said at each capture, in order. The dedupe asks whether the content is the
LATEST capture's, so a post that went back to an earlier text is a new capture of that text and the
latest version says what the forum says now. A hit is written against the document the item became,
so a watch for a term only the first text held cannot be recorded against the second text's document,
which holds no such term.

Env-gated on DATABASE_URL.
"""
from __future__ import annotations

import os
from datetime import date
from uuid import uuid4

import pytest

DATABASE_URL = os.environ.get("DATABASE_URL", "")
pytestmark = pytest.mark.skipif(
    not DATABASE_URL, reason="DATABASE_URL not set; collection tests are gated"
)

os.environ.setdefault("NOCTORNAL_TOTP_KEK", "A" * 43 + "=")


@pytest.fixture
def conn():
    from noctornal_api.db import connect
    c = connect()
    yield c
    sub = "(SELECT id FROM iam.app_user WHERE email LIKE 'colrev-%@noctornal.test')"
    csub = f'(SELECT id FROM core."case" WHERE owner_user_id IN {sub})'
    ssub = "(SELECT id FROM collect.source WHERE name LIKE 'test-rev-%')"
    with c.transaction():
        c.execute(f"DELETE FROM collect.watch_hit WHERE watch_id IN "
                  f"(SELECT id FROM collect.watch WHERE source_id IN {ssub})")
        c.execute(f"DELETE FROM collect.document WHERE source_id IN {ssub}")
        c.execute(f"DELETE FROM collect.collection_run WHERE source_id IN {ssub}")
        c.execute(f"DELETE FROM collect.watch WHERE source_id IN {ssub}")
        c.execute(f"DELETE FROM collect.source WHERE id IN {ssub}")
        c.execute(f"DELETE FROM iam.case_assignment WHERE case_id IN {csub}")
        c.execute(f'DELETE FROM core."case" WHERE id IN {csub}')
        c.execute("DELETE FROM iam.app_user WHERE email LIKE 'colrev-%@noctornal.test'")
    c.close()


class _Adapter:
    key, version = "rss", "test"

    def __init__(self, item):
        self.item = item

    def fetch(self, **kw):
        from noctornal_api.collection import FetchResult
        return FetchResult(items=[self.item], http_status=200)


def _world(conn):
    from noctornal_api.cases import CaseService
    from noctornal_api.stores import PgUserStore

    actor = PgUserStore(conn).create_user(
        f"colrev-{uuid4().hex[:8]}@noctornal.test", "Collector", "x" * 20)
    conn.execute("UPDATE iam.app_user SET tlp_clearance = 'RED' WHERE id = %s", (actor,))
    source_id = conn.execute(
        """INSERT INTO collect.source
               (kind, name, base_url, default_reliability, poll_interval_s,
                jitter_pct, max_rps, parser_key, classification)
           VALUES ('RSS', %s, 'https://forum.test/feed', 'C', 300, 20, 1, 'rss', 'AMBER')
           RETURNING id""", (f"test-rev-{uuid4().hex[:6]}",)).fetchone()[0]
    case_id = CaseService(conn).create(
        code=f"OP-REV-{uuid4().hex[:6]}", title="Reversion",
        legal_basis="production order", retention_until=date(2028, 1, 1),
        review_due=date(2027, 1, 1), owner_user_id=actor, created_by=actor)
    return actor, source_id, case_id


def _poll(conn, source_id, actor, body):
    from noctornal_api.collection import CollectionService, Item

    item = Item(external_id="t-9", title="Selling access", body=body)
    return CollectionService(conn, adapters={"rss": _Adapter(item)}).run_once(
        source_id, actor_id=actor)


def _versions(conn, source_id):
    return conn.execute(
        """SELECT version, body_text FROM collect.document
            WHERE source_id = %s AND external_id = 't-9' ORDER BY version""",
        (source_id,)).fetchall()


def test_a_post_that_goes_back_to_an_earlier_text_is_a_new_version(conn):
    actor, source_id, _case_id = _world(conn)
    for body in ("first text", "second text", "first text"):
        _poll(conn, source_id, actor, body)
    assert _versions(conn, source_id) == [
        (1, "first text"), (2, "second text"), (3, "first text")]


def test_a_post_polled_twice_unchanged_is_still_one_version(conn):
    actor, source_id, _case_id = _world(conn)
    for body in ("first text", "second text", "second text"):
        _poll(conn, source_id, actor, body)
    assert [v[0] for v in _versions(conn, source_id)] == [1, 2]


def test_a_hit_for_a_term_only_the_reverted_text_holds_names_that_texts_document(conn):
    actor, source_id, case_id = _world(conn)
    _poll(conn, source_id, actor, "offer with the marker zebrafin")
    _poll(conn, source_id, actor, "offer withdrawn")
    conn.execute(
        """INSERT INTO collect.watch
               (case_id, source_id, name, target_kind, target_ref, keywords,
                owner_user_id, priority)
           VALUES (%s, %s, 'marker watch', 'FORUM', 'board-1', ARRAY['zebrafin'], %s, 1)""",
        (case_id, source_id, actor))
    third = _poll(conn, source_id, actor, "offer with the marker zebrafin")
    assert third.watch_hits == 1
    rows = conn.execute(
        """SELECT d.version, d.body_text FROM collect.watch_hit wh
             JOIN collect.document d ON d.id = wh.document_id
             JOIN collect.watch w ON w.id = wh.watch_id
            WHERE w.source_id = %s""", (source_id,)).fetchall()
    assert rows == [(3, "offer with the marker zebrafin")], (
        "a hit never names a document that holds none of the text that matched")
