"""A record is folded out of a case queue only into a primary that queue can show.

Deduplication picks its primary across the whole deployment. A record attached to one case whose primary
sits in a case the reader is not on, or in no readable place, was hidden from the default queue, left out
of its facets and its watched-hit badge, and never raised a selector-hit notification, while its primary
and the count that would stand for it were in another case's queue. It is hidden now only when its primary
is a record the same queue lists (same scope, readable at the reader's labels, not purged).

Email prefix `frv-` (the fixtures are the feeds review's). Env-gated on DATABASE_URL.
"""
from __future__ import annotations

import os
from uuid import uuid4

import pytest
from test_feeds_review_pg import _case, _ingest, _queue, _records, _user, _watch
from test_feeds_review_pg import client as _client
from test_feeds_review_pg import conn as _conn

DATABASE_URL = os.environ.get("DATABASE_URL", "")
pytestmark = pytest.mark.skipif(
    not DATABASE_URL, reason="DATABASE_URL not set; feeds review is gated")

# The feeds review's fixtures: they remove every `frv-` account and what hangs off it.
conn = _conn
client = _client


def _hits(conn, owner) -> int:
    return conn.execute(
        """SELECT count(*) FROM notify.notification
            WHERE recipient_id = %s AND kind = 'FEED_SELECTOR_HIT'""",
        (owner,)).fetchone()[0]


def test_a_copy_whose_primary_is_in_a_case_the_reader_is_not_on_stays_in_the_queue(conn, client):
    owner_a, auth_a = _user(conn, roles=("CASE_OWNER",))
    owner_b, auth_b = _user(conn, roles=("CASE_OWNER",))
    case_a, case_b = _case(client, auth_a), _case(client, auth_b)
    _watch(conn, case_b, owner_b, ["only-b.example"], name="b-watch")
    post = {"note": "seen at only-b.example", "nonce": uuid4().hex}
    _key, first = _ingest(conn, owner_a, [post], case_id=case_a)
    _key, second = _ingest(conn, owner_b, [post], case_id=case_b)
    copy_id = _records(conn, second)[0]
    primary = conn.execute("SELECT duplicate_of FROM ingest.record WHERE id = %s",
                           (copy_id,)).fetchone()[0]
    assert str(primary) == _records(conn, first)[0], "the copy did not fold, so this proves nothing"

    queue = _queue(client, auth_b, case_b)
    assert [r["id"] for r in queue["records"]] == [copy_id], "the case's only copy is hidden"
    assert queue["facets"]["total"] == 1
    assert queue["facets"]["watched_untriaged"] == 1
    assert _hits(conn, owner_b) == 1, "the case owner was not told of the watched hit"
    # Nothing of the other case's record is named to this reader.
    row = queue["records"][0]
    assert row["duplicate_of"] is None and str(primary) not in str(queue)


def test_a_copy_folded_into_a_primary_of_the_same_queue_stays_folded(conn, client):
    owner, auth = _user(conn, roles=("CASE_OWNER",))
    case_id = _case(client, auth)
    _watch(conn, case_id, owner, ["same-case.example"], name="same-watch")
    post = {"note": "seen at same-case.example", "nonce": uuid4().hex}
    _ingest(conn, owner, [post], case_id=case_id)
    _ingest(conn, owner, [post], case_id=case_id)
    queue = _queue(client, auth, case_id)
    assert queue["count"] == 1 and queue["records"][0]["duplicate_count"] == 1
    assert queue["facets"]["total"] == 1
    assert _hits(conn, owner) == 1, "the copy was announced as well as its primary"
    assert _queue(client, auth, case_id, include_duplicates="true")["count"] == 2


def test_a_copy_of_a_purged_primary_is_listed(conn, client):
    owner, auth = _user(conn, roles=("CASE_OWNER",))
    case_id = _case(client, auth)
    post = {"note": "purged primary", "nonce": uuid4().hex}
    _key, first = _ingest(conn, owner, [post], case_id=case_id)
    _key, second = _ingest(conn, owner, [post], case_id=case_id)
    conn.execute("UPDATE ingest.record SET purged_at = now() WHERE id = %s",
                 (_records(conn, first)[0],))
    queue = _queue(client, auth, case_id)
    assert [r["id"] for r in queue["records"]] == _records(conn, second)
