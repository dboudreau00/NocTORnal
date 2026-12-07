"""Per-element lists page without skipping or repeating a row when their sort keys tie.

Offset paging over an ordering that ties is not stable: adjacent requests can sort the tied rows differently,
so a boundary inside a run of equal keys skips one row and repeats another. Every ordering ends in the row's
own id, so a walk of the pages returns each row exactly once.

Everything is created inside one transaction that is rolled back. Env-gated on DATABASE_URL.
"""
from __future__ import annotations

import os

import pytest
from test_evidence_register_pg import _who
from test_evidence_register_pg import conn as _conn
from test_evidence_register_pg import world as _world

pytestmark = pytest.mark.skipif(
    not os.environ.get("DATABASE_URL"), reason="needs a migrated database")

conn = _conn
world = _world


def _walk(fetch, page: int) -> list:
    """Every item a route returns, page by page, until a page comes back short."""
    seen, offset = [], 0
    while True:
        chunk = fetch(limit=page, offset=offset)
        seen.extend(chunk)
        if len(chunk) < page:
            return seen
        offset += page


def test_assertions_page_without_a_skip_or_a_repeat_among_equal_recording_times(conn, world):
    from noctornal_api.http.routers.read import node_assertions
    case_id, uid, n1, _n2, _edge = world
    # One transaction's now(): every one of these shares the node's own claim's recording time.
    conn.execute(
        """INSERT INTO core.assertion (case_id, node_id, basis, created_by)
           SELECT %s, %s, 'THIRD_PARTY_REPORT', %s FROM generate_series(1, 60)""",
        (case_id, n1, uid))
    expected = {str(r[0]) for r in conn.execute(
        "SELECT id FROM core.assertion WHERE node_id = %s", (n1,)).fetchall()}
    assert conn.execute("SELECT count(DISTINCT recorded_at) FROM core.assertion WHERE node_id = %s",
                        (n1,)).fetchone()[0] == 1
    rows = _walk(lambda limit, offset: node_assertions(
        case_id, n1, include_retracted=True, limit=limit, offset=offset,
        user=_who(uid), conn=conn), 7)
    assert sorted(a.id for a in rows) == sorted(expected), "each claim exactly once"


def test_selectors_page_without_a_skip_or_a_repeat_among_one_type(conn, world):
    from noctornal_api.http.routers.read import node_selectors
    case_id, uid, n1, _n2, _edge = world
    kind = conn.execute("SELECT key FROM core.selector_type WHERE is_active LIMIT 1").fetchone()[0]
    conn.execute(
        """INSERT INTO core.selector (case_id, selector_type, raw_value, norm_value, node_id)
           SELECT %s, %s, 'v' || g, 'v' || g, %s FROM generate_series(1, 60) g""",
        (case_id, kind, n1))
    rows = _walk(lambda limit, offset: node_selectors(
        case_id, n1, limit=limit, offset=offset, user=_who(uid), conn=conn), 7)
    ids = [r["id"] for r in rows]
    assert len(ids) == 60 and len(set(ids)) == 60, "each selector exactly once"


def test_set_members_page_without_a_skip_or_a_repeat_among_equal_labels(conn, world):
    from noctornal_api.http.routers.curation import list_members
    case_id, uid, _n1, _n2, _edge = world
    set_id = conn.execute(
        "INSERT INTO core.node_set (case_id, name, created_by) VALUES (%s, 'tied', %s) RETURNING id",
        (case_id, uid)).fetchone()[0]
    conn.execute(
        """INSERT INTO core.node (case_id, node_type, label, created_by)
           SELECT %s, 'IDENTITY', 'same label', %s FROM generate_series(1, 60)""", (case_id, uid))
    conn.execute(
        """INSERT INTO core.node_set_member (set_id, node_id)
           SELECT %s, id FROM core.node WHERE case_id = %s AND label = 'same label'""",
        (set_id, case_id))

    def page(limit, offset):
        return list_members(case_id, set_id, limit=limit, offset=offset,
                            user=_who(uid), conn=conn)["members"]
    ids = [m["node_id"] for m in _walk(page, 7)]
    assert len(ids) == 60 and len(set(ids)) == 60, "each member exactly once"


