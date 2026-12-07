"""The retraction confirmation counts an element's live claims on the server, over every page.

The inspector lists one page of an element's claims, so a count taken from that page misses an older live
claim on the next one and would say "the last live assertion" while another still holds the element up.
Each row therefore carries `live_total` and `live_corrections`, counted in SQL by the projection's own
liveness rule and by the same correction rule as `is_correction`.

Everything is created inside one transaction that is rolled back. Env-gated on DATABASE_URL.
"""
from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone

import pytest
from test_evidence_register_pg import _who
from test_evidence_register_pg import conn as _conn
from test_evidence_register_pg import world as _world

pytestmark = pytest.mark.skipif(
    not os.environ.get("DATABASE_URL"), reason="needs a migrated database")

conn = _conn
world = _world


def _bulk_claims(conn, case_id, uid, node_id, n, *, retracted, newer_than):
    """`n` claims on one node, each a second newer than the last, so their order is fixed."""
    conn.execute(
        """INSERT INTO core.assertion (case_id, node_id, basis, created_by, recorded_at,
                                       retracted_at, retracted_by, retraction_reason)
           SELECT %s, %s, 'THIRD_PARTY_REPORT', %s, %s + g * interval '1 second',
                  CASE WHEN %s THEN now() END, CASE WHEN %s THEN %s::uuid END,
                  CASE WHEN %s THEN 'withdrawn' END
             FROM generate_series(1, %s) g""",
        (case_id, node_id, uid, newer_than, retracted, retracted, uid, retracted, n))


def test_the_live_count_covers_an_older_live_claim_past_the_first_page(conn, world):
    from noctornal_api.http.routers.read import node_assertions
    case_id, uid, n1, _n2, _edge = world
    # The node's own creation claim is live and the OLDEST: a thousand newer, withdrawn claims push it
    # to the second page, and one newer live claim is the one an analyst retracts.
    base = datetime.now(timezone.utc)
    _bulk_claims(conn, case_id, uid, n1, 1000, retracted=True, newer_than=base)
    _bulk_claims(conn, case_id, uid, n1, 1, retracted=False, newer_than=base + timedelta(hours=1))
    first = node_assertions(case_id, n1, include_retracted=True, limit=1000, offset=0,
                            user=_who(uid), conn=conn)
    second = node_assertions(case_id, n1, include_retracted=True, limit=1000, offset=1000,
                             user=_who(uid), conn=conn)
    assert len(first) == 1000 and len(second) == 2
    live_on_first = [a for a in first if not a.retracted_at and not a.superseded_at]
    assert len(live_on_first) == 1, "the page alone shows one live claim"
    assert {a.live_total for a in first + second} == {2}, (
        "every row carries the element's live count, not the page's")
    assert {a.live_corrections for a in first + second} == {0}


def test_the_live_count_does_not_depend_on_the_retracted_switch(conn, world):
    from noctornal_api.http.routers.read import node_assertions
    case_id, uid, n1, _n2, _edge = world
    _bulk_claims(conn, case_id, uid, n1, 3, retracted=True, newer_than=datetime.now(timezone.utc))
    with_dead = node_assertions(case_id, n1, include_retracted=True, limit=1000, offset=0,
                                user=_who(uid), conn=conn)
    live_only = node_assertions(case_id, n1, include_retracted=False, limit=1000, offset=0,
                                user=_who(uid), conn=conn)
    assert len(with_dead) == 4 and len(live_only) == 1
    assert {a.live_total for a in with_dead + live_only} == {1}


def test_the_corrections_among_the_live_claims_are_counted_as_the_row_flag_counts_them(conn, world):
    """The console says "held up only by edit notes" from this number, so it must agree with the
    `is_correction` flag on every shape a claim can take."""
    from noctornal_api.http.routers.read import edge_assertions, node_assertions
    case_id, uid, n1, _n2, edge = world
    shapes = [("label", '"x"'), ("attrs", '{"a": 1}'), ("comms.tox", '"x"'), (None, '{"label": "y"}'),
              (None, '{"label": "y", "other": 1}'), (None, '{}'), (None, '"bare"'), (None, None)]
    for path, value in shapes:
        for column, element in (("node_id", n1), ("edge_id", edge)):
            conn.execute(
                f"""INSERT INTO core.assertion (case_id, {column}, basis, created_by, claim_path, claim_value)
                    VALUES (%s, %s, 'THIRD_PARTY_REPORT', %s, %s, %s::jsonb)""",
                (case_id, element, uid, path, value))
    for rows in (
            node_assertions(case_id, n1, include_retracted=True, limit=1000, offset=0,
                            user=_who(uid), conn=conn),
            edge_assertions(case_id, edge, include_retracted=True, limit=1000, offset=0,
                            user=_who(uid), conn=conn)):
        live = [a for a in rows if not a.retracted_at and not a.superseded_at]
        flagged = sum(1 for a in live if a.is_correction)
        assert 2 <= flagged < len(live)
        assert {a.live_total for a in rows} == {len(live)}
        assert {a.live_corrections for a in rows} == {flagged}


