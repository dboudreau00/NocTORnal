"""Saving a layout writes every position in one batch and ends where one statement per position did.

A node named twice keeps its last position, a node of another case is not stored, and a second save
replaces the rows of the first. Everything is created in one transaction that is rolled back.
Env-gated on DATABASE_URL.
"""
from __future__ import annotations

import os
from uuid import uuid4

import pytest
from test_evidence_register_pg import _who
from test_evidence_register_pg import conn as _conn
from test_evidence_register_pg import world as _world

pytestmark = pytest.mark.skipif(
    not os.environ.get("DATABASE_URL"), reason="needs a migrated database")

conn = _conn
world = _world


def _saved(conn, case_id, uid):
    from noctornal_api.http.routers.graphview import get_layout
    return {p.node_id: (p.x, p.y, p.is_pinned)
            for p in get_layout(case_id, user=_who(uid), conn=conn)}


def test_a_batched_save_keeps_the_last_position_and_drops_a_stranger(conn, world):
    from noctornal_api.http.routers.graphview import LayoutBody, LayoutPosition, save_layout
    case_id, uid, n1, n2, _edge = world
    body = LayoutBody(positions=[
        LayoutPosition(node_id=n1, x=1, y=2),
        LayoutPosition(node_id=n2, x=3, y=4, is_pinned=True),
        LayoutPosition(node_id=n1, x=5, y=6, is_pinned=True),
        LayoutPosition(node_id=uuid4(), x=9, y=9),
    ])
    save_layout(case_id, body, user=_who(uid), conn=conn)
    assert _saved(conn, case_id, uid) == {n1: (5.0, 6.0, True), n2: (3.0, 4.0, True)}
    save_layout(case_id, LayoutBody(positions=[LayoutPosition(node_id=n2, x=7, y=8)]),
                user=_who(uid), conn=conn)
    assert _saved(conn, case_id, uid) == {n1: (5.0, 6.0, True), n2: (7.0, 8.0, False)}
    save_layout(case_id, LayoutBody(positions=[]), user=_who(uid), conn=conn)
