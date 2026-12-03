"""Attributing a selector to another entity never lowers the labels it is filed under.

0134 makes an owned selector row take its owner's labels, in a BEFORE trigger that
also fires on a change of `node_id`. 0184's guards fire only on a statement that
names the label column, and they sort before that trigger, so an UPDATE of
`node_id` alone slipped past both: a RED or compartmented selector pointed at a
lower entity of the case took that entity's labels, and every reader cleared to
them then read the raw and normalised value. The owner's trigger now refuses the
fall itself, whichever columns the statement names, for any caller row security
does not exempt. Attributing a row to an entity at the same labels or above, and
letting go of a row, stay open, and the schema owner and the system role keep the
write.

Gated on DATABASE_URL and NOCTORNAL_APP_DB_ROLE (rls_support.GATED).
"""
from __future__ import annotations

from uuid import uuid4

import psycopg
import pytest

import rls_support as s

PREFIX = "selrep-"
KEY = "SELREPX"


@pytest.fixture
def owner(monkeypatch):
    from noctornal_api.db import ASSUME_ROLE_ENV
    monkeypatch.setenv(ASSUME_ROLE_ENV, "1")
    conn = s.owner_conn()
    yield conn
    conn.execute("DELETE FROM core.selector WHERE case_id IN (SELECT id FROM core.\"case\" "
                 "WHERE owner_user_id IN (SELECT id FROM iam.app_user WHERE email LIKE %s))",
                 (PREFIX + "%@noctornal.test",))
    s.cleanup(conn, PREFIX)
    conn.execute("DELETE FROM iam.compartment WHERE key = %s", (KEY,))
    conn.close()


def _selector(conn, case_id, node_id) -> object:
    value = f"holder-{uuid4().hex[:8]}@example.org"
    return conn.execute(
        "INSERT INTO core.selector (case_id, selector_type, raw_value, norm_value, node_id) "
        "VALUES (%s, 'EMAIL', %s, %s, %s) RETURNING id",
        (case_id, value, value, node_id)).fetchone()[0]


def _labels(conn, selector_id) -> tuple[str, list[str]]:
    row = conn.execute("SELECT classification::text, compartments FROM core.selector "
                       "WHERE id = %s", (selector_id,)).fetchone()
    return row[0], list(row[1])


def _world(owner):
    """A RED analyst read into one compartment, on an AMBER case that holds a RED entity, a compartmented
    one and a plain AMBER one, and a request-role connection bound to that person."""
    s.register(owner, KEY)
    uid = s.user(owner, clearance="RED", compartments=(KEY,), prefix=PREFIX)
    case_id = s.case(owner, uid, classification="AMBER")
    nodes = {
        "red": s.node(owner, case_id, uid, "reparent red", classification="RED"),
        "compartmented": s.node(owner, case_id, uid, "reparent compartment",
                                compartments=(KEY,)),
        "amber": s.node(owner, case_id, uid, "reparent amber"),
    }
    _session_id, raw = s.session(owner, uid)
    return case_id, nodes, s.app_conn(raw)


@s.GATED
@pytest.mark.parametrize("held, expected", [
    ("red", ("RED", [])),
    ("compartmented", ("AMBER", [KEY])),
])
def test_a_request_cannot_reparent_a_selector_to_a_lower_entity(owner, held, expected):
    case_id, nodes, app = _world(owner)
    try:
        selector_id = _selector(owner, case_id, nodes[held])
        assert _labels(owner, selector_id) == expected
        with pytest.raises(psycopg.Error, match="may not be (lowered|dropped)"):
            app.execute("UPDATE core.selector SET node_id = %s WHERE id = %s",
                        (nodes["amber"], selector_id))
        app.rollback()
        assert _labels(owner, selector_id) == expected
        assert owner.execute("SELECT node_id FROM core.selector WHERE id = %s",
                             (selector_id,)).fetchone()[0] == nodes[held]
    finally:
        app.close()


@s.GATED
def test_a_request_can_still_attribute_a_selector_upward_or_let_it_go(owner):
    case_id, nodes, app = _world(owner)
    try:
        selector_id = _selector(owner, case_id, nodes["amber"])
        app.execute("UPDATE core.selector SET node_id = %s WHERE id = %s",
                    (nodes["red"], selector_id))
        app.commit()
        assert _labels(owner, selector_id) == ("RED", [])
        # Letting go keeps the row's labels, as it always did.
        app.execute("UPDATE core.selector SET node_id = NULL WHERE id = %s", (selector_id,))
        app.commit()
        assert _labels(owner, selector_id) == ("RED", [])
        # A row nobody holds sits at the floor and is attributed to an entity at its own labels.
        floor = _selector(owner, case_id, None)
        app.execute("UPDATE core.selector SET node_id = %s WHERE id = %s",
                    (nodes["compartmented"], floor))
        app.commit()
        assert _labels(owner, floor) == ("AMBER", [KEY])
    finally:
        app.close()


@s.GATED
def test_the_owner_can_still_reparent_a_selector_to_a_lower_entity(owner):
    case_id, nodes, app = _world(owner)
    app.close()
    selector_id = _selector(owner, case_id, nodes["red"])
    owner.execute("UPDATE core.selector SET node_id = %s WHERE id = %s",
                  (nodes["amber"], selector_id))
    assert _labels(owner, selector_id) == ("AMBER", [])
