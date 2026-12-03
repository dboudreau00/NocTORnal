"""Retiring an entity hands its selector on only to an entity filed at the row's labels or above.

`SelectorStore.release_node` lets go of every index row a retired entity held and gives a row to the oldest
live entity of the case that carries the same value. A row takes its owner's labels, so handing a RED row
to an AMBER twin, or a compartmented one to a plain twin, lowered it: what 0202 refuses the request role,
and the refusal rolled the whole retirement back. A twin that does not hold the row's labels is passed
over, and the row goes to nobody, as it does when there is no twin. A twin at the same labels or above
still takes it.

Email prefix `relsel-`. Gated on DATABASE_URL and NOCTORNAL_APP_DB_ROLE.
"""
from __future__ import annotations

from uuid import uuid4

import pytest
import review_graph_support as g
import rls_support as s

pytestmark = s.GATED

PREFIX = "relsel-"
KEY = "RELSELX"


@pytest.fixture
def owner(monkeypatch):
    from noctornal_api.db import ASSUME_ROLE_ENV
    monkeypatch.setenv(ASSUME_ROLE_ENV, "1")
    c = s.owner_conn()
    yield c
    g.cleanup(c, PREFIX)
    c.execute("DELETE FROM iam.compartment WHERE key = %s", (KEY,))
    c.close()


def _entity(conn, case_id, actor, value, classification="AMBER", compartments=()):
    """A COMMS_ACCOUNT, an entity whose label is a selector, so it can take a row."""
    from noctornal_api.graph import AssertionInput, GraphWriteService
    return GraphWriteService(conn).create_node(
        case_id=case_id, node_type="COMMS_ACCOUNT", label=value, created_by=actor,
        classification=classification, compartments=s.register(conn, *compartments),
        assertion=AssertionInput(basis="DIRECT_OBSERVATION", created_by=actor))


def _row(conn, case_id, value, owner_id):
    conn.execute(
        "INSERT INTO core.selector (case_id, selector_type, raw_value, norm_value, node_id) "
        "VALUES (%s, 'DISCORD_ID', %s, %s, %s)", (case_id, value, value, owner_id))


def _retire(owner, boss, case_id, node_id):
    from noctornal_api.graph import GraphWriteService
    app = g.bound(owner, boss)
    try:
        return GraphWriteService(app).soft_delete_node(
            node_id, case_id=case_id, deleted_by=boss, at=g.now(), clearance="RED",
            compartments=[KEY])
    finally:
        app.close()


def _held(owner, case_id, value):
    return owner.execute(
        "SELECT node_id, classification::text, compartments FROM core.selector "
        "WHERE case_id = %s AND norm_value = %s", (case_id, value)).fetchall()


def _world(owner):
    s.register(owner, KEY)
    boss = s.user(owner, "RED", compartments=(KEY,), prefix=PREFIX)
    case_id = s.case(owner, boss)
    return boss, case_id, str(uuid4().int)[:12]


def _retired(owner, node_id) -> bool:
    return owner.execute("SELECT deleted_at IS NOT NULL FROM core.node WHERE id = %s",
                         (node_id,)).fetchone()[0]


@pytest.mark.parametrize("held, expected", [
    (("RED", ()), ("RED", [])),
    (("AMBER", (KEY,)), ("AMBER", [KEY])),
])
def test_a_twin_below_the_rows_labels_is_passed_over_and_the_row_is_let_go(owner, held, expected):
    boss, case_id, value = _world(owner)
    retired = _entity(owner, case_id, boss, value, *held)
    twin = _entity(owner, case_id, boss, value)
    _row(owner, case_id, value, retired)
    assert _held(owner, case_id, value) == [(retired, *expected)]

    _retire(owner, boss, case_id, retired)

    assert _retired(owner, retired) and not _retired(owner, twin)
    assert _held(owner, case_id, value) == [(None, *expected)]


@pytest.mark.parametrize("twin_labels, expected", [
    (("AMBER", ()), ("AMBER", [])),
    (("RED", ()), ("RED", [])),
    (("AMBER", (KEY,)), ("AMBER", [KEY])),
])
def test_a_twin_at_the_rows_labels_or_above_takes_the_row(owner, twin_labels, expected):
    boss, case_id, value = _world(owner)
    retired = _entity(owner, case_id, boss, value)
    twin = _entity(owner, case_id, boss, value, *twin_labels)
    _row(owner, case_id, value, retired)

    _retire(owner, boss, case_id, retired)

    assert _held(owner, case_id, value) == [(twin, *expected)]


def test_a_later_twin_that_holds_the_labels_is_found_past_one_that_does_not(owner):
    boss, case_id, value = _world(owner)
    retired = _entity(owner, case_id, boss, value, "RED")
    _entity(owner, case_id, boss, value)
    high = _entity(owner, case_id, boss, value, "RED")
    _row(owner, case_id, value, retired)

    _retire(owner, boss, case_id, retired)

    assert _held(owner, case_id, value) == [(high, "RED", [])]
