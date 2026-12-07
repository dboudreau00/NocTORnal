"""An element's exhibit page reads the exhibits on that page only.

The node and edge evidence routes used to fetch every backing row of the element, build every exhibit and
then slice. The page is now cut in SQL, by distinct visible exhibit, and the backing rows are fetched for
those exhibits alone, so a page of one costs one exhibit and still carries that exhibit's whole provenance,
under the label gate the full list always had.

Everything is created inside one transaction that is rolled back. Env-gated on DATABASE_URL.
"""
from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone

import pytest
from test_evidence_register_pg import _carry, _exhibit, _link, _who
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


def _spy(monkeypatch, name: str) -> list:
    """Count what a module-level model class is asked to build."""
    from noctornal_api.http.routers import read
    real, built = getattr(read, name), []

    def counting(*args, **kwargs):
        built.append(1)
        return real(*args, **kwargs)
    monkeypatch.setattr(read, name, counting)
    return built


def _three_exhibits(conn, case_id, uid, n1):
    now = datetime.now(timezone.utc)
    newest = _exhibit(conn, case_id, uid, title="newest", acquired_at=now)
    middle = _exhibit(conn, case_id, uid, title="middle", acquired_at=now - timedelta(days=1))
    oldest = _exhibit(conn, case_id, uid, title="oldest", acquired_at=now - timedelta(days=2))
    for _ in range(3):
        _carry(conn, case_id, uid, middle, node_id=n1)
    _link(conn, uid, middle, node_id=n1)
    _carry(conn, case_id, uid, newest, node_id=n1)
    _carry(conn, case_id, uid, oldest, node_id=n1)
    return newest, middle, oldest


def test_a_page_of_one_exhibit_builds_that_exhibit_and_its_whole_provenance_only(
        conn, world, monkeypatch):
    from noctornal_api.http.routers.read import node_evidence
    case_id, uid, n1, _n2, _edge = world
    newest, middle, oldest = _three_exhibits(conn, case_id, uid, n1)
    exhibits = _spy(monkeypatch, "ElementEvidenceOut")
    backing = _spy(monkeypatch, "EvidenceBacking")
    [item] = node_evidence(case_id, n1, limit=1, offset=1, user=_who(uid), conn=conn)
    assert item.id == str(middle)
    assert len(item.backing) == 4, "three claims and a link: the exhibit's full provenance"
    assert len(exhibits) == 1 and len(backing) == 4, (
        f"{len(exhibits)} exhibits and {len(backing)} backing rows were built for a page of one")
    walked = _walk(lambda limit, offset: node_evidence(
        case_id, n1, limit=limit, offset=offset, user=_who(uid), conn=conn), 1)
    assert [i.id for i in walked] == [str(newest), str(middle), str(oldest)]


def test_an_exhibit_the_reader_may_not_see_takes_no_slot_on_a_page(conn, world):
    from noctornal_api.http.routers.read import _element_evidence
    case_id, uid, n1, _n2, _edge = world
    now = datetime.now(timezone.utc)
    secret = _exhibit(conn, case_id, uid, title="secret", classification="RED", acquired_at=now)
    plain = _exhibit(conn, case_id, uid, title="plain", acquired_at=now - timedelta(days=1))
    _carry(conn, case_id, uid, secret, node_id=n1)
    _carry(conn, case_id, uid, plain, node_id=n1)
    [item] = _element_evidence(conn, "node_id", n1, case_id, "AMBER", [], limit=1, offset=0)
    assert item.id == str(plain)
    assert _element_evidence(conn, "node_id", n1, case_id, "AMBER", [], limit=1, offset=1) == []
    both = _element_evidence(conn, "node_id", n1, case_id, "RED", [], limit=1, offset=0)
    assert [i.id for i in both] == [str(secret)]


def test_an_edge_page_reads_its_own_exhibits_only(conn, world, monkeypatch):
    from noctornal_api.http.routers.read import edge_evidence
    case_id, uid, _n1, _n2, edge = world
    now = datetime.now(timezone.utc)
    first = _exhibit(conn, case_id, uid, title="first", acquired_at=now)
    second = _exhibit(conn, case_id, uid, title="second", acquired_at=now - timedelta(days=1))
    _carry(conn, case_id, uid, first, edge_id=edge)
    _carry(conn, case_id, uid, second, edge_id=edge)
    exhibits = _spy(monkeypatch, "ElementEvidenceOut")
    [item] = edge_evidence(case_id, edge, limit=1, offset=1, user=_who(uid), conn=conn)
    assert item.id == str(second) and len(exhibits) == 1
