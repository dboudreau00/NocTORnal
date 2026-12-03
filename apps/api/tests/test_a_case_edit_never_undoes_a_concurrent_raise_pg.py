"""A case edit is judged against the row it writes, so it never undoes an edit that committed under it.

`PATCH /cases/{id}` refuses a lower classification and a shorter retention date against the case it
reads on the request's connection, and then writes on a system connection (CASE_RECORD). Another edit
can commit in between: two raises from CLEAR, to GREEN and to RED, both pass the route's check, and if
RED commits first the GREEN write would take the case from RED down to GREEN, exposing material only
the case's label protected. The same window would let an extension to an earlier date shorten
retention that a concurrent extension had set later, which is one signature scheduling what the
purge's dual control exists to stop. The service locks the row, reads it again and holds both one-way
rules in the transaction that writes.

The interleaving is made exact here: the concurrent edit commits when the route opens its system
connection for the write, after every check the route makes has passed. Run as the request role over
HTTP in production's shape (NOCTORNAL_TEST_ASSUME_ROLE). Account prefix `rlscw-`.
"""
from __future__ import annotations

from datetime import date

import pytest

import rls_support as s

pytestmark = s.GATED

P = "rlscw-"
API = "/api/v1"


@pytest.fixture
def owner():
    c = s.owner_conn()
    yield c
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


def _commit_before_the_write(monkeypatch, owner, case_id, lead, **edit):
    """Commit `edit` to the case, as a second request would, at the moment the route opens its system
    connection to write: after its own checks have run against the row as it was."""
    from noctornal_api import db
    from noctornal_api.cases import CaseService
    real = db.connect_system
    done: list[bool] = []

    def interleaved(purpose):
        if purpose == db.SystemPurpose.CASE_RECORD and not done:
            done.append(True)
            CaseService(owner).update_metadata(case_id, updated_by=lead, **edit)
        return real(purpose)

    monkeypatch.setattr(db, "connect_system", interleaved)
    return done


def _lead_case(owner, classification: str):
    lead = s.user(owner, clearance="RED", prefix=P)
    case_id = s.case(owner, lead, classification=classification)
    _sid, raw = s.session(owner, lead)
    return lead, case_id, {"Authorization": f"Bearer {raw}"}


def _case_row(owner, case_id):
    return owner.execute(
        'SELECT classification::text, retention_until FROM core."case" WHERE id = %s',
        (case_id,)).fetchone()


def _updates(owner, case_id):
    return [r[0]["changed"] for r in owner.execute(
        "SELECT detail FROM audit.event WHERE case_id = %s AND action = 'CASE_UPDATED' "
        "ORDER BY seq", (case_id,)).fetchall()]


def test_a_raise_that_committed_first_is_not_lowered_by_a_raise_judged_before_it(
        owner, client, monkeypatch):
    lead, case_id, headers = _lead_case(owner, "CLEAR")
    done = _commit_before_the_write(monkeypatch, owner, case_id, lead, classification="RED")
    r = client.patch(f"{API}/cases/{case_id}", headers=headers,
                     json={"classification": "GREEN"})
    assert done, "the concurrent raise never ran: the route opened no CASE_RECORD connection"
    assert _case_row(owner, case_id)[0] == "RED", (
        "a raise to GREEN judged against CLEAR took the case down from the RED that committed first")
    assert r.status_code == 400, r.text
    assert "lower" in r.json()["detail"]
    assert _updates(owner, case_id) == [{"classification": "RED"}]


def test_an_extension_judged_before_a_later_one_does_not_shorten_it(owner, client, monkeypatch):
    lead, case_id, headers = _lead_case(owner, "AMBER")
    done = _commit_before_the_write(monkeypatch, owner, case_id, lead,
                                    retention_until=date(2035, 1, 1))
    r = client.patch(f"{API}/cases/{case_id}", headers=headers,
                     json={"retention_until": "2031-01-01"})
    assert done
    assert _case_row(owner, case_id)[1] == date(2035, 1, 1), (
        "an extension to 2031 judged against 2030 shortened the 2035 that committed first")
    assert r.status_code == 400, r.text
    assert "shorten" in r.json()["detail"]
    assert _updates(owner, case_id) == [{"retention_until": "2035-01-01"}]


def test_a_write_waits_for_a_raise_still_in_flight_and_then_refuses_to_lower_it(owner):
    """Both writes in flight at once, on two system-shaped connections: the second waits on the
    first's row lock and is judged against what the first committed, never against what it read."""
    import threading

    from noctornal_api.cases import CaseError, CaseService
    lead = s.user(owner, clearance="RED", prefix=P)
    case_id = s.case(owner, lead, classification="CLEAR")
    first, second = s.owner_conn(), s.owner_conn()
    outcome: list = []

    def lower_later():
        try:
            CaseService(second).update_metadata(case_id, updated_by=lead,
                                                classification="GREEN")
            outcome.append("written")
        except CaseError as exc:
            outcome.append(str(exc))

    try:
        with first.transaction():
            CaseService(first).update_metadata(case_id, updated_by=lead, classification="RED")
            worker = threading.Thread(target=lower_later)
            worker.start()
            worker.join(1.0)
            assert worker.is_alive(), "the second write did not wait for the first's lock"
        worker.join(10.0)
        assert not worker.is_alive()
        assert outcome and "refusing to lower" in outcome[0], outcome
        assert _case_row(owner, case_id)[0] == "RED"
        assert _updates(owner, case_id) == [{"classification": "RED"}]
    finally:
        first.close()
        second.close()


def test_a_raise_alone_still_raises_and_the_same_raise_twice_is_one_change(
        owner, client, monkeypatch):
    lead, case_id, headers = _lead_case(owner, "CLEAR")
    r = client.patch(f"{API}/cases/{case_id}", headers=headers,
                     json={"classification": "GREEN", "title": "Raised"})
    assert r.status_code == 200, r.text
    assert r.json()["classification"] == "GREEN"
    # Two raises to AMBER at once: the second, judged against GREEN, finds AMBER and changes nothing.
    _commit_before_the_write(monkeypatch, owner, case_id, lead, classification="AMBER")
    r = client.patch(f"{API}/cases/{case_id}", headers=headers,
                     json={"classification": "AMBER"})
    assert r.status_code == 400, r.text
    assert "nothing to change" in r.json()["detail"]
    assert _case_row(owner, case_id)[0] == "AMBER"
    assert _updates(owner, case_id) == [
        {"classification": "GREEN", "title": "Raised"}, {"classification": "AMBER"}]
