"""An early-purge request (`evidence.purge`) is shown, notified and signed only where its exhibits are, over
HTTP, as the request role.

The request names the exhibits it would destroy, and its justification describes them. A reader of the case below
one of them is not shown it, is not notified of it, and gets the missing request's 404 from the decide route, so a
signer below the exhibits cannot give the second signature on their destruction. A request that names an exhibit
above its requester, or names none, is not raised: the purge route would refuse to spend it. Merges and hold lifts
are held to the same rule (`test_hold_lift_two_person_http_pg.py`).

Accounts `g44t-*`.
"""
from __future__ import annotations

from uuid import uuid4

import pytest

import evidence_retention_support as g
import rls_support as s

pytestmark = g.GATED

conn = g.conn

API = "/api/v1"
JUSTIFICATION = "Court order 2026-0099 directs early destruction of the informant recording"
AUTHORITY = "court order 2026-0099"


@pytest.fixture
def client():
    from fastapi.testclient import TestClient

    from noctornal_api.http.app import create_app
    from noctornal_api.ratelimit import LIMITS, InProcessBackend, RateLimiter
    app = create_app()
    app.state.limiter = RateLimiter(InProcessBackend(), limits=dict(LIMITS))
    return TestClient(app, raise_server_exceptions=False)


def _world(conn):
    """An AMBER case with a RED exhibit; a RED lead who asks, a RED lead and an AMBER lead who could sign by
    role, and an AMBER analyst who reads the case."""
    boss = g.user(conn, "RED", roles=("CASE_OWNER",))
    second = g.user(conn, "RED", roles=("CASE_OWNER",))
    lead = g.user(conn, "AMBER", roles=("CASE_OWNER",))
    reader = g.user(conn, "AMBER")
    case_id = g.case(conn, boss)
    for who in (boss, second, lead):
        s.assign(conn, case_id, who, "CASE_OWNER")
    s.assign(conn, case_id, reader, "ANALYST")
    exhibit = s.exhibit(conn, case_id, boss, "RED")
    return boss, second, lead, reader, case_id, exhibit


def _payload(case_id, *exhibits) -> dict:
    return {"case_id": str(case_id), "evidence_ids": sorted(str(e) for e in exhibits),
            "authority": AUTHORITY}


def _raise(client, conn, who, case_id, payload):
    return client.post(f"{API}/cases/{case_id}/approvals", headers=g.token(conn, who),
                       json={"operation": "evidence.purge", "payload": payload,
                             "justification": JUSTIFICATION})


def _listed(client, conn, who, case_id) -> dict:
    r = client.get(f"{API}/cases/{case_id}/approvals", headers=g.token(conn, who))
    assert r.status_code == 200, r.text
    return r.json()


def _decide(client, conn, who, case_id, rid, approve=True):
    return client.post(f"{API}/cases/{case_id}/approvals/{rid}/decide",
                       headers=g.token(conn, who), json={"approve": approve, "note": "read it"})


def _notified(conn, who, rid) -> int:
    return conn.execute(
        """SELECT count(*) FROM notify.notification
            WHERE recipient_id = %s AND object_type = 'approval_request'
              AND object_id = %s""", (who, rid)).fetchone()[0]


def test_a_reader_below_the_exhibit_is_not_shown_the_request(conn, client):
    boss, second, lead, reader, case_id, exhibit = _world(conn)
    raised = _raise(client, conn, boss, case_id, _payload(case_id, exhibit))
    assert raised.status_code == 201, raised.text
    rid = raised.json()["id"]

    for below in (reader, lead):
        theirs = _listed(client, conn, below, case_id)
        assert rid not in [a["id"] for a in theirs["approvals"]], (
            "a request naming an exhibit above the reader was listed to them")
        assert str(exhibit) not in str(theirs) and JUSTIFICATION not in str(theirs)
        assert _notified(conn, below, rid) == 0

    cleared = _listed(client, conn, second, case_id)
    assert rid in [a["id"] for a in cleared["approvals"]]
    assert _notified(conn, second, rid) == 1


def test_a_signer_below_the_exhibit_gets_the_missing_request_404(conn, client):
    boss, second, lead, _reader, case_id, exhibit = _world(conn)
    rid = _raise(client, conn, boss, case_id, _payload(case_id, exhibit)).json()["id"]

    below = _decide(client, conn, lead, case_id, rid)
    missing = _decide(client, conn, lead, case_id, uuid4())
    assert below.status_code == missing.status_code == 404, below.text
    assert below.json()["detail"] == missing.json()["detail"]
    assert conn.execute("SELECT state FROM core.approval_request WHERE id = %s",
                        (rid,)).fetchone()[0] == "PENDING", (
        "a signer below the exhibit gave the second signature on its destruction")

    assert _decide(client, conn, second, case_id, rid).status_code == 200
    assert conn.execute("SELECT state, decided_by FROM core.approval_request WHERE id = %s",
                        (rid,)).fetchone() == ("APPROVED", second)


def test_a_request_naming_an_exhibit_above_its_requester_is_not_raised(conn, client):
    _boss, _second, lead, _reader, case_id, exhibit = _world(conn)
    above = _raise(client, conn, lead, case_id, _payload(case_id, exhibit))
    missing = _raise(client, conn, lead, case_id, _payload(case_id, uuid4()))
    assert above.status_code == missing.status_code == 404, above.text
    assert above.json()["detail"] == missing.json()["detail"]
    assert not conn.execute(
        "SELECT count(*) FROM core.approval_request WHERE case_id = %s", (case_id,)).fetchone()[0]


@pytest.mark.parametrize("payload", [
    {"authority": AUTHORITY},
    {"evidence_ids": [], "authority": AUTHORITY},
    {"evidence_ids": ["not an id"], "authority": AUTHORITY},
    {"evidence_ids": "not a list", "authority": AUTHORITY},
])
def test_a_request_that_names_no_exhibit_is_not_raised(conn, client, payload):
    boss, _second, _lead, _reader, case_id, _exhibit = _world(conn)
    r = _raise(client, conn, boss, case_id, {"case_id": str(case_id), **payload})
    assert r.status_code == 400, r.text
    assert not conn.execute(
        "SELECT count(*) FROM core.approval_request WHERE case_id = %s", (case_id,)).fetchone()[0]


def test_a_request_within_everybody_is_shown_and_signed_as_before(conn, client):
    boss, _second, lead, reader, case_id, _exhibit = _world(conn)
    amber = s.exhibit(conn, case_id, boss, "AMBER")
    rid = _raise(client, conn, boss, case_id, _payload(case_id, amber)).json()["id"]
    assert rid in [a["id"] for a in _listed(client, conn, reader, case_id)["approvals"]]
    assert _decide(client, conn, lead, case_id, rid).status_code == 200


def _waiting(client, conn, who, case_id) -> int:
    r = client.get(f"{API}/notifications/waiting", headers=g.token(conn, who))
    assert r.status_code == 200, r.text
    return r.json()["cases"].get(str(case_id), {}).get("signatures", 0)


def test_a_signer_below_the_exhibit_is_not_told_a_signature_waits(conn, client):
    """The waiting count is the set the decide route would take a signature from, so a request the listing
    hides from a signer below its exhibit is not counted for them either."""
    boss, second, lead, _reader, case_id, exhibit = _world(conn)
    assert _raise(client, conn, boss, case_id, _payload(case_id, exhibit)).status_code == 201

    assert _waiting(client, conn, lead, case_id) == 0, (
        "a signer below the exhibit was told a signature waits for them")
    assert _waiting(client, conn, second, case_id) == 1


def test_a_request_whose_payload_names_no_exhibit_is_counted_for_nobody(conn, client):
    """Fails closed, as the listing does: a payload that names no exhibit, or a malformed id, is nobody's."""
    boss, second, _lead, _reader, case_id, _exhibit = _world(conn)
    for payload in ('{"evidence_ids": ["not an id"]}', '{"evidence_ids": "x"}',
                    '{"evidence_ids": []}', '{}'):
        conn.execute(
            """INSERT INTO core.approval_request
                   (case_id, operation, payload, payload_hash, justification, requested_by,
                    requested_at, expires_at)
               VALUES (%s, 'evidence.purge', %s::jsonb, %s, 'a broken payload', %s,
                       now(), now() + interval '1 hour')""",
            (case_id, payload, uuid4().bytes * 2, boss))
    assert _waiting(client, conn, second, case_id) == 0
