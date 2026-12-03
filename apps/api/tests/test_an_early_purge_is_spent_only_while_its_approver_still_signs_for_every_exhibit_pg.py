"""An early purge (`evidence.purge`) judges the colleague who approved it again when it is spent, as a hold
lift does (decision 229): an approver who is no longer cleared for every exhibit it destroys (their clearance
lowered since they signed, or an exhibit raised above them), or who no longer holds the purge permission on
the case, makes the approval unusable. Nothing is destroyed, the approval is not spent, and the refusal is
audited on a connection of its own. Over HTTP, as the request role; the store is
`evidence_retention_support.VersionedStore`.

Accounts `g44t-*`.
"""
from __future__ import annotations

from dataclasses import replace

import pytest

import evidence_retention_support as g
import rls_support as s

pytestmark = g.GATED

conn = g.conn

AUTHORITY = "court order 2026-0099, early destruction"


@pytest.fixture
def store(monkeypatch):
    st = g.VersionedStore()
    import noctornal_api.http.routers.governance as governance
    monkeypatch.setattr(governance, "EvidenceStorage", lambda: st)
    return st


@pytest.fixture
def client():
    from fastapi.testclient import TestClient

    from noctornal_api.http.app import create_app
    from noctornal_api.ratelimit import LIMITS, InProcessBackend, RateLimiter

    limits = dict(LIMITS)
    limits["retention.destroy"] = replace(limits["retention.destroy"], quota=1000, burst=1000)
    app = create_app()
    app.state.limiter = RateLimiter(InProcessBackend(now=lambda: 1000.0), limits=limits)
    return TestClient(app, raise_server_exceptions=False)


def _world(conn, store, *, exhibit_class="RED", approver_class="RED"):
    boss = g.user(conn, "RED", roles=("CASE_OWNER",))
    approver = g.user(conn, approver_class, roles=("CASE_OWNER",))
    case_id = g.case(conn, boss)
    s.assign(conn, case_id, boss, "CASE_OWNER")
    s.assign(conn, case_id, approver, "CASE_OWNER")
    exhibit, _data = g.lodge(conn, store, case_id, boss, classification=exhibit_class,
                             title="early purge exhibit")
    return boss, approver, case_id, exhibit.evidence_id


def _approved(conn, case_id, requester, approver, evidence_ids, classification):
    from noctornal_api.approvals import ApprovalService

    payload = {"case_id": str(case_id), "evidence_ids": sorted(str(i) for i in evidence_ids),
               "authority": AUTHORITY}
    svc = ApprovalService(conn)
    request = svc.request(operation="evidence.purge", case_id=case_id, payload=payload,
                          justification="a written order to destroy this exhibit early",
                          requested_by=requester, element_classification=classification)
    svc.decide(request.id, decided_by=approver, approve=True)
    return request.id


def _spend(client, conn, caller, request_id, case_id, evidence_ids):
    return client.post("/api/v1/retention/purge/out-of-schedule",
                       headers=g.token(conn, caller),
                       json={"approval_request_id": str(request_id), "case_id": str(case_id),
                             "evidence_ids": [str(i) for i in evidence_ids],
                             "authority": AUTHORITY})


def _assert_refused_and_unspent(conn, response, store, exhibit, request_id, reason):
    assert response.status_code == 409, response.text
    assert "the colleague who approved it" in response.json()["detail"]
    assert store.deleted == [], "an exhibit was destroyed on an approval its approver no longer covers"
    assert not g.evidence_row(conn, exhibit)[3]
    assert conn.execute("SELECT state FROM core.approval_request WHERE id = %s",
                        (request_id,)).fetchone()[0] == "APPROVED", "the approval was spent"
    refused = [d for d, outcome, *_ in g.audit_rows(conn, "DUAL_CONTROL_APPLY_REFUSED",
                                                    object_id=request_id)
               if d.get("reason") == reason]
    assert refused, "the refusal was not audited"


def test_an_approver_whose_clearance_was_lowered_since_signing_cannot_be_spent(
        conn, store, client):
    boss, approver, case_id, exhibit = _world(conn, store)
    rid = _approved(conn, case_id, boss, approver, [exhibit], "RED")
    conn.execute("UPDATE iam.app_user SET tlp_clearance = 'AMBER' WHERE id = %s", (approver,))

    response = _spend(client, conn, boss, rid, case_id, [exhibit])

    _assert_refused_and_unspent(conn, response, store, exhibit, rid, "approver_below_material")


def test_an_exhibit_raised_above_its_approver_since_signing_cannot_be_spent(conn, store, client):
    boss, approver, case_id, exhibit = _world(conn, store, exhibit_class="AMBER",
                                              approver_class="AMBER")
    rid = _approved(conn, case_id, boss, approver, [exhibit], "AMBER")
    conn.execute("UPDATE core.evidence SET classification = 'RED' WHERE id = %s", (exhibit,))

    response = _spend(client, conn, boss, rid, case_id, [exhibit])

    _assert_refused_and_unspent(conn, response, store, exhibit, rid, "approver_below_material")


def test_an_approver_no_longer_on_the_case_cannot_be_spent(conn, store, client):
    boss, approver, case_id, exhibit = _world(conn, store)
    rid = _approved(conn, case_id, boss, approver, [exhibit], "RED")
    conn.execute("DELETE FROM iam.case_assignment WHERE case_id = %s AND user_id = %s",
                 (case_id, approver))

    response = _spend(client, conn, boss, rid, case_id, [exhibit])

    _assert_refused_and_unspent(conn, response, store, exhibit, rid,
                                "approver_no_longer_permitted")


def test_an_approver_still_cleared_is_spent_as_before(conn, store, client):
    boss, approver, case_id, exhibit = _world(conn, store)
    rid = _approved(conn, case_id, boss, approver, [exhibit], "RED")

    response = _spend(client, conn, boss, rid, case_id, [exhibit])

    assert response.status_code == 200, response.text
    assert response.json()["evidence_purged"] == 1
    assert g.evidence_row(conn, exhibit)[3]
    assert conn.execute("SELECT state FROM core.approval_request WHERE id = %s",
                        (rid,)).fetchone()[0] == "CONSUMED"


def test_the_service_refuses_an_early_purge_whose_approver_nobody_judged(conn, store):
    from noctornal_api.retention import RetentionConflict, RetentionService

    boss, approver, case_id, exhibit = _world(conn, store)
    rid = _approved(conn, case_id, boss, approver, [exhibit], "RED")
    with pytest.raises(RetentionConflict, match="the colleague who approved it"):
        RetentionService(conn, store).purge_out_of_schedule(
            actor_id=boss, authority=AUTHORITY, approval_request_id=rid,
            case_id=case_id, evidence_ids=[exhibit])
    assert store.deleted == [] and not g.evidence_row(conn, exhibit)[3]
