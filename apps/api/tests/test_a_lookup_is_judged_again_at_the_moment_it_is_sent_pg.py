"""A lookup whose case is raised after its reservation is not sent.

The gates run at request, at sign-off and in the drain, and the reservation that follows is a separate
transaction from the one that read the labels. A lead who raises the case in that interval (`PATCH
/cases/{id}` with a higher classification) must not see the old query leave afterwards. The send reads
the subject's labels once more and runs the gates again, so what leaves is judged at the labels it has
when it is about to leave; a refusal there is a FAILED lookup with an audited denial, and nothing is
fetched.

The case is raised at the one moment the interval is made of: right after the reservation commits. The
fetcher and the routes are fakes; nothing reaches a provider. The email prefix is `lksend-`.
Env-gated on DATABASE_URL.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from outbound_support import (
    DATABASE_URL,
    MISP_GREEN_BODY,
    FakeFetcher,
    assign,
    fetched,
    lookup_world,
    make_selector,
    teardown,
)

pytestmark = pytest.mark.skipif(not DATABASE_URL, reason="DATABASE_URL not set")

PREFIX = "lksend-"
DOMAIN = {"kind": "VALUE", "selector_type": "DOMAIN", "value": "example.org"}
VT_DOMAIN = (Path(__file__).parent / "fixtures" / "lookups"
             / "virustotal_domain_200.json").read_bytes()


@pytest.fixture
def conn(monkeypatch):
    from noctornal_api.db import connect
    monkeypatch.setenv("NOCTORNAL_OUTBOUND_LOOKUPS", "on")
    c = connect()
    yield c
    teardown(c, PREFIX)
    c.close()


def _cleared_to_red(conn, w):
    """Everyone on the case is cleared for RED, so what refuses the send is the egress gate and not a
    clearance."""
    conn.execute("UPDATE iam.app_user SET tlp_clearance = 'RED' WHERE id = ANY(%s)",
                 ([w.owner, w.analyst],))


def _after_the_reservation(svc, monkeypatch, act):
    """Run `act` once, right after the reservation commits: the interval the gates cannot see."""
    real = svc._reserve
    done = []

    def reserve_then_act(*args, **kwargs):
        got = real(*args, **kwargs)
        if not done:
            done.append(True)
            act()
        return got

    monkeypatch.setattr(svc, "_reserve", reserve_then_act)
    return done


def _raise_the_case_after_the_reservation(conn, w, svc, monkeypatch):
    return _after_the_reservation(svc, monkeypatch, lambda: conn.execute(
        'UPDATE core."case" SET classification = %s WHERE id = %s',
        ("AMBER_STRICT", w.case_id)))


def _misp(conn):
    return lookup_world(conn, PREFIX, level="NONE", adapter="misp_rest",
                        fetcher=FakeFetcher(fetched(200, MISP_GREEN_BODY)),
                        case_classification="GREEN")


def _row(conn, lookup_id):
    return conn.execute("SELECT state, error_class FROM ingest.lookup WHERE id = %s",
                        (lookup_id,)).fetchone()


def test_a_signed_off_lookup_is_not_sent_when_its_case_was_raised_after_the_reservation(
        conn, monkeypatch):
    w = lookup_world(conn, PREFIX, fetcher=FakeFetcher(fetched(200, VT_DOMAIN)),
                     case_classification="GREEN")
    _cleared_to_red(conn, w)
    svc = w.service(conn)
    asked = svc.request(w.case_id, DOMAIN, provider_id=w.provider.id, operation="domain_report",
                        user_id=w.analyst, confirm_exposure=w.provider.exposure_level,
                        authorised_by=w.owner, authorisation_note="needed for attribution")
    assert asked["status"] == 202
    raised = _raise_the_case_after_the_reservation(conn, w, svc, monkeypatch)
    got = svc.sign_off(w.case_id, asked["lookup_id"], user_id=w.owner, approve=True)
    assert raised and not w.fetcher.calls, "nothing leaves for a case raised to AMBER_STRICT"
    assert got["status"] == 502 and got["error_class"] == "withheld_at_send"
    assert _row(conn, asked["lookup_id"]) == ("FAILED", "withheld_at_send")
    denied = conn.execute(
        "SELECT detail FROM audit.event WHERE object_id = %s AND action = "
        "'LOOKUP_EGRESS_REFUSED' AND outcome = 'DENIED'", (asked["lookup_id"],)).fetchall()
    assert len(denied) == 1 and denied[0][0]["code"].startswith("egress:")
    assert "example.org" not in str(denied[0][0])


def test_a_requested_lookup_is_not_sent_when_its_case_was_raised_after_the_reservation(
        conn, monkeypatch):
    w = _misp(conn)
    _cleared_to_red(conn, w)
    svc = w.service(conn)
    raised = _raise_the_case_after_the_reservation(conn, w, svc, monkeypatch)
    got = svc.request(w.case_id, DOMAIN, provider_id=w.provider.id,
                      operation="attribute_search", user_id=w.analyst,
                      confirm_exposure="NONE")
    assert raised and not w.fetcher.calls
    assert got["error_class"] == "withheld_at_send"
    assert _row(conn, got["lookup_id"])[0] == "FAILED"


def test_a_queued_lookup_is_not_sent_by_the_drain_when_its_case_was_raised_after_the_reservation(
        conn, monkeypatch):
    from noctornal_api import lookups
    w = _misp(conn)
    _cleared_to_red(conn, w)
    ids = [make_selector(conn, w.case_id, "DOMAIN", f"d{i}.example.org") for i in range(2)]
    svc = w.service(conn)
    selection = {"selector_ids": [str(i) for i in ids]}
    plan = svc.plan(w.case_id, user_id=w.analyst, provider_id=w.provider.id,
                    operation="attribute_search", selection=selection)
    svc.commit_batch(w.case_id, user_id=w.analyst, provider_id=w.provider.id,
                     operation="attribute_search", selection=selection,
                     confirm_exposure="NONE", note="Enrich the list we were given.",
                     plan_digest=plan["plan_digest"])
    raised = _raise_the_case_after_the_reservation(conn, w, svc, monkeypatch)
    lookups.drain(conn, service=svc)
    assert raised and not w.fetcher.calls, "the raised case's lookups never leave"
    states = dict(conn.execute("SELECT state, count(*) FROM ingest.lookup WHERE case_id = %s "
                               "GROUP BY 1", (w.case_id,)).fetchall())
    assert "ANSWERED" not in states and states.get("FAILED", 0) + states.get("REFUSED", 0) == 2


def test_a_lookup_whose_labels_did_not_move_is_still_sent(conn):
    w = lookup_world(conn, PREFIX, fetcher=FakeFetcher(fetched(200, VT_DOMAIN)),
                     case_classification="GREEN")
    svc = w.service(conn)
    asked = svc.request(w.case_id, DOMAIN, provider_id=w.provider.id, operation="domain_report",
                        user_id=w.analyst, confirm_exposure=w.provider.exposure_level,
                        authorised_by=w.owner, authorisation_note="needed for attribution")
    svc.sign_off(w.case_id, asked["lookup_id"], user_id=w.owner, approve=True)
    assert len(w.fetcher.calls) == 1
    assert _row(conn, asked["lookup_id"])[0] in ("ANSWERED", "FAILED")


def test_a_signed_off_lookup_is_not_sent_when_its_signer_lost_the_right_after_the_reservation(
        conn, monkeypatch):
    """The sign-off is the signer's, given while they could give it. Their right is read again with the
    labels, so a signer moved off the lead role after the reservation is not the one who authorised
    what leaves."""
    w = lookup_world(conn, PREFIX, fetcher=FakeFetcher(fetched(200, VT_DOMAIN)),
                     case_classification="GREEN")
    svc = w.service(conn)
    asked = svc.request(w.case_id, DOMAIN, provider_id=w.provider.id, operation="domain_report",
                        user_id=w.analyst, confirm_exposure=w.provider.exposure_level,
                        authorised_by=w.owner, authorisation_note="needed for attribution")
    done = _after_the_reservation(svc, monkeypatch,
                                  lambda: assign(conn, w.case_id, w.owner, "ANALYST"))
    got = svc.sign_off(w.case_id, asked["lookup_id"], user_id=w.owner, approve=True)
    assert done and not w.fetcher.calls, "nothing leaves on a sign-off whose signer no longer holds it"
    assert got["status"] == 502 and got["error_class"] == "withheld_at_send"
    assert _row(conn, asked["lookup_id"]) == ("FAILED", "withheld_at_send")
    denied = conn.execute(
        "SELECT detail FROM audit.event WHERE object_id = %s AND action = 'LOOKUP_REFUSED' "
        "AND outcome = 'DENIED'", (asked["lookup_id"],)).fetchall()
    assert [d[0]["code"] for d in denied] == ["signer_withdrawn"]
