"""A decision on an approval request is recorded only by the connection of the person who made it
(migration approval_decision_bound_to_connection).

The second signature that lifts a legal hold (decision 229) is the row `decided_by` names: the lift
spends it and judges the colleague it names, who never has to be present. `core.guard_approval_request`
(0074) fixed WHEN a decision is made and that it is made once, and bound nobody to it, while the request
role keeps UPDATE on the table (0123's row policy admits a request in a case its caller may read). So a
connection bound to the person who raised a lift request could write `state = 'APPROVED', decided_by =
<colleague>` itself, and the lift would be spent on a signature nobody gave. No route does this (both
decide routes pass the signed-in user), so what is under test is SQL as the request role, the posture
`test_ledger_attribution_pg.py` takes for the two ledgers.

The seed is the owner (which row security never filters); what is under test is a connection SET ROLE to
the request role and bound with a real session's proof, as `rls_support` builds one.

Both directions:

- Forgery refused: a bound connection that names another user as the decider, an unbound one, one that
  unbinds itself after binding, for an approval and for a refusal.
- Legitimate writers still work: the signer's own bound connection through the real service, and the
  owner and the system role, which decide for anyone (the suite, an operator's correction).

Accounts `g44t-*` (the prefix `evidence_retention_support` cleans up).
"""
from __future__ import annotations

import psycopg
import pytest

import evidence_retention_support as g
import rls_support as s

pytestmark = g.GATED

conn = g.conn

_DECIDE = ("UPDATE core.approval_request SET state = %s, decided_by = %s, decided_at = now() "
           "WHERE id = %s AND state = 'PENDING'")
FORGED = "decided by the connection of the person"


def _pending_lift(conn):
    """A held exhibit in a case with two lead investigators, and a PENDING lift request raised by the
    first. Returns (requester, colleague, the request's id, the requester's raw session token, the
    colleague's)."""
    from noctornal_api.approvals import LIFT_EXHIBIT, ApprovalService, lift_exhibit_payload

    boss = g.user(conn, "RED", roles=("CASE_OWNER",))
    second = g.user(conn, "RED", roles=("CASE_OWNER",))
    case_id = g.case(conn, boss)
    s.assign(conn, case_id, boss, "CASE_OWNER")
    s.assign(conn, case_id, second, "CASE_OWNER")
    exhibit = s.exhibit(conn, case_id, boss, "AMBER")
    conn.execute("UPDATE core.evidence SET legal_hold = true, legal_hold_reason = %s "
                 "WHERE id = %s", ("court order 2026-0042", exhibit))
    _case, epoch = g.exhibit_epoch(conn, exhibit)
    raised = ApprovalService(conn).request(
        operation=LIFT_EXHIBIT, case_id=case_id, payload=lift_exhibit_payload(exhibit, epoch),
        justification="the order was withdrawn", requested_by=boss)
    return (boss, second, raised.id, s.session(conn, boss)[1], s.session(conn, second)[1])


def _row(conn, rid):
    return conn.execute("SELECT state, decided_by FROM core.approval_request WHERE id = %s",
                        (rid,)).fetchone()


def test_a_connection_bound_to_the_requester_cannot_sign_in_a_colleagues_name(conn):
    boss, second, rid, boss_raw, _ = _pending_lift(conn)
    app = s.app_conn(boss_raw)
    try:
        with pytest.raises(psycopg.errors.InsufficientPrivilege, match=FORGED):
            app.execute(_DECIDE, ("APPROVED", second, rid))
    finally:
        app.close()
    assert _row(conn, rid) == ("PENDING", None), "the forged signature was stored"


def test_a_refusal_cannot_be_recorded_in_a_colleagues_name_either(conn):
    boss, second, rid, boss_raw, _ = _pending_lift(conn)
    app = s.app_conn(boss_raw)
    try:
        with pytest.raises(psycopg.errors.InsufficientPrivilege, match=FORGED):
            app.execute(_DECIDE, ("REJECTED", second, rid))
    finally:
        app.close()
    assert _row(conn, rid) == ("PENDING", None)


def test_a_connection_bound_to_nobody_cannot_sign_at_all(conn):
    """The request role can unbind itself, so an unbound connection proves nobody. Row security already
    hides the request from one that is unbound before the statement, so it signs nothing; the guard's
    own answer is the case where the binding goes inside the statement, after the row was reached (a
    call in the same UPDATE's SET list), where only the trigger is left to refuse."""
    boss, second, rid, boss_raw, _ = _pending_lift(conn)
    unbound = s.app_conn()
    unbinds = s.app_conn(boss_raw)
    try:
        assert unbound.execute(_DECIDE, ("APPROVED", second, rid)).rowcount == 0
        unbinds.execute("SELECT set_config('noctornal.rls_proof', '', false)")
        assert unbinds.execute(_DECIDE, ("APPROVED", second, rid)).rowcount == 0
    finally:
        unbound.close()
        unbinds.close()
    assert _row(conn, rid) == ("PENDING", None)

    mid_statement = s.app_conn(boss_raw)
    try:
        with pytest.raises(psycopg.errors.InsufficientPrivilege, match=FORGED):
            mid_statement.execute(
                _DECIDE.replace("decided_at = now()", "decided_at = now(), decision_note = "
                                "set_config('noctornal.rls_proof', '', true)"),
                ("APPROVED", second, rid))
    finally:
        mid_statement.close()
    assert _row(conn, rid) == ("PENDING", None)


def test_the_signers_own_connection_still_decides_through_the_service(conn):
    from noctornal_api.approvals import APPROVED, ApprovalService

    boss, second, rid, _, second_raw = _pending_lift(conn)
    app = s.app_conn(second_raw)
    try:
        decided = ApprovalService(app).decide(rid, decided_by=second, approve=True,
                                              note="checked the order")
    finally:
        app.close()
    assert decided.state == APPROVED and decided.decided_by == second
    assert _row(conn, rid) == ("APPROVED", second)


def test_a_signer_cannot_sign_a_row_in_the_name_of_a_third_person(conn):
    """Bound to the colleague, naming a third account: the bound user is the only name a connection
    may write."""
    boss, second, rid, _, second_raw = _pending_lift(conn)
    third = g.user(conn, "RED", roles=("CASE_OWNER",))
    app = s.app_conn(second_raw)
    try:
        with pytest.raises(psycopg.errors.InsufficientPrivilege, match=FORGED):
            app.execute(_DECIDE, ("APPROVED", third, rid))
    finally:
        app.close()
    assert _row(conn, rid) == ("PENDING", None)


def test_the_owner_and_the_system_role_decide_for_anyone(conn):
    """The roles row security never filters write on behalf of a person authenticated by other means
    (the suite, an operator's correction); the guard binds the request role only."""
    boss, second, rid, _, _ = _pending_lift(conn)
    conn.execute(_DECIDE, ("APPROVED", second, rid))
    assert _row(conn, rid) == ("APPROVED", second)

    boss, second, rid, _, _ = _pending_lift(conn)
    with conn.transaction():
        conn.execute(f"SET LOCAL ROLE {s.WORKER_ROLE}")
        conn.execute(_DECIDE, ("REJECTED", second, rid))
    assert _row(conn, rid) == ("REJECTED", second)
