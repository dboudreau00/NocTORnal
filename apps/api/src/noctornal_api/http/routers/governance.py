"""Retention, purge, legal hold and break-glass over HTTP.

A purge is step-up gated (`retention.purge`), names its authority and defaults to a dry run; it
reports `storage_locked` on its own, since object lock can refuse a delete and a tombstone for a
purge that did not happen is a false record (decision 50). An out-of-schedule purge requires a
four-eyes approval. Placeholder retention rules are marked, not hidden. Break-glass is easy to
obtain and loud afterwards: no endpoint extends or un-reviews a grant. Routes sit under
`require_global`, which knows nothing about a case, so `_case_scoped` runs the full gate whenever
a case id is supplied.
"""
from __future__ import annotations

import hmac
import json
from datetime import datetime, timedelta, timezone
from uuid import UUID

import psycopg
from fastapi import APIRouter, Depends, Query, Request, Response
from pydantic import BaseModel, Field

from noctornal_api.break_glass import BreakGlassError, BreakGlassService, Grant
from noctornal_api.retention import DueItem
from noctornal_api.db import SystemPurpose
from noctornal_api.http.deps import (
    CurrentUser,
    authorize_object,
    current_user,
    effective_labels,
    element_labels,
    get_conn,
    holds_global,
    require_global,
    system_conn,
    user_ceiling,
)
from noctornal_api.http.element_gate import facts_or_phantom
from noctornal_api.http.errors import Problem, safe_detail
from noctornal_api.http.limits import enforce, rate_limit
from noctornal_api.evidence import EvidenceError, EvidenceStorage
from noctornal_api.retention import (
    MAX_OUT_OF_SCHEDULE,
    UNRULED_RETAIN_DAYS,
    LiftApprover,
    PurgeResult,
    RetentionConflict,
    RetentionError,
    RetentionService,
)
from noctornal_api.http.paging import page_limit
from noctornal_api.http.routers.approvals import (
    ApprovalOut,
    _out as _approval_out,
    _request_reach,
)
from noctornal_api.http.routers.search import _allowed_on_case
from noctornal_api.security.audit_hash import purge_preview_mac
from noctornal_api.security.access import (
    CHECK_STEP_UP,
    AccessResolutionError,
    evaluate,
    tlp_from_name,
)
from noctornal_api.stores import PgAccessResolver
from noctornal_api.wording import agree, count_of

router = APIRouter(prefix="/retention", tags=["governance"])
break_glass_router = APIRouter(prefix="/break-glass", tags=["governance"])


def _case_scoped(conn: psycopg.Connection, user: CurrentUser,
                 case_id: UUID, permission: str) -> None:
    """Run the full gate for one case. `case_id` is required.

    `require_global` checks the verb, the account and step-up but knows nothing about a case, so
    without this a global role alone could purge, read deadlines or lift holds on any case.
    """
    authorize_object(conn, user, case_id=case_id, permission_key=permission)


def _authorised_cases(conn: psycopg.Connection, user: CurrentUser,
                      permission: str) -> list[UUID]:
    """Every case where the full five-part gate would allow `permission`.

    A cross-case listing must return exactly the set the gate allows, or it becomes a disclosure
    channel. Assignment alone is not enough: `assign_user` checks no clearance and a case's
    classification can be raised later. So each assigned case is asked of the gate (`evaluate()`),
    as ingest's `_authorised_cases_for_ingest` does, which also counts a live break-glass grant and
    records its use when the grant is what opens the case.
    """
    candidates = conn.execute(
        "SELECT case_id FROM iam.case_assignment WHERE user_id = %s "
        "ORDER BY case_id", (user.user_id,)).fetchall()
    return [r[0] for r in candidates
            if _gate_allows(conn, user, r[0], permission)]


def _gate_allows(conn: psycopg.Connection, user: CurrentUser,
                 case_id: UUID, permission: str) -> bool:
    """`authorize_object` on the case itself, as a question: no refusal and
    no AUTHZ_DENIED row, because a listing that leaves a case out has not
    been denied anything. A resolution failure, or a case that has gone,
    is False: it fails closed."""
    try:
        cls, comps = effective_labels(conn, case_id)
        ctx = PgAccessResolver(conn).resolve(
            user_id=user.user_id, case_id=case_id, permission_key=permission,
            object_classification=cls, object_compartments=comps,
            mfa_satisfied_at=user.session_mfa_at)
    except (AccessResolutionError, Problem):
        return False
    return evaluate(ctx).allowed


def _still_signs(sconn: psycopg.Connection, user_id: UUID, case_id: UUID) -> bool:
    """Whether the colleague who approved a hold lift could still approve it: an active account holding
    retention.manage through a global role, and the five-part gate on the case asked as a question for
    them. Not counted as a break-glass use (it is not their access), and the second factor is taken as
    the one their approval asked for: they are not here to give another. On the system connection, the
    one that may read another account's roles and grants."""
    if not holds_global(sconn, user_id, "retention.manage"):
        return False
    return _signs_on_case(sconn, user_id, case_id, "retention.manage")


def _signs_on_case(sconn: psycopg.Connection, user_id: UUID, case_id: UUID,
                   permission_key: str) -> bool:
    """The five-part gate on the case asked as a question for somebody who is not the caller: not counted
    as a break-glass use, and the second factor taken as the one their approval asked for."""
    try:
        cls, comps = effective_labels(sconn, case_id)
        ctx = PgAccessResolver(sconn).resolve(
            user_id=user_id, case_id=case_id, permission_key=permission_key,
            object_classification=cls, object_compartments=comps,
            mfa_satisfied_at=None, count_use=False)
    except (AccessResolutionError, Problem):
        return False
    return set(evaluate(ctx).failed_checks) <= {CHECK_STEP_UP}


def _lift_approver(sconn: psycopg.Connection, approval_request_id: UUID | None,
                   case_id: UUID | None) -> LiftApprover | None:
    """The colleague who approved a lift, judged at the spend (`retention.LiftApprover`): their ceilings
    on the case and outside it, by `user_ceiling` as the requester's are read, and whether they still sign.
    None when the request names no approval, or one nobody has approved; the service then refuses.

    A collected document's lift has no case (`case_id` None): the colleague still signs when they hold
    retention.manage and collection.read through a global role, the hold route's own gate, and both
    ceilings are their own, the one a document is read under."""
    if approval_request_id is None:
        return None
    from noctornal_api.approvals import ApprovalService

    approval = ApprovalService(sconn).get(approval_request_id)
    if approval is None or approval.decided_by is None:
        return None
    who = approval.decided_by
    doc_clearance, doc_held = user_ceiling(sconn, who)
    if case_id is None:
        own = (doc_clearance.name, sorted(doc_held))
        return LiftApprover(
            user_id=who,
            permitted=(holds_global(sconn, who, "retention.manage")
                       and holds_global(sconn, who, "collection.read")),
            ceiling=own, document_ceiling=own)
    clearance, held = user_ceiling(sconn, who, case_id=case_id)
    return LiftApprover(
        user_id=who, permitted=_still_signs(sconn, who, case_id),
        ceiling=(clearance.name, sorted(held)),
        document_ceiling=(doc_clearance.name, sorted(doc_held)))


def _purge_approver(sconn: psycopg.Connection, approval_request_id: UUID,
                    case_id: UUID) -> LiftApprover | None:
    """The colleague who approved an early purge, judged at the spend as a lift's approver is
    (`_lift_approver`): whether they still hold evidence.purge on the case, the permission the decide
    route asked of them, and their ceiling on it, which the service compares with every exhibit under
    the purge's own locks. None when nobody has approved it; the service then refuses."""
    from noctornal_api.approvals import ApprovalService

    approval = ApprovalService(sconn).get(approval_request_id)
    if approval is None or approval.decided_by is None:
        return None
    who = approval.decided_by
    clearance, held = user_ceiling(sconn, who, case_id=case_id)
    return LiftApprover(user_id=who,
                        permitted=_signs_on_case(sconn, who, case_id, "evidence.purge"),
                        ceiling=(clearance.name, sorted(held)))


def _own_evidence(conn: psycopg.Connection, user: CurrentUser,
                  evidence_id: UUID) -> UUID:
    """The case an exhibit belongs to, gated, or a 404 that reveals nothing.

    `evidence.py` established this pattern and this router did not adopt
    it: gate the case, then confirm the object is IN that case. Without
    it an exhibit id from anywhere was accepted on trust.

    An exhibit in a case the officer is not on and an id that names no
    exhibit get the same 404 and the same AUTHZ_DENIED row: the id that names
    nothing is gated at the phantom's labels, with no case (decision 230).
    """
    # Through `element_gate.facts_or_phantom`, which reads `iam.element_facts`: which case an exhibit
    # is in decides the gate, and a legal hold applies whatever the officer's own labels, so
    # row-level security must not hide the answer.
    facts = facts_or_phantom(conn, "evidence", evidence_id, case_id=None)
    # Only the phantom's labels go to the case gate: a real exhibit's are not its business, since a
    # hold is placed above the officer's own labels (decision 144).
    labels = ({"classification": facts.classification, "compartments": facts.compartments}
              if facts.absent else {})
    try:
        authorize_object(conn, user, case_id=facts.case_id,
                         permission_key="retention.manage", **labels)
    except Problem as exc:
        if exc.status != 404:
            raise
        raise Problem(404, "Not found", "no such exhibit") from None
    if facts.absent:
        raise Problem(404, "Not found", "no such exhibit")
    return facts.case_id


# ---------------------------------------------------------------------------
# Retention rules
# ---------------------------------------------------------------------------

@router.get("/rules", response_model=dict)
def rules(
    user: CurrentUser = Depends(require_global("retention.read")),
    conn: psycopg.Connection = Depends(get_conn),
    # Live records per category are counted on a system connection: a category whose records all
    # sit above the officer would otherwise read as not in use, and its missing rule as no gap.
    sconn: psycopg.Connection = Depends(system_conn(SystemPurpose.RETENTION)),
) -> dict:
    """Every per-category rule, and which of them nobody has confirmed.

    The placeholder flag is the point. `Rule.is_placeholder` is true while
    `confirmed_at` is NULL, and purge WARNS on one rather than refusing --
    refusing would make the first purge the moment somebody discovers the
    question, which is when they are least able to answer it. Surfacing
    them here is what stops a guess becoming policy (docs/16 D3).
    """
    out = []
    found = sorted(RetentionService(conn).rules().items())
    people = _people(conn, {r.confirmed_by for _, r in found if r.confirmed_by})
    for category, rule in found:
        out.append({
            "category": category,
            "retain_days": rule.retain_days,
            "rationale": rule.rationale,
            "is_placeholder": rule.is_placeholder,
            "confirmed_by": str(rule.confirmed_by) if rule.confirmed_by else None,
            # The name: a confirmation's point is that a person is attached to it, and the console
            # replacing a colleague's decision has to say whose.
            "confirmed_by_name": (people.get(rule.confirmed_by, (None,))[0]
                                  if rule.confirmed_by else None),
            "confirmed_at": (rule.confirmed_at.isoformat()
                             if rule.confirmed_at else None),
        })
    unconfirmed = [r["category"] for r in out if r["is_placeholder"]]
    in_use = _categories_in_use(conn, user, {c: r for c, r in found}, sconn)
    unruled = [c["category"] for c in in_use if not c["has_rule"]]
    # The console prints this notice as it stands, so its plurals agree and it names no design
    # document. The decision is docs/16 D3.
    n = len(unconfirmed)
    return {
        "rules": out,
        "unconfirmed": unconfirmed,
        "in_use": in_use,
        "unruled": unruled,
        "fallback_days": UNRULED_RETAIN_DAYS,
        "unruled_notice": _unruled_notice(unruled),
        "notice": (
            f"{n} {'rule still holds' if n == 1 else 'rules still hold'} a "
            f"placeholder period nobody has confirmed." if unconfirmed else
            "Every rule has been confirmed, with a rationale and a name."),
    }


def _categories_in_use(conn: psycopg.Connection, user: CurrentUser,
                       rules: dict, sconn: psycopg.Connection) -> list[dict]:
    """Every ingest category with live records on the caller's cases, with the clock it runs on.

    A category with no rule runs on `UNRULED_RETAIN_DAYS`, a period nobody chose, so it is listed
    rather than left off every screen. Counted only over cases where the caller holds
    `retention.read`, as `/due` is: a deployment-wide tally would be a volume report on cases they
    have no relationship to. The gate is asked as a question (`_allowed_on_case`), not through
    `_authorised_cases`, so a break-glass grant's use count does not climb each time the Lifecycle
    pane opens.
    """
    assigned = conn.execute(
        "SELECT case_id FROM iam.case_assignment WHERE user_id = %s "
        "ORDER BY case_id", (user.user_id,)).fetchall()
    scope = [r[0] for r in assigned
             if _allowed_on_case(conn, user, r[0], "retention.read")]
    if not scope:
        return []
    # `sconn`: every live record on the officer's cases, whatever its own labels, as the deadline
    # list counts them.
    rows = sconn.execute(
        """SELECT category, count(*), min(retain_until)
             FROM ingest.record
            WHERE purged_at IS NULL AND case_id = ANY(%s)
            GROUP BY category ORDER BY category""", (scope,)).fetchall()
    out = []
    for category, live, soonest in rows:
        rule = rules.get(category)
        out.append({
            "category": category,
            "live_records": live,
            "has_rule": rule is not None,
            "retain_days": rule.retain_days if rule else UNRULED_RETAIN_DAYS,
            "is_placeholder": rule.is_placeholder if rule else None,
            "soonest_deadline": soonest.isoformat() if soonest else None,
        })
    return out


def _unruled_notice(unruled: list[str]) -> str | None:
    """The sentence the console prints above the rules when a category in
    use has no rule, or None when every one has."""
    if not unruled:
        return None
    n = len(unruled)
    names = (unruled[0] if n == 1
             else ", ".join(unruled[:-1]) + " and " + unruled[-1])
    return (f"{names} {agree(n, 'has', 'have')} live records on your cases "
            f"and no rule, so {agree(n, 'it runs', 'they run')} on the "
            f"{UNRULED_RETAIN_DAYS}-day fallback. "
            f"Confirm a rule for {agree(n, 'it', 'each')} below.")


class ConfirmRuleBody(BaseModel):
    retain_days: int = Field(gt=0)
    rationale: str = Field(min_length=10)


@router.post("/rules/{category}", response_model=dict)
def confirm_rule(
    category: str, body: ConfirmRuleBody,
    user: CurrentUser = Depends(require_global("retention.manage")),
    conn: psycopg.Connection = Depends(get_conn),
    # The records the confirmation does not reach are counted on a system connection, so a record
    # above the officer is in the count rather than silently left out.
    sconn: psycopg.Connection = Depends(system_conn(SystemPurpose.RETENTION)),
) -> dict:
    """Replace a placeholder with a decision, and record who made it.

    Records already on file keep the deadline stamped at ingest; the response counts them (on cases
    where the caller holds `retention.read`) and names whose confirmation this supersedes.
    """
    # The rule is written on the RETENTION connection: the rules are read-only to the request role
    # (migration 0179).
    svc = RetentionService(sconn)
    before = svc.rules().get(category)
    try:
        rule = svc.confirm_rule(
            category, retain_days=body.retain_days,
            rationale=body.rationale, confirmed_by=user.user_id)
    except RetentionError as exc:
        raise Problem(400, "Invalid request", safe_detail(exc)) from exc
    scope = _authorised_cases(conn, user, "retention.read")
    unchanged = sconn.execute(
        """SELECT count(*) FROM ingest.record
            WHERE category = %s AND purged_at IS NULL
              AND retain_until IS NOT NULL AND case_id = ANY(%s)""",
        (category, scope)).fetchone()[0]
    previous = None
    if before is not None:
        who = _people(conn, {before.confirmed_by}) if before.confirmed_by else {}
        previous = {
            "retain_days": before.retain_days,
            "was_placeholder": before.is_placeholder,
            "confirmed_by_name": (who.get(before.confirmed_by, (None,))[0]
                                  if before.confirmed_by else None),
            "confirmed_at": (before.confirmed_at.isoformat()
                             if before.confirmed_at else None),
        }
    return {"category": rule.category, "retain_days": rule.retain_days,
            "rationale": rule.rationale, "confirmed_by": str(user.user_id),
            "is_placeholder": rule.is_placeholder,
            "previous": previous,
            "existing_records_unchanged": unchanged,
            # Plurals agree with the counts: the console prints this notice as it stands.
            "notice": (
                f"{rule.category} material ingested from now on is kept for "
                f"{count_of(rule.retain_days, 'day', 'days')}, in every case "
                f"in the deployment. Nothing already on file is recomputed: "
                f"{count_of(unchanged, 'ingest record', 'ingest records')} in "
                f"this category on cases you can see "
                f"{agree(unchanged, 'keeps', 'keep')} the deadline "
                f"{agree(unchanged, 'it was', 'they were')} stamped with, and "
                f"so does the same category on every other case.")}


# ---------------------------------------------------------------------------
# What is due, and what was destroyed
# ---------------------------------------------------------------------------

@router.get("/due", response_model=dict,
            dependencies=[Depends(rate_limit("search"))])
def due(
    case_id: UUID | None = Query(None),
    as_of: datetime | None = Query(None),
    limit: int = page_limit(500, 1000),
    user: CurrentUser = Depends(require_global("retention.read")),
    conn: psycopg.Connection = Depends(get_conn),
    # What falls due is read on a system connection: a deadline list that silently left out
    # exhibits above the officer's labels would read as complete. Titles stay the caller's
    # (`_due_rows`).
    sconn: psycopg.Connection = Depends(system_conn(SystemPurpose.RETENTION)),
) -> dict:
    """What has passed its deadline, or will by `as_of`. Destroys nothing.

    Held items are flagged, not filtered out, and each row says whether it is `past_deadline` now,
    so a future `as_of` gives a forward window.
    """
    if case_id is not None:
        _case_scoped(conn, user, case_id, "retention.read")
        scope = [case_id]
    else:
        # NOT "every case in the deployment". A global retention role is
        # not a relationship to a case, and this returns object ids,
        # deadlines and hold reasons.
        scope = _authorised_cases(conn, user, "retention.read")
    svc = RetentionService(sconn)
    items = []
    for cid in scope:
        items.extend(svc.due(case_id=cid, as_of=as_of, limit=limit))
    # An exhibit above the caller is left out entirely, and the case's withheld-disclosure setting
    # says how much is said about it.
    items, withheld = _visible_due(conn, user, items, scope)
    items = items[:limit]
    held = [i for i in items if i.held]
    rows = _due_rows(conn, user, items)
    out = {
        "due": rows,
        "count": len(items),
        "on_legal_hold": len(held),
        "past_deadline": sum(1 for r in rows if r["past_deadline"]),
        "as_of": (as_of or datetime.now(timezone.utc)).isoformat(),
        "notice": ("Nothing has been destroyed. Legal hold overrides "
                   "deletion everywhere, so held items are "
                   "listed and flagged rather than quietly omitted."),
    }
    if withheld:
        out["withheld"] = withheld
    return out


#: The due kinds that carry labels of their own and are left out of a list for a caller whose
#: ceiling they exceed: exhibits, Lab samples, partner ingest records, and provider lookups and
#: their answers. A batch and a dead letter carry no labels and are listed.
_LABELLED_DUE = ("evidence", "sample", "ingest_record", "lookup",
                 "lookup_result")

#: Where each labelled kind's labels are read, as (id, classification, compartments). Exhibits
#: and samples are read as facts through `iam.element_facts`, so one above the caller is not
#: mistaken for a missing one. A record has no row-level policy and is read from its table. A
#: lookup and its answer carry only a classification (migration 0128) and are read under the
#: caller's row security: one it may not read is absent, and an absent row is hidden below.
_DUE_LABELS_FROM = {
    "ingest_record": ("SELECT id, classification::text, compartments "
                      "FROM ingest.record WHERE id = ANY(%s)"),
    "lookup": ("SELECT id, classification::text, '{}'::text[] "
               "FROM ingest.lookup WHERE id = ANY(%s)"),
    "lookup_result": ("SELECT id, classification::text, '{}'::text[] "
                      "FROM ingest.lookup_result WHERE id = ANY(%s)"),
}


def _read_labels(conn: psycopg.Connection, kind: str,
                 ids: list[UUID]) -> dict[UUID, tuple]:
    """(classification, compartments) of each of `ids`, a labelled due kind,
    by the rule `_DUE_LABELS_FROM` states. An id the caller's connection
    cannot read is absent from the answer, and absent is hidden."""
    if kind in _DUE_LABELS_FROM:
        rows = conn.execute(_DUE_LABELS_FROM[kind], (ids,)).fetchall()
    else:
        rows = conn.execute(
            """SELECT x.id, f.classification::text, f.compartments
                 FROM unnest(%s::uuid[]) AS x(id)
                 CROSS JOIN LATERAL iam.element_facts(%s, x.id) f""",
            (ids, kind)).fetchall()
    return {r[0]: (r[1], r[2]) for r in rows}


def _visible_due(conn: psycopg.Connection, user: CurrentUser,
                 items: list[DueItem], scope: list[UUID]
                 ) -> tuple[list[DueItem], list[dict]]:
    """The due items this caller may know of, and per case in `scope` what the case's
    withheld-disclosure setting lets be said about the rest.

    The list is read on a system connection, so each item is judged on its own labels, read as
    facts, against the caller's ceiling on that case, as the register decides; one out of reach is
    gone from every row and count. The case's setting (migration 0030) then decides: NONE says
    nothing, PRESENCE whether anything is left out, COUNT how many."""
    labels: dict[tuple[str, UUID], tuple] = {}
    for kind in _LABELLED_DUE:
        ids = [i.object_id for i in items if i.object_type == kind]
        if not ids:
            continue
        labels.update({(kind, who): found for who, found
                       in _read_labels(conn, kind, ids).items()})
    ceilings: dict[UUID, tuple] = {}
    hidden: dict[UUID, int] = {}
    kept: list[DueItem] = []
    for i in items:
        if i.object_type in _LABELLED_DUE:
            if i.case_id not in ceilings:
                ceilings[i.case_id] = user_ceiling(conn, user.user_id,
                                                   case_id=i.case_id)
            clearance, held = ceilings[i.case_id]
            found = labels.get((i.object_type, i.object_id))
            if (found is None or tlp_from_name(found[0]) > clearance
                    or not frozenset(found[1] or []) <= held):
                hidden[i.case_id] = hidden.get(i.case_id, 0) + 1
                continue
        kept.append(i)
    said: list[dict] = []
    # One read for every case in scope; a case that answers no row says nothing, as before.
    modes = dict(conn.execute(
        """SELECT c.id, f.withheld_disclosure
             FROM unnest(%s::uuid[]) AS c(id)
             JOIN LATERAL iam.case_facts(c.id) f ON true""",
        (list(scope),)).fetchall()) if scope else {}
    for cid in scope:
        mode = modes.get(cid, "NONE")
        if mode == "NONE":
            continue
        n = hidden.get(cid, 0)
        entry = {"case_id": str(cid), "mode": mode, "incomplete": n > 0}
        if mode == "COUNT":
            entry["items"] = n
        said.append(entry)
    return kept, said


#: The kind of object each count of a purge's answer counts, for
#: `_visible_ids`. `held_back` counts several and carries its kind with each.
_COUNTED_KINDS = {
    "evidence_purged": "evidence", "storage_deleted": "evidence",
    "storage_locked": "evidence", "storage_failed": "evidence",
    "records_purged": "ingest_record", "lookups_purged": "lookup",
    "lookup_results_purged": "lookup_result",
    "lookup_batches_purged": "lookup_batch", "samples_purged": "sample",
}


def _visible_ids(conn: psycopg.Connection, user: CurrentUser, case_id: UUID,
                 result: PurgeResult) -> set[UUID]:
    """Of the objects a purge's answer counts, those this caller may know of: within their ceiling
    on the case, by the rule the due list applies (`_visible_due`). A batch carries no labels, and
    is theirs to know. Without this the sweep's totals would count exhibits the caller cannot see,
    whatever the case's withheld-disclosure setting says."""
    wanted: dict[str, set[UUID]] = {}
    for name, kind in _COUNTED_KINDS.items():
        wanted.setdefault(kind, set()).update(result.members.get(name, ()))
    for kind, who in (*result.members.get("held_back", ()), *result.members.get("skipped", ())):
        wanted.setdefault(kind, set()).add(who)
    clearance, held = user_ceiling(conn, user.user_id, case_id=case_id)
    visible: set[UUID] = set()
    for kind, ids in wanted.items():
        if kind not in _LABELLED_DUE:
            visible |= ids
            continue
        labels = _read_labels(conn, kind, sorted(ids))
        for who in ids:
            found = labels.get(who)
            if (found is not None and tlp_from_name(found[0]) <= clearance
                    and frozenset(found[1] or []) <= held):
                visible.add(who)
    return visible


def _answer_over(out: dict, result: PurgeResult, visible: set[UUID]) -> None:
    """Redraw a real run's counts, warnings and tombstones from the objects
    in `visible` alone. For a caller who may know of everything the run
    touched this changes nothing a word of it; for one who may not, the
    answer is the answer to a case that holds only what they can see, with no
    mark of the rest (the case's setting says what else is said, as it does
    for the dry run: `withheld`)."""
    def n(name: str) -> int:
        return sum(1 for who in result.members.get(name, ()) if who in visible)

    out.update(
        evidence_purged=n("evidence_purged"),
        storage_deleted=n("storage_deleted"),
        storage_locked=n("storage_locked"),
        storage_failed=n("storage_failed"),
        records_purged=n("records_purged"),
        lookups_purged=n("lookups_purged"),
        lookup_results_purged=n("lookup_results_purged"),
        lookup_batches_purged=n("lookup_batches_purged"),
        samples_purged=n("samples_purged"),
        held_back=sum(1 for _kind, who in result.members.get("held_back", ())
                      if who in visible))
    shown: list[str] = []
    for index, text in enumerate(result.warnings):
        scoped = result.scoped.get(index)
        if scoped is None:
            shown.append(text)
            continue
        say, members, universe = scoped
        seen = [who for who in members if who in visible]
        if seen:
            shown.append(say(len(seen), sum(1 for who in universe
                                            if who in visible)))
    out["warnings"] = shown
    out["tombstones"] = [str(stone) for stone in result.tombstones
                         if result.stones.get(stone, frozenset()) & visible]


class PurgeBody(BaseModel):
    authority: str = Field(min_length=10)
    #: Required: a purge is destruction and names its case. Without one, `due(case_id=None)` would
    #: take every expired exhibit in the deployment and write the tombstone under no case.
    case_id: UUID
    #: TRUE by default. An endpoint whose default is destruction will
    #: eventually be called by a script that meant to ask a question.
    dry_run: bool = True
    #: The `preview` a dry run of this case under this authority returned. Required when `dry_run`
    #: is false: the real run is refused unless what is due is exactly what that dry run counted
    #: (`_preview_digest`).
    preview: str | None = Field(None, max_length=128)


#: The fixed hold reasons the due list may show anyone who sees the row: the
#: case's hold says nothing about the exhibit, and the exhibit's own hold is
#: named without its free text.
_CASE_HOLD_REASON = "case-level legal hold"
_EXHIBIT_HOLD_REASON = "exhibit-level legal hold"


def _due_rows(conn: psycopg.Connection, user: CurrentUser,
              items: list[DueItem]) -> list[dict]:
    """Due items as rows a person can recognise.

    `title` is given only when this caller could open the exhibit: roles holding `retention.read`
    may lack `evidence.read`, and an exhibit can be labelled above its case; otherwise the row says
    the title is withheld. `category` is the category whose rule set the deadline. `past_deadline`
    compares with now, so a forward window's rows can say "due in 30 days".
    """
    now = datetime.now(timezone.utc)
    by_case: dict[UUID, list[UUID]] = {}
    for i in items:
        if i.object_type == "evidence" and i.case_id is not None:
            by_case.setdefault(i.case_id, []).append(i.object_id)
    # The free text of an exhibit's hold goes only to a holder of retention.manage on the case, as
    # a collected document's does; everyone else is told it is held. Asked as a question, not an
    # access, as for the titles.
    reasons_ok = {cid for cid in by_case
                  if _allowed_on_case(conn, user, cid, "retention.manage")}
    titles: dict[UUID, str] = {}
    for cid, ids in by_case.items():
        # A question, not an access: `_allowed_on_case` neither audits a
        # denial nor counts a break-glass use for a title lookup.
        if not _allowed_on_case(conn, user, cid, "evidence.read"):
            continue
        clearance, held = user_ceiling(conn, user.user_id, case_id=cid)
        rows = conn.execute(
            """SELECT id, title, classification, compartments
                 FROM core.evidence WHERE case_id = %s AND id = ANY(%s)""",
            (cid, ids)).fetchall()
        for eid, title, cls, comps in rows:
            if (tlp_from_name(str(cls)) <= clearance
                    and frozenset(comps or []) <= held):
                titles[eid] = title
    out = []
    for i in items:
        exhibit = i.object_type == "evidence"
        reason = i.hold_reason
        if (exhibit and reason and reason != _CASE_HOLD_REASON
                and i.case_id not in reasons_ok):
            reason = _EXHIBIT_HOLD_REASON
        out.append({
            "object_type": i.object_type, "object_id": str(i.object_id),
            "case_id": str(i.case_id) if i.case_id else None,
            "deadline": i.deadline.isoformat(), "rule": i.rule,
            "legal_hold": i.held, "hold_reason": reason,
            "past_deadline": i.deadline <= now,
            "category": i.category,
            "title": titles.get(i.object_id) if exhibit else None,
            "title_withheld": exhibit and i.object_id not in titles,
        })
    return out


def _preview_digest(case_id: UUID, authority: str,
                    items: list[DueItem]) -> str | None:
    """What a dry run counted, as one value a real run must present again; None when the server holds
    no key to make it with.

    It binds the irreversible act to the counts the person confirmed. The digest covers the case,
    the authority and every due item with whether it is held, so a newly due item, a hold placed or
    lifted, or a different authority all change it. It is a keyed MAC (`audit_hash.purge_preview_mac`),
    and the key is the point: the items include those above the caller, which the dry run does not
    list, so a digest anybody could recompute from the list and the request would say whether
    something was left out and whether a remembered id was due. It is not a credential, and anyone able
    to send the real run can run the dry run; what they cannot do is make it from what they are shown.
    """
    material = json.dumps({
        "v": 1, "case_id": str(case_id), "authority": authority,
        "items": sorted(["held" if i.held else "due", i.object_type,
                         str(i.object_id)] for i in items),
    }, separators=(",", ":"))
    return purge_preview_mac(material)


#: What a dry run says when the server has no key to make a preview with, so none is issued.
_NO_PREVIEW_KEY = (
    "no preview was issued: this server holds no key to bind a confirmation to what this dry run "
    "counted (NOCTORNAL_AUDIT_PEPPER is not set), so a real run cannot follow it. Tell an "
    "administrator.")


def _counted(items: list[DueItem]) -> dict[str, int]:
    """Per-type counts of what a sweep would destroy, and what it holds
    back, in the units `PurgeResult` reports them."""
    out = {"evidence": 0, "document": 0, "ingest_record": 0,
           "dead_letter": 0, "sample": 0, "held": 0}
    for i in items:
        if i.held:
            out["held"] += 1
        elif i.object_type in out:
            out[i.object_type] += 1
    return out


def _dry_counts(items: list[DueItem]) -> dict[str, int]:
    """A dry run's totals over the due items the caller may know of, in the names `_purge_response`
    publishes them under. The service's own totals include exhibits above the caller, whatever the
    case's withheld-disclosure setting says."""
    live = [i for i in items if not i.held]

    def n(kind: str) -> int:
        return sum(1 for i in live if i.object_type == kind)

    return {"evidence_purged": n("evidence"), "documents_purged": n("document"),
            "records_purged": n("ingest_record"),
            "dead_letters_purged": n("dead_letter"),
            "lookups_purged": n("lookup"),
            "lookup_results_purged": n("lookup_result"),
            "lookup_batches_purged": n("lookup_batch"),
            "samples_purged": n("sample"),
            "held_back": sum(1 for i in items
                             if i.held and i.object_type != "document")}


def _result_counts(result: PurgeResult) -> dict[str, int]:
    return {"evidence": result.evidence_purged,
            "document": result.documents_purged,
            "ingest_record": result.records_purged,
            "dead_letter": result.dead_letters_purged,
            "sample": result.samples_purged,
            "held": result.held_back}


def _purger(conn: psycopg.Connection) -> RetentionService:
    """A `RetentionService` that can actually reach the exhibit bytes.

    It refuses rather than degrading, as `ingest.py:_with_raw` does: purging with no object store
    would mark the rows purged and tell a court the material was destroyed while it sits in the
    bucket.
    """
    try:
        storage = EvidenceStorage()
    except (EvidenceError, ValueError, KeyError) as exc:
        raise Problem(
            503, "Storage unavailable",
            "the evidence object store is not configured, so a purge "
            "cannot destroy the exhibit bytes. Refusing rather than "
            "marking the rows purged and recording a destruction that did "
            "not happen. Set OBJECT_STORE_ENDPOINT / OBJECT_STORE_ACCESS_KEY / "
            "OBJECT_STORE_SECRET_KEY (or their MINIO_* names) and "
            "EVIDENCE_BUCKET.") from exc
    return RetentionService(conn, storage, sample_stores=_sample_stores)


def _sample_stores():
    """The sample store, and the preservation store when the deployment preserves rejected samples:
    built only when a purge has samples to dispose of. A missing credential is the purge's warning,
    and the samples stay due."""
    from noctornal_api.samples import (
        PRESERVE,
        PreservationStorage,
        SampleStorage,
        rejected_sample_disposition,
    )
    preserving = rejected_sample_disposition() == PRESERVE
    return SampleStorage(), (PreservationStorage() if preserving else None)

@router.post("/purge", response_model=dict)
def purge(
    body: PurgeBody, request: Request, response: Response,
    user: CurrentUser = Depends(require_global("retention.purge")),
    conn: psycopg.Connection = Depends(get_conn),
    # A purge must reach every expired row of the case, above the caller's labels too, or it does
    # part of the schedule and reports it done.
    sconn: psycopg.Connection = Depends(system_conn(SystemPurpose.RETENTION)),
) -> dict:
    """Destroy what is expired and not held, under a written authority.

    `authority` is mandatory free text (the schedule, the policy reference, the instruction): a
    destruction whose authority nobody recorded cannot be defended later. Dry runs and real runs
    have rate meters of their own, spent after the global gate so a stale sign-in spends nothing.
    """
    enforce(request, response,
            "retention.dry_run" if body.dry_run else "retention.destroy",
            f"u:{user.user_id}", conn=conn, actor_id=user.user_id)
    _case_scoped(conn, user, body.case_id, "retention.purge")
    purger = _purger(sconn)
    # What is due now, read before anything is destroyed: a dry run hands its digest back as
    # `preview`, and a real run must present the digest of a dry run that still matches it. One
    # `as_of` serves this read and the sweep's, so no item crosses its deadline between the two.
    as_of = datetime.now(timezone.utc)
    items = purger.due(case_id=body.case_id, as_of=as_of)
    digest = _preview_digest(body.case_id, body.authority, items)
    if not body.dry_run:
        if digest is None:
            raise Problem(
                503, "Preview unavailable",
                "this server holds no key to check a confirmation against, so a real "
                "purge cannot be confirmed. Nothing was destroyed. Tell an administrator.")
        if not body.preview:
            raise Problem(
                428, "Preview required",
                "a real purge names the dry run it confirms. Run a dry run "
                "of this case under this authority, and send the `preview` "
                "it returns: the destruction is refused unless what is due "
                "is still exactly what that dry run counted. Nothing was "
                "destroyed.")
        # Bytes, constant time: `compare_digest` refuses a str with a character outside ASCII, and a
        # lone surrogate does not encode without `surrogatepass`; either is a mismatch, not a 500.
        if not hmac.compare_digest(body.preview.encode("utf-8", "surrogatepass"),
                                   digest.encode("ascii")):
            raise Problem(
                409, "Conflict",
                "what is due on this case is not what the dry run you are "
                "confirming counted: something has fallen due, a legal "
                "hold has been placed or lifted, or the authority is "
                "different. Nothing was destroyed. Run the dry run again "
                "and confirm what it counts now.")
    try:
        result = purger.purge_due(
            actor_id=user.user_id, authority=body.authority,
            case_id=body.case_id, as_of=as_of, dry_run=body.dry_run)
    except RetentionError as exc:
        raise Problem(400, "Invalid request", safe_detail(exc)) from exc
    out = _purge_response(result, dry_run=body.dry_run)
    if body.dry_run:
        # What would go, not only how many, so a person can see whether the exhibit their accepted
        # assertion rests on is among them. The same rows `/due` returns, read at the same instant
        # as the digest, with exhibits above the caller left out as `/due` leaves them.
        visible, withheld = _visible_due(conn, user, items, [body.case_id])
        out["items"] = _due_rows(conn, user, visible)
        # The totals are the caller's too, and the case's setting says how
        # much more is said: nothing under NONE, that the list is
        # incomplete under PRESENCE, how many are left out under COUNT, as
        # `/due` says it.
        out.update(_dry_counts(visible))
        if withheld:
            out["withheld"] = withheld
    # The check above and the service's own read are two statements, not one snapshot, so the
    # counts are compared: a dry run whose reads disagree issues no preview, and a real run that
    # destroyed a different number from the one confirmed says so.
    same = _counted(items) == _result_counts(result)
    if body.dry_run:
        out["preview"] = digest if same else None
        if digest is None:
            out["warnings"].append(_NO_PREVIEW_KEY)
        elif not same:
            out["warnings"].append(
                "what is due on this case changed while this dry run was "
                "counting, so it issues no preview to confirm. Run it "
                "again.")
    else:
        # The answer covers what this caller may know of, as the dry run's does. The tombstone is
        # the record of destruction and totals what the sweep acted on, whoever reads this.
        _answer_over(out, result, _visible_ids(conn, user, body.case_id, result))
        _items, withheld = _visible_due(conn, user, items, [body.case_id])
        if withheld:
            out["withheld"] = withheld
        if not same:
            out["warnings"].append(
                "the destruction did not match the dry run it confirmed: what "
                "was due changed in the moment between the check and the "
                "sweep. Run the dry run again for the case as it stands now: "
                "the tombstone is the record of what was destroyed.")
    return out


class OutOfScheduleBody(BaseModel):
    #: Required: `evidence.purge` is an unconditional four-eyes operation (docs/08, decision 44),
    #: and the approval is consumed in the same transaction as the destruction.
    approval_request_id: UUID
    case_id: UUID
    #: Capped: the rows and their case stay locked while the store deletes each one.
    evidence_ids: list[UUID] = Field(min_length=1, max_length=MAX_OUT_OF_SCHEDULE)
    authority: str = Field(min_length=10)


@router.post("/purge/out-of-schedule", response_model=dict)
def purge_out_of_schedule(
    body: OutOfScheduleBody, request: Request, response: Response,
    user: CurrentUser = Depends(require_global("retention.purge")),
    conn: psycopg.Connection = Depends(get_conn),
    # The membership check counts every named exhibit and the purge consumes its approval in the
    # destruction's own transaction, both on one system connection.
    sconn: psycopg.Connection = Depends(system_conn(SystemPurpose.RETENTION)),
) -> dict:
    """Destroy exhibits BEFORE their retention expires.

    Separate from the scheduled path on purpose: that one is the system
    enforcing a rule, this one is a person overriding one, and the two
    must never share an audit signature.

    Metered here, after the global gate, for the reason `purge` gives.
    """
    enforce(request, response, "retention.destroy", f"u:{user.user_id}",
            conn=conn, actor_id=user.user_id)
    authorize_object(conn, user, case_id=body.case_id,
                     permission_key="retention.purge")
    # Every exhibit must be in the approved case. The service filters only by id, and the
    # approval's payload hash proves the approver saw these ids, not that they belong to this case:
    # another case's exhibits would be destroyed under this case's tombstone. Counted positively
    # (ids present in this case), since counting foreign ids would pass a nonexistent id through.
    ids = list(dict.fromkeys(body.evidence_ids))
    # Only an exhibit the caller may read can be named: a second person's approval does not stand in for
    # the caller's own clearance, and the refusal for one above them reads as the refusal for an id that
    # is not in the case, so it does not say the exhibit exists.
    clearance, held = user_ceiling(conn, user.user_id, case_id=body.case_id)
    readable = [who for who, (found, comps) in _read_labels(conn, "evidence", ids).items()
                if tlp_from_name(found) <= clearance and frozenset(comps or []) <= held]
    present = sconn.execute(
        """SELECT count(*) FROM core.evidence
            WHERE id = ANY(%s) AND case_id = %s""",
        (readable, body.case_id)).fetchone()[0]
    if present != len(ids):
        raise Problem(
            400, "Invalid request",
            f"{len(ids) - present} of the {len(ids)} selected exhibits are "
            f"not in this case, or are not ones you may read. An "
            f"out-of-schedule purge destroys exactly what its approval "
            f"named, in the case it named. The tombstone is written "
            f"against that case, so a cross-case destruction would leave "
            f"the other case with no record that it happened.")
    try:
        result = _purger(sconn).purge_out_of_schedule(
            actor_id=user.user_id, authority=body.authority,
            approval_request_id=body.approval_request_id,
            # `ids`, not `body.evidence_ids`: the service counts with `len()`, so a repeated id
            # would overstate `object_count` in the append-only tombstone.
            case_id=body.case_id, evidence_ids=ids,
            approver=_purge_approver(sconn, body.approval_request_id, body.case_id))
    except RetentionError as exc:
        raise Problem(409, "Conflict", safe_detail(exc)) from exc
    # The answer covers only what the caller may know of, as the scheduled run's does, so a clearance
    # lowered since the check above does not widen it. The tombstone still records the whole destruction.
    out = _purge_response(result, dry_run=False)
    _answer_over(out, result, _visible_ids(conn, user, body.case_id, result))
    return out


def _purge_response(result: PurgeResult, *, dry_run: bool) -> dict:
    return {
        "dry_run": dry_run,
        "evidence_purged": result.evidence_purged,
        "documents_purged": result.documents_purged,
        # Ingest is counted separately: an exhibit and a partner's raw record are destroyed under
        # different authority, and one total would hide which of them went.
        "records_purged": result.records_purged,
        "dead_letters_purged": result.dead_letters_purged,
        "held_back": result.held_back,
        # Reported on its own, not folded into a boolean: a lock can lawfully refuse a delete.
        "storage_locked": result.storage_locked,
        # A lock is a lawful refusal that expires; a failure is a store that
        # did not answer. Collapsing the second into the first turned "we do
        # not know what happened to the bytes" into the specific claim "the
        # object is under a retention lock".
        "storage_failed": result.storage_failed,
        # So the three account for the batch: without it, `evidence_purged: 100, storage_locked: 3`
        # cannot say whether the other 97 went or were never tried. All three count exhibit rows,
        # the unit of `evidence_purged` and the tombstone's `object_count`, and sum to it; an
        # object-version total is per key and belongs in `warnings`, which names the key.
        "storage_deleted": result.storage_deleted,
        # Lookups, their answers and batches, emptied by the case clock and never deleted.
        "lookups_purged": result.lookups_purged,
        "lookup_results_purged": result.lookup_results_purged,
        "lookup_batches_purged": result.lookup_batches_purged,
        # Samples of the expired case, disposed of as the deployment disposes of a rejected sample.
        "samples_purged": result.samples_purged,
        "tombstones": [str(t) for t in result.tombstones],
        "warnings": result.warnings,
        "notice": (
            "DRY RUN: nothing was destroyed. The counts above are what "
            "WOULD be destroyed if this ran for real."
            if dry_run else
            "Destruction is irreversible. `storage_locked` counts EXHIBITS "
            "the store REFUSED to delete (exhibits, not object versions, "
            "so the three storage counters add up to `evidence_purged`). "
            "COMPLIANCE-mode object lock can refuse even to satisfy a "
            "deletion order, and a tombstone recording a purge that did "
            "not happen is a false record. An exhibit is counted as "
            "deleted only when the store confirmed every version of its "
            "object gone; `warnings` says which key refused and how many "
            "of its versions."),
    }


@router.get("/tombstones", response_model=dict,
            dependencies=[Depends(rate_limit("search"))])
def tombstones(
    case_id: UUID | None = Query(None),
    limit: int = page_limit(100, 500),
    user: CurrentUser = Depends(require_global("retention.read")),
    conn: psycopg.Connection = Depends(get_conn),
) -> dict:
    """What was destroyed, under what authority, by whom.

    The tombstone outlives the data so a disclosure request can be answered "destroyed lawfully on
    this date under this authority".
    """
    svc = RetentionService(conn)
    if case_id is not None:
        _case_scoped(conn, user, case_id, "retention.read")
        rows = svc.tombstones(case_id=case_id, limit=limit)
    else:
        # A tombstone names what was destroyed, from which case, under what authority: listing all
        # of them to any global retention role would be a disclosure channel.
        rows = []
        for cid in _authorised_cases(conn, user, "retention.read"):
            rows.extend(svc.tombstones(case_id=cid, limit=limit))
        rows = rows[:limit]
    # "By whom" is one of the three questions a tombstone answers (docs/08). The id stays beside
    # the name because a renamed account's name is not the durable record.
    people = _people(conn, {UUID(r["purged_by"]) for r in rows
                            if r.get("purged_by")})
    for r in rows:
        who = people.get(UUID(r["purged_by"])) if r.get("purged_by") else None
        r["purged_by_name"] = who[0] if who else None
    return {"tombstones": rows, "count": len(rows)}


class LegalHoldBody(BaseModel):
    evidence_id: UUID
    on: bool = True
    #: Required both ways (the service refuses under five characters), and bounded as the document
    #: and case holds' are.
    reason: str | None = Field(default=None, max_length=1000)
    #: The approved `legal_hold.lift_exhibit` request a lift spends (decision 229): lifting takes two
    #: people. Ignored when placing, which is one person's act.
    approval_request_id: UUID | None = None


class LiftRequestBody(BaseModel):
    evidence_id: UUID
    #: What the second person decides on: the order that discharged the hold, or why it no longer
    #: stands. Bounded as a hold's reason is.
    justification: str = Field(min_length=5, max_length=1000)


def _meter_lift(request: Request, response: Response, conn: psycopg.Connection,
                user: CurrentUser, on: bool) -> None:
    """A lift spends the lift meter; a placement does not.

    Preservation is never the act a loop abuses; releasing is what makes destruction lawful, so a
    lift has its own tight meter that fails closed, and a placement only the ordinary request
    meter. Called from the route's body, after `require_global` has refused a stale sign-in, so
    that refusal spends nothing."""
    if not on:
        enforce(request, response, "retention.lift", f"u:{user.user_id}",
                conn=conn, actor_id=user.user_id)


@router.post("/legal-hold", response_model=dict,
             dependencies=[Depends(rate_limit("request"))])
def legal_hold(
    body: LegalHoldBody, request: Request, response: Response,
    user: CurrentUser = Depends(require_global("retention.manage")),
    conn: psycopg.Connection = Depends(get_conn),
    # A hold is preservation, not a read, so it applies to an exhibit above the officer's own
    # labels too. The service refuses when no row changed.
    sconn: psycopg.Connection = Depends(system_conn(SystemPurpose.RETENTION)),
) -> dict:
    """Freeze something against every deletion path, or release it.

    docs/08: a hold overrides all deletion, everywhere. Lifting one is as
    consequential as applying one, since it is what makes a later purge
    lawful, so both are audited, and both require a reason the service
    enforces. Placing is one person's act. Lifting takes two (decision 229):
    the lifter asks first (`POST /retention/legal-hold/lift-requests`), a
    colleague cleared for the exhibit approves, and the lifter sends that
    approval here; the service judges the colleague again, as they stand
    now, and spends the approval in the lift's own transaction.
    """
    _meter_lift(request, response, conn, user, body.on)
    # The exhibit's own case, resolved from the row rather than taken on trust: without it a global
    # role could lift a court-ordered hold on any exhibit in the deployment and then purge it.
    case_id = _own_evidence(conn, user, body.evidence_id)
    approver = None
    if not body.on:
        _lift_within_reach(conn, user, case_id, body.evidence_id)
        approver = _lift_approver(sconn, body.approval_request_id, case_id)
    try:
        RetentionService(sconn).set_legal_hold(
            body.evidence_id, actor_id=user.user_id, on=body.on,
            reason=body.reason, approval_request_id=body.approval_request_id,
            approver=approver)
    except RetentionConflict as exc:
        raise Problem(409, "Conflict", safe_detail(exc)) from exc
    except RetentionError as exc:
        raise Problem(400, "Invalid request", safe_detail(exc)) from exc
    return {"evidence_id": str(body.evidence_id),
            "case_id": str(case_id), "legal_hold": body.on}


@router.post("/legal-hold/lift-requests", response_model=ApprovalOut,
             status_code=201, dependencies=[Depends(rate_limit("request"))])
def request_exhibit_lift(
    body: LiftRequestBody,
    user: CurrentUser = Depends(require_global("retention.manage")),
    conn: psycopg.Connection = Depends(get_conn),
    # The hold's epoch is read as the lift will read it, whatever the requester's row security shows.
    sconn: psycopg.Connection = Depends(system_conn(SystemPurpose.RETENTION)),
) -> ApprovalOut:
    """Ask a colleague for the second signature an exhibit's lift takes (decision 229).

    Only somebody who could lift the hold may ask: the same gates as the lift, in the same order
    (the global verb with a fresh second factor, the case, the exhibit's own labels, with the
    missing exhibit's 404 for one above them), so a request from someone who could not lift is
    never put in front of a signer. The request is bound to the exhibit and its hold as it stands,
    lasts 72 hours, and is told only to colleagues cleared for the exhibit. It spends the ordinary
    request meter; the lift meter is spent by the lift itself."""
    from noctornal_api.approvals import (
        LIFT_EXHIBIT,
        ApprovalError,
        ApprovalService,
        lift_exhibit_payload,
    )

    case_id = _own_evidence(conn, user, body.evidence_id)
    facts = _lift_within_reach(conn, user, case_id, body.evidence_id)
    held = sconn.execute(
        """SELECT legal_hold, legal_hold_epoch FROM core.evidence
            WHERE id = %s AND purged_at IS NULL""", (body.evidence_id,)).fetchone()
    if held is None or not held[0]:
        raise Problem(409, "Conflict", "this exhibit is not under a legal hold of "
                                       "its own, so there is nothing to lift")
    try:
        record = ApprovalService(conn).request(
            operation=LIFT_EXHIBIT, case_id=case_id,
            payload=lift_exhibit_payload(body.evidence_id, held[1]),
            justification=body.justification, requested_by=user.user_id,
            element_classification=facts[1], element_compartments=facts[2])
    except ApprovalError as exc:
        raise Problem(409, "Conflict", safe_detail(exc)) from exc
    return _approval_out(record, reach=_request_reach(record))


def _lift_within_reach(conn: psycopg.Connection, user: CurrentUser,
                       case_id: UUID, evidence_id: UUID
                       ) -> tuple[UUID, str, frozenset[str]]:
    """A hold is lifted, or its lift asked for, only by somebody the exhibit's own labels admit.

    Placing a hold stays open above the officer's labels (preservation, decision 144); releasing
    one makes destruction lawful, so it takes the full gate on the exhibit. Refused with the same
    404 a missing exhibit gets, so the answer says nothing about what is there; the gate writes its
    AUTHZ_DENIED row. Returns the exhibit's (case, classification, compartments)."""
    facts = element_labels(conn, "evidence", evidence_id)
    if facts is None:
        raise Problem(404, "Not found", "no such exhibit")
    try:
        authorize_object(conn, user, case_id=case_id,
                         permission_key="retention.manage",
                         after_case_gate=True, classification=facts[1],
                         compartments=frozenset(facts[2] or []))
    except Problem as exc:
        if exc.status == 403:
            raise Problem(404, "Not found", "no such exhibit") from None
        raise
    return facts


class CaseHoldBody(BaseModel):
    on: bool = True
    #: Required both ways: a hold nobody can attribute is a hold nobody can
    #: lift, and a lift nobody can attribute makes a purge nobody can defend.
    reason: str = Field(min_length=5, max_length=1000)
    #: The approved `legal_hold.lift_case` request a lift spends (decision 229). Ignored when
    #: placing.
    approval_request_id: UUID | None = None


class CaseLiftRequestBody(BaseModel):
    #: What the second person decides on. Bounded as a hold's reason is.
    justification: str = Field(min_length=5, max_length=1000)


@router.post("/cases/{case_id}/legal-hold", response_model=dict,
             dependencies=[Depends(rate_limit("request"))])
def case_legal_hold(
    case_id: UUID, body: CaseHoldBody, request: Request, response: Response,
    user: CurrentUser = Depends(require_global("retention.manage")),
    conn: psycopg.Connection = Depends(get_conn),
    # The case row is written as a system purpose, as an exhibit hold is:
    # a hold applies to everything the case holds, above the officer's own
    # labels too, and it is audited.
    sconn: psycopg.Connection = Depends(system_conn(SystemPurpose.RETENTION)),
) -> dict:
    """Freeze everything a case governs against every deletion path, or release it, with a reason
    either way.

    Sets `core.case.legal_hold`, which the purges, the due list and the sample rules read; it works
    on a closed case too, and lifting also needs the caller cleared for everything the case holds,
    cited documents included. A purge already running finishes the exhibit it is on and keeps the
    rest: it claims each exhibit in its own transaction and reads the hold under a share lock on
    the case row.

    Lifting takes two people (decision 229): the lifter asks first
    (`POST /retention/cases/{case_id}/legal-hold/lift-requests`), a colleague cleared for
    everything the case holds approves, and the lifter sends that approval here; the colleague is
    judged again, as they stand now, when it is spent."""
    from noctornal_api.retention import RetentionNotFound

    _meter_lift(request, response, conn, user, body.on)
    _case_scoped(conn, user, case_id, "retention.manage")
    # A lift needs the lifter's own ceiling on this case to cover everything
    # the case holds (the service refuses otherwise); a hold needs nothing
    # more than the gate above.
    clearance, held = user_ceiling(conn, user.user_id, case_id=case_id)
    # The collected documents the case cites are counted against the caller's ceiling outside this
    # case, the one a document is read under: a break-glass grant scoped to this case raises
    # `clearance` above and must not release a document it does not let them open.
    doc_clearance, doc_held = user_ceiling(conn, user.user_id)
    approver = (None if body.on
                else _lift_approver(sconn, body.approval_request_id, case_id))
    try:
        return RetentionService(sconn).set_case_legal_hold(
            case_id, actor_id=user.user_id, on=body.on, reason=body.reason,
            lifter_ceiling=(clearance.name, sorted(held)),
            document_ceiling=(doc_clearance.name, sorted(doc_held)),
            approval_request_id=None if body.on else body.approval_request_id,
            approver=approver)
    except RetentionNotFound as exc:
        raise Problem(404, "Not found", "case does not exist") from exc
    except RetentionConflict as exc:
        raise Problem(409, "Conflict", safe_detail(exc)) from exc
    except RetentionError as exc:
        raise Problem(400, "Invalid request", safe_detail(exc)) from exc


@router.post("/cases/{case_id}/legal-hold/lift-requests", response_model=ApprovalOut,
             status_code=201, dependencies=[Depends(rate_limit("request"))])
def request_case_lift(
    case_id: UUID, body: CaseLiftRequestBody,
    user: CurrentUser = Depends(require_global("retention.manage")),
    conn: psycopg.Connection = Depends(get_conn),
    # The hold and everything it governs are read as the lift will read them, whatever the
    # requester's row security shows.
    sconn: psycopg.Connection = Depends(system_conn(SystemPurpose.RETENTION)),
) -> ApprovalOut:
    """Ask a colleague for the second signature a case's lift takes (decision 229).

    Only somebody who could lift the hold may ask: the global verb with a fresh second factor, the
    case's own gate, and a ceiling that covers everything the case holds, refused in the lift's
    words and recorded at the request (LEGAL_HOLD_LIFT_REFUSED, stage `request`). The request is
    bound to the case and its hold as it stands, lasts 72 hours, and is told only to colleagues
    cleared for everything the hold governs. It spends the ordinary request meter; the lift meter is
    spent by the lift itself."""
    from noctornal_api.approvals import (
        LIFT_CASE,
        ApprovalError,
        ApprovalService,
        lift_case_payload,
    )
    from noctornal_api.retention import RetentionNotFound

    _case_scoped(conn, user, case_id, "retention.manage")
    clearance, held = user_ceiling(conn, user.user_id, case_id=case_id)
    doc_clearance, doc_held = user_ceiling(conn, user.user_id)
    try:
        facts = RetentionService(sconn).case_lift_request(
            case_id, actor_id=user.user_id, justification=body.justification,
            lifter_ceiling=(clearance.name, sorted(held)),
            document_ceiling=(doc_clearance.name, sorted(doc_held)))
    except RetentionNotFound as exc:
        raise Problem(404, "Not found", "case does not exist") from exc
    except RetentionConflict as exc:
        raise Problem(409, "Conflict", safe_detail(exc)) from exc
    except RetentionError as exc:
        raise Problem(400, "Invalid request", safe_detail(exc)) from exc
    try:
        record = ApprovalService(conn).request(
            operation=LIFT_CASE, case_id=case_id,
            payload=lift_case_payload(facts["epoch"]),
            justification=body.justification, requested_by=user.user_id,
            element_classification=facts["classification"],
            element_compartments=frozenset(facts["compartments"]))
    except ApprovalError as exc:
        raise Problem(409, "Conflict", safe_detail(exc)) from exc
    return _approval_out(record, reach=_request_reach(record))


class DocumentHoldBody(BaseModel):
    on: bool = True
    reason: str | None = Field(default=None, max_length=1000)
    #: The approved `legal_hold.lift_document` request a lift spends (decision 229). Ignored when
    #: placing.
    approval_request_id: UUID | None = None


class DocumentLiftRequestBody(BaseModel):
    #: What the second person decides on. Bounded as a hold's reason is.
    justification: str = Field(min_length=5, max_length=1000)


# A hold a person places on a collected document and every earlier version of it (decision 74).
@router.post("/documents/{document_id}/legal-hold", response_model=dict,
             dependencies=[Depends(rate_limit("request"))])
def document_legal_hold(
    document_id: UUID, body: DocumentHoldBody, request: Request,
    response: Response,
    user: CurrentUser = Depends(require_global("retention.manage")),
    conn: psycopg.Connection = Depends(get_conn),
    # On a system connection: the hold must count and write every version of the document, and a
    # version hidden by row security would neither refuse the hold (the 409 below) nor be held. The
    # service applies the caller's own labels itself.
    sconn: psycopg.Connection = Depends(system_conn(SystemPurpose.RETENTION)),
) -> dict:
    """Freeze a collected document against every deletion path, or release it, with a reason
    either way.

    Needs retention.manage (step-up) and collection.read through a global role, so an
    administration-only account cannot hold material it has no relationship to. A document above
    the caller's labels, or whose source is, gets the same 404 as a random id; a version above them
    is a 409, because labels gate writes too.

    Lifting takes two people (decision 229): the lifter asks first
    (`POST /retention/documents/{document_id}/legal-hold/lift-requests`), a colleague cleared for
    every version approves through the deployment-wide approvals, and the lifter sends that
    approval here; the colleague is judged again, as they stand now, when it is spent."""
    from noctornal_api.http.deps import authorize_global
    from noctornal_api.retention import RetentionConflict, RetentionNotFound

    _meter_lift(request, response, conn, user, body.on)
    authorize_global(conn, user, "collection.read")
    clearance, held = user_ceiling(conn, user.user_id)
    approver = (None if body.on
                else _lift_approver(sconn, body.approval_request_id, None))
    try:
        return RetentionService(sconn).set_document_legal_hold(
            document_id, actor_id=user.user_id, on=body.on,
            reason=body.reason, clearance=clearance.name, compartments=held,
            approval_request_id=None if body.on else body.approval_request_id,
            approver=approver)
    except RetentionNotFound as exc:
        raise Problem(404, "Not found", safe_detail(exc)) from exc
    except RetentionConflict as exc:
        raise Problem(409, "Conflict", safe_detail(exc)) from exc
    except RetentionError as exc:
        raise Problem(400, "Invalid request", safe_detail(exc)) from exc


@router.post("/documents/{document_id}/legal-hold/lift-requests",
             response_model=ApprovalOut, status_code=201,
             dependencies=[Depends(rate_limit("request"))])
def request_document_lift(
    document_id: UUID, body: DocumentLiftRequestBody,
    user: CurrentUser = Depends(require_global("retention.manage")),
    conn: psycopg.Connection = Depends(get_conn),
    # Every version is read as the lift will read it, whatever the requester's row security shows.
    sconn: psycopg.Connection = Depends(system_conn(SystemPurpose.RETENTION)),
) -> ApprovalOut:
    """Ask a colleague for the second signature a collected document's lift takes (decision 229).

    Only somebody who could lift the hold may ask: the gates of the hold's own route, and the
    requester's labels over the document, its source and every version, with the same 404 and 409.
    The request is deployment-wide (a document belongs to no case), bound to the document and to
    every version held as it stands, lasts 72 hours, and is told only to colleagues who hold
    retention.manage and collection.read and are cleared for every version. It spends the ordinary
    request meter; the lift meter is spent by the lift itself."""
    from noctornal_api.approvals import LIFT_DOCUMENT, ApprovalError, ApprovalService
    from noctornal_api.http.deps import authorize_global
    from noctornal_api.retention import RetentionNotFound

    authorize_global(conn, user, "collection.read")
    clearance, held = user_ceiling(conn, user.user_id)
    try:
        facts = RetentionService(sconn).document_lift_request(
            document_id, clearance=clearance.name, compartments=held)
    except RetentionNotFound as exc:
        raise Problem(404, "Not found", safe_detail(exc)) from exc
    except RetentionConflict as exc:
        raise Problem(409, "Conflict", safe_detail(exc)) from exc
    try:
        record = ApprovalService(conn).request(
            operation=LIFT_DOCUMENT, case_id=None, payload=facts["payload"],
            justification=body.justification, requested_by=user.user_id,
            element_classification=facts["classification"],
            element_compartments=frozenset(facts["compartments"]))
    except ApprovalError as exc:
        raise Problem(409, "Conflict", safe_detail(exc)) from exc
    return _approval_out(record, reach=_request_reach(record))


# ---------------------------------------------------------------------------
# Break-glass
# ---------------------------------------------------------------------------

def _grant(g: Grant) -> dict:
    return {
        "id": str(g.id),
        "user_id": str(g.user_id),
        "case_id": str(g.case_id) if g.case_id else None,
        # Named rather than inferred from `case_id`: the review card says which shape it is
        # judging, a grant on one case or one that raises clearance on every case the analyst works.
        "scope": "case" if g.case_id else "deployment",
        # The level the grant raises clearance to, or null for a grant that raises nothing.
        "granted_classification": g.granted_classification,
        "justification": g.justification,
        "started_at": g.started_at.isoformat() if g.started_at else None,
        "expires_at": g.expires_at.isoformat() if g.expires_at else None,
        # Revoked and expired are different endings and the review card
        # labels them differently: "ended early by an officer" is part of
        # what the reviewer is judging.
        "revoked_at": g.revoked_at.isoformat() if g.revoked_at else None,
        "is_live": g.is_live(),
        # A property, not a method: calling it raises TypeError and fails every break-glass
        # response, the review queue included.
        "awaiting_review": g.awaiting_review,
        # The access path calls `record_use()` whenever a grant is what made an access possible, so
        # these answer "was it used?" with a fact. One use is a request the gate allowed because of
        # the grant, never a refused one or a question-form probe (break_glass.py, property 4).
        "used_at": g.used_at.isoformat() if g.used_at else None,
        "action_count": g.action_count,
        "reviewed_by": str(g.reviewed_by) if g.reviewed_by else None,
        "reviewed_at": g.reviewed_at.isoformat() if g.reviewed_at else None,
        "review_outcome": getattr(g, "review_outcome", None),
    }


class InvokeBody(BaseModel):
    #: Long enough to be reviewable. This is the text a security officer
    #: reads, and "urgent" is not reviewable.
    justification: str = Field(min_length=40)
    case_id: UUID | None = None
    classification: str | None = None
    permissions: list[str] = Field(default_factory=list)
    #: The service caps this independently; the bound here just fails
    #: earlier and more legibly.
    duration_hours: int = Field(default=4, ge=1, le=8)


@break_glass_router.post("", response_model=dict, status_code=201,
                         dependencies=[Depends(rate_limit("merge"))])
def invoke(
    body: InvokeBody,
    user: CurrentUser = Depends(require_global("break_glass.invoke")),
    conn: psycopg.Connection = Depends(get_conn),
    # The grant is an IAM write the request role may only read (migration 0109).
    sconn: psycopg.Connection = Depends(system_conn(SystemPurpose.BREAK_GLASS)),
) -> dict:
    """Grant yourself emergency access. Deliberately easy.

    A door that is hard to open gets routed around in an emergency, so the controls sit everywhere
    else (docs/05): a justification long enough to review, a hard duration cap, an audit entry per
    action, and a mandatory review by somebody else, which is why it refuses with a 409 when no
    other active user holds `SECURITY_OFFICER`. A named case must be one the caller is assigned to,
    else a 404 that does not say whether it exists; the notice says "raises nothing" when true.
    """
    classification = None
    if body.classification is not None and body.classification.strip():
        classification = body.classification.strip().upper()
        try:
            tlp_from_name(classification)
        except AccessResolutionError as exc:
            raise Problem(
                400, "Invalid request",
                "classification must be one of CLEAR, GREEN, AMBER, "
                "AMBER_STRICT or RED: it is the level your clearance is "
                "raised to while the grant is live.") from exc
    case_code = None
    if body.case_id is not None:
        case_code = _assigned_case_code(conn, user.user_id, body.case_id)
        if case_code is None:
            raise Problem(
                404, "Not found",
                "you hold no live assignment on that case, so a grant scoped "
                "to it would open nothing. Break-glass raises your clearance "
                "on a case you already work; it does not put you on one.")
    svc = BreakGlassService(sconn)
    base = _base_clearance(conn, user.user_id)
    # The caller's other live grants that apply wherever this one will: a
    # global grant applies everywhere, a case grant only on its case. Read
    # BEFORE the insert so the new grant is not compared with itself.
    prior = [g for g in svc.live_grants(user.user_id)
             if g.granted_classification
             and (g.case_id is None or g.case_id == body.case_id)]
    try:
        grant = svc.invoke(
            user_id=user.user_id, case_id=body.case_id,
            justification=body.justification,
            classification=classification,
            permissions=body.permissions or None,
            duration=timedelta(hours=body.duration_hours))
    except BreakGlassError as exc:
        raise Problem(409, "Conflict", safe_detail(exc)) from exc
    codes = {g.case_id: _assigned_case_code(conn, user.user_id, g.case_id)
             for g in prior if g.case_id is not None}
    notice, raises = _invoke_notice(grant, base, case_code, prior, codes)
    return {**_grant(grant),
            "case_code": case_code,
            "base_clearance": base,
            # The one bit the console needs to refuse to say "granted" for a
            # grant that changes no access decision.
            "raises": raises,
            "notice": notice}


def _base_clearance(conn: psycopg.Connection, user_id: UUID) -> str:
    """The caller's own clearance, before any grant. Their own attribute,
    so returning it discloses nothing they could not already read."""
    row = conn.execute("SELECT tlp_clearance FROM iam.app_user WHERE id = %s",
                       (user_id,)).fetchone()
    return row[0] if row else "CLEAR"


def _assigned_case_code(conn: psycopg.Connection, user_id: UUID,
                        case_id: UUID) -> str | None:
    """The code of a case the caller holds a live assignment on, or None.

    None for a case that does not exist and for one that is not theirs
    alike, so neither the invoke refusal nor `/mine` can be used to learn
    whether a case id is real.
    """
    # The code through `iam.case_code`, not a join on core."case": break-glass exists to open a
    # case above the caller's clearance, which row-level security hides until the grant exists.
    row = conn.execute(
        """SELECT iam.case_code(a.case_id) FROM iam.case_assignment a
            WHERE a.case_id = %s AND a.user_id = %s
              AND (a.expires_at IS NULL OR a.expires_at > now())""",
        (case_id, user_id)).fetchone()
    return row[0] if row else None


def _utc_clock(ts: datetime) -> str:
    """HH:MM in UTC, converted rather than assumed.

    psycopg returns a timestamptz in the session's zone and no connection pins it, so formatting the
    raw value would print local hours labelled "UTC".
    """
    return ts.astimezone(timezone.utc).strftime("%H:%M UTC")


def _rank(level: str | None) -> int:
    """A level's place in the lattice, or -1 for none or an unparseable one
    (which the gate ignores too, rather than failing)."""
    if not level:
        return -1
    try:
        return int(tlp_from_name(level))
    except AccessResolutionError:
        return -1


#: What a grant's `action_count` counts, in the invoker's words, naming only what the counting
#: gates see (break_glass.py property 4). The gates that see an item's own labels are the exhibit
#: routes, the deception capture, screenshot and message reads, and writes to a node or edge; an
#: entity opened in the inspector is gated at its case's labels and not counted. On a case
#: classified above the invoker's clearance the case's own gate counts every request.
_COUNTED = ("It counts each exhibit, capture or message you open above your "
            "own clearance and each change you make to an entity above it. "
            "Nothing else it widens is counted (the graph, the inspector, "
            "lists and search), except on a case classified above your own "
            "clearance, where every request on that case is. ")


def _invoke_notice(grant: Grant, base: str, case_code: str | None,
                   prior: list[Grant] | tuple = (),
                   prior_codes: dict | None = None) -> tuple[str, bool]:
    """What this particular grant does, in one paragraph, and whether it raises anything at all.

    Computed, so the reader is not left to work out whether their clearance rose. `prior` is the
    caller's other live grants that apply wherever this one does: the access gate uses the highest
    live level among them (`PgAccessResolver.resolve`), so a grant covered by a higher or equal one
    that lasts at least as long changes nothing, and the notice says so.
    """
    until = _utc_clock(grant.expires_at)
    tail = (f"It is recorded, an alert goes to every security officer, and "
            f"one who is not you must review it. It ends on its own at "
            f"{until}.")
    granted = grant.granted_classification
    if granted is None:
        return ("This grant names no classification, so it raises nothing: "
                "no access decision reads it. " + tail, False)
    if _rank(granted) <= _rank(base):
        return (f"Your clearance is already {base}, so a {granted} grant "
                f"raises nothing. " + tail, False)
    prior_codes = prior_codes or {}

    def where_of(case_id, code) -> str:
        if case_id is None:
            return "on every case you are assigned to"
        return f"on {code}" if code else "on one case"

    where = where_of(grant.case_id, case_code)
    covering = [p for p in prior
                if _rank(p.granted_classification) >= _rank(granted)]
    outlasting = [p for p in covering if p.expires_at >= grant.expires_at]
    if outlasting:
        p = max(outlasting,
                key=lambda g: (_rank(g.granted_classification), g.expires_at))
        return (f"You already hold a live {p.granted_classification} grant "
                f"{where_of(p.case_id, prior_codes.get(p.case_id))} until "
                f"{_utc_clock(p.expires_at)}, which covers everything this one "
                f"would and lasts at least as long, so this grant raises "
                f"nothing more. " + tail, False)
    text = (f"Your clearance is raised from {base} to {granted} {where} until "
            f"{until}. ")
    # What it opens, said by where it applies: `deps.user_ceiling(case_id=)` honours a case grant on
    # that case's reads, while writes and reports use the case-less ceiling, which only a global
    # grant raises, so the text says that too.
    if grant.case_id is not None:
        text += (f"On that case the graph, the entity and exhibit lists, the "
                 f"inspector, search, comms, analytics, tags and deception "
                 f"captures now include material up to {granted}. No other "
                 f"case changes, and what you create and any report you build "
                 f"stay within {base}. ")
    else:
        text += ("That covers what the console shows on each of those cases, "
                 "what you may create there and the reports you build, and "
                 "the Lab, collection and ingest views as well. ")
    text += (_COUNTED + tail + " It does not read you into any "
             "compartment and grants no permission your case role does not "
             "already hold.")
    if covering:
        p = max(covering, key=lambda g: g.expires_at)
        text += (f" Until {_utc_clock(p.expires_at)} your live "
                 f"{p.granted_classification} grant also applies: access "
                 f"decisions use the highest level among your live grants.")
    return text, True


@break_glass_router.get("/unreviewed", response_model=dict)
def unreviewed(
    limit: int = page_limit(100, 500),
    user: CurrentUser = Depends(require_global("break_glass.review")),
    conn: psycopg.Connection = Depends(get_conn),
    # Each grant's invoke row, for the clearance it raised from: an audit row the reviewer reads
    # whether or not they hold audit.read, which row security on the log asks for.
    sconn: psycopg.Connection = Depends(system_conn(SystemPurpose.BREAK_GLASS)),
) -> dict:
    """The security officer's queue. This is the control.

    `break_glass.review` is granted to SECURITY_OFFICER only: a team that can review its own
    emergencies has the separation on paper only. Each grant carries the invoker's name and address
    and the code of the case it named; the code is read under the same permission that returns the
    justification, while the emailed alert carries nothing about the case.
    """
    grants = BreakGlassService(conn).unreviewed(limit=limit)
    people = _people(conn, {g.user_id for g in grants})
    case_ids = list({g.case_id for g in grants if g.case_id})
    # Through `iam.case_code`, which answers a holder of break_glass.review: the officer is normally
    # on none of these cases, so a plain read of core."case" would come back empty under row-level
    # security.
    codes = {r[0]: r[1] for r in conn.execute(
        "SELECT c.id, iam.case_code(c.id) FROM unnest(%s::uuid[]) AS c(id)",
        (case_ids,)).fetchall()} if case_ids else {}
    # The invoker's clearance at invoke, from the invoke's own audit row, because "did it raise
    # anything" is part of what the officer judges. Null for an older grant whose audit row lacks
    # it: the card then says only which level was named.
    bases = {r[0]: r[1] for r in sconn.execute(
        """SELECT object_id, detail->>'base_clearance' FROM audit.event
            WHERE action = 'BREAK_GLASS_INVOKED'
              AND object_type = 'break_glass' AND object_id = ANY(%s)""",
        ([g.id for g in grants],)).fetchall()} if grants else {}
    out = []
    for g in grants:
        name, email = people.get(g.user_id, (None, None))
        base = bases.get(g.id)
        if not g.granted_classification:
            raised = False
        elif base is None:
            raised = None
        else:
            raised = _rank(g.granted_classification) > _rank(base)
        out.append({**_grant(g), "user_display_name": name,
                    "user_email": email,
                    "case_code": codes.get(g.case_id) if g.case_id else None,
                    "base_clearance": base,
                    "raised": raised})
    return {"grants": out, "count": len(grants),
            "notice": ("Unreviewed emergency access is just access. This "
                       "queue emptying is the control working; it staying "
                       "full is the control failing.")}


def _people(conn: psycopg.Connection,
            ids: set[UUID]) -> dict[UUID, tuple[str, str]]:
    if not ids:
        return {}
    rows = conn.execute(
        "SELECT id, display_name, email FROM iam.app_user WHERE id = ANY(%s)",
        (list(ids),)).fetchall()
    return {r[0]: (r[1], r[2]) for r in rows}


class ReviewBody(BaseModel):
    outcome: str
    note: str | None = None


@break_glass_router.post("/{grant_id}/review", response_model=dict)
def review(
    grant_id: UUID, body: ReviewBody,
    user: CurrentUser = Depends(require_global("break_glass.review")),
    conn: psycopg.Connection = Depends(get_conn),
    # An IAM write, which the request role may only read (migration 0109).
    sconn: psycopg.Connection = Depends(system_conn(SystemPurpose.BREAK_GLASS)),
) -> dict:
    """Record the mandatory post-hoc review.

    Refused for the invoker, for a completed review (a disagreement is its own record, not an
    edit), and with a 409 for a grant still live, which a verdict would hide from every officer's
    queue while it runs. There is deliberately no endpoint to un-review.
    """
    try:
        grant = BreakGlassService(sconn).review(
            grant_id, reviewer_id=user.user_id, outcome=body.outcome,
            note=body.note)
    except BreakGlassError as exc:
        raise Problem(409, "Conflict", safe_detail(exc)) from exc
    return _grant(grant)


@break_glass_router.post("/{grant_id}/revoke", response_model=dict)
def revoke(
    grant_id: UUID,
    user: CurrentUser = Depends(require_global("break_glass.review")),
    conn: psycopg.Connection = Depends(get_conn),
    # An IAM write, which the request role may only read (migration 0109).
    sconn: psycopg.Connection = Depends(system_conn(SystemPurpose.BREAK_GLASS)),
) -> dict:
    """End a live grant early.

    The review is still required afterwards: revoking is not reviewing,
    and the actions already taken under the grant are the thing being
    reviewed.
    """
    try:
        return _grant(BreakGlassService(sconn).revoke(
            grant_id, actor_id=user.user_id))
    except BreakGlassError as exc:
        raise Problem(409, "Conflict", safe_detail(exc)) from exc


@break_glass_router.get("/mine", response_model=dict)
def mine(
    case_id: UUID | None = Query(None),
    user: CurrentUser = Depends(current_user),
    conn: psycopg.Connection = Depends(get_conn),
) -> dict:
    """Whether the caller currently holds a live grant.

    No permission beyond being signed in: this answers "am I operating
    under break-glass right now", and an interface that cannot tell you
    that is one where you forget you are.
    """
    svc = BreakGlassService(conn)
    grant = svc.live_grant(user.user_id, case_id)
    grants = svc.live_grants(user.user_id)
    codes = {}
    for g in grants:
        if g.case_id is not None and g.case_id not in codes:
            codes[g.case_id] = _assigned_case_code(conn, user.user_id, g.case_id)
    return {"live": grant is not None,
            "grant": _grant(grant) if grant else None,
            # Every live grant, on any case, for the console's header chip, so the graph says you
            # are under break-glass. `case_code` only for a case the caller is still assigned to, by
            # the same rule as the invoke refusal.
            "grants": [{**_grant(g),
                        "case_code": codes.get(g.case_id) if g.case_id else None}
                       for g in grants],
            # Their own clearance, so the console can say what a grant would
            # raise BEFORE it is invoked rather than after.
            "clearance": _base_clearance(conn, user.user_id)}
