"""Legal holds on exhibits and cases, and their two-person lifts."""
from __future__ import annotations

from uuid import UUID

from noctornal_api.retention.core import (
    RetentionConflict,
    RetentionError,
    RetentionNotFound,
    WAITED_KINDS,
    _waited_sentence,
)
from noctornal_api.retention.lifts import (
    LIFT_TAKES_TWO,
    LiftApprover,
    _LiftRefused,
    _NOT_HELD_CASE,
    _NOT_HELD_EXHIBIT,
    _SECOND_PERSON_GONE,
    _approver_refusal,
    _ceiling_dominates,
)
from noctornal_api.retention.sql import _ceiling_parts, case_material_sql


class HoldsMixin:
    def set_legal_hold(self, evidence_id: UUID, *, actor_id: UUID,
                       on: bool, reason: str | None,
                       approval_request_id: UUID | None = None,
                       approver: LiftApprover | None = None) -> None:
        """A hold overrides all deletion, everywhere. Lifting one is as consequential as applying one, since it
        is what makes a later purge lawful, so both need a reason, as a document hold does, and the audit keeps
        the reason it replaces. Placing is one person's act, above the placer's own labels too (decision 144).

        Lifting takes two people (decision 229): the requester, whom the route gates on the exhibit's labels,
        spends a `legal_hold.lift_exhibit` approval raised against the hold as it stands, and `approver`, the
        colleague who approved it, must still be active, still hold retention.manage and still be cleared for
        the exhibit (`_lift_exhibit_hold`).

        The row is locked first, so a hold sent while a purge holds the row waits for it, and a destroyed
        exhibit is refused rather than reported held."""
        reason = (reason or "").strip()
        if len(reason) < 5:
            raise RetentionError(
                "a legal hold has to say what it rests on, placed or lifted: "
                "a hold nobody can attribute is a hold nobody can lift, and "
                "a lift nobody can attribute makes a purge nobody can defend")
        if not on:
            self._lift_exhibit_hold(evidence_id, actor_id=actor_id, reason=reason,
                                    approval_request_id=approval_request_id,
                                    approver=approver)
            return
        with self._c.transaction():
            prior = self._c.execute(
                """SELECT case_id, legal_hold, legal_hold_reason
                     FROM core.evidence WHERE id = %s FOR UPDATE""",
                (evidence_id,)).fetchone()
            cur = self._c.execute(
                "UPDATE core.evidence SET legal_hold = true, legal_hold_reason = %s "
                "WHERE id = %s AND purged_at IS NULL",
                (reason, evidence_id))
            # A hold that changed no row is refused, never audited as applied. Under row-level security a blind
            # UPDATE on a row the connection cannot see changes nothing and reports nothing; this check keeps
            # "held" from being said of an exhibit that is not, or that a purge has destroyed.
            if cur.rowcount != 1:
                raise RetentionError(
                    "no such exhibit, or it has been destroyed, so no legal "
                    "hold was placed or lifted")
            # `object_id` names the exhibit: `/audit/events` does not return `detail`, so an officer reading the
            # log could not otherwise tell which exhibit was held.
            self._audit(prior[0], actor_id, "LEGAL_HOLD_APPLIED",
                        {"evidence_id": str(evidence_id), "reason": reason,
                         "prior_on": bool(prior[1]),
                         "prior_reason": prior[2]},
                        object_type="evidence", object_id=evidence_id)

    def _lift_exhibit_hold(self, evidence_id: UUID, *, actor_id: UUID, reason: str,
                           approval_request_id: UUID | None,
                           approver: LiftApprover | None) -> None:
        """The lift of an exhibit's hold, in one transaction: the row locked FOR UPDATE, the approval checked
        and locked for the hold as it stands (its epoch), the approver judged against the exhibit's labels as
        they are now, then the approval consumed, the row written and the lift audited with who asked and who
        approved. Nothing calls out of the database in between, so the spend is the transaction's first audited
        write and a refused consume is recorded on a connection of its own (approvals.py, the out-of-band rule).

        A refusal rolls the transaction back, so the approval stays unspent, and is recorded afterwards as
        LEGAL_HOLD_LIFT_REFUSED (DENIED, stage `spend`), so the record of the attempt survives the rollback.
        The database refuses the write without the approval as well (migration exhibit_hold_lift_two_people)."""
        from noctornal_api.approvals import (
            LIFT_EXHIBIT,
            ApprovalError,
            ApprovalService,
            lift_exhibit_payload,
        )

        case_id = None
        try:
            with self._c.transaction():
                prior = self._c.execute(
                    """SELECT case_id, legal_hold, legal_hold_reason, legal_hold_epoch,
                              classification, compartments
                         FROM core.evidence
                        WHERE id = %s AND purged_at IS NULL FOR UPDATE""",
                    (evidence_id,)).fetchone()
                if prior is None:
                    raise RetentionError(
                        "no such exhibit, or it has been destroyed, so no legal "
                        "hold was placed or lifted")
                case_id = prior[0]
                if not prior[1]:
                    raise RetentionConflict(_NOT_HELD_EXHIBIT)
                if approval_request_id is None:
                    raise _LiftRefused("no_approval")
                payload = lift_exhibit_payload(evidence_id, prior[3])
                signed = self._lock_approval(
                    approval_request_id, actor_id=actor_id, operation=LIFT_EXHIBIT,
                    case_id=case_id, payload=payload)
                refusal = _approver_refusal(
                    signed, approver,
                    approver is not None
                    and _ceiling_dominates(approver.ceiling, prior[4], prior[5]))
                if refusal:
                    raise _LiftRefused(refusal)
                ApprovalService(self._c).consume(
                    approval_request_id, actor_id=actor_id,
                    operation="legal_hold.lift_exhibit", case_id=case_id,
                    payload=payload)
                cur = self._c.execute(
                    "UPDATE core.evidence SET legal_hold = false, legal_hold_reason = NULL "
                    "WHERE id = %s AND purged_at IS NULL", (evidence_id,))
                if cur.rowcount != 1:
                    raise RetentionError(
                        "no such exhibit, or it has been destroyed, so no legal "
                        "hold was placed or lifted")
                self._audit(case_id, actor_id, "LEGAL_HOLD_LIFTED",
                            {"evidence_id": str(evidence_id), "reason": reason,
                             "prior_on": True, "prior_reason": prior[2],
                             **signed.detail()},
                            object_type="evidence", object_id=evidence_id)
        except _LiftRefused as refused:
            self._lift_refused(case_id, actor_id, reason, refused.refusal,
                               object_type="evidence", object_id=evidence_id,
                               approval_request_id=approval_request_id)
            if refused.refusal == "no_approval":
                raise RetentionError(LIFT_TAKES_TWO) from None
            raise RetentionConflict(_SECOND_PERSON_GONE) from None
        except ApprovalError as exc:
            self._lift_refused(case_id, actor_id, reason, "approval_unusable",
                               object_type="evidence", object_id=evidence_id,
                               approval_request_id=approval_request_id)
            raise RetentionConflict(str(exc)) from exc

    def _lift_refused(self, case_id: UUID | None, actor_id: UUID, reason: str,
                      refusal: str, *, object_type: str, object_id: UUID,
                      approval_request_id: UUID | None, stage: str = "spend") -> None:
        """LEGAL_HOLD_LIFT_REFUSED (DENIED), written after the lift's transaction has rolled back, so it
        survives: an attempt to release a hold is what an officer looks for. `refusal` says why, `stage`
        whether the lift was refused when it was asked for (`request`) or when it was spent (`spend`), and
        nothing in it names what lies above anybody."""
        detail = {f"{object_type}_id": str(object_id), "scope": object_type,
                  "reason": reason, "refusal": refusal, "stage": stage}
        if approval_request_id is not None:
            detail["approval_request_id"] = str(approval_request_id)
        self._audit(case_id, actor_id, "LEGAL_HOLD_LIFT_REFUSED", detail,
                    outcome="DENIED", object_type=object_type, object_id=object_id)

    def set_case_legal_hold(self, case_id: UUID, *, actor_id: UUID,
                            on: bool, reason: str | None,
                            lifter_ceiling: tuple | None = None,
                            document_ceiling: tuple | None = None,
                            approval_request_id: UUID | None = None,
                            approver: LiftApprover | None = None) -> dict:
        """Hold, or release, everything a case governs: its exhibits (those lodged later too), the ingest
        records attached to it, its lookups, answers and batches, its samples, and the collected documents it
        cites. Every leg of the purge already reads `core.case.legal_hold`.

        A reason is required both ways, the audit keeps the one replaced, and the row is locked first, so a hold
        sent while a purge of the case runs waits for the exhibit the purge is destroying at that moment (each is
        claimed in a transaction of its own, holding the case row FOR SHARE) and every exhibit after that is read
        as held and kept. The exhibit already being destroyed is destroyed: a hold cannot reach back into a
        delete in flight.

        PLACING a hold is open to whoever holds `retention.manage` on the case: preservation never waits for a
        clearance. LIFTING one is what makes everything under it destroyable, so `lifter_ceiling`, the lifter's
        (clearance, compartments) on this case, must cover everything the case holds; with none given, or with
        anything above it, the hold stays and nothing is changed. Otherwise a lead cleared below an exhibit could
        release a court hold on it through the case. The refusal says the same thing whatever lies above the
        lifter, and names nothing of it.

        The collected documents the case cites are held only through the case, and carry labels of their own, so
        they count too. `document_ceiling` is the lifter's ceiling OUTSIDE this case (no case-scoped break-glass
        grant): a collected document is read under the account's own clearance, never the case's, so a grant
        scoped to this case must not let somebody release a document they cannot open. Left out it is the case
        ceiling, which can only be the wider of the two.

        Lifting takes two people as well (decision 229): the lifter spends a `legal_hold.lift_case` approval
        raised against the hold as it stands, and `approver`, the colleague who approved it, must still sign and
        still be cleared for everything the case holds (`_lift_case_hold`)."""
        reason = (reason or "").strip()
        if len(reason) < 5:
            raise RetentionError(
                "a legal hold has to say what it rests on, placed or lifted: "
                "a hold nobody can attribute is a hold nobody can lift")
        if not on:
            return self._lift_case_hold(
                case_id, actor_id=actor_id, reason=reason,
                lifter_ceiling=lifter_ceiling, document_ceiling=document_ceiling,
                approval_request_id=approval_request_id, approver=approver)
        waited: dict[str, int] = {}
        with self._c.transaction():
            # What the case has had destroyed, counted before the wait and again once the lock is ours: the
            # difference is what a purge destroyed while this hold stood behind it.
            before = self._destroyed_so_far(case_id, lifter_ceiling)
            prior = self._c.execute(
                """SELECT legal_hold, legal_hold_reason FROM core."case"
                    WHERE id = %s FOR UPDATE""", (case_id,)).fetchone()
            if prior is None:
                raise RetentionNotFound("no such case")
            after = self._destroyed_so_far(case_id, lifter_ceiling)
            waited = {kind: after[kind] - before[kind] for kind in after
                      if after[kind] > before[kind]}
            self._c.execute(
                """UPDATE core."case" SET legal_hold = true, legal_hold_reason = %s
                    WHERE id = %s""", (reason, case_id))
            detail = {"case_id": str(case_id), "scope": "case",
                      "reason": reason, "prior_on": bool(prior[0]),
                      "prior_reason": prior[1]}
            if waited:
                detail["destroyed_while_waiting"] = waited
            self._audit(case_id, actor_id, "LEGAL_HOLD_APPLIED",
                        detail, object_type="case", object_id=case_id)
        out = {"case_id": str(case_id), "legal_hold": True,
               "legal_hold_reason": reason}
        if waited:
            out["destroyed_while_waiting"] = {**waited,
                                              "total": sum(waited.values())}
            out["notice"] = _waited_sentence(waited)
        return out

    def _lift_case_hold(self, case_id: UUID, *, actor_id: UUID, reason: str,
                        lifter_ceiling: tuple | None, document_ceiling: tuple | None,
                        approval_request_id: UUID | None,
                        approver: LiftApprover | None) -> dict:
        """The lift of a case's hold, in one transaction, as an exhibit's is (`_lift_exhibit_hold`): the case
        row locked FOR UPDATE, the lifter's cover of everything the case holds, the approval checked and locked
        for the hold as it stands, the colleague who approved it judged against the same material as it is now
        (material lodged since they approved counts), then the approval consumed, the hold written off and the
        lift audited with who asked and who approved. A refusal rolls the transaction back, leaves the approval
        unspent and is recorded afterwards as LEGAL_HOLD_LIFT_REFUSED (DENIED, stage `spend`). The database
        refuses the write without the approval as well (migration case_hold_lift_two_people)."""
        from noctornal_api.approvals import (
            LIFT_CASE,
            ApprovalError,
            ApprovalService,
            lift_case_payload,
        )

        try:
            with self._c.transaction():
                prior = self._c.execute(
                    """SELECT legal_hold, legal_hold_reason, legal_hold_epoch
                         FROM core."case" WHERE id = %s FOR UPDATE""",
                    (case_id,)).fetchone()
                if prior is None:
                    raise RetentionNotFound("no such case")
                if not prior[0]:
                    raise RetentionConflict(_NOT_HELD_CASE)
                if not self._ceiling_covers_case(case_id, lifter_ceiling,
                                                 document_ceiling):
                    raise _LiftRefused("lifter_below_material")
                if approval_request_id is None:
                    raise _LiftRefused("no_approval")
                payload = lift_case_payload(prior[2])
                signed = self._lock_approval(
                    approval_request_id, actor_id=actor_id, operation=LIFT_CASE,
                    case_id=case_id, payload=payload)
                refusal = _approver_refusal(
                    signed, approver,
                    approver is not None and self._ceiling_covers_case(
                        case_id, approver.ceiling, approver.document_ceiling))
                if refusal:
                    raise _LiftRefused(refusal)
                ApprovalService(self._c).consume(
                    approval_request_id, actor_id=actor_id,
                    operation="legal_hold.lift_case", case_id=case_id,
                    payload=payload)
                self._c.execute(
                    """UPDATE core."case" SET legal_hold = false, legal_hold_reason = NULL
                        WHERE id = %s""", (case_id,))
                self._audit(case_id, actor_id, "LEGAL_HOLD_LIFTED",
                            {"case_id": str(case_id), "scope": "case",
                             "reason": reason, "prior_on": True,
                             "prior_reason": prior[1], **signed.detail()},
                            object_type="case", object_id=case_id)
        except _LiftRefused as refused:
            self._lift_refused(case_id, actor_id, reason, refused.refusal,
                               object_type="case", object_id=case_id,
                               approval_request_id=approval_request_id)
            if refused.refusal == "lifter_below_material":
                raise RetentionError(self._lift_refusal(case_id)) from None
            if refused.refusal == "no_approval":
                raise RetentionError(LIFT_TAKES_TWO) from None
            raise RetentionConflict(_SECOND_PERSON_GONE) from None
        except ApprovalError as exc:
            self._lift_refused(case_id, actor_id, reason, "approval_unusable",
                               object_type="case", object_id=case_id,
                               approval_request_id=approval_request_id)
            raise RetentionConflict(str(exc)) from exc
        return {"case_id": str(case_id), "legal_hold": False,
                "legal_hold_reason": None}

    def case_lift_request(self, case_id: UUID, *, actor_id: UUID, justification: str,
                          lifter_ceiling: tuple | None,
                          document_ceiling: tuple | None = None) -> dict:
        """What a request for a case lift's second signature is raised against (decision 229): the hold as it
        stands (`epoch`) and the labels of everything it governs (`classification`, `compartments`), which the
        signers' notice is labelled at. Only somebody who could lift the hold may ask, so a lifter below the
        material is refused here as the lift would refuse them, in `_lift_refusal`'s words, and the attempt is
        recorded (LEGAL_HOLD_LIFT_REFUSED, DENIED, stage `request`). Read on this service's connection, a
        system connection: what lies above the lifter is exactly what has to be seen."""
        row = self._c.execute(
            'SELECT legal_hold, legal_hold_epoch FROM core."case" WHERE id = %s',
            (case_id,)).fetchone()
        if row is None:
            raise RetentionNotFound("no such case")
        if not row[0]:
            raise RetentionConflict(_NOT_HELD_CASE)
        if not self._ceiling_covers_case(case_id, lifter_ceiling, document_ceiling):
            self._lift_refused(case_id, actor_id, justification.strip(),
                               "lifter_below_material", object_type="case",
                               object_id=case_id, approval_request_id=None,
                               stage="request")
            raise RetentionError(self._lift_refusal(case_id))
        classification, compartments = self.case_material_labels(case_id)
        return {"epoch": int(row[1]), "classification": classification,
                "compartments": compartments}

    def _destroyed_so_far(self, case_id: UUID, ceiling: tuple | None
                          ) -> dict[str, int]:
        """How many objects of each kind a case governs have been destroyed
        so far, over the ones within `ceiling` (the caller's own labels; all
        of them when none is given): an answer to a caller is made of what
        that caller may know of, and says nothing of the rest. A sample counts
        once it has left the working store (REJECTED), which is where a
        purge takes it. Batches carry no labels."""
        if ceiling is None:
            clearance, held, every = "RED", [], True
        else:
            (clearance, held), every = _ceiling_parts(ceiling), False

        def labelled(alias: str, *, compartments: bool = True) -> str:
            within = f"{alias}.classification <= %(l)s::core.tlp"
            if compartments:
                within += f" AND {alias}.compartments <@ %(h)s::text[]"
            return f"(%(all)s OR ({within}))"

        row = self._c.execute(
            f"""SELECT
                  (SELECT count(*) FROM core.evidence e
                    WHERE e.case_id = %(c)s AND e.purged_at IS NOT NULL
                      AND {labelled('e')}),
                  (SELECT count(*) FROM ingest.record r
                    WHERE r.case_id = %(c)s AND r.purged_at IS NOT NULL
                      AND {labelled('r')}),
                  (SELECT count(*) FROM ingest.lookup k
                    WHERE k.case_id = %(c)s AND k.purged_at IS NOT NULL
                      AND {labelled('k', compartments=False)}),
                  (SELECT count(*) FROM ingest.lookup_result k
                    WHERE k.case_id = %(c)s AND k.purged_at IS NOT NULL
                      AND {labelled('k', compartments=False)}),
                  (SELECT count(*) FROM ingest.lookup_batch b
                    WHERE b.case_id = %(c)s AND b.purged_at IS NOT NULL),
                  (SELECT count(*) FROM lab.sample s
                    WHERE s.case_id = %(c)s AND s.state = 'REJECTED'
                      AND {labelled('s')})""",
            {"c": case_id, "l": clearance, "h": held, "all": every}).fetchone()
        return dict(zip(WAITED_KINDS, row, strict=True))

    def _lift_refusal(self, case_id: UUID) -> str:
        """What a refused lift says. Under NONE (0030) it says nothing about why: "cleared for everything the
        case holds" tells a lead that something above them exists, which that case has chosen not to say. Under
        PRESENCE and COUNT it says the lead is not cleared for everything the case holds. A mode that cannot be
        read is NONE."""
        row = self._c.execute(
            "SELECT withheld_disclosure FROM iam.case_facts(%s)",
            (case_id,)).fetchone()
        if row is None or row[0] == "NONE":
            return ("the hold was not lifted and stays in force. Nothing was "
                    "changed. If it should be lifted, ask the person who "
                    "placed it or the case's owner.")
        return ("a case-level hold is lifted only by somebody cleared for "
                "everything the case holds, and you are not. The hold "
                "stays; ask a colleague cleared for the whole case. "
                "Nothing was changed.")

    def _ceiling_covers_case(self, case_id: UUID, ceiling: tuple | None,
                             document_ceiling: tuple | None = None) -> bool:
        """Whether a (clearance, compartments) ceiling covers every live exhibit, ingest record, sample, lookup
        and lookup answer the case holds, and `document_ceiling` (the ceiling when none is given) every live
        collected document it cites. Read on the connection this service runs on, which is a system connection:
        the point is to see what is above the lifter. No ceiling is False (fail closed).

        Documents count, or a lead cleared below a RED document could lift the case hold alone and the
        deployment-wide document sweep could then destroy it. A document counts when the case cites it through
        any registered citation (`_citations_sql`, the one list the hold predicate reads) or cites another
        version of it: a citation of any version holds them all (`_versions_sql`). Cited and not above the
        ceiling, or already purged, is not counted. The items are `case_material_sql`'s."""
        if ceiling is None:
            return False
        clearance, held = _ceiling_parts(ceiling)
        doc_clearance, doc_held = (
            (clearance, held) if document_ceiling is None
            else _ceiling_parts(document_ceiling))
        above = self._c.execute(
            f"""SELECT count(*) FROM ({case_material_sql('%(c)s')}) m
                 WHERE CASE WHEN m.outside
                            THEN m.classification > %(dl)s::core.tlp
                                 OR NOT m.compartments <@ %(dh)s::text[]
                            ELSE m.classification > %(l)s::core.tlp
                                 OR NOT m.compartments <@ %(h)s::text[] END""",
            {"c": case_id, "l": clearance, "h": held,
             "dl": doc_clearance, "dh": doc_held}).fetchone()[0]
        return above == 0

    def ceiling_covers(self, case_id: UUID, ceiling: tuple | None,
                       document_ceiling: tuple | None = None) -> bool:
        """`_ceiling_covers_case` for a reader of a case's lift request (decision 229): whether the request
        is theirs to read and sign. The answer is yes or no and never what lies above them."""
        return self._ceiling_covers_case(case_id, ceiling, document_ceiling)

    def case_material_labels(self, case_id: UUID) -> tuple[str | None, list[str]]:
        """The highest classification, and every compartment, of what a case's hold governs
        (`case_material_sql`): the labels a request for its lift is notified at, so no signer below any
        of it is sent the justification. None for a case that governs nothing."""
        row = self._c.execute(
            f"""WITH m AS ({case_material_sql('%(c)s')})
                SELECT (SELECT max(m.classification)::text FROM m),
                       ARRAY(SELECT DISTINCT x FROM m, unnest(m.compartments) AS x
                              ORDER BY x)""", {"c": case_id}).fetchone()
        return row[0], list(row[1] or [])
