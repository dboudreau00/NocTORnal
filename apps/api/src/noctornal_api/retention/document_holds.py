"""Legal holds on collected documents, and their two-person lifts."""
from __future__ import annotations

from uuid import UUID

from noctornal_api.retention.core import RetentionConflict, RetentionError, RetentionNotFound
from noctornal_api.retention.lifts import (
    LIFT_TAKES_TWO,
    LiftApprover,
    _LiftRefused,
    _NOT_HELD_DOCUMENT,
    _SECOND_PERSON_GONE,
    _approver_refusal,
)
from noctornal_api.retention.sql import _ceiling_parts, document_chain_sql


class DocumentHoldsMixin:
    def set_document_legal_hold(self, document_id: UUID, *, actor_id: UUID,
                                on: bool, reason: str | None, clearance: str,
                                compartments: frozenset[str] = frozenset(),
                                approval_request_id: UUID | None = None,
                                approver: LiftApprover | None = None) -> dict:
        """A hold a person places on a collected document, and every earlier version of it. The named document
        must be unpurged and within the caller's labels, on its own label, its source's and its compartments, or
        it is RetentionNotFound (a 404 indistinguishable from a missing id): a document the caller may not see is
        not merely hidden but unholdable. When any version is above the caller, nothing is written (409): labels
        gate writes too. Placing OR lifting needs a reason, and the audit keeps the prior reason and placer.

        Every version is locked FOR UPDATE, in the purge's order, BEFORE the named document is read and before
        anything is written. A hold that waited on a purge's version locks would otherwise write, and report, a
        hold on the row the purge had just destroyed. Read after the wait, a destroyed document is the same 404
        as a missing one, and only unpurged versions are written or counted.

        Placing is one person's act. Lifting takes two (decision 229): the lifter spends a
        `legal_hold.lift_document` approval raised against the versions held as they stand, and `approver`, the
        colleague who approved it, must still hold retention.manage and collection.read and still be cleared for
        every version and the source (`_lift_document_hold`)."""
        reason = (reason or "").strip()
        if len(reason) < 5:
            raise RetentionError(
                "a legal hold has to say what it rests on: a hold nobody can "
                "attribute is a hold nobody can lift")
        held = sorted(compartments)
        if not on:
            return self._lift_document_hold(
                document_id, actor_id=actor_id, reason=reason, clearance=clearance,
                held=held, approval_request_id=approval_request_id, approver=approver)
        with self._c.transaction():
            return self._document_hold_locked(
                document_id, actor_id=actor_id, reason=reason,
                clearance=clearance, held=held)

    def _document_chain_locked(self, document_id: UUID, *, clearance: str,
                               held: list[str]) -> tuple:
        """Every version of a document locked, and the caller's labels checked against the named document, its
        source and every version (`set_document_legal_hold`): RetentionNotFound for a document they may not
        see, RetentionConflict for a version above them. Returns (source_id, external_id, prior_on,
        prior_reason, prior_placed_by) of the named document."""
        # The versions this caller could write, locked: the compartments are the reader's, and a version outside
        # them is left unlocked because the count below refuses the whole write over it. Nothing is returned from
        # here; the label checks below decide what the caller is told.
        self._c.execute(
            """SELECT v.id FROM collect.document v
                WHERE v.compartments <@ %(held)s::text[]
                  AND (v.id = %(id)s
                       OR EXISTS (SELECT 1 FROM collect.document d
                                   WHERE d.id = %(id)s
                                     AND d.external_id IS NOT NULL
                                     AND d.compartments <@ %(held)s::text[]
                                     AND v.source_id = d.source_id
                                     AND v.external_id = d.external_id))
                ORDER BY v.id FOR UPDATE""", {"id": document_id, "held": held})
        row = self._c.execute(
            """SELECT d.id, d.source_id, d.external_id, d.legal_hold,
                      d.legal_hold_reason, d.legal_hold_by
                 FROM collect.document d
                 JOIN collect.source s ON s.id = d.source_id
                WHERE d.id = %s AND d.purged_at IS NULL
                  AND d.classification <= %s::core.tlp
                  AND s.classification <= %s::core.tlp
                  AND d.compartments <@ %s::text[]
                  AND s.compartments <@ %s::text[]""",
            (document_id, clearance, clearance, held, held)).fetchone()
        if row is None:
            raise RetentionNotFound(
                "no such document, or it is above your clearance")
        _id, source_id, external_id, prior_on, prior_reason, prior_by = row
        counts = self._c.execute(
            """SELECT count(*),
                      count(*) FILTER (WHERE v.classification <= %s::core.tlp
                                         AND v.compartments <@ %s::text[])
                 FROM collect.document v
                WHERE v.purged_at IS NULL
                  AND ((%s::text IS NULL AND v.id = %s)
                       OR (%s::text IS NOT NULL AND v.source_id = %s
                           AND v.external_id = %s))""",
            (clearance, held, external_id, document_id, external_id,
             source_id, external_id)).fetchone()
        if counts[0] != counts[1]:
            raise RetentionConflict(
                "An earlier version of this document is above your clearance, "
                "so somebody cleared for it places or lifts the hold.")
        return source_id, external_id, prior_on, prior_reason, prior_by

    def _document_hold_locked(self, document_id: UUID, *, actor_id: UUID,
                              reason: str, clearance: str,
                              held: list[str]) -> dict:
        """A document's hold placed on every live version within the caller's labels (all of them, once
        `_document_chain_locked` has refused a version above the caller)."""
        source_id, external_id, prior_on, prior_reason, prior_by = (
            self._document_chain_locked(document_id, clearance=clearance, held=held))
        written = self._c.execute(
            """UPDATE collect.document v
                  SET legal_hold = true, legal_hold_reason = %s, legal_hold_by = %s
                WHERE ((%s::text IS NULL AND v.id = %s)
                       OR (%s::text IS NOT NULL AND v.source_id = %s
                           AND v.external_id = %s))
                  AND v.purged_at IS NULL
                  AND v.classification <= %s::core.tlp
                  AND v.compartments <@ %s::text[]""",
            (reason, actor_id, external_id, document_id, external_id, source_id,
             external_id, clearance, held)).rowcount
        self._audit_document(actor_id, "LEGAL_HOLD_APPLIED", document_id, {
            "document_id": str(document_id), "versions": written, "reason": reason,
            "prior_reason": prior_reason,
            "prior_placed_by": str(prior_by) if prior_by else None,
            "prior_on": bool(prior_on)})
        return {"document_id": str(document_id), "legal_hold": True,
                "legal_hold_reason": reason, "versions": written}

    def _held_versions(self, document_id: UUID, source_id: UUID,
                       external_id: str | None) -> dict[str, int]:
        """{version id: hold epoch} of the live versions of a document under a hold of their own, read under
        the chain's locks: what a lift releases, and what its approval is bound to."""
        return {str(r[0]): int(r[1]) for r in self._c.execute(
            """SELECT v.id, v.legal_hold_epoch FROM collect.document v
                WHERE ((%s::text IS NULL AND v.id = %s)
                       OR (%s::text IS NOT NULL AND v.source_id = %s
                           AND v.external_id = %s))
                  AND v.purged_at IS NULL AND v.legal_hold
                ORDER BY v.id""",
            (external_id, document_id, external_id, source_id, external_id)).fetchall()}

    def _lift_document_hold(self, document_id: UUID, *, actor_id: UUID, reason: str,
                            clearance: str, held: list[str],
                            approval_request_id: UUID | None,
                            approver: LiftApprover | None) -> dict:
        """The lift of a document's hold, in one transaction, as an exhibit's is (`_lift_exhibit_hold`): every
        version locked and the lifter's labels checked as for placing, the approval checked and locked for the
        versions held as they stand (their ids and epochs), the colleague who approved it judged against every
        version and the source as they are now, then the approval consumed, the hold written off every held
        version and the lift audited with who asked and who approved. A refusal rolls the transaction back,
        leaves the approval unspent and is recorded afterwards as LEGAL_HOLD_LIFT_REFUSED (DENIED, stage
        `spend`). The database refuses the write without the approval as well (migration
        document_hold_lift_two_people)."""
        from noctornal_api.approvals import (
            LIFT_DOCUMENT,
            ApprovalError,
            ApprovalService,
            lift_document_payload,
        )

        try:
            with self._c.transaction():
                source_id, external_id, _on, prior_reason, prior_by = (
                    self._document_chain_locked(document_id, clearance=clearance,
                                                held=held))
                versions = self._held_versions(document_id, source_id, external_id)
                if not versions:
                    raise RetentionConflict(_NOT_HELD_DOCUMENT)
                if approval_request_id is None:
                    raise _LiftRefused("no_approval")
                payload = lift_document_payload(document_id, versions)
                signed = self._lock_approval(
                    approval_request_id, actor_id=actor_id, operation=LIFT_DOCUMENT,
                    case_id=None, payload=payload)
                refusal = _approver_refusal(
                    signed, approver,
                    approver is not None
                    and self.document_chain_within(document_id, approver.document_ceiling))
                if refusal:
                    raise _LiftRefused(refusal)
                ApprovalService(self._c).consume(
                    approval_request_id, actor_id=actor_id,
                    operation="legal_hold.lift_document", case_id=None,
                    payload=payload)
                written = self._c.execute(
                    """UPDATE collect.document
                          SET legal_hold = false, legal_hold_reason = NULL,
                              legal_hold_by = %s
                        WHERE id = ANY(%s::uuid[])""",
                    (actor_id, sorted(versions))).rowcount
                self._audit_document(actor_id, "LEGAL_HOLD_LIFTED", document_id, {
                    "document_id": str(document_id), "versions": written,
                    "reason": reason, "prior_reason": prior_reason,
                    "prior_placed_by": str(prior_by) if prior_by else None,
                    "prior_on": True, **signed.detail()})
        except _LiftRefused as refused:
            self._lift_refused(None, actor_id, reason, refused.refusal,
                               object_type="document", object_id=document_id,
                               approval_request_id=approval_request_id)
            if refused.refusal == "no_approval":
                raise RetentionError(LIFT_TAKES_TWO) from None
            raise RetentionConflict(_SECOND_PERSON_GONE) from None
        except ApprovalError as exc:
            self._lift_refused(None, actor_id, reason, "approval_unusable",
                               object_type="document", object_id=document_id,
                               approval_request_id=approval_request_id)
            raise RetentionConflict(str(exc)) from exc
        return {"document_id": str(document_id), "legal_hold": False,
                "legal_hold_reason": None, "versions": written}

    def document_lift_request(self, document_id: UUID, *, clearance: str,
                              compartments: frozenset[str] = frozenset()) -> dict:
        """What a request for a document lift's second signature is raised against (decision 229): its
        payload (the document and every held version's epoch) and the labels of every version and the source,
        which the signers' notice is labelled at. Only somebody who could lift the hold may ask, so the
        requester's labels are checked as the hold's own route checks them: RetentionNotFound for a document
        they may not see, RetentionConflict for a version above them or for nothing held."""
        from noctornal_api.approvals import lift_document_payload

        held = sorted(compartments)
        with self._c.transaction():
            source_id, external_id, *_prior = self._document_chain_locked(
                document_id, clearance=clearance, held=held)
            versions = self._held_versions(document_id, source_id, external_id)
        if not versions:
            raise RetentionConflict(_NOT_HELD_DOCUMENT)
        classification, labels = self.document_chain_labels(document_id)
        return {"payload": lift_document_payload(document_id, versions),
                "classification": classification, "compartments": labels}

    def document_held_versions(self, document_id) -> dict[str, int]:
        """{version id: hold epoch} of every live version of a document under a hold of its own, read
        without locking: what a request to lift its hold as it stands would be bound to."""
        row = self._c.execute(
            "SELECT source_id, external_id FROM collect.document WHERE id = %s",
            (document_id,)).fetchone()
        return {} if row is None else self._held_versions(document_id, row[0], row[1])

    def document_chain_labels(self, document_id: UUID) -> tuple[str | None, list[str]]:
        """The highest classification, and every compartment, of a document's live versions and its source
        (`document_chain_sql`)."""
        row = self._c.execute(
            f"""WITH m AS ({document_chain_sql('%(d)s')})
                SELECT (SELECT max(m.classification)::text FROM m),
                       ARRAY(SELECT DISTINCT x FROM m, unnest(m.compartments) AS x
                              ORDER BY x)""", {"d": document_id}).fetchone()
        return row[0], list(row[1] or [])

    def document_chain_within(self, document_id: UUID, ceiling: tuple | None) -> bool:
        """Whether a (clearance, compartments) ceiling admits every live version of a document and its
        source (`document_chain_sql`). No ceiling, an unreadable one or a document that is not there admits
        nothing: it fails closed."""
        if ceiling is None:
            return False
        clearance, held = _ceiling_parts(ceiling)
        row = self._c.execute(
            f"""SELECT count(*),
                       count(*) FILTER (WHERE m.classification > %(l)s::core.tlp
                                           OR NOT m.compartments <@ %(h)s::text[])
                  FROM ({document_chain_sql('%(d)s')}) m""",
            {"d": document_id, "l": clearance, "h": held}).fetchone()
        return row[0] > 0 and row[1] == 0
