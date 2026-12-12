"""The purge drivers: scheduled and out-of-schedule purge, samples and lookups."""
from __future__ import annotations

from datetime import datetime, timezone
from uuid import UUID

from noctornal_api.evidence import lock_exhibit_objects
from noctornal_api.retention.core import (
    MAX_OUT_OF_SCHEDULE,
    RetentionConflict,
    RetentionError,
    STORAGE_DELETED,
    STORAGE_NA,
    _no_longer_due_warning,
)
from noctornal_api.retention.lifts import (
    LiftApprover,
    _LiftRefused,
    _PURGE_SECOND_PERSON_GONE,
    _Signed,
    _approver_refusal,
    _ceiling_dominates,
)
from noctornal_api.retention.models import PurgeResult
from noctornal_api.retention.sql import _NO_DOCUMENT_RAW_STORE
from noctornal_api.wording import agree, count_of


class PurgeMixin:
    def purge_due(self, *, actor_id: UUID, authority: str,
                  case_id: UUID | None = None,
                  as_of: datetime | None = None,
                  dry_run: bool = False,
                  kinds: frozenset[str] | None = None,
                  unattached_only: bool = False) -> PurgeResult:
        """Destroy what is expired and not held, and write the tombstone.

        `authority` is mandatory and free text: the schedule, the policy reference, the instruction. A
        destruction whose authority nobody recorded cannot be defended later, and "the job ran" is not an
        authority.

        `kinds` narrows the sweep to the named `DueItem.object_type` values and nothing else; None, the default,
        is every family. It exists for `retention_sweep.py`, which must reach collected documents (the one
        family no case-scoped route can) without also destroying every case's exhibits under a tombstone that
        names no case.

        `unattached_only` is the same sweep's other half: a record attached to a case is that case's, with its
        clock and its hold, and a deployment-wide run must not reach it, so only what no case governs is
        considered (`due`). Dead letters and the records attached to no case are in that set; both carry a clock
        and neither can be held.

        The exhibits go first, each in a transaction of its own that marks it destroyed as soon as the store has
        deleted it, and the tombstone for the batch is written after them in another: the store's delete cannot
        be rolled back, so nothing that fails later may take a mark back. The documents, records, dead letters
        and lookups then share one transaction, in which every case they belong to has its hold read again under
        a share lock.
        """
        if not authority or not authority.strip():
            raise RetentionError(
                "a purge has to record its authority: the tombstone is the "
                "only thing that survives, and an unattributed destruction "
                "cannot be defended")

        result = PurgeResult()
        for category, rule in self.rules().items():
            if rule.is_placeholder:
                result.warnings.append(
                    f"retention for {category} is running on the placeholder "
                    f"period this software shipped with ({rule.retain_days} "
                    f"days) and has never been confirmed by a human. Confirm "
                    f"it on the Records pane, under Retention.")

        # A purge that reports `documents_purged: 0` without saying why would report a gap in the wiring as a
        # fact about the data. The collector sets `retain_until` at insert, and only for a document whose adapter
        # keeps a clock and whose category has a retention rule; RSS items and documents of an unruled category
        # have none, and a rule added later does not reach documents collected before it (a backfill is a
        # destruction decision, docs/17). Deliberately NOT derived here: that would arm a destruction path over
        # every document already collected, on the one code path whose mistakes are irreversible.
        unclocked = self._c.execute(
            "SELECT count(*) FROM collect.document "
            "WHERE purged_at IS NULL AND retain_until IS NULL").fetchone()[0]
        if unclocked:
            # Counts and pronouns agree rather than use a bracketed plural; every warning in this module is
            # printed to the operator verbatim.
            one = unclocked == 1
            result.warnings.append(
                f"{count_of(unclocked, 'collected document', 'collected documents')} "
                f"{agree(unclocked, 'has', 'have')} no retention clock (RSS "
                f"items, and documents whose category has no retention "
                f"rule), so {'it is' if one else 'they are'} invisible to "
                f"this sweep and never {agree(unclocked, 'expires', 'expire')}. "
                f"`documents_purged` counts only documents that have a "
                f"clock.")

        # One instant for the sweep and for every recheck of it under the locks, so an item is not due at
        # one and not at the other only because the clock moved.
        as_of = as_of or datetime.now(timezone.utc)
        items = self.due(case_id=case_id, as_of=as_of,
                         unattached_only=unattached_only)
        if kinds is not None:
            items = [i for i in items if i.object_type in kinds]
        actionable = [i for i in items if not i.held]
        result.held_back = sum(1 for i in items
                               if i.held and i.object_type != "document")
        result.count("held_back", [(i.object_type, i.object_id) for i in items
                                   if i.held and i.object_type != "document"])
        if case_id is None:
            # From its own count, not from the LIMITed list.
            result.held_back += self._held_document_count(as_of)

        evidence_ids = [i.object_id for i in actionable
                        if i.object_type == "evidence"]
        document_ids = [i.object_id for i in actionable
                        if i.object_type == "document"]
        record_ids = [i.object_id for i in actionable
                      if i.object_type == "ingest_record"]
        dead_ids = [i.object_id for i in actionable
                    if i.object_type == "dead_letter"]
        # Lookups, their answers and batches.
        lookup_ids = [i.object_id for i in actionable if i.object_type == "lookup"]
        result_ids = [i.object_id for i in actionable
                      if i.object_type == "lookup_result"]
        batch_ids = [i.object_id for i in actionable
                     if i.object_type == "lookup_batch"]
        sample_ids = [i.object_id for i in actionable
                      if i.object_type == "sample"]
        touched = ([case_id] if case_id else
                   [i.case_id for i in actionable if i.case_id is not None])

        if dry_run:
            # The counts are the whole point of a dry run: it does the full sweep and reports the figures, so a
            # preview of twelve exhibits about to be destroyed differs from a preview of a case with nothing due.
            # `dry_run` defaults to TRUE because destruction by default is what the router is designed against.
            result.evidence_purged = len(evidence_ids)
            result.documents_purged = len(document_ids)
            result.records_purged = len(record_ids)
            result.dead_letters_purged = len(dead_ids)
            # The dry run counts lookups and says what Jira keeps.
            result.lookups_purged = len(lookup_ids)
            result.lookup_results_purged = len(result_ids)
            result.lookup_batches_purged = len(batch_ids)
            result.samples_purged = len(sample_ids)
            self._jira_note(result, touched, actor_id=actor_id, dry_run=True)
            return result
        if not actionable:
            return result
        # BEFORE the transaction, and before the evidence leg asks the object store to delete anything: a
        # refusal from the document leg after `_purge_evidence` had deleted exhibit bytes in the same transaction
        # would roll back and unmark rows whose bytes were gone. Every due document is asked, held or not, so the
        # refusal cannot depend on a race it has not seen yet; the document leg keeps its own check under its
        # locks.
        if document_ids and self._document_raw is None:
            keyed = self._c.execute(
                """SELECT count(*) FROM collect.document
                    WHERE id = ANY(%s) AND body_html_key IS NOT NULL""",
                (document_ids,)).fetchone()[0]
            if keyed:
                raise RetentionError(_NO_DOCUMENT_RAW_STORE)

        # The exhibits first, each in a transaction of its own.
        if evidence_ids:
            self._purge_evidence_leg(evidence_ids, result, case_id=case_id,
                                     authority=authority, actor_id=actor_id,
                                     as_of=as_of)

        with self._c.transaction():
            # The case hold, read under a share lock on the case's row, for every case whose records, lookups or
            # samples this sweep is about to empty: a hold placed since the sweep keeps what the case clock
            # governs, and one placed after this waits for the purge to commit. Per case and not only for the
            # case a caller named, so a sweep that names none does not destroy what a hold committed since
            # `due()` read. The exhibits were claimed above, each reading its case's hold under its own locks.
            by_case = {i.object_id: i.case_id for i in actionable}
            clocked = (record_ids + lookup_ids + result_ids + batch_ids
                       + sample_ids)
            cases = ({case_id} if case_id is not None else
                     {by_case[i] for i in clocked if by_case.get(i) is not None})
            held_cases = {c for c in sorted(cases, key=str)
                          if self._case_held_now(c)}
            if held_cases:
                kept_ids = {i for i in clocked
                            if case_id in held_cases
                            or by_case.get(i) in held_cases}
                if kept_ids:
                    result.held_back += len(kept_ids)
                    kind_of = {i.object_id: i.object_type for i in actionable}
                    result.count("held_back",
                                 [(kind_of[i], i) for i in kept_ids])
                    result.warn_about(
                        lambda n, _u: (
                            f"the case came under a legal hold between the "
                            f"sweep and the purge, so nothing it holds was "
                            f"destroyed ({count_of(n, 'item', 'items')} kept)."
                            if case_id is not None else
                            f"{count_of(n, 'item', 'items')} came "
                            f"under a case's legal hold between the sweep and "
                            f"the purge and {agree(n, 'was', 'were')} "
                            f"kept."),
                        kept_ids)
                record_ids = [i for i in record_ids if i not in kept_ids]
                sample_ids = [i for i in sample_ids if i not in kept_ids]
                lookup_ids = [i for i in lookup_ids if i not in kept_ids]
                result_ids = [i for i in result_ids if i not in kept_ids]
                batch_ids = [i for i in batch_ids if i not in kept_ids]
            # The case date, read again now that every case is held FOR SHARE: a date extended since the
            # sweep keeps what it governs, as a hold does, and one extended after this waits for the commit.
            later = self._no_longer_due(record_ids, lookup_ids, result_ids,
                                        batch_ids, sample_ids, as_of)
            if later:
                later_ids = [i for i in clocked if i in later]
                kind_of = {i.object_id: i.object_type for i in actionable}
                result.count("skipped", [(kind_of[i], i) for i in later_ids])
                result.warn_about(
                    lambda n, _u: _no_longer_due_warning(n, _u, "item", "items"),
                    later_ids)
                record_ids = [i for i in record_ids if i not in later]
                sample_ids = [i for i in sample_ids if i not in later]
                lookup_ids = [i for i in lookup_ids if i not in later]
                result_ids = [i for i in result_ids if i not in later]
                batch_ids = [i for i in batch_ids if i not in later]
            if document_ids:
                # The row survives; the CONTENT does not. Keeping the row lets a later question about coverage
                # be answered ("we held 40 documents from that source and destroyed them on this date") without
                # holding the documents. `body_text` is NOT NULL (0011), so it is emptied rather than nulled,
                # and `purged_at` marks it destroyed. The holds are rechecked under locks, the raw markup and
                # the identities of uninvolved people go with the content, and the tombstone says what happened
                # to the markup (`_purge_documents`).
                self._purge_documents(document_ids, authority=authority,
                                      actor_id=actor_id, result=result)
                # No `embedding = NULL`: migration 0094 drops that column. The vectors live in
                # collect.document_embedding, whose trigger deletes them in the purge's own transaction when
                # purged_at changes.

            # Ingest records. The PAYLOAD goes; the row stays, as for a document, so "we held 4,000 records from
            # that feed and destroyed them on this date" can be answered without holding them. The victim
            # credentials attached to the record go with it, or the payload is destroyed and the credential it
            # named is not.
            if record_ids:
                self._c.execute(
                    "DELETE FROM ingest.victim_credential "
                    "WHERE record_id = ANY(%s)", (record_ids,))
                self._c.execute(
                    """UPDATE ingest.record
                          SET purged_at = now(), payload = '{}'::jsonb,
                              priority_detail = '{}'::jsonb
                        WHERE id = ANY(%s)""", (record_ids,))
                result.records_purged = len(record_ids)
                result.count("records_purged", record_ids)
                self._stone(
                    result, case_id=case_id, object_type="ingest_record",
                    ids=record_ids, authority=authority, actor_id=actor_id,
                    rule="retention_rule", storage_outcome=STORAGE_NA)

            if dead_ids:
                # `raw_fragment` is NOT NULL (0033), so it is replaced rather than blanked, and `redacted` is set
                # true in the same statement, because migration 0040's CHECK is re-evaluated on every UPDATE and a
                # pre-redactor row would otherwise be the ONE thing a purge cannot destroy.
                self._c.execute(
                    """UPDATE ingest.dead_letter
                          SET purged_at = now(),
                              raw_fragment = '[purged on retention]',
                              error_detail = NULL,
                              redacted = true
                        WHERE id = ANY(%s)""", (dead_ids,))
                result.dead_letters_purged = len(dead_ids)
                result.count("dead_letters_purged", dead_ids)
                self._stone(
                    result, case_id=None, object_type="dead_letter",
                    ids=dead_ids, authority=authority, actor_id=actor_id,
                    rule="dead_letter[90d default]",
                    storage_outcome=STORAGE_NA)
            # Lookups, answers and batches are emptied, never deleted.
            self._purge_lookups(result, lookup_ids, result_ids, batch_ids,
                                case_id=case_id, authority=authority,
                                actor_id=actor_id)
        if sample_ids:
            # After the transaction, each sample in its own: the disposition is a network copy and delete, and
            # must not run while this purge's audit rows hold the chain's global lock.
            self._purge_samples(sample_ids, authority=authority,
                                actor_id=actor_id, case_id=case_id,
                                result=result, as_of=as_of)
        self._jira_note(result, touched, actor_id=actor_id, dry_run=False)
        return result

    def purge_out_of_schedule(self, *, actor_id: UUID, authority: str,
                              approval_request_id: UUID,
                              case_id: UUID,
                              evidence_ids: list[UUID],
                              approver: LiftApprover | None = None) -> PurgeResult:
        """Destroy specific exhibits BEFORE their retention expires.

        docs/08 requires dual control for this, and `evidence.purge` is an unconditional four-eyes operation
        (decision 44). The approval is consumed INSIDE this transaction: split them and a crash leaves either a
        spent approval with nothing destroyed, or a destruction with a reusable approval still outstanding. The
        second is the bad direction.

        The colleague who approved it is judged again when it is spent, as a hold lift's is: `approver` is
        them as the route reads them now, and they must still hold evidence.purge on the case and be cleared
        for every exhibit as it stands under the purge's locks, or nothing is destroyed, the approval stays
        unspent and the refusal is audited (DUAL_CONTROL_APPLY_REFUSED) where the rollback cannot take it.
        None judges nobody and refuses.
        """
        from noctornal_api.approvals import ApprovalError, ApprovalService, record_out_of_band

        if not evidence_ids:
            raise RetentionError("nothing selected")
        if len(evidence_ids) > MAX_OUT_OF_SCHEDULE:
            raise RetentionError(
                f"an out-of-schedule purge names at most {MAX_OUT_OF_SCHEDULE} "
                f"exhibits, because their rows stay locked while each is "
                f"destroyed. Split the destruction into several approvals.")
        held = self._c.execute(
            """SELECT count(*) FROM core.evidence e
                 JOIN core."case" c ON c.id = e.case_id
                WHERE e.id = ANY(%s) AND (e.legal_hold OR c.legal_hold)""",
            (evidence_ids,)).fetchone()[0]
        if held:
            # Checked BEFORE the approval is consumed, so a refused purge
            # does not also burn somebody's signature.
            raise RetentionError(
                f"{held} of the selected exhibits are under legal hold. A "
                f"hold overrides all deletion, everywhere. Lift the hold "
                f"first: that takes a written reason from somebody cleared "
                f"for the exhibit, and it is audited.")

        payload = {"case_id": str(case_id),
                   "evidence_ids": sorted(str(e) for e in evidence_ids),
                   "authority": authority.strip()}
        result = PurgeResult()
        try:
            with self._c.transaction():
                # The order matters. The rows and their case are locked and the holds reread before any byte is
                # destroyed, and a hold that arrived since the check above refuses the whole purge. The approval
                # is checked and locked without an audit row, the bytes go, and the spend and the tombstone, the
                # only audited writes, come last: an audit row holds the chain's global lock to COMMIT, so
                # spending first would make every audited write in the deployment wait out the store deletes. The
                # spend still commits with the destruction, and cannot fail once its row is locked.
                signed = self._lock_approval(approval_request_id, actor_id=actor_id,
                                             operation="evidence.purge",
                                             case_id=case_id, payload=payload)
                # The approver, judged against every exhibit's labels as they stand under the locks the
                # destruction takes (case rows, then exhibit rows, each in id order, as the claim takes them),
                # before any byte goes.
                labels = self._exhibit_labels_locked(evidence_ids)
                refusal = _approver_refusal(
                    signed, approver,
                    approver is not None and len(labels) == len(set(evidence_ids))
                    and all(_ceiling_dominates(approver.ceiling, cls, comps)
                            for cls, comps in labels))
                if refusal:
                    raise _LiftRefused(refusal)
                storage = self._purge_evidence(evidence_ids, refuse_held=True,
                                               actor_id=actor_id,
                                               rule="out-of-schedule")
                ApprovalService(self._c).consume(
                    approval_request_id, actor_id=actor_id,
                    operation="evidence.purge", case_id=case_id,
                    payload=payload)
                # Every count and every warning about an exhibit is registered against it, so the route can
                # answer a caller over only the exhibits they may know of: a warning names the storage key,
                # which carries the exhibit's digest.
                if storage.gone:
                    gone = set(storage.gone)
                    result.count("skipped", [("evidence", i) for i in storage.gone])
                    result.warn_about(
                        lambda n, _u: (
                            f"{count_of(n, 'exhibit was', 'exhibits were')} "
                            f"already destroyed by another purge and "
                            f"{agree(n, 'was', 'were')} skipped."),
                        storage.gone)
                    evidence_ids = [i for i in evidence_ids if i not in gone]
                result.evidence_purged = len(evidence_ids)
                result.count("evidence_purged", evidence_ids)
                # Refusal counts, not the batch size -- and on the one path
                # that writes an out-of-schedule tombstone, which is the
                # most consequential record this module produces.
                result.storage_locked = storage.locked
                result.storage_failed = storage.failed
                result.storage_deleted = storage.deleted
                result.count("storage_deleted", storage.deleted_ids)
                result.count("storage_locked", storage.locked_ids)
                result.count("storage_failed", storage.failed_ids)
                if len(storage.warning_about) == len(storage.warnings):
                    for text, about in zip(storage.warnings,
                                           storage.warning_about, strict=True):
                        result.warn_about(text, (about,))
                else:
                    result.warnings.extend(storage.warnings)
                if storage.locked or storage.failed:
                    # THIS PATH HAS NO NEXT SWEEP. `_purge_evidence` leaves a refused row unmarked, and
                    # `purge_due` tells the operator it stays due so the sweep after the lock expires finishes
                    # the job. That is false here: `due()` gates evidence on `case.retention_until <= now`, and an
                    # out-of-schedule purge is by definition of exhibits whose retention has NOT expired. So a
                    # court-ordered early destruction refused by a COMPLIANCE lock must say that every byte
                    # remains, the row is visible and on no sweep, and the four-eyes approval is spent.
                    def kept_warning(kept: int, total: int) -> str:
                        one = kept == 1
                        return (
                            f"{kept} of "
                            f"{count_of(total, 'exhibit', 'exhibits')} "
                            f"still {'has its' if one else 'have their'} "
                            f"bytes in the object store, so "
                            f"{'that row is' if one else 'those rows are'} NOT "
                            f"marked purged. Unlike the scheduled sweep, nothing "
                            f"will retry {'it' if one else 'them'}: `due()` "
                            f"returns only evidence whose case retention has "
                            f"expired, and this purge is out of schedule, so "
                            f"{'that exhibit is' if one else 'those exhibits are'} "
                            f"not due and will not come back due when the lock "
                            f"lifts. "
                            f"The four-eyes approval has been CONSUMED and "
                            f"cannot be reused: a second attempt needs a new "
                            f"one. A tombstone recording the refusal was "
                            f"written. Do not report this as a completed "
                            f"destruction.")
                    result.warn_about(
                        kept_warning,
                        storage.locked_ids + storage.failed_ids, evidence_ids)
                if evidence_ids:
                    self._evidence_tombstones(
                        result, storage, case_id=case_id, authority=authority,
                        actor_id=actor_id, rule="out-of-schedule",
                        approval_request_id=approval_request_id)
        except _LiftRefused as refused:
            record_out_of_band(
                self._c, action="DUAL_CONTROL_APPLY_REFUSED", actor_id=actor_id,
                object_type="approval_request", object_id=approval_request_id,
                case_id=case_id,
                detail={"reason": refused.refusal, "operation": "evidence.purge",
                        "approved_by": str(approver.user_id) if approver else None})
            raise RetentionConflict(_PURGE_SECOND_PERSON_GONE) from None
        except ApprovalError as exc:
            raise RetentionError(str(exc)) from exc
        # The early destruction most likely to follow a court order says what Jira keeps too.
        self._jira_note(result, [case_id], actor_id=actor_id, dry_run=False)
        return result

    def _lock_approval(self, request_id: UUID, *, actor_id: UUID,
                       operation: str, case_id: UUID | None,
                       payload: dict) -> _Signed:
        """An approval of `operation`, verified and locked FOR UPDATE without spending it, so nothing is
        destroyed or lifted on an approval that would then fail to spend, and no audit row (and so no chain
        lock) is written before the store deletes. A request that does not qualify is handed to `consume`,
        which refuses with its one sentence and records why on a connection of its own: this transaction has
        audited nothing yet. Returns who asked and who approved."""
        from noctornal_api.approvals import ApprovalService, payload_hash

        row = self._c.execute(
            """SELECT id, requested_by, decided_by, decided_at
                 FROM core.approval_request
                WHERE id = %s AND state = 'APPROVED' AND expires_at > now()
                  AND requested_by = %s AND operation = %s
                  AND case_id IS NOT DISTINCT FROM %s AND payload_hash = %s
                FOR UPDATE""",
            (request_id, actor_id, operation, case_id,
             payload_hash(operation, case_id, payload))).fetchone()
        if row is None:
            ApprovalService(self._c).consume(
                request_id, actor_id=actor_id, operation=operation,
                case_id=case_id, payload=payload)
            raise RetentionError("this approval cannot be used for this "
                                 "operation")
        return _Signed(id=row[0], requested_by=row[1], decided_by=row[2],
                       decided_at=row[3])

    def _purge_samples(self, sample_ids: list[UUID], *, authority: str,
                       actor_id: UUID, case_id: UUID | None,
                       result: PurgeResult, as_of: datetime) -> None:
        """An expired case's samples leave the working store the way this deployment disposes of a rejected
        sample (`NOCTORNAL_REJECTED_SAMPLE_DISPOSITION`: preserved under a legal hold by default, or destroyed),
        through `SampleService.reject`, the one path that disposes of a sample, which rereads every hold under
        the sample's row lock. Its refusal for a read-only case does not apply here: docs/11 names this purge as
        the way a closed case's material leaves. A sample that cannot be disposed of stays due and is named in a
        warning; one tombstone per disposition records the rest.

        The case's retention date is read again where the rejection checks the case's state, before anything
        moves and again under the sample's row lock (with the case row held FOR SHARE when the bytes are
        destroyed), so a date extended since the sweep keeps the sample."""
        from noctornal_api.samples import (
            DESTROY,
            SampleError,
            SampleService,
            rejected_sample_disposition,
        )

        class _NoLongerDue(SampleError):
            pass

        class _ForRetention(SampleService):
            def _refuse_if_case_read_only(self, sample_id):
                later = self._c.execute(
                    """SELECT 1 FROM lab.sample s JOIN core."case" c ON c.id = s.case_id
                        WHERE s.id = %s AND c.retention_until > %s::date""",
                    (sample_id, as_of)).fetchone()
                if later is not None:
                    raise _NoLongerDue("the case's retention date was extended")

        try:
            disposition = rejected_sample_disposition()
            if self._sample_stores is None:
                raise SampleError("no sample store is configured for this purge")
            storage, preservation = self._sample_stores()
        except Exception as exc:  # noqa: BLE001 - reported, and the samples stay due
            result.warn_about(
                # `exc` is unbound once this block ends, and the sentence is
                # said again later for a caller who may know of fewer.
                lambda n, _u, _why=str(exc): (
                    f"{count_of(n, 'sample', 'samples')} of this "
                    f"case {agree(n, 'is', 'are')} due and "
                    f"{agree(n, 'was', 'were')} not disposed of: "
                    f"{_why} {agree(n, 'It stays', 'They stay')} in "
                    f"the Lab and due, so the next purge tries again."),
                sample_ids)
            return
        service = _ForRetention(self._c, storage, preservation)
        reason = f"Retention purge under: {authority.strip()}"
        done: list[UUID] = []
        later: list[UUID] = []
        for sample_id in sample_ids:
            try:
                service.reject(sample_id, actor_id=actor_id, reason=reason,
                               purge_bytes=True)
            except _NoLongerDue:
                later.append(sample_id)
                continue
            except SampleError as exc:
                result.warn_about(
                    f"sample {sample_id} was not disposed of and stays due: "
                    f"{exc}", (sample_id,))
                continue
            done.append(sample_id)
        if later:
            result.count("skipped", [("sample", i) for i in later])
            result.warn_about(
                lambda n, _u: _no_longer_due_warning(n, _u, "sample", "samples"), later)
        result.samples_purged = len(done)
        result.count("samples_purged", done)
        if not done:
            return
        destroyed = disposition == DESTROY
        if not destroyed:
            result.warn_about(
                lambda n, _u: (
                    f"{count_of(n, 'sample was', 'samples were')} moved "
                    f"into the preservation store under a legal hold, as this "
                    f"deployment disposes of rejected samples: out of the Lab "
                    f"and no longer downloadable, but not destroyed."),
                done)
        self._stone(
            result, case_id=case_id, object_type="sample", ids=done,
            authority=authority, actor_id=actor_id,
            rule="case.retention_until",
            storage_outcome=STORAGE_DELETED if destroyed else STORAGE_NA)

    def _purge_lookups(self, result: PurgeResult, lookup_ids, result_ids, batch_ids,
                       *, case_id, authority: str, actor_id: UUID) -> None:
        """Lookups, answers and batches of an expired case. A lookup still waiting or queued is first cancelled,
        so an emptied row can never be sent; a SENDING row is left until it settles. Values, notes and bodies
        go; every row, fingerprint and attempt stays, with one tombstone per type."""
        if lookup_ids:
            self._c.execute(
                """UPDATE ingest.lookup SET state = 'CANCELLED', refusal = 'purged'
                    WHERE id = ANY(%s) AND state IN ('AWAITING_SIGNOFF', 'QUEUED')""",
                (lookup_ids,))
            done = self._c.execute(
                """UPDATE ingest.lookup
                      SET query_value = '',
                          authorisation_note = CASE WHEN authorisation_note IS NULL
                                                    THEN NULL ELSE '' END,
                          signoff_note = CASE WHEN signoff_note IS NULL THEN NULL
                                              ELSE '' END,
                          error_detail = NULL,
                          refusal = CASE WHEN refusal IS NULL THEN NULL
                                         ELSE 'purged' END,
                          purged_at = now()
                    WHERE id = ANY(%s) AND state <> 'SENDING' RETURNING id""",
                (lookup_ids,)).fetchall()
            ids = [r[0] for r in done]
            result.lookups_purged = len(ids)
            result.count("lookups_purged", ids)
            if ids:
                self._stone(
                    result, case_id=case_id, object_type="lookup", ids=ids,
                    authority=authority, actor_id=actor_id,
                    rule="case.retention_until", storage_outcome=STORAGE_NA)
        if result_ids:
            self._c.execute(
                """UPDATE ingest.lookup_result
                      SET raw_body = ''::bytea, summary = '{}'::jsonb,
                          interpret_error = NULL, purged_at = now()
                    WHERE id = ANY(%s)""", (result_ids,))
            result.lookup_results_purged = len(result_ids)
            result.count("lookup_results_purged", result_ids)
            self._stone(
                result, case_id=case_id, object_type="lookup_result",
                ids=result_ids, authority=authority, actor_id=actor_id,
                rule="case.retention_until", storage_outcome=STORAGE_NA)
        if batch_ids:
            self._c.execute(
                """UPDATE ingest.lookup_batch
                      SET note = '', cancel_reason = CASE WHEN cancel_reason IS NULL
                                                         THEN NULL ELSE '' END,
                          purged_at = now()
                    WHERE id = ANY(%s)""", (batch_ids,))
            result.lookup_batches_purged = len(batch_ids)
            result.count("lookup_batches_purged", batch_ids)
            self._stone(
                result, case_id=case_id, object_type="lookup_batch",
                ids=batch_ids, authority=authority, actor_id=actor_id,
                rule="case.retention_until", storage_outcome=STORAGE_NA)

    def _jira_note(self, result: PurgeResult, case_ids, *, actor_id: UUID,
                   dry_run: bool) -> None:
        """Jira issues outlive NocTORnal's retention. When the cases a purge touched have issues there, the purge
        says so (dry runs included) and a real purge records it."""
        from noctornal_api import jira
        note = jira.purge_note(self._c, case_ids, actor_id=actor_id, dry_run=dry_run)
        if note:
            result.warnings.append(note)

    def _exhibit_labels_locked(self, ids: list[UUID]) -> list[tuple[str, list[str]]]:
        """(classification, compartments) of each exhibit, read with its case row held FOR SHARE and its own
        row FOR UPDATE, in the order `_claim_for_destruction` takes them, so the labels cannot move before
        the caller's transaction ends. The exhibits' object locks come first, before any row lock (see
        `_claim_for_destruction`)."""
        wanted = sorted(set(ids))
        lock_exhibit_objects(self._c, wanted)
        self._c.execute(
            """SELECT c.id FROM core."case" c
                WHERE c.id IN (SELECT e.case_id FROM core.evidence e WHERE e.id = ANY(%s))
                ORDER BY c.id FOR SHARE""", (wanted,))
        return [(r[0], list(r[1] or [])) for r in self._c.execute(
            """SELECT classification::text, compartments FROM core.evidence
                WHERE id = ANY(%s) ORDER BY id FOR UPDATE""", (wanted,)).fetchall()]
