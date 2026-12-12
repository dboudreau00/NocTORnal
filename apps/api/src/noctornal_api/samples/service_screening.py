"""Prohibited-content screening: matching, isolating a submission and moving a matched sample."""
from __future__ import annotations

import os
from uuid import UUID, uuid4

import psycopg
from psycopg.types.json import Json

from noctornal_api.samples.constants import (
    REJECT_LOCK_TIMEOUT,
    log,
)
from noctornal_api.samples.errors import (
    NothingToPreserve,
    PreservationUnconfirmed,
    PreservationUnverified,
    ProhibitedContentMatch,
    SampleError,
    _put_may_have_landed,
    _row_busy,
    _StoreFailed,
)
from noctornal_api.samples.policy import (
    policy_declared,
)
from noctornal_api.samples.preservation import (
    PreservationStorage,
    _xor_stream,
)
from noctornal_api.samples.records import (
    PreservedObject,
)
from noctornal_api.samples.triage import (
    Triage,
)
from noctornal_api.security import envelope


class ServiceScreening:
    """Prohibited-content screening."""

    # -- prohibited-content screening --------------------------------------
    #
    # A match only ever reduces access: the sample leaves the Lab, is marked REJECTED and MATCH for good,
    # and its bytes are preserved. So the lock here refuses nothing but absence, not a REJECTED row and
    # not a closed case (a match is not new content). `_lock_unrejected` ends in the read-only refusal,
    # so reusing it could never preserve a closed case's match.

    def _screening_sentence(self, alert_outcome: str) -> str:
        """What the submitter is told. Never the list, never its category."""
        person = (os.environ.get("NOCTORNAL_DESIGNATED_PERSON", "").strip()
                  or "the designated person")
        _declared, reference = policy_declared()
        told = alert_outcome in ("SENT", "COALESCED")
        return (
            "This file matched a prohibited-content hash list this deployment "
            "screens against, so it was not accepted into the Lab and nobody "
            "here can open it. "
            + ("The Security Officer has been alerted. " if told else "")
            + f"Do not open, copy or share your copy of the file. Contact "
            f"{person} and follow {reference}."
            + ("" if told else f" No Security Officer account could be "
               f"alerted, so tell {person} yourself now."))

    def _lock_for_screening(self, sample_id: UUID) -> tuple:
        """Inside the caller's transaction: lock the row and read what the
        screening paths decide on. Refuses nothing but a missing row."""
        self._c.execute("SELECT set_config('lock_timeout', %s, true)",
                        (REJECT_LOCK_TIMEOUT,))
        row = self._c.execute(
            """SELECT state::text, screening_outcome, preserved_key,
                      octet_length(data_key_ciphertext), case_id,
                      screening_bytes_absent_at, sha256
                 FROM lab.sample WHERE id = %s FOR NO KEY UPDATE""",
            (sample_id,)).fetchone()
        self._c.execute("SET LOCAL lock_timeout TO DEFAULT")
        if row is None:
            raise SampleError("no such sample")
        return row

    def _refuse_if_screening_match(self, sample_id: UUID) -> None:
        """The service's belt for a Lab write on a matched sample: the same
        answer a sample the caller cannot see gets. The routers already 404
        it through `visible()`."""
        row = self._c.execute(
            "SELECT screening_outcome FROM lab.sample WHERE id = %s",
            (sample_id,)).fetchone()
        if row is not None and row[0] == "MATCH":
            raise SampleError("no such sample")

    def _screening_alerts(self, *, result_id: UUID, sample_id: UUID,
                          case_id: UUID | None, verdict, trigger: str,
                          disposition: str, detonations_sent: int,
                          tell_owner: bool) -> tuple[str, int, dict]:
        """The officers' and the designated person's alert, and the case
        owner's notice, in a SAVEPOINT: a notification that fails is
        logged and recorded as FAILED, and never undoes the isolation."""
        from noctornal_api import notify_events
        try:
            with self._c.transaction():
                reach = notify_events.screening_match(
                    self._c, result_id=result_id,
                    list_ids=verdict.matched_lists, trigger=trigger,
                    disposition=disposition, detonations_sent=detonations_sent)
                owner = None
                if tell_owner and case_id is not None:
                    owner = notify_events.sample_withdrawn(
                        self._c, sample_id=sample_id, case_id=case_id,
                        result_id=result_id)
        except Exception as exc:  # noqa: BLE001 - the isolation stands
            log.warning("the screening alert for result %s failed", result_id,
                        exc_info=True)
            return "FAILED", 0, {"case_owner_told": False,
                                 "alert_failure": type(exc).__name__}
        if reach.notified:
            outcome = "SENT"
        elif reach.coalesced:
            outcome = "COALESCED"
        else:
            outcome = "NONE_REACHED"
        told = {"case_owner_told": owner or False,
                "designated_person_told": reach.designated_person_told}
        return outcome, reach.notified, told

    def _refuse_waiting_detonations(self, sample_id: UUID) -> dict:
        """A match refuses every detonation still waiting and names every one already sent.

        Runs in a SAVEPOINT whose failure never undoes the isolation (AWAITING_SIGNOFF to REFUSED is an
        edge 0103's guard allows)."""
        out: dict = {}
        try:
            with self._c.transaction():
                refused = self._c.execute(
                    """UPDATE lab.detonation
                          SET status = 'REFUSED',
                              last_error = 'prohibited-content screening '
                                           'matched this sample'
                        WHERE sample_id = %s AND mode = 'SUBMIT'
                          AND status IN ('AWAITING_SIGNOFF', 'QUEUED')
                    RETURNING id""", (sample_id,)).fetchall()
                sent = self._c.execute(
                    """SELECT target_key, external_ref, submitted_at
                         FROM lab.detonation
                        WHERE sample_id = %s AND mode = 'SUBMIT'
                          AND submitted_at IS NOT NULL
                          AND submit_outcome IS DISTINCT FROM 'NOT_SENT'""",
                    (sample_id,)).fetchall()
        except Exception as exc:  # noqa: BLE001 - the isolation stands
            log.warning("refusing the detonations of matched sample %s failed",
                        sample_id, exc_info=True)
            return {"detonation_refusal_failed": type(exc).__name__}
        if refused:
            out["detonations_refused"] = [str(r[0]) for r in refused]
        if sent:
            # The material may already be in the sandbox, which nothing here
            # can recall: the designated person needs to know where.
            out["detonations_sent"] = [
                {"target": r[0], "external_ref": r[1],
                 "submitted_at": r[2].isoformat() if r[2] else None}
                for r in sent]
        return out

    def _record_screening_result(self, result_id: UUID, *, sample_id: UUID,
                                 sha256: bytes, trigger: str,
                                 actor_id: UUID | None, verdict,
                                 disposition: str, alert_outcome: str,
                                 officers_notified: int, detail: dict) -> None:
        self._c.execute(
            """INSERT INTO lab.screening_result
                   (id, sample_id, sha256, trigger, actor_id, outcome,
                    lists_consulted, list_seq, matched_lists,
                    matched_algorithms, disposition, alert_outcome,
                    officers_notified, detail)
               VALUES (%s, %s, %s, %s, %s, 'MATCH', %s::uuid[], %s,
                       %s::uuid[], %s, %s, %s, %s, %s)""",
            (result_id, sample_id, bytes(sha256), trigger, actor_id,
             [str(x) for x in verdict.lists_consulted], verdict.list_seq,
             [str(x) for x in verdict.matched_lists],
             list(verdict.matched_algorithms), disposition, alert_outcome,
             officers_notified, Json(detail)))
        self._audit("SAMPLE_SCREENING_MATCH", sample_id=sample_id,
                    actor_id=actor_id,
                    outcome="DENIED" if trigger == "SUBMISSION" else "SUCCESS",
                    detail={"result_id": str(result_id), "trigger": trigger,
                            "disposition": disposition,
                            "list_ids": [str(x) for x in verdict.matched_lists],
                            "alert_outcome": alert_outcome,
                            "officers_notified": officers_notified})

    def reject_by_screening(self, sample_id: UUID, *, verdict, trigger: str,
                            actor_id: UUID | None, cascade: bool = True,
                            extra: dict | None = None) -> dict:
        """Isolate a held sample that matched: one transaction, no bytes moved (the worker's
        `preserve_screened` moves them).

        REJECTED and MATCH, a human rejection's own reason kept; custody REJECTED as SYSTEM with the person
        who started it in the detail; waiting detonations refused and sent ones named; live preservation
        authorisations void by derivation; the alerts; the result; the audit row last. A sample already
        matched gets a result saying so and the (coalesced) officer alert, and nothing else changes.

        With `cascade`, a match on a member of an archive tree isolates the archive and every other member
        afterwards (`lab_archive.isolate_tree`), each through this method with the cascade off and `extra`
        naming the sample the match was found on."""
        result_id = uuid4()
        try:
            with self._c.transaction():
                (state, outcome, preserved_key, key_len, case_id, _absent,
                 sha256) = self._lock_for_screening(sample_id)
                detail: dict = dict(extra or {})
                if outcome == "MATCH":
                    disposition = "ALREADY_ISOLATED"
                else:
                    from noctornal_api.screening import SCREENING_REJECT_REASON
                    self._c.execute(
                        """UPDATE lab.sample
                              SET state = 'REJECTED',
                                  reject_reason = coalesce(reject_reason, %s),
                                  screening_outcome = 'MATCH',
                                  screened_at = now(), screening_list_seq = %s
                            WHERE id = %s""",
                        (SCREENING_REJECT_REASON, verdict.list_seq, sample_id))
                    disposition = ("ALREADY_PRESERVED" if preserved_key
                                   else "NO_BYTES" if not key_len
                                   else "PRESERVE")
                    detail["prior_state"] = state
                    self._access(sample_id, None, "REJECTED", {
                        "by": "screening", "result_id": str(result_id),
                        "list_ids": [str(x) for x in verdict.matched_lists],
                        "trigger": trigger,
                        "triggered_by": str(actor_id) if actor_id else None,
                        "disposition": disposition.lower()})
                    detail.update(self._refuse_waiting_detonations(sample_id))
                    voided = self._c.execute(
                        """SELECT id FROM lab.preservation_authorisation
                            WHERE sample_id = %s AND revoked_at IS NULL
                              AND expires_at > now()""",
                        (sample_id,)).fetchall()
                    if voided:
                        detail["authorisations_voided"] = [str(r[0]) for r in voided]
                alert, notified, told = self._screening_alerts(
                    result_id=result_id, sample_id=sample_id, case_id=case_id,
                    verdict=verdict, trigger=trigger, disposition=disposition,
                    detonations_sent=len(detail.get("detonations_sent", [])),
                    tell_owner=disposition != "ALREADY_ISOLATED")
                detail.update(told)
                self._record_screening_result(
                    result_id, sample_id=sample_id, sha256=sha256,
                    trigger=trigger, actor_id=actor_id, verdict=verdict,
                    disposition=disposition, alert_outcome=alert,
                    officers_notified=notified, detail=detail)
        except psycopg.errors.LockNotAvailable:
            raise _row_busy() from None
        if cascade:
            # On every call, including one that found the sample already isolated: the cascade is
            # idempotent, and a first call that committed this row and then met a busy sibling must be
            # finishable by the next call. `lab_archive.complete_isolations` (the screening pass) is the
            # backstop when nobody calls again.
            from noctornal_api.lab_archive import isolate_tree
            isolate_tree(self, sample_id, verdict=verdict, trigger=trigger,
                         actor_id=actor_id)
        return {"result_id": result_id, "disposition": disposition,
                "alert_outcome": alert, "officers_notified": notified}

    def _isolate_submission(self, data: bytes, result: Triage, verdict, *,
                            submitted_by: UUID, case_id: UUID | None,
                            original_filename: str | None,
                            source_note: str | None, classification: str,
                            compartments: frozenset[str],
                            policy_reference: str,
                            parent_sample_id: UUID | None = None,
                            archive_path: str | None = None) -> None:
        """A submission that matched. Always raises ProhibitedContentMatch.

        An existing row with this sha256 is isolated as a held sample (or, already matched, recorded again
        and the officer alerted). Otherwise a REJECTED and MATCH row is written, so every result names a
        sample and every read of one is gated on that row's labels. Under `preserve` the ciphertext goes to
        the working store exactly as a submission's does (row first) and the byte move follows the commit,
        or the next worker pass; under `destroy` nothing is stored anywhere (no data key is ever sealed); a
        case hold forces preserve. No static triage is queued."""
        from noctornal_api import screening
        existing = self._c.execute(
            "SELECT id FROM lab.sample WHERE sha256 = %s",
            (result.sha256,)).fetchone()
        if existing is not None:
            out = self.reject_by_screening(existing[0], verdict=verdict,
                                           trigger="SUBMISSION",
                                           actor_id=submitted_by)
            raise ProhibitedContentMatch(
                self._screening_sentence(out["alert_outcome"]),
                result_id=out["result_id"],
                officers_notified=out["officers_notified"],
                alert_outcome=out["alert_outcome"])

        disposition, reasons = screening.submission_disposition(
            self._c, case_id=case_id)
        preserving = disposition == "preserve"
        preservation = self._preservation
        store_detail: dict = {"disposition_reasons": reasons} if reasons else {}
        if preserving and preservation is None:
            # Built here, lazily: the upload route builds no preservation
            # store, and a match must not wait for the worker when the
            # store is healthy. A failure is recorded
            # and the move waits for the worker.
            try:
                preservation = PreservationStorage()
            except Exception as exc:  # noqa: BLE001 - recorded, not fatal
                store_detail["preservation_store"] = (
                    f"not opened ({type(exc).__name__}); the worker moves the "
                    f"bytes")
        digest_hex = result.sha256.hex()
        storage_key = f"samples/{digest_hex[:2]}/{digest_hex}"
        bucket = os.environ.get("SAMPLE_BUCKET", "noctornal-samples")
        result_id = uuid4()

        def write(key_blob: bytes, key_id: str, kind: str,
                  ciphertext: bytes | None) -> tuple[UUID, str, int]:
            with self._c.transaction():
                row = self._c.execute(
                    """INSERT INTO lab.sample
                           (case_id, sha256, sha1, md5, original_filename,
                            byte_size, storage_key, storage_bucket,
                            data_key_ciphertext, data_key_id, state,
                            reject_reason, file_type, entropy, triage_gaps,
                            submitted_by, source_note, classification,
                            compartments, screening_outcome, screened_at,
                            screening_list_seq, parent_sample_id,
                            archive_path)
                       VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s,
                               'REJECTED', %s, %s, %s, %s, %s, %s, %s, %s,
                               'MATCH', now(), %s, %s, %s)
                       RETURNING id""",
                    (case_id, result.sha256, result.sha1, result.md5,
                     original_filename, result.byte_size, storage_key, bucket,
                     key_blob, key_id, screening.SCREENING_REJECT_REASON,
                     result.file_type, result.entropy, Json(result.gaps),
                     submitted_by, source_note, classification,
                     sorted(compartments), verdict.list_seq,
                     parent_sample_id, archive_path)).fetchone()
                sample_id = row[0]
                if ciphertext is not None:
                    # The row is already REJECTED and MATCH, so no reader
                    # releases these bytes while they wait for the move.
                    try:
                        self._storage.put(storage_key, ciphertext)
                    except Exception as exc:
                        raise _StoreFailed(exc) from exc
                self._access(sample_id, submitted_by, "VIEWED_META",
                             {"event": "submitted",
                              "policy_reference": policy_reference})
                self._access(sample_id, None, "REJECTED", {
                    "by": "screening", "result_id": str(result_id),
                    "list_ids": [str(x) for x in verdict.matched_lists],
                    "trigger": "SUBMISSION",
                    "triggered_by": str(submitted_by), "disposition": kind})
                alert, notified, told = self._screening_alerts(
                    result_id=result_id, sample_id=sample_id, case_id=case_id,
                    verdict=verdict, trigger="SUBMISSION",
                    disposition=kind.upper(), detonations_sent=0,
                    tell_owner=True)
                self._record_screening_result(
                    result_id, sample_id=sample_id, sha256=result.sha256,
                    trigger="SUBMISSION", actor_id=submitted_by,
                    verdict=verdict, disposition=kind.upper(),
                    alert_outcome=alert, officers_notified=notified,
                    detail={**store_detail, **told})
            return sample_id, alert, notified

        sample_id = None
        if preserving and self._storage is not None:
            data_key = os.urandom(32)
            key_blob, key_id = envelope.encrypt(data_key.hex())
            try:
                sample_id, alert, notified = write(
                    key_blob, key_id, "preserve", _xor_stream(data, data_key))
            except _StoreFailed as failed:
                log.warning("a matched submission could not be stored",
                            exc_info=failed.cause)
                store_detail["store_failure"] = type(failed.cause).__name__
                if _put_may_have_landed(failed.cause):
                    # The request can have reached the store, so the ciphertext may be there: the row
                    # keeps its sealed key and no second put is made. The screening pass finds the
                    # object and preserves it, or records "bytes not found" for an officer's review,
                    # as it does for any matched sample. A key discarded here would leave an object
                    # nobody can open and no pass would take (it reads only rows that hold a key).
                    store_detail["put_unconfirmed"] = True
                    sample_id, alert, notified = write(key_blob, key_id, "preserve", None)
                else:
                    preserving = False
        if sample_id is None:
            # Not stored: the deployment destroys rejected material, the
            # sample store is not configured, or the put was refused or never sent.
            # Nothing is held anywhere, so no data key is sealed (the destroy path's
            # zeroed key, which readers already take as "no key").
            _blob, key_id = envelope.encrypt(os.urandom(32).hex())
            kind = ("not_stored" if disposition == "not_stored"
                    else "store_failed")
            if self._storage is None and kind == "store_failed":
                store_detail["store_failure"] = "sample store not configured"
            sample_id, alert, notified = write(b"", key_id, kind, None)
        elif preservation is not None:
            try:
                from noctornal_api.samples.service import SampleService
                SampleService(self._c, self._storage,
                              preservation).preserve_screened(sample_id)
            except Exception:  # noqa: BLE001 - pending: the worker retries
                log.warning("moving matched submission %s into the "
                            "preservation store failed; the next screening "
                            "pass retries it", sample_id, exc_info=True)
        raise ProhibitedContentMatch(self._screening_sentence(alert),
                                     result_id=result_id,
                                     officers_notified=notified,
                                     alert_outcome=alert)

    def preserve_screened(self, sample_id: UUID) -> str:
        """Move a matched sample's bytes into the preservation store: the worker's half of an isolation,
        and a preserving submission's.

        The same order and failure record as a preserving rejection (row lock, the held copy or the
        adoption of an earlier one, the UPDATE, custody, the working delete, the audit row last,
        `_preservation_incomplete` once a held copy may exist), under the screening lock, which returns
        without work when the row is no longer waiting. Returns "preserved", "pending" (it will be tried
        again), "bytes_not_found" (recorded, below) or "not_pending".

        A working store that says the object is absent while the preservation store holds no copy is never
        trusted on one look: a changed bucket variable, or a database restored ahead of its object store,
        looks the same. The first look is a custody row; a second, at least `screening.ABSENCE_RECHECK`
        later, sets `screening_bytes_absent_at` and the row stops waiting. The data key is never touched:
        the worker destroys nothing, and a review by the officer closes the question."""
        from noctornal_api import screening
        if self._storage is None or self._preservation is None:
            return "pending"
        current = self.get(sample_id)
        if current is None:
            return "not_pending"
        storage_key = self._c.execute(
            "SELECT storage_key FROM lab.sample WHERE id = %s",
            (sample_id,)).fetchone()[0]
        preserved_key = f"preserved/{current.sha256[:2]}/{current.sha256}"
        copy: PreservedObject | None = None
        unconfirmed: PreservationUnconfirmed | None = None
        working_gone = deleting = adopted = False
        try:
            with self._c.transaction():
                (_state, outcome, held_key, key_len, _case, absent,
                 _sha) = self._lock_for_screening(sample_id)
                if (outcome != "MATCH" or held_key or not key_len
                        or absent is not None):
                    return "not_pending"
                try:
                    ciphertext = self._storage.get(storage_key)
                except Exception as exc:
                    try:
                        copy = self._adopt_held_copy(current, preserved_key,
                                                     storage_key, exc)
                    except NothingToPreserve:
                        return self._note_absence(sample_id, screening)
                    adopted = working_gone = True
                if not adopted:
                    try:
                        copy = self._preservation.preserve(preserved_key,
                                                           ciphertext)
                    except PreservationUnverified as exc:
                        copy = exc.copy
                        raise
                    except PreservationUnconfirmed as exc:
                        unconfirmed = exc
                        raise
                detail = {"event": "preserved_after_screening",
                          "preserved_bucket": copy.bucket,
                          "preserved_key": copy.key,
                          "preserved_version_id": copy.version_id,
                          "preserved_bytes": copy.size}
                if adopted:
                    detail["adopted_held_copy"] = True
                row = self._c.execute(
                    """UPDATE lab.sample
                          SET preserved_bucket = %s, preserved_key = %s,
                              preserved_version_id = %s, preserved_at = now()
                        WHERE id = %s AND screening_outcome = 'MATCH'
                          AND preserved_key IS NULL
                    RETURNING id""",
                    (copy.bucket, copy.key, copy.version_id,
                     sample_id)).fetchone()
                if row is None:
                    raise SampleError("the sample was preserved by another "
                                      "pass while it was being copied")
                self._access(sample_id, None, "VIEWED_META", detail)
                if not adopted:
                    deleting = True
                    self._storage.delete(storage_key)
                    working_gone = True
                # LAST: nothing slow may run between this and COMMIT.
                self._audit("SAMPLE_REJECTED_PRESERVED", actor_id=None,
                            sample_id=sample_id,
                            detail={**{k: v for k, v in detail.items()
                                       if k != "event"},
                                    "trigger": "screening"})
        except Exception as exc:  # noqa: BLE001 - pending: the next pass retries
            if copy is None and unconfirmed is None:
                log.warning("preserving matched sample %s did not complete; "
                            "it stays pending", sample_id, exc_info=True)
                return "pending"
            self._preservation_incomplete(
                sample_id, actor_id=None, copy=copy, unconfirmed=unconfirmed,
                working_gone=working_gone,
                delete_unconfirmed=deleting and not working_gone, cause=exc)
            return "pending"
        return "preserved"

    def _note_absence(self, sample_id: UUID, screening) -> str:
        """Inside `preserve_screened`'s transaction, under the row lock: the
        bytes are in neither store. The first look is recorded as custody;
        a second one at least ABSENCE_RECHECK later records the absence on
        the row."""
        first = self._c.execute(
            """SELECT min(occurred_at) <= now() - %s
                 FROM lab.sample_access
                WHERE sample_id = %s AND action = 'VIEWED_META'
                  AND detail->>'event' = 'screening_bytes_not_found'""",
            (screening.ABSENCE_RECHECK, sample_id)).fetchone()[0]
        if first is None:
            self._access(sample_id, None, "VIEWED_META",
                         {"event": "screening_bytes_not_found",
                          "look": "first"})
            return "pending"
        if not first:
            return "pending"
        self._c.execute(
            """UPDATE lab.sample SET screening_bytes_absent_at = now()
                WHERE id = %s AND screening_bytes_absent_at IS NULL""",
            (sample_id,))
        self._access(sample_id, None, "VIEWED_META",
                     {"event": "screening_bytes_absent"})
        self._audit("SAMPLE_SCREENING_NO_BYTES", actor_id=None,
                    sample_id=sample_id, outcome="FAILED",
                    detail={"data_key": "kept"})
        return "bytes_not_found"

    def screening_summaries(self, ids) -> dict[str, dict]:
        """How many lists each sample's newest screening record consulted,
        for a page of samples in one query."""
        from noctornal_api.screening import ScreeningService
        return ScreeningService(self._c, self).summaries(ids)
