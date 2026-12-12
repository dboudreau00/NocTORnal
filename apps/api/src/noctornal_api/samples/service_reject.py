"""Rejection and preservation: destroying or keeping a rejected sample, and adopting a held copy."""
from __future__ import annotations

import hashlib
import secrets
from contextlib import ExitStack, contextmanager
from uuid import UUID

import psycopg

from noctornal_api.cases import CONTENT_READ_ONLY_STATES
from noctornal_api.samples.constants import (
    _HOLD_REFUSES_DESTROY,
    DISPOSITION_ENV,
    PRESERVE,
    REJECT_LOCK_TIMEOUT,
    REJECTED,
    log,
)
from noctornal_api.samples.errors import (
    NothingToPreserve,
    PreservationUnconfirmed,
    PreservationUnverified,
    SampleCaseReadOnly,
    SampleError,
    _db_error_in,
    _row_busy,
)
from noctornal_api.samples.policy import (
    rejected_sample_disposition,
)
from noctornal_api.samples.preservation import (
    _xor_stream,
)
from noctornal_api.samples.records import (
    _RETURNING,
    PreservedObject,
    Sample,
    _record,
)
from noctornal_api.samples.storage import (
    _missing,
)
from noctornal_api.security import envelope


class ServiceReject:
    """Rejection and preservation."""

    def reject(self, sample_id: UUID, *, actor_id: UUID, reason: str,
               purge_bytes: bool = True) -> Sample:
        """The REJECTED path docs/11 requires: record that something was rejected and why, and take the
        material out of the working store.

        `purge_bytes=True` means "dispose of the bytes the way this deployment has decided", read from
        `NOCTORNAL_REJECTED_SAMPLE_DISPOSITION`:

        - `preserve`, the default. The ciphertext is copied into the preservation store at
          `preserved/<sha256[:2]>/<sha256>` under a legal hold set in the same PUT, and the store is asked
          what it now holds (size, and that the hold reads back ON) before anything else moves. Only then
          is the row marked REJECTED with where the copy went, the working copy deleted, and the audit
          row appended last. The data key is kept: ciphertext with no key satisfies a preservation order
          in form and defeats it in substance (0063 makes that a CHECK). The only decryption on this
          path is the in-memory proof a retry makes before adopting a held copy, the same check a
          retrieval makes.
        - `destroy`: the object is deleted and the data key zeroed.

        `purge_bytes=False` records the rejection and the reason and disposes of nothing.

        Failure leaves nothing half done. If the copy fails, nothing changes and the refusal says why.
        Once a held copy exists (the held PUT returned, or was sent and never answered) nothing in this
        product can delete it, so every failure from then on names it, says truthfully whether the working
        copy was already deleted, and is written to the audit log in its own statement
        (`SAMPLE_PRESERVATION_INCOMPLETE`), so the record does not live only in one analyst's error box.
        A retry whose working copy is gone records the held copy at this sample's key if the kept data key
        opens it to this sample's SHA-256; otherwise a record-only rejection would leave that copy linked
        to no row.

        The audit append takes the chain's global advisory lock and holds it to COMMIT, so nothing slow,
        such as the working-copy delete, may run after it: a stalled object store would stall every
        audited write in the deployment, logins included.

        The sample's row is locked before anything is copied, so two rejections cannot both copy: the
        second waits (up to `REJECT_LOCK_TIMEOUT`), reads REJECTED and refuses. The record-only and destroy
        paths take the same lock; without it a record-only rejection would overwrite the reason and append
        a second, contradictory REJECTED custody row.

        Legal hold beats DESTROY and does not block PRESERVE. docs/08: "legal_hold overrides all
        deletion, everywhere." A prohibited-content policy may require destruction and a preservation
        order requires retention, and in some jurisdictions each is an offence against the other. Software
        cannot pick, so destruction under a hold (the sample's or its case's) is refused and the conflict
        goes to a person. Preservation moves the same ciphertext, key intact, into a store under a legal
        hold of its own, so it proceeds, and the custody row records that a hold was in force.
        """
        if not reason or not reason.strip():
            raise SampleError("a rejection has to say why; that record is the "
                              "only thing that survives the content")
        current = self.get(sample_id)
        if current is None:
            raise SampleError("no such sample")
        if current.state == REJECTED:
            raise SampleError("already rejected")
        # Before any disposition is chosen, so a read-only case's sample is
        # refused as that and not as a store the deployment has not
        # configured. Checked again under the row lock (`_lock_unrejected`).
        self._refuse_if_case_read_only(sample_id)

        held, storage_key = self._hold_and_key(sample_id)

        if not purge_bytes:
            return self._reject_keeping(sample_id, actor_id=actor_id,
                                        reason=reason.strip())

        disposition = rejected_sample_disposition()
        if disposition == PRESERVE:
            return self._reject_preserving(
                current, actor_id=actor_id, reason=reason.strip(),
                storage_key=storage_key, held=held)

        if held:
            raise SampleError(_HOLD_REFUSES_DESTROY)

        # Refuse rather than proceed, as `retention._purge_evidence` and `ingest._with_raw` do: the row
        # about to be written says `bytes_purged: true` in an append-only ledger, and writing that
        # without a store is a false record of a destruction. The state machine stays testable with a
        # fake; what is refused is claiming a destruction with nothing behind it.
        if self._storage is None:
            raise SampleError(
                "the sample store is not configured, so the bytes "
                "cannot be destroyed and recording this rejection "
                "would claim a destruction that did not happen. Fix "
                "the store, or call this with purge_bytes=False to "
                "record the rejection while the material stays put.")
        return self._reject_destroying(sample_id, actor_id=actor_id,
                                       reason=reason.strip())

    def _hold_and_key(self, sample_id: UUID) -> tuple[bool, str]:
        """Whether a legal hold covers the sample (its own or its case's),
        and its working-store key."""
        row = self._c.execute(
            """SELECT s.legal_hold, coalesce(c.legal_hold, false), s.storage_key
                 FROM lab.sample s
                 LEFT JOIN LATERAL iam.case_facts(s.case_id) c ON true
                WHERE s.id = %s""", (sample_id,)).fetchone()
        if row is None:
            raise SampleError("no such sample")
        return bool(row[0] or row[1]), row[2]

    def _refuse_if_case_read_only(self, sample_id: UUID) -> None:
        """Raise `SampleCaseReadOnly` when the sample's case is in `CONTENT_READ_ONLY_STATES`.

        A sample with no case has nothing to be read-only for. Every Lab write on an existing sample calls
        this first: the same rule `deps.refuse_if_case_read_only` applies at the router, read from the same
        set, so the two cannot disagree about which states are shut."""
        row = self._c.execute(
            """SELECT c.status FROM lab.sample s
                 JOIN LATERAL iam.case_facts(s.case_id) c ON true
                WHERE s.id = %s""", (sample_id,)).fetchone()
        if row is not None and row[0] in CONTENT_READ_ONLY_STATES:
            raise SampleCaseReadOnly(
                "the sample's case is read-only (closed, archived or purged), "
                "so nothing more is recorded against its samples; a closed "
                "case has to be reopened first")

    def read_only_cases(self, case_ids) -> frozenset[str]:
        """The ids, of those given, whose case is read-only for content, in one query.

        What `case_read_only` on a queue row or a card is read from, so the Lab offers no work the server
        would refuse."""
        wanted = sorted({str(i) for i in case_ids if i})
        if not wanted:
            return frozenset()
        # Read through iam.case_facts: Lab analysts hold no case assignment, so row-level security hides
        # core."case" from them, and its labels and read-only state must still compose.
        rows = self._c.execute(
            "SELECT c.id FROM unnest(%s::uuid[]) AS x(id) "
            "CROSS JOIN LATERAL iam.case_facts(x.id) c "
            "WHERE c.status::text = ANY(%s)",
            (wanted, sorted(CONTENT_READ_ONLY_STATES))).fetchall()
        return frozenset(str(r[0]) for r in rows)

    def _lock_unrejected(self, sample_id: UUID, *, nothing: str) -> None:
        """Inside the caller's transaction: lock the sample's row, and refuse if it is already REJECTED or
        its case is read-only.

        Every rejection path takes this lock before it changes anything. Without it a record-only rejection
        that started while a preserving one was copying would pass the unlocked pre-check in `reject`, wait
        on its UPDATE, and then (READ COMMITTED re-reading a row that still matches `WHERE id = %s`)
        overwrite the reason and append a second REJECTED custody row saying the bytes were kept where
        they had been moved. Now the second rejection waits here, reads REJECTED, and changes nothing.

        NO KEY UPDATE rather than UPDATE so that inserts elsewhere that only reference this row (a custody
        row written by somebody opening it, whose foreign key takes KEY SHARE) are not held up. The short
        wait is for this lock only; a later audit append waits on the chain's advisory lock at the default
        timeout.
        """
        self._c.execute("SELECT set_config('lock_timeout', %s, true)",
                        (REJECT_LOCK_TIMEOUT,))
        locked = self._c.execute(
            """SELECT state FROM lab.sample WHERE id = %s
               FOR NO KEY UPDATE""", (sample_id,)).fetchone()
        self._c.execute("SET LOCAL lock_timeout TO DEFAULT")
        if locked is None:
            raise SampleError("no such sample")
        if locked[0] == REJECTED:
            raise SampleError(
                "already rejected (somebody else finished rejecting it while "
                f"this rejection was waiting). {nothing}")
        # Checked again under the lock, where every path re-reads what it depends on: a rejection that
        # waited here while the case was closed must not dispose of a closed case's sample. Like the
        # hold, the case row itself is read, not locked.
        self._refuse_if_case_read_only(sample_id)

    def _reject_destroying(self, sample_id: UUID, *, actor_id: UUID,
                           reason: str) -> Sample:
        """The `destroy` disposition: the object deleted, the key zeroed.

        Under the row lock, with the hold read again under it, so neither a concurrent rejection nor a hold
        placed since `reject` looked can be destroyed through. There is no audit append here, so the delete
        holding the row lock holds up only this sample.

        The sample's case row is held FOR SHARE throughout. The row lock covers the sample and a case hold
        writes the case, so the reread alone could not see a hold committed during the store's delete.
        `set_case_legal_hold` takes the case row FOR UPDATE, so a hold entered meanwhile waits for this
        rejection and one written earlier is read below."""
        try:
            with self._case_row_shared(sample_id), self._c.transaction():
                self._lock_unrejected(sample_id, nothing="Nothing was "
                                      "destroyed.")
                held, storage_key = self._hold_and_key(sample_id)
                if held:
                    raise SampleError(_HOLD_REFUSES_DESTROY)
                self._storage.delete(storage_key)
                row = self._c.execute(
                    """UPDATE lab.sample
                          SET state = 'REJECTED', reject_reason = %s,
                              data_key_ciphertext = %s
                        WHERE id = %s AND state <> 'REJECTED'
                    RETURNING """ + _RETURNING,
                    # The data key is destroyed with the bytes, so nothing can decrypt the object even if
                    # it survives a bucket-lifecycle race. Only with them: destroying the key while keeping
                    # the ciphertext satisfies a preservation order in form and defeats it in substance.
                    (reason, b"", sample_id)).fetchone()
                if row is None:
                    raise SampleError("already rejected")
                self._access(sample_id, actor_id, "REJECTED",
                             {"reason": reason, "bytes_purged": True,
                              "disposition": "destroyed"})
        except psycopg.errors.LockNotAvailable:
            raise _row_busy() from None
        return _record(row)

    @contextmanager
    def _case_row_shared(self, sample_id: UUID):
        """The sample's case row held FOR SHARE for the length of the block,
        on a system connection of its own: that needs no case assignment, and
        a Lab analyst holds none, so under row security a plain
        `SELECT ... FOR SHARE` on the case would lock nothing at all (the case
        is hidden from them, as `_hold_and_key` reads it through
        `iam.case_facts` for the same reason). The lock is released when the
        block ends. A sample with no case has no case hold to wait for."""
        from noctornal_api.db import SystemPurpose, system_connection

        row = self._c.execute("SELECT case_id FROM lab.sample WHERE id = %s",
                              (sample_id,)).fetchone()
        if row is None or row[0] is None:
            yield
            return
        with system_connection(SystemPurpose.RETENTION) as holder:
            with holder.transaction():
                holder.execute(
                    'SELECT 1 FROM core."case" WHERE id = %s FOR SHARE', (row[0],))
                yield

    def _reject_keeping(self, sample_id: UUID, *, actor_id: UUID,
                        reason: str) -> Sample:
        """`purge_bytes=False`: the rejection and its reason, recorded, and
        nothing disposed of. The bytes and the key stay where they were.
        Under the row lock, like every rejection."""
        try:
            with self._c.transaction():
                self._lock_unrejected(sample_id, nothing="Nothing was "
                                      "recorded.")
                held, _key = self._hold_and_key(sample_id)
                # `state <> 'REJECTED'` cannot fail under the lock; it is
                # the belt, as on the other two paths.
                row = self._c.execute(
                    """UPDATE lab.sample SET state = 'REJECTED',
                              reject_reason = %s
                        WHERE id = %s AND state <> 'REJECTED'
                    RETURNING """ + _RETURNING,
                    (reason, sample_id)).fetchone()
                if row is None:
                    raise SampleError("already rejected")
                detail = {"reason": reason, "bytes_purged": False,
                          "disposition": "kept"}
                if held:
                    detail["legal_hold"] = True
                self._access(sample_id, actor_id, "REJECTED", detail)
        except psycopg.errors.LockNotAvailable:
            raise _row_busy() from None
        return _record(row)

    def _reject_preserving(self, current: Sample, *, actor_id: UUID,
                           reason: str, storage_key: str,
                           held: bool) -> Sample:
        """The `preserve` disposition. See `reject` for the order and why."""
        if self._storage is None:
            raise SampleError(
                "the sample store is not configured, so there is nothing to "
                "copy into the preservation store and the rejection is "
                "refused rather than recorded as a preservation that did not "
                "happen. Fix the store, or record the rejection without "
                "disposing of the bytes (purge_bytes=False).")
        if self._preservation is None:
            raise SampleError(
                "the preservation store is not configured, so this rejection "
                "cannot preserve the sample and is refused rather than "
                "destroying it by default. Configure PRESERVE_BUCKET and its "
                f"credentials, set {DISPOSITION_ENV}=destroy deliberately, or "
                "record the rejection without disposing of the bytes "
                "(purge_bytes=False).")

        preserved_key = f"preserved/{current.sha256[:2]}/{current.sha256}"
        # Set once a held copy exists (the held PUT returned). From that
        # moment any failure must NAME the copy, because nothing in this
        # product can delete it.
        copy: PreservedObject | None = None
        # Set when the held PUT was sent and never answered: a held copy may exist and its version is
        # not known.
        unconfirmed: PreservationUnconfirmed | None = None
        # Whether the working copy is gone: deleted by this attempt, or
        # already missing when a retry adopted the held copy.
        working_gone = False
        # Set as the delete is sent: a delete that raised may still have
        # removed the object, and the refusal must not say otherwise.
        deleting = False
        adopted = False
        # The case row held FOR SHARE, as the destroy disposition holds it (`_case_row_shared`), from
        # before the sample's row lock (case, then sample) to the working copy's delete, so what the
        # rejection reads of the case under the row lock (its state, and for a retention purge its date)
        # cannot change before the copy has moved. Released before the audit append, which holds the
        # audit chain's lock to COMMIT: a case write waiting on this lock while holding that one would be
        # a cycle Postgres cannot see, the lock being held on a connection of its own.
        case_held = ExitStack()
        try:
            with case_held, self._c.transaction():
                case_held.enter_context(self._case_row_shared(current.id))
                # The row is locked before anything is copied. Otherwise two rejections of one sample both
                # copy into the preservation bucket, and the loser leaves a held version no row names.
                # Now the second waits here, reads REJECTED and copies nothing.
                self._lock_unrejected(current.id, nothing="Nothing was "
                                      "copied.")
                try:
                    ciphertext = self._storage.get(storage_key)
                except Exception as exc:
                    copy = self._adopt_held_copy(current, preserved_key,
                                                 storage_key, exc)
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
                    except SampleError as exc:
                        raise SampleError(
                            f"{exc} Nothing has changed: the sample is still "
                            f"in the working store and is not rejected."
                        ) from exc

                detail = {"reason": reason, "bytes_purged": False,
                          "disposition": "preserved",
                          "preserved_bucket": copy.bucket,
                          "preserved_key": copy.key,
                          "preserved_version_id": copy.version_id,
                          "preserved_bytes": copy.size}
                if adopted:
                    # Said in the ledger, because this rejection did not
                    # itself move the bytes: an earlier attempt did, and
                    # failed before it could record the move.
                    detail["adopted_held_copy"] = True
                if held:
                    detail["legal_hold"] = True
                # `state <> 'REJECTED'` cannot fail under the lock above; it
                # stays as the belt, and if it ever does fail the handler
                # below names the copy rather than losing it.
                row = self._c.execute(
                    """UPDATE lab.sample
                          SET state = 'REJECTED', reject_reason = %s,
                              preserved_bucket = %s, preserved_key = %s,
                              preserved_version_id = %s, preserved_at = now()
                        WHERE id = %s AND state <> 'REJECTED'
                    RETURNING """ + _RETURNING,
                    (reason, copy.bucket, copy.key, copy.version_id,
                     current.id)).fetchone()
                if row is None:
                    raise SampleError("the sample was rejected by somebody "
                                      "else while it was being copied")
                # The custody ledger takes no chain lock, so it goes before
                # the delete with the row it describes.
                self._access(current.id, actor_id, "REJECTED", detail)
                # Inside the transaction, so a working copy that will not delete leaves the row unclaimed.
                # Before the audit append, never after: the append holds the audit chain's global advisory
                # lock to COMMIT, and this is a network call, so a stalled store would stall every audited
                # write in the deployment, logins included.
                if not adopted:
                    deleting = True
                    self._storage.delete(storage_key)
                    working_gone = True
                case_held.close()
                # LAST: nothing slow may run between this and COMMIT.
                self._audit("SAMPLE_REJECTED_PRESERVED", actor_id=actor_id,
                            sample_id=current.id,
                            detail={k: v for k, v in detail.items()
                                    if k != "reason"})
        except Exception as exc:
            if copy is None and unconfirmed is None:
                if isinstance(exc, psycopg.errors.LockNotAvailable):
                    # The row lock above timed out: before any copy.
                    raise _row_busy() from None
                raise
            refusal = self._preservation_incomplete(
                current.id, actor_id=actor_id, copy=copy,
                unconfirmed=unconfirmed, working_gone=working_gone,
                delete_unconfirmed=deleting and not working_gone,
                cause=exc)
            # Unchained when the cause is a database error, which after the delete it most likely is.
            # Chained, `safe_detail` would discard the message and the analyst would not learn where the
            # only copy of the sample now is. The database error is logged against the ref the message
            # carries.
            raise refusal from (None if _db_error_in(exc) else exc)
        return _record(row)

    def _adopt_held_copy(self, current: Sample, preserved_key: str,
                         storage_key: str, exc: BaseException
                         ) -> PreservedObject:
        """A retry whose working copy is gone: the held copy an earlier attempt left, proven to be this
        sample's, or a refusal that says which of four things is true.

        An attempt that deleted the working copy and then failed before COMMIT would otherwise leave the
        next attempt with nothing to read, answering "nothing to preserve" and pointing at a record-only
        rejection that names no held copy and cannot be undone (a second rejection is refused, and
        retrieval needs `preserved_key`).

        Adopted only when the working store says the object is absent (a store that did not answer proves
        nothing), when the newest version at the content-addressed key is under a hold, and when the kept
        data key opens it to this sample's SHA-256: the same proof a retrieval makes before it serves a
        byte, so a stray or foreign object at the key is never recorded as this sample. The plaintext
        exists only in this process's memory, for the length of the hash.
        """
        kind = type(exc).__name__
        if not _missing(exc):
            raise SampleError(
                f"the sample store could not be read at {storage_key} "
                f"({kind}), so nothing was copied. Nothing has changed. Try "
                f"again when the sample store answers.") from exc
        try:
            found = self._preservation.latest_held(preserved_key)
        except Exception as lookup:
            raise SampleError(
                f"the sample store has no object at {storage_key}, and the "
                f"preservation store could not be asked whether an earlier "
                f"attempt left a held copy of it at {preserved_key} "
                f"({type(lookup).__name__}). Nothing has changed. Try again "
                f"when the preservation store answers: recording the "
                f"rejection without the bytes now could leave such a copy "
                f"named by no row.") from lookup
        if found is None:
            # KeyError from a test double, S3Error NoSuchKey from MinIO, and no held copy either: a row
            # whose object is not in the store (the demo seed writes none) has nothing to preserve, and
            # saying "preserved" would be the false record `destroy` refuses to write too.
            raise NothingToPreserve(
                f"the sample store has no readable object at {storage_key} "
                f"({kind}) and the preservation store holds no copy of it, "
                f"so there is nothing to preserve. Nothing has changed. "
                f"Record the rejection without disposing of the bytes "
                f"(purge_bytes=False) if the object is known to be "
                f"gone.") from exc
        why = None
        if found.size != current.byte_size:
            why = (f"it is {found.size} bytes and this sample is "
                   f"{current.byte_size}")
        else:
            held_at = (f"the held copy at {found.bucket}/{found.key} (version "
                       f"{found.version_id})")
            # Through its definer (0180): the request role reads no key.
            key_row = self._c.execute(
                "SELECT data_key_ciphertext, data_key_id "
                "FROM lab.sample_data_key(%s)", (current.id,)).fetchone()
            # Both refused as a SampleError naming what was found, so a key ring or a store that fails
            # here answers the router's 409 and not a bare 500.
            try:
                data_key = bytes.fromhex(envelope.decrypt(
                    bytes(key_row[0]), key_id=key_row[1]))
            except Exception as err:
                raise SampleError(
                    f"the sample store has no object at {storage_key}, and "
                    f"{held_at} could not be checked against this sample "
                    f"because its data key could not be opened "
                    f"({type(err).__name__}). It was not recorded as this "
                    f"sample's copy and nothing has changed. Raise it with "
                    f"whoever administers the key ring before rejecting "
                    f"this sample.") from err
            try:
                held_bytes = self._preservation.get(
                    found.key, version_id=found.version_id,
                    bucket=found.bucket)
            except Exception as err:
                raise SampleError(
                    f"the sample store has no object at {storage_key}, and "
                    f"{held_at} could not be read to check that it is this "
                    f"sample ({type(err).__name__}). It was not recorded as "
                    f"this sample's copy and nothing has changed. Try again "
                    f"when the preservation store answers.") from err
            digest = hashlib.sha256(_xor_stream(held_bytes, data_key))
            if digest.hexdigest() != current.sha256:
                why = "this sample's data key does not open it to its SHA-256"
        if why is not None:
            raise SampleError(
                f"the sample store has no object at {storage_key}, and the "
                f"held copy at {found.bucket}/{found.key} (version "
                f"{found.version_id}) is not this sample: {why}. It was not "
                f"recorded as this sample's copy and nothing has changed. "
                f"Raise it with whoever administers the preservation "
                f"store before rejecting this sample.") from exc
        return found

    def _preservation_incomplete(self, sample_id: UUID, *, actor_id: UUID,
                                 copy: PreservedObject | None,
                                 unconfirmed: PreservationUnconfirmed | None,
                                 working_gone: bool,
                                 delete_unconfirmed: bool,
                                 cause: BaseException) -> SampleError:
        """The refusal for a preserving rejection that failed once a held copy existed (or may have), and
        a record of it that outlives the rolled-back transaction.

        The message names the copy, says truthfully whether the working copy is gone, and says what a
        retry will do. It never says "legal hold" or `purge_bytes`: the console reads either as "offer the
        record-only rejection", the one way out that strands a held copy. The audit row is its own
        statement on the autocommit connection, after the rollback; when the connection itself is what
        failed, the message says the row could not be written rather than implying it was.

        A database error is named by its class only, never its text (raw PQ output, which the HTTP layer
        must not return), and logged in full against a ref the message and the audit row both carry. The
        caller raises the result unchained in that case, so the message survives `safe_detail`.
        """
        db = _db_error_in(cause)
        ref = None
        if db is None:
            failure = f"{type(cause).__name__}: {cause}"
        else:
            ref = secrets.token_hex(6)
            failure = (f"{type(db).__name__}, a database error; the server "
                       f"log has it under ref {ref}")
        if copy is not None:
            where = (f"{copy.bucket}/{copy.key}, version {copy.version_id}")
            said = f"A held copy of this sample exists at {where}."
        else:
            where = f"{unconfirmed.bucket}/{unconfirmed.key}"
            said = (f"A held copy of this sample may exist at {where}; the "
                    f"store did not say, and its version is not known here.")
        if working_gone:
            state = ("The working copy is no longer in the samples store, so "
                     "the held copy is now the only copy of this sample. "
                     "Reopen the sample: if it is not shown as rejected, "
                     "reject it again, and the retry records the held copy "
                     "rather than copying again.")
        elif delete_unconfirmed:
            state = ("Nothing was recorded, and the samples store did not "
                     "confirm deleting the working copy, so it may or may "
                     "not still be there. Rejecting it again copies it "
                     "again (a new held version) if it is, and records the "
                     "held copy if it is not.")
        else:
            state = ("Nothing was recorded and the working copy was not "
                     "deleted. Rejecting it again copies it again (a new "
                     "held version), or, if the working copy turns out to "
                     "be gone, records the held copy.")
        detail = {"preserved_bucket": copy.bucket if copy else
                  unconfirmed.bucket,
                  "preserved_key": copy.key if copy else unconfirmed.key,
                  "preserved_version_id": copy.version_id if copy else None,
                  "copy_confirmed": copy is not None,
                  "working_copy_gone": working_gone,
                  "working_delete_unconfirmed": delete_unconfirmed,
                  "failure": type(cause).__name__}
        if ref is not None:
            detail["log_ref"] = ref
            log.warning(
                "a preserving rejection of sample %s failed on a database "
                "error after the held copy (%s), ref %s", sample_id, where,
                ref, exc_info=cause)
        try:
            self._audit("SAMPLE_PRESERVATION_INCOMPLETE", actor_id=actor_id,
                        sample_id=sample_id, outcome="FAILED", detail=detail)
            logged = "This has been written to the audit log."
        except Exception:
            log.warning(
                "a preserving rejection of sample %s failed after the held "
                "copy (%s) and the audit row recording that failed too",
                sample_id, where, exc_info=True)
            logged = ("It could not be written to the audit log either, so "
                      "keep this message.")
        return SampleError(
            f"the rejection could not be completed ({failure}). {said} "
            f"{state} {logged}")
