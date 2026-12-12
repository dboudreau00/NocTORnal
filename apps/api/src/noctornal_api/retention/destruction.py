"""Destruction: claiming an exhibit under its locks, deleting its objects and purging collected documents."""
from __future__ import annotations

from datetime import datetime
from uuid import UUID

from psycopg.types.json import Json

from noctornal_api.evidence import lock_exhibit_objects
from noctornal_api.retention.core import (
    RetentionError,
    STORAGE_DELETED,
    STORAGE_FAILED,
    STORAGE_LOCKED,
    STORAGE_NA,
    _StorageOutcome,
    _is_retention_refusal,
    _no_longer_due_warning,
    log,
)
from noctornal_api.retention.models import PurgeResult
from noctornal_api.retention.sql import (
    DOCUMENT_PURGE_SCRUBS,
    _DOCUMENT_HELD_SQL,
    _NO_DOCUMENT_RAW_STORE,
    _citations_sql,
)
from noctornal_api.wording import agree, count_of


class DestructionMixin:
    def _purge_evidence_leg(self, evidence_ids: list[UUID], result: PurgeResult, *,
                            case_id: UUID | None, authority: str,
                            actor_id: UUID, as_of: datetime) -> None:
        """The exhibits `purge_due` found due: destroyed one at a time, each in a transaction of its own
        (`_purge_evidence_each`), then the counts, the warnings and the tombstone.

        They are not in the transaction that empties the documents, records and lookups: the object store's
        delete cannot be rolled back, so a failure after a delete (a later exhibit, a later leg, the tombstone,
        the commit) would leave objects destroyed, their rows unmarked and every later sweep reporting "no
        object found". A case hold entered during a delete waits only for the exhibit in flight, and every
        exhibit after that reads it and is kept. So does a retention date extended since the sweep: each
        exhibit reads its case's date again under the same locks, at the sweep's instant `as_of`."""
        storage = self._purge_evidence_each(evidence_ids, actor_id=actor_id,
                                            rule="case.retention_until", due_by=as_of)
        outcome = storage.outcome
        if storage.held:
            # Reread under the rows' locks: a hold placed since the sweep keeps its exhibit, and is never
            # acknowledged on one destroyed.
            kept = len(storage.held)
            result.held_back += kept
            result.count("held_back", [("evidence", i) for i in storage.held])
            result.warn_about(
                lambda n, _u: (
                    f"{count_of(n, 'exhibit', 'exhibits')} came under a "
                    f"legal hold between the sweep and the purge and "
                    f"{agree(n, 'was', 'were')} kept."),
                storage.held)
            held_ids = set(storage.held)
            evidence_ids = [i for i in evidence_ids if i not in held_ids]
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
        if storage.not_due:
            result.count("skipped", [("evidence", i) for i in storage.not_due])
            result.warn_about(_no_longer_due_warning, storage.not_due)
            not_due = set(storage.not_due)
            evidence_ids = [i for i in evidence_ids if i not in not_due]
        result.evidence_purged = len(evidence_ids)
        result.count("evidence_purged", evidence_ids)
        # All three counts, always: the batch verdict is the WORST outcome, not the only one, so a batch with one
        # lock and one transport failure reports both.
        result.storage_deleted = storage.deleted
        result.storage_locked = storage.locked
        result.storage_failed = storage.failed
        result.count("storage_deleted", storage.deleted_ids)
        result.count("storage_locked", storage.locked_ids)
        result.count("storage_failed", storage.failed_ids)
        if len(storage.warning_about) == len(storage.warnings):
            for text, about in zip(storage.warnings, storage.warning_about,
                                    strict=True):
                result.warn_about(text, (about,))
        else:
            result.warnings.extend(storage.warnings)
        if storage.locked:
            # The REFUSAL count in EXHIBIT ROWS, not the batch size
            # and not the number of object versions -- see
            # `_StorageOutcome`. The per-key version detail is in
            # the warnings copied above.
            result.warn_about(
                lambda n, total: (
                    f"{n} of {total} evidence "
                    f"rows are under a retention lock and could not be "
                    f"deleted. The retention schedule says destroy; the "
                    f"object store disagrees. Those rows are NOT marked "
                    f"purged and stay due, so the sweep after the lock "
                    f"expires finishes the job. Check the lock's expiry "
                    f"on the object store before telling anybody the "
                    f"bytes are gone."),
                storage.locked_ids, evidence_ids)
        if storage.failed:
            # Distinct from LOCKED on purpose: a lock is a lawful
            # refusal that will expire, a failure is a store that
            # did not answer -- or had nothing under the key -- and
            # somebody has to look before the next sweep retries it.
            result.warn_about(
                lambda n, total: (
                    f"{n} of {total} evidence "
                    f"objects could not be deleted, and NOT because of a "
                    f"retention lock. Those rows are NOT marked purged. "
                    f"The bytes may still be there; do not report this "
                    f"as a completed destruction."),
                storage.failed_ids, evidence_ids)
        if outcome == STORAGE_NA:
            # NO OBJECT STORE WAS CONTACTED AT ALL, and the caller has to be told. `RetentionService(conn)`
            # takes `storage=None` and the HTTP routers construct it that way, so every purge through the API
            # marks the rows purged and never reaches the bytes. The tombstone records NOT_APPLICABLE, which is
            # honest, but the response must say so too, or `evidence_purged: N` reads as "destroyed, no problems".
            result.warnings.append(
                "evidence rows are marked purged but NO OBJECT "
                "STORE WAS CONFIGURED for this purge, so the bytes "
                "were never touched. The record says destroyed; "
                "nothing asked the object store. Do not report this "
                "as a destruction.")

        if evidence_ids:
            # In a transaction of its own, after the marks are committed: a tombstone that cannot be written must
            # not take back the `purged_at` of objects the store has already deleted. Said loudly instead, because
            # these exhibits are no longer due and a second purge will not record them.
            try:
                with self._c.transaction():
                    self._evidence_tombstones(
                        result, storage, case_id=case_id, authority=authority,
                        actor_id=actor_id, rule="case.retention_until")
            except Exception as exc:
                # `from None`: a router replaces the message of an error chained to a database error
                # (`safe_detail`), and this one has to reach the operator. The cause is logged.
                log.error("exhibits were destroyed and marked purged but "
                          "their tombstone could not be written", exc_info=exc)
                raise RetentionError(
                    f"{count_of(len(evidence_ids), 'exhibit', 'exhibits')} "
                    f"{agree(len(evidence_ids), 'was', 'were')} destroyed and "
                    f"marked purged, but the tombstone that records it could "
                    f"not be written ({type(exc).__name__}). "
                    f"{agree(len(evidence_ids), 'It is', 'They are')} no "
                    f"longer due, so another purge will not write it: tell "
                    f"an administrator, because the purged_at stamps are "
                    f"the only record of this destruction.") from None

    def _purge_evidence_each(self, ids: list[UUID], *, actor_id: UUID,
                             rule: str, due_by: datetime) -> "_StorageOutcome":
        """`_purge_evidence` over `ids`, one exhibit per transaction, in id
        order. Each exhibit is claimed (its row and its case held, its holds
        and its case's retention date reread, the date against `due_by`),
        asked of the store and marked purged inside one transaction
        that commits before the next exhibit is touched; the answers are
        added up, so the three counts still account for the batch and the
        outcome is still the worst of them."""
        parts = []
        for evidence_id in sorted(set(ids)):
            with self._c.transaction():
                parts.append(self._purge_evidence([evidence_id], actor_id=actor_id,
                                                  rule=rule, due_by=due_by))
        locked = sum(p.locked for p in parts)
        failed = sum(p.failed for p in parts)
        return _StorageOutcome(
            outcome=(STORAGE_LOCKED if locked else
                     STORAGE_FAILED if failed else STORAGE_DELETED),
            deleted=sum(p.deleted for p in parts), locked=locked, failed=failed,
            warnings=tuple(w for p in parts for w in p.warnings),
            warning_about=tuple(a for p in parts for a in p.warning_about),
            held=tuple(h for p in parts for h in p.held),
            gone=tuple(g for p in parts for g in p.gone),
            not_due=tuple(n for p in parts for n in p.not_due),
            deleted_ids=tuple(i for p in parts for i in p.deleted_ids),
            locked_ids=tuple(i for p in parts for i in p.locked_ids),
            failed_ids=tuple(i for p in parts for i in p.failed_ids))

    def _purge_evidence(self, ids: list[UUID], *,
                        refuse_held: bool = False, actor_id: UUID | None = None,
                        rule: str | None = None,
                        due_by: datetime | None = None) -> "_StorageOutcome":
        """Ask the object store, then mark ONLY the rows whose bytes went.

        ## The holds are reread under locks

        Each exhibit is locked FOR UPDATE, with its case FOR SHARE, and its holds are reread under those locks
        BEFORE its delete (`_claim_for_destruction`): a hold already written keeps its exhibit (returned in
        `held`, or the whole call refused when `refuse_held`), and a hold written later waits for this
        transaction and then finds the exhibit destroyed (`set_legal_hold` refuses a purged row; 0142 refuses it
        in the database too). The document leg does the same (decision 74). The transaction is the caller's:
        `purge_due` calls this once per exhibit (`_purge_evidence_each`), so a hold waits for one exhibit and not
        for the sweep, and the exhibit's mark is committed before the next is touched; `purge_out_of_schedule`
        calls it once for the whole batch, because the approval is spent with the destruction.

        ## Only confirmed rows are marked

        1. The store is asked through `delete_all_versions()`, which enumerates the versions and reports a
           refusal as a refusal. The evidence bucket is versioned (forced by `--with-lock`), so a keyless
           `delete()` inserts a delete marker and returns success with every version still retrievable by
           version id; it is used only for a store without `delete_all_versions` (the test stubs; nothing in
           production).

        2. A row marked purged on a REFUSAL would vanish from every read path and from `due()`, so nothing would
           retry it and the bytes would sit in the bucket forever under a tombstone saying
           LOCKED_UNTIL_RETENTION. So only a row whose object the store confirmed removed is marked. When the
           caller is `purge_due`, a refused or failed row stays due, and the sweep after the lock expires
           finishes the job and writes its own DELETED record. That is not true of `purge_out_of_schedule`:
           `due()` gates evidence on `case.retention_until <= now`, and that purge exists for exhibits whose
           retention has NOT expired, so a row it leaves unmarked is on no sweep, and that path says so in a
           warning of its own.

        The COUNTS are per EXHIBIT ROW, and are mapped, never `VersionedDeleteResult.outcome`: that property
        says DESTROYED / NOTHING_TO_DELETE, and the tombstone CHECK (migration 0032) takes only the `STORAGE_*`
        words in this module. A key with any locked version is locked (the exhibit is still readable, so
        nothing was destroyed for it however many other versions went); a key with nothing locked and nothing
        removed is failed, because a row that says an exhibit was written while the store has nothing is a
        disagreement to investigate, not a destruction to record; a key the store emptied is deleted, and only
        those rows are marked. Anything `delete_all_versions` raises is a failure it did not recognise as a
        lock, and is counted as one. Every row lands in exactly one counter, so the three add up to the batch.
        The version counts are kept in the warning that names the key they belong to.

        A store without `delete_all_versions` is asked through `delete()`, and its exception, if any, is
        classified by `_is_retention_refusal`.
        """
        if self._storage is None and ids:
            # REFUSE. NOT_APPLICABLE would be a lie for evidence. (`and ids`: with nothing to destroy there is
            # nothing to lie about, and a refusal for a no-op would be its own confusion.)
            #
            # `core.evidence.storage_key` is NOT NULL and `EvidenceService.ingest` commits a row only with its
            # bytes stored, so every exhibit HAS an object and the question always applies. Both governance
            # routers construct `RetentionService(conn)` with no storage, so returning STORAGE_NA would mark rows
            # `purged_at`, hide the exhibit from every read path, leave the bytes intact in MinIO, and have the
            # tombstone, the record designed to outlive the data, assert the object store was not applicable.
            #
            # NOT_APPLICABLE is correct for documents, ingest records and dead letters further down, whose
            # content is nulled in the database and never had an object.
            #
            # Refusing rather than degrading follows `ingest.py:_with_raw`, which 503s when the raw store is
            # missing instead of accepting bytes it will drop; here the cost would be a false record of
            # destruction rather than lost intake.
            raise RetentionError(
                "no evidence object store is configured, so the exhibit "
                "bytes cannot be destroyed. Refusing rather than marking "
                "the rows purged and writing a tombstone that says the "
                "material is gone while it is still in the bucket.")
        # Locked, then reread, before EACH exhibit is destroyed (see the
        # docstring): `rows` claims them one at a time, so the check and
        # the delete it permits sit under one lock.
        held_ids: list[UUID] = []
        gone_ids: list[UUID] = []
        not_due_ids: list[UUID] = []
        rows = self._claim_for_destruction(ids, refuse_held=refuse_held,
                                           held=held_ids, gone=gone_ids,
                                           due_by=due_by, not_due=not_due_ids)
        # COUNTED, not collapsed: a single verdict for the batch would record `storage_locked =
        # len(evidence_ids)`, so one refusal in a hundred and a hundred refusals would write the same number into
        # an append-only tombstone that cannot be corrected afterwards. A bare `except Exception` mapped to
        # LOCKED_UNTIL_RETENTION would also claim a retention lock for a connection reset; STORAGE_FAILED is for
        # that.
        deleted = locked = failed = 0
        destroyed_ids: list[UUID] = []
        locked_ids: list[UUID] = []
        failed_ids: list[UUID] = []
        warnings: list[str] = []
        # The exhibit each warning is about, in step with `warnings`.
        warned: list[UUID] = []
        for evidence_id, key in rows:
            if hasattr(self._storage, "delete_all_versions"):
                try:
                    r = self._storage.delete_all_versions(key)
                except Exception as exc:  # noqa: BLE001 - counted, not hidden
                    # Not a lock (the method returns those as a count) and not a deletion: an unrecognised
                    # refusal or a store that did not answer. The key is named because on the scheduled path the
                    # next sweep will retry it and somebody should know why; on the out-of-schedule path nothing
                    # will, which is why that caller adds a warning of its own.
                    failed += 1
                    failed_ids.append(evidence_id)
                    warned.append(evidence_id)
                    warnings.append(
                        f"object store refused storage_key {key!r} for a "
                        f"reason that is not a retention lock "
                        f"({type(exc).__name__}: {exc}); the row is not "
                        f"marked purged")
                    continue
                if r.versions_locked:
                    # Bytes remain, so this ROW is a refusal whatever else went: locked wins over removed, or an
                    # exhibit with one version removed and one refused would report `storage_deleted: 1` while
                    # its row stays unpurged and every byte stays readable.
                    #
                    # The VERSION counts go in a warning naming the key, not in a counter the router publishes
                    # next to a row count.
                    locked += 1
                    locked_ids.append(evidence_id)
                    warned.append(evidence_id)
                    warnings.append(
                        f"{r.versions_locked} of "
                        f"{count_of(r.versions_seen, 'version', 'versions')} "
                        f"of storage_key {key!r} "
                        f"{agree(r.versions_locked, 'is', 'are')} under a "
                        f"retention lock "
                        f"({r.versions_removed} removed); the exhibit's bytes "
                        f"remain, so nothing was destroyed for it and the row "
                        f"is not marked purged")
                    continue
                if r.versions_removed == 0:
                    failed += 1
                    failed_ids.append(evidence_id)
                    warned.append(evidence_id)
                    warnings.append(
                        f"no object found for storage_key {key!r}: the store "
                        f"holds no bytes under it "
                        f"({count_of(r.versions_seen, 'version', 'versions')} "
                        f"listed, "
                        f"{agree(r.versions_seen, 'not', 'none of them')} an "
                        f"object), so "
                        f"nothing was destroyed and the row is not marked "
                        f"purged. The database says an exhibit was written; "
                        f"the object store has nothing.")
                    continue
                # One row, one count. `deleted` is len(destroyed_ids) by
                # construction, which is what makes it the number of rows
                # this method marked `purged_at`.
                deleted += 1
                destroyed_ids.append(evidence_id)
                continue
            try:
                self._storage.delete(key)
            except Exception as exc:  # noqa: BLE001 - a refusal IS the answer
                if _is_retention_refusal(exc):
                    locked += 1
                    locked_ids.append(evidence_id)
                else:
                    failed += 1
                    failed_ids.append(evidence_id)
                continue
            deleted += 1
            destroyed_ids.append(evidence_id)
        if destroyed_ids:
            # ONLY these. A row marked purged while its bytes are in the bucket is the false record this method
            # exists to end. A row left unmarked is due again on the next SCHEDULED sweep;
            # `purge_out_of_schedule` has no such sweep behind it and warns instead, because `due()` never
            # returns an exhibit whose case retention has not expired.
            #
            # The row keeps what names it: its title, which the register and the custody trail call the
            # tombstone's exhibit by, and the hashes, size, media type and storage key that say what was
            # lodged. What it said goes with the bytes, in the same update: the description, the source
            # address and the extracted text, which a reader of the register or the search would otherwise
            # read from an exhibit the product reports destroyed. The vectors are the trigger's
            # (`evidence_vectors_follow` deletes them when `purged_at` moves). The full-text vector is
            # emptied in a statement of its own, because `evidence_tsv_update` rebuilds it from the title
            # whenever the description or the text changes, and would put the title and nothing else back
            # over a NULL set in the same update. Both run in the caller's transaction.
            self._c.execute(
                """UPDATE core.evidence
                      SET purged_at = now(), description = NULL, source_url = NULL,
                          extracted_text = NULL
                    WHERE id = ANY(%s)""", (destroyed_ids,))
            self._c.execute(
                "UPDATE core.evidence SET search_tsv = NULL "
                "WHERE id = ANY(%s) AND purged_at IS NOT NULL", (destroyed_ids,))
            if actor_id is not None:
                # The exhibit's own custody trail ends with its destruction, in the transaction that marks it, so
                # "who touched this exhibit, and when" says who destroyed it. The tombstone counts the batch;
                # this names the exhibit. Written after every delete, so the chain's lock is not held while the
                # store answers.
                self._c.execute(
                    """INSERT INTO core.evidence_custody
                           (evidence_id, action, actor_id, detail)
                       SELECT x, 'DESTROYED', %s, %s FROM unnest(%s::uuid[]) AS x""",
                    (actor_id, Json({"rule": rule,
                                     "storage_outcome": STORAGE_DELETED}),
                     destroyed_ids))
        if locked:
            outcome = STORAGE_LOCKED
        elif failed:
            outcome = STORAGE_FAILED
        else:
            outcome = STORAGE_DELETED
        return _StorageOutcome(outcome=outcome, deleted=deleted,
                               locked=locked, failed=failed,
                               warnings=tuple(warnings),
                               warning_about=tuple(warned),
                               held=tuple(held_ids),
                               gone=tuple(gone_ids),
                               not_due=tuple(not_due_ids),
                               deleted_ids=tuple(destroyed_ids),
                               locked_ids=tuple(locked_ids),
                               failed_ids=tuple(failed_ids))

    def _claim_for_destruction(self, ids: list[UUID], *, refuse_held: bool,
                               held: list, gone: list,
                               due_by: datetime | None = None,
                               not_due: list | None = None):
        """Yield `(id, storage_key)` for each exhibit that may be destroyed now, having locked it and its case
        and read its holds under those locks. The caller destroys what it is handed before asking for the next,
        so every delete is preceded by a read of the holds that nobody can change until the transaction ends: a
        hold already written is seen and keeps its exhibit, one written after waits for the transaction and then
        finds the exhibit destroyed (`set_legal_hold` refuses a purged row, and 0142 refuses it in the
        database).

        Scheduled sweep (`refuse_held` False): one exhibit at a time, in id order, each in a transaction of its
        own (`_purge_evidence_each`). A court order entered while the sweep is part way through lands at once on
        every exhibit the sweep has not reached; it waits only on the exhibit in flight. So does a case hold,
        which takes the case row FOR UPDATE: it is read by every exhibit after the one being destroyed.

        Out-of-schedule purge (`refuse_held` True): every row and case locked first, in the same order, and the
        whole batch refused if any of it came under a hold since the check that preceded the approval, so
        nothing is destroyed and the approval is not spent. Case rows before exhibit rows, each in id order, so
        two transactions never take them in opposite orders. `core.evidence.case_id` is fixed once lodged
        (0140), so reading it unlocked to find the cases is safe.

        `due_by`, the scheduled sweep's instant, also has the case's retention date read again under the same
        locks: an exhibit whose case's date was extended since `due()` chose it is no longer due, is appended
        to `not_due` and is not handed out. A case edit writes the case row, which is held FOR SHARE here, so
        a date already extended is read and one extended later waits for the exhibit in flight. The store's
        lock on the exhibit is lengthened only after the date commits (`EvidenceService.extend_locks`), so the
        date and not the lock is what keeps an exhibit whose old lock has run out. The out-of-schedule purge
        passes none: it destroys exhibits whose date has not come."""
        wanted = sorted(set(ids))
        batches = [wanted] if refuse_held else [[i] for i in wanted]
        for batch in batches:
            # The object lock before any row lock: a restore holds it while it writes the store and then takes
            # the row, so a destruction that held the row and waited for the lock would wait on the restore
            # while the restore waited on it. Once the lock is ours no restore is between its read of the row
            # and its put, and one that starts waits until this transaction ends and then finds the exhibit
            # purged, or still held by the store's lock.
            lock_exhibit_objects(self._c, batch)
            self._c.execute(
                """SELECT c.id FROM core."case" c
                    WHERE c.id IN (SELECT e.case_id FROM core.evidence e
                                    WHERE e.id = ANY(%s))
                    ORDER BY c.id FOR SHARE""", (batch,))
            self._c.execute(
                "SELECT id FROM core.evidence WHERE id = ANY(%s) "
                "ORDER BY id FOR UPDATE", (batch,))
            current = self._c.execute(
                """SELECT e.id, e.storage_key, e.purged_at IS NOT NULL,
                          e.legal_hold OR c.legal_hold,
                          %s::timestamptz IS NULL OR c.retention_until <= %s::date
                     FROM core.evidence e JOIN core."case" c ON c.id = e.case_id
                    WHERE e.id = ANY(%s) ORDER BY e.id""",
                (due_by, due_by, batch)).fetchall()
            gone.extend(r[0] for r in current if r[2])
            held.extend(r[0] for r in current if r[3] and not r[2])
            if not_due is not None:
                not_due.extend(r[0] for r in current
                               if not r[2] and not r[3] and not r[4])
            if held and refuse_held:
                raise RetentionError(
                    f"{len(held)} of the selected exhibits came under a legal "
                    f"hold since this purge was checked. A hold "
                    f"overrides all deletion: nothing was destroyed and the "
                    f"approval was not spent.")
            for r in current:
                if not r[2] and not r[3] and r[4]:
                    yield r[0], r[1]

    def _purge_documents(self, ids: list[UUID], *, authority: str,
                         actor_id: UUID, result: "PurgeResult") -> None:
        """The document leg, inside purge_due's transaction.

        (a) EVERY version of every candidate is locked FOR UPDATE, the mode
        that conflicts with the key-share lock a new citation's foreign key
        takes on the version it cites (FOR NO KEY UPDATE does not), then the
        cases citing any of them FOR SHARE, so a hold placed on a document
        or on a citing case, or a new citation of any version, waits for
        this transaction and a purge cannot race a hold; (b) the hold is
        rechecked under those locks and anything now held is kept; (c) raw
        markup is deleted with its document unless another unpurged
        document still names the object or a collector is attaching it to one
        (`rawstore.raw_key_lock`), a failed delete keeps the document
        (it stays due) and names the key, and raw markup due with no store
        configured is refused rather than recorded as destroyed; (d) the row
        survives with its content, digest, title, address and author
        identities emptied; (e) every registered side table is scrubbed;
        (f) identity watch matches are scrubbed; (g) the tombstone names
        only what was purged and what happened to its markup."""
        versions = self._c.execute(
            """SELECT v.id FROM collect.document v
                WHERE EXISTS (
                        SELECT 1 FROM collect.document d
                         WHERE d.id = ANY(%s)
                           AND ((d.external_id IS NULL AND v.id = d.id)
                                OR (d.external_id IS NOT NULL
                                    AND v.source_id = d.source_id
                                    AND v.external_id = d.external_id)))
                ORDER BY v.id FOR UPDATE""", (ids,)).fetchall()
        version_ids = [r[0] for r in versions]
        self._c.execute(
            f"""SELECT k.id FROM core."case" k
                 WHERE k.id IN (SELECT c.case_id FROM ({_citations_sql()}) c
                                 WHERE c.document_id = ANY(%s))
                 ORDER BY k.id FOR SHARE""", (version_ids,))
        unheld = [r[0] for r in self._c.execute(
            f"""SELECT d.id FROM collect.document d
                 WHERE d.id = ANY(%s) AND d.purged_at IS NULL
                   AND ({_DOCUMENT_HELD_SQL}) IS NULL""", (ids,)).fetchall()]
        kept = len(ids) - len(unheld)
        if kept:
            result.held_back += kept
            result.warnings.append(
                f"{count_of(kept, 'collected document', 'collected documents')} "
                f"came under a legal hold between the sweep and the purge and "
                f"{agree(kept, 'was', 'were')} kept.")
        keys = self._c.execute(
            """SELECT d.id, d.body_html_key FROM collect.document d
                WHERE d.id = ANY(%s) AND d.body_html_key IS NOT NULL""",
            (unheld,)).fetchall()
        failed_ids: set[UUID] = set()
        deleted_ids: set[UUID] = set()
        shared = 0
        attaching = 0
        if keys and self._document_raw is None:
            raise RetentionError(_NO_DOCUMENT_RAW_STORE)
        for document_id, key in keys:
            # The key is held from the existence check to the delete's answer. The check reads committed
            # rows, so it cannot see a document a collector has inserted and not yet committed, and the
            # collector puts the object before it names the key: without the lock the delete takes the
            # object the new document is about to name. A collector in flight holds the same lock to the end
            # of its transaction, so a key this cannot have is one being attached right now, and is kept.
            # Session scoped, and given back as soon as the delete has answered. Nothing else waits on a
            # lock while it is held (the check is a plain read), so a collector's wait on it is only the
            # length of one object delete, and a lock held to the end of this transaction, which goes on
            # to write the audit chain, would be the opening for a deadlock with a collector's.
            if not self._claim_raw_key(key):
                attaching += 1
                continue
            try:
                still = self._c.execute(
                    """SELECT 1 FROM collect.document d
                        WHERE d.body_html_key = %s AND d.purged_at IS NULL
                          AND NOT (d.id = ANY(%s)) LIMIT 1""",
                    (key, unheld)).fetchone()
                if still is not None:
                    shared += 1
                    continue
                try:
                    self._document_raw.delete(key)
                    deleted_ids.add(document_id)
                except Exception as exc:  # noqa: BLE001 - counted, and the row kept
                    failed_ids.add(document_id)
                    result.warnings.append(
                        f"the object store refused to delete collected markup "
                        f"{key!r} ({type(exc).__name__}); its document is not "
                        f"marked purged and stays due, so the next sweep retries.")
            finally:
                self._release_raw_key(key)
        if shared:
            result.warnings.append(
                f"{count_of(shared, 'markup object is', 'markup objects are')} "
                f"still used by other documents and "
                f"{agree(shared, 'was', 'were')} kept.")
        if attaching:
            result.warnings.append(
                f"{count_of(attaching, 'markup object is', 'markup objects are')} "
                f"being attached to a document that collection is storing and "
                f"{agree(attaching, 'was', 'were')} kept.")
        targets = [i for i in unheld if i not in failed_ids]
        if not targets:
            return
        purged = [r[0] for r in self._c.execute(
            """UPDATE collect.document
                  SET purged_at = now(),
                      content_sha256 = sha256(convert_to('purged:' || id::text, 'UTF8')),
                      body_text = '', title = NULL, external_url = NULL,
                      author_handle = NULL, author_uid = NULL,
                      body_html_key = NULL, search_tsv = NULL
                WHERE id = ANY(%s) AND purged_at IS NULL
            RETURNING id""", (targets,)).fetchall()]
        if not purged:
            return
        for statement in DOCUMENT_PURGE_SCRUBS.values():
            if statement.lstrip().upper().startswith("HOLDS NO PERSONAL DATA"):
                continue
            self._c.execute(statement, {"ids": purged})
        self._c.execute(
            """UPDATE collect.watch_hit h
                  SET matched_on = (
                        SELECT coalesce(jsonb_agg(
                                 CASE WHEN e.v ~ '^(keyword|selector|regex|signature_keyword|signature_selector|signature_regex|chat):'
                                      THEN to_jsonb(e.v)
                                      ELSE to_jsonb(split_part(e.v, ':', 1)
                                                    || ':[purged]') END
                                 ORDER BY e.o), '[]'::jsonb)
                          FROM jsonb_array_elements_text(h.matched_on)
                               WITH ORDINALITY AS e(v, o))
                WHERE h.document_id = ANY(%s)
                  AND jsonb_typeof(h.matched_on) = 'array'""", (purged,))
        result.documents_purged += len(purged)
        # One tombstone per outcome, as for exhibits: a refused sibling is not purged and so is in neither, and
        # a document whose markup is shared or absent had no object of its own to destroy.
        removed = [i for i in purged if i in deleted_ids]
        no_object = [i for i in purged if i not in deleted_ids]
        for outcome, stone_ids in ((STORAGE_DELETED, removed),
                                   (STORAGE_NA, no_object)):
            if stone_ids:
                self._stone(
                    result, case_id=None, object_type="document",
                    ids=stone_ids, authority=authority, actor_id=actor_id,
                    rule="retention_rule", storage_outcome=outcome)

    def _claim_raw_key(self, key: str) -> bool:
        """Take the advisory lock a raw-markup key's two parties share, or say a collector has it. Never
        waits: a purge that waited on a collector would hold its document locks for the length of the
        collector's transaction."""
        from noctornal_api.rawstore import raw_key_lock
        return bool(self._c.execute(
            "SELECT pg_try_advisory_lock(hashtextextended(%s, 0))",
            (raw_key_lock(key),)).fetchone()[0])

    def _release_raw_key(self, key: str) -> None:
        """Give the key back. Guarded because this is SQL in a `finally`: when the connection is what
        failed, an error from here would replace the one unwinding through it, and a session lock lives and
        dies with its session, so a connection too broken to run this has already released it."""
        from noctornal_api.rawstore import raw_key_lock
        try:
            self._c.execute("SELECT pg_advisory_unlock(hashtextextended(%s, 0))",
                            (raw_key_lock(key),))
        except Exception:  # noqa: BLE001 - must not mask the real failure
            log.warning("advisory unlock failed for a collected markup key; if the connection is "
                        "still usable the lock is stranded until this process exits", exc_info=True)
