"""Tombstones and the audit rows retention writes."""
from __future__ import annotations

from uuid import UUID

from psycopg.types.json import Json

from noctornal_api.retention.core import (
    STORAGE_DELETED,
    STORAGE_FAILED,
    STORAGE_LOCKED,
    _StorageOutcome,
)
from noctornal_api.retention.models import PurgeResult


class ReportingMixin:
    def _stone(self, result: PurgeResult, **fields) -> None:
        """Write a tombstone and say, on the result, which objects it
        records (`PurgeResult.stones`): an answer to a caller who may know
        of only some of them leaves out a tombstone that records none of
        theirs."""
        stone = self._tombstone(**fields)
        result.tombstones.append(stone)
        result.stones[stone] = frozenset(fields["ids"])

    def _evidence_tombstones(self, result: PurgeResult,
                             storage: "_StorageOutcome", *,
                             case_id: UUID | None, authority: str,
                             actor_id: UUID, rule: str,
                             approval_request_id: UUID | None = None,
                             ) -> None:
        """One evidence tombstone per storage outcome, each counting the exhibits that had it: DELETED, then
        LOCKED_UNTIL_RETENTION, then FAILED, and none for an outcome no exhibit had.

        Each exhibit is destroyed on its own answer, so a sweep can have some locks ended and some not (a lock
        runs a year from lodging, so exhibits lodged in a case's last year are still locked when it falls due).
        One tombstone carrying the worst outcome for the whole batch would record the destroyed exhibits as
        locked, and the refused ones would be counted again by the sweep that later destroys them."""
        for outcome, ids in ((STORAGE_DELETED, storage.deleted_ids),
                             (STORAGE_LOCKED, storage.locked_ids),
                             (STORAGE_FAILED, storage.failed_ids)):
            if ids:
                self._stone(
                    result, case_id=case_id, object_type="evidence",
                    ids=list(ids), authority=authority, actor_id=actor_id,
                    rule=rule, approval_request_id=approval_request_id,
                    storage_outcome=outcome)

    def _audit_document(self, actor_id: UUID, action: str, document_id: UUID,
                        detail: dict) -> None:
        """A document hold's audit row: no case, the document as its object."""
        self._c.execute(
            """INSERT INTO audit.event
                   (actor_id, actor_kind, action, object_type, object_id, detail)
               VALUES (%s, 'USER', %s, 'document', %s, %s)""",
            (actor_id, action, document_id, Json(detail)))

    def _tombstone(self, *, case_id: UUID | None, object_type: str,
                   ids: list[UUID], authority: str, actor_id: UUID,
                   rule: str | None, storage_outcome: str,
                   approval_request_id: UUID | None = None) -> UUID:
        row = self._c.execute(
            """INSERT INTO core.purge_tombstone
                   (case_id, object_type, object_count, rule, authority,
                    approval_request_id, purged_by, storage_outcome, detail)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
               RETURNING id""",
            (case_id, object_type, len(ids), rule, authority.strip(),
             approval_request_id, actor_id, storage_outcome,
             # Counts and shape only. A tombstone that quoted what it
             # destroyed would be a copy of it.
             Json({"object_count": len(ids)}))).fetchone()
        self._audit(case_id, actor_id, "PURGE_EXECUTED", {
            "object_type": object_type, "count": len(ids), "rule": rule,
            "authority": authority.strip(), "storage_outcome": storage_outcome,
        })
        return row[0]

    def tombstones(self, case_id: UUID | None = None,
                   limit: int = 100) -> list[dict]:
        """The record of destruction. Readable long after the data is not."""
        if case_id is None:
            rows = self._c.execute(
                """SELECT id, case_id, object_type, object_count, rule,
                          authority, purged_by, purged_at, storage_outcome
                     FROM core.purge_tombstone
                    ORDER BY purged_at DESC LIMIT %s""", (limit,)).fetchall()
        else:
            rows = self._c.execute(
                """SELECT id, case_id, object_type, object_count, rule,
                          authority, purged_by, purged_at, storage_outcome
                     FROM core.purge_tombstone WHERE case_id = %s
                    ORDER BY purged_at DESC LIMIT %s""",
                (case_id, limit)).fetchall()
        return [{"id": str(r[0]),
                 "case_id": str(r[1]) if r[1] else None,
                 "object_type": r[2], "object_count": r[3], "rule": r[4],
                 "authority": r[5], "purged_by": str(r[6]),
                 "purged_at": r[7].isoformat(), "storage_outcome": r[8]}
                for r in rows]

    def _audit(self, case_id: UUID | None, actor_id: UUID, action: str,
               detail: dict, *, outcome: str = "SUCCESS",
               object_type: str = "retention",
               object_id: UUID | None = None) -> None:
        self._c.execute(
            """INSERT INTO audit.event
                   (actor_id, actor_kind, action, object_type, object_id,
                    case_id, outcome, detail)
               VALUES (%s, 'USER', %s, %s, %s, %s, %s, %s)""",
            (actor_id, action, object_type, object_id, case_id, outcome,
             Json(detail)))
