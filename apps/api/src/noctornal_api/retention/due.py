"""What is expired: the due sweep, the document and unattached backlogs."""
from __future__ import annotations

from datetime import datetime, timezone
from uuid import UUID

from noctornal_api.retention.models import DueItem
from noctornal_api.retention.sql import _DOCUMENT_HELD_SQL


class DueMixin:
    def due(self, *, case_id: UUID | None = None,
            as_of: datetime | None = None, limit: int = 500,
            unattached_only: bool = False) -> list[DueItem]:
        """Everything past its retention, INCLUDING what is held.

        Held items are returned flagged rather than filtered out, because "nothing is due" and "eleven things
        are due and all of them are frozen by a court order" are different answers and an operator needs the
        second one.

        `unattached_only` leaves out everything that belongs to a case: the exhibits, lookups, answers, batches
        and samples, which all have one, and the ingest records attached to one. What is left is what no case's
        clock or hold governs: collected documents, dead letters and the records attached to no case, which is
        the deployment-wide sweep's. The filter is in the query and not applied after it, so a backlog of case
        records cannot fill the limit and starve the records that have none.
        """
        now = as_of or datetime.now(timezone.utc)
        items: list[DueItem] = []

        evidence = [] if unattached_only else self._c.execute(
            """SELECT e.id, e.case_id, c.retention_until, e.legal_hold,
                      e.legal_hold_reason, c.legal_hold
                 FROM core.evidence e
                 JOIN core."case" c ON c.id = e.case_id
                WHERE e.purged_at IS NULL
                  AND c.retention_until <= %s::date
                  AND (%s::uuid IS NULL OR e.case_id = %s)
                ORDER BY c.retention_until LIMIT %s""",
            (now, case_id, case_id, limit)).fetchall()
        for row in evidence:
            items.append(DueItem(
                object_type="evidence", object_id=row[0], case_id=row[1],
                deadline=datetime.combine(row[2], datetime.min.time(),
                                          tzinfo=timezone.utc),
                rule="case.retention_until",
                held=bool(row[3] or row[5]),
                hold_reason=row[4] or ("case-level legal hold" if row[5] else None)))

        # `collect.document` has NO case_id: a document hangs off a source and is material in however many cases
        # cite it. So a case-scoped sweep must not touch documents AT ALL, or `purge_due(case_id=X)` would
        # destroy deployment-wide documents and write the tombstone under case X, the cross-case destruction the
        # out-of-schedule router refuses by name.
        #
        # Decision 74: a due document is HELD when any version of it carries a document-level hold, is cited by
        # a case under legal hold, or supports an assertion that has not been retracted (`_DOCUMENT_HELD_SQL`,
        # the one predicate the purge rechecks under its locks). Held ones are ordered AFTER the unheld, so a
        # backlog of held documents cannot fill the limit and starve the sweep; purge_due counts them with a
        # query of its own.
        if case_id is None:
            documents = self._c.execute(
                f"""SELECT d.id, d.retain_until, d.category, held.reason
                     FROM collect.document d
                     CROSS JOIN LATERAL (SELECT {_DOCUMENT_HELD_SQL} AS reason) held
                    WHERE d.purged_at IS NULL AND d.retain_until IS NOT NULL
                      AND d.retain_until <= %s
                    ORDER BY (held.reason IS NOT NULL), d.retain_until
                    LIMIT %s""",
                (now, limit)).fetchall()
            for row in documents:
                items.append(DueItem(
                    object_type="document", object_id=row[0], case_id=None,
                    deadline=row[1], rule=f"retention_rule[{row[2]}]",
                    held=row[3] is not None, hold_reason=row[3],
                    category=row[2]))

        # Ingest. docs/17 F17(a): `ingest.record.retain_until` (migration 0033) and
        # `ingest.dead_letter.retain_until` (0040) carry the clock. The 90-day dead-letter default is the
        # shortest rule because unassessed third-party victim data deserves it.
        #
        # A case legal hold covers ingest records attached to that case: a hold that stopped at the schema
        # boundary would have a gap, and the ingest side is the material most likely to be the subject of one.
        #
        # A category clock only ever SHORTENS (rule 2 above): a record attached to a case falls due at the
        # earlier of its category stamp and the case's own retention instant, 00:00 UTC on that day. Read here,
        # so a record attached later, or a case whose date is brought forward, is covered too.
        records = self._c.execute(
            """SELECT r.id, r.case_id, d.deadline, r.category,
                      coalesce(c.legal_hold, false),
                      d.deadline < r.retain_until
                 FROM ingest.record r
                 LEFT JOIN core."case" c ON c.id = r.case_id
                 CROSS JOIN LATERAL (
                   SELECT CASE WHEN c.retention_until IS NULL THEN r.retain_until
                               ELSE least(r.retain_until,
                                          c.retention_until::timestamp
                                            AT TIME ZONE 'UTC') END AS deadline) d
                WHERE r.purged_at IS NULL AND r.retain_until IS NOT NULL
                  AND d.deadline <= %s
                  AND (%s::uuid IS NULL OR r.case_id = %s)
                  AND (NOT %s OR r.case_id IS NULL)
                ORDER BY d.deadline LIMIT %s""",
            (now, case_id, case_id, unattached_only, limit)).fetchall()
        for row in records:
            items.append(DueItem(
                object_type="ingest_record", object_id=row[0], case_id=row[1],
                deadline=row[2],
                rule=("case.retention_until" if row[5]
                      else f"retention_rule[{row[3]}]"),
                held=bool(row[4]),
                hold_reason="case-level legal hold" if row[4] else None,
                category=row[3]))

        # Dead letters have no case, so no case hold can reach them. They
        # are scoped out entirely when a case_id is named rather than
        # silently included in every case's sweep.
        if case_id is None:
            dead = self._c.execute(
                """SELECT dl.id, dl.retain_until, dl.redacted
                     FROM ingest.dead_letter dl
                    WHERE dl.purged_at IS NULL AND dl.retain_until IS NOT NULL
                      AND dl.retain_until <= %s
                    ORDER BY dl.retain_until LIMIT %s""",
                (now, limit)).fetchall()
            for row in dead:
                items.append(DueItem(
                    object_type="dead_letter", object_id=row[0], case_id=None,
                    deadline=row[1], rule="dead_letter[90d default]",
                    held=False,
                    hold_reason=None if row[2] else
                    "predates the redactor: still verbatim on disk"))
        # Lookups, answers and batches follow the CASE clock and the case's legal hold, as exhibits do. A
        # provider test (no case) is never selected.
        for object_type, table in (() if unattached_only else (
                ("lookup", "ingest.lookup"),
                ("lookup_result", "ingest.lookup_result"),
                ("lookup_batch", "ingest.lookup_batch"))):
            rows = self._c.execute(
                f"""SELECT x.id, x.case_id, c.retention_until, c.legal_hold
                      FROM {table} x JOIN core."case" c ON c.id = x.case_id
                     WHERE x.purged_at IS NULL AND c.retention_until <= %s::date
                       AND (%s::uuid IS NULL OR x.case_id = %s)
                     ORDER BY c.retention_until LIMIT %s""",
                (now, case_id, case_id, limit)).fetchall()
            for row in rows:
                items.append(DueItem(
                    object_type=object_type, object_id=row[0], case_id=row[1],
                    deadline=datetime.combine(row[2], datetime.min.time(),
                                              tzinfo=timezone.utc),
                    rule="case.retention_until", held=bool(row[3]),
                    hold_reason="case-level legal hold" if row[3] else None))
        if not unattached_only:
            items.extend(self._due_samples(case_id, now, limit))
        return items

    def _due_samples(self, case_id: UUID | None, now: datetime,
                     limit: int) -> list[DueItem]:
        """Lab samples still in the working store whose case's retention has expired, held ones flagged. docs/11:
        a record case's sample leaves only through the retention purge. A sample with no case has no case
        clock."""
        rows = self._c.execute(
            """SELECT s.id, s.case_id, c.retention_until, s.legal_hold,
                      c.legal_hold
                 FROM lab.sample s JOIN core."case" c ON c.id = s.case_id
                WHERE s.state <> 'REJECTED' AND c.retention_until <= %s::date
                  AND (%s::uuid IS NULL OR s.case_id = %s)
                ORDER BY c.retention_until LIMIT %s""",
            (now, case_id, case_id, limit)).fetchall()
        return [DueItem(
            object_type="sample", object_id=r[0], case_id=r[1],
            deadline=datetime.combine(r[2], datetime.min.time(),
                                      tzinfo=timezone.utc),
            rule="case.retention_until", held=bool(r[3] or r[4]),
            hold_reason=("sample-level legal hold" if r[3]
                         else "case-level legal hold" if r[4] else None))
            for r in rows]

    def _no_longer_due(self, record_ids, lookup_ids, result_ids, batch_ids,
                       sample_ids, as_of: datetime) -> set[UUID]:
        """Of the case-clocked items a sweep chose, those its case's retention date no longer makes due at
        `as_of`, read with the same predicates as `due()`. Called with the cases held FOR SHARE. A record keeps
        its own category clock, so a later case date leaves it due when that clock has run out; a sample is
        read here and again under its own row lock (`_purge_samples`)."""
        later: set[UUID] = set()
        if record_ids:
            later |= {r[0] for r in self._c.execute(
                """SELECT r.id FROM ingest.record r
                     JOIN core."case" c ON c.id = r.case_id
                    WHERE r.id = ANY(%s)
                      AND least(r.retain_until,
                                c.retention_until::timestamp AT TIME ZONE 'UTC') > %s""",
                (record_ids, as_of)).fetchall()}
        for ids, table in ((lookup_ids, "ingest.lookup"),
                           (result_ids, "ingest.lookup_result"),
                           (batch_ids, "ingest.lookup_batch"),
                           (sample_ids, "lab.sample")):
            if ids:
                later |= {r[0] for r in self._c.execute(
                    f"""SELECT x.id FROM {table} x JOIN core."case" c ON c.id = x.case_id
                         WHERE x.id = ANY(%s) AND c.retention_until > %s::date""",
                    (ids, as_of)).fetchall()}
        return later

    def _case_held_now(self, case_id: UUID) -> bool:
        """The case's legal hold, read under a share lock on its row: a hold written before this is seen, one
        written after waits for the caller's transaction to commit. Only inside a transaction."""
        row = self._c.execute(
            'SELECT legal_hold FROM core."case" WHERE id = %s FOR SHARE',
            (case_id,)).fetchone()
        return bool(row and row[0])

    def _held_document_count(self, now: datetime) -> int:
        """Due documents that a hold keeps, counted on their own rather than
        from the LIMITed due list, so a backlog of held documents is
        reported in full and cannot hide in the limit."""
        return self._c.execute(
            f"""SELECT count(*) FROM collect.document d
                 WHERE d.purged_at IS NULL AND d.retain_until IS NOT NULL
                   AND d.retain_until <= %s
                   AND ({_DOCUMENT_HELD_SQL}) IS NOT NULL""",
            (now,)).fetchone()[0]

    def document_backlog(self, as_of: datetime | None = None
                         ) -> tuple[int, int, datetime | None]:
        """(collected documents past their clock, how many of those no hold keeps, the oldest deadline among
        those), counts and a date only.

        The hold is `_DOCUMENT_HELD_SQL`, the one predicate `due()` and the purge's recheck read, so what the
        sweep's dry run and the readiness row report is what the sweep would act on: a second statement of the
        rule could drift from it. Uncapped on purpose (a LIMITed list would hide a backlog in its limit); the
        predicate is evaluated only for rows already past their clock, so a deployment with nothing due pays for
        one index range scan."""
        now = as_of or datetime.now(timezone.utc)
        row = self._c.execute(
            f"""SELECT count(*), count(*) FILTER (WHERE held.reason IS NULL),
                       min(d.retain_until) FILTER (WHERE held.reason IS NULL)
                  FROM collect.document d
                  CROSS JOIN LATERAL (SELECT {_DOCUMENT_HELD_SQL} AS reason) held
                 WHERE d.purged_at IS NULL AND d.retain_until IS NOT NULL
                   AND d.retain_until <= %s""", (now,)).fetchone()
        return int(row[0]), int(row[1]), row[2]

    def unattached_backlog(self, as_of: datetime | None = None
                           ) -> tuple[int, int, datetime | None]:
        """(dead letters past their clock, ingest records attached to no case past theirs, the oldest deadline
        of the two), counts and a date only.

        The other half of what the deployment-wide sweep reaches. Neither can be held (a case hold reaches a
        record only through its case, and a dead letter has none), so every one counted here is one a sweep
        would destroy. Counted by the predicates `due` selects them with, on the connection this service runs
        on, uncapped for the reason `document_backlog` gives."""
        now = as_of or datetime.now(timezone.utc)
        row = self._c.execute(
            """SELECT (SELECT count(*) FROM ingest.dead_letter dl
                        WHERE dl.purged_at IS NULL
                          AND dl.retain_until IS NOT NULL
                          AND dl.retain_until <= %(now)s),
                      (SELECT count(*) FROM ingest.record r
                        WHERE r.purged_at IS NULL AND r.case_id IS NULL
                          AND r.retain_until IS NOT NULL
                          AND r.retain_until <= %(now)s),
                      least((SELECT min(dl.retain_until) FROM ingest.dead_letter dl
                              WHERE dl.purged_at IS NULL
                                AND dl.retain_until IS NOT NULL
                                AND dl.retain_until <= %(now)s),
                            (SELECT min(r.retain_until) FROM ingest.record r
                              WHERE r.purged_at IS NULL AND r.case_id IS NULL
                                AND r.retain_until IS NOT NULL
                                AND r.retain_until <= %(now)s))""",
            {"now": now}).fetchone()
        return int(row[0]), int(row[1]), row[2]
