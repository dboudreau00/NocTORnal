"""Reading samples: the queue, one sample, custody, the gaps and the summaries."""
from __future__ import annotations

from datetime import timedelta
from uuid import UUID

from noctornal_api.samples.constants import (
    QUEUE_STATES,
    SUBMITTED,
    VIEW_DEDUPE_SECONDS,
    WORKING_SET,
)
from noctornal_api.samples.errors import (
    SampleError,
)
from noctornal_api.samples.lab_gate import (
    gate_params,
    lab_gate,
)
from noctornal_api.samples.records import (
    _RETURNING,
    _SELECT,
    Sample,
    _record,
)
from noctornal_api.samples.triage import (
    ARCHIVE_FILE_TYPES,
    _archive_members_gap,
)


class ServiceReads:
    """Reading samples."""

    # -- the ledger and the names in it ------------------------------------

    def record_view(self, sample_id: UUID, *, actor_id: UUID) -> bool:
        """Write that somebody opened this sample's record.

        The console's ledger promises "every look is a row". Once per person per `VIEW_DEDUPE_SECONDS`: the
        console reopens the record after each action it takes, and those reopenings are not separate looks.
        Returns whether a row was written."""
        recent = self._c.execute(
            """SELECT 1 FROM lab.sample_access
                WHERE sample_id = %s AND actor_id = %s
                  AND action = 'VIEWED_META' AND detail->>'event' = 'viewed'
                  AND occurred_at > now() - %s
                LIMIT 1""",
            (sample_id, actor_id,
             timedelta(seconds=VIEW_DEDUPE_SECONDS))).fetchone()
        if recent:
            return False
        self._access(sample_id, actor_id, "VIEWED_META", {"event": "viewed"})
        return True

    def people(self, ids) -> dict[str, dict]:
        """`{uuid: {"name", "email"}}` for the accounts a record names.

        Names, because provenance nobody can read is not provenance."""
        wanted = sorted({str(i) for i in ids if i})
        if not wanted:
            return {}
        rows = self._c.execute(
            "SELECT id, display_name, email FROM iam.app_user "
            "WHERE id = ANY(%s::uuid[])", (wanted,)).fetchall()
        return {str(r[0]): {"name": r[1], "email": r[2]} for r in rows}

    def case_labels(self, case_ids) -> dict[str, tuple[str, frozenset[str]]]:
        """`{case id: (classification, compartments)}` for the cases a page of samples belongs to, in one
        query.

        `queue()` and `visible()` gate on the sample's labels composed with its case's, so the row chip
        must show the composed labels: a malware analyst holds no case access and sees no other marking,
        and would otherwise read a sample from a compartmented case as plain AMBER."""
        wanted = sorted({str(i) for i in case_ids if i})
        if not wanted:
            return {}
        # Read through iam.case_facts: Lab analysts hold no case assignment, so row-level security hides
        # core."case" from them, and its labels and read-only state must still compose.
        rows = self._c.execute(
            "SELECT c.id, c.classification, c.compartments "
            "FROM unnest(%s::uuid[]) AS x(id) "
            "CROSS JOIN LATERAL iam.case_facts(x.id) c", (wanted,)).fetchall()
        return {str(r[0]): (r[1], frozenset(r[2] or [])) for r in rows}

    # -- reads -------------------------------------------------------------

    def get(self, sample_id: UUID) -> Sample | None:
        row = self._c.execute(
            f"SELECT {_RETURNING} FROM lab.sample WHERE id = %s",
            (sample_id,)).fetchone()
        return _record(row) if row else None

    def queue(self, *, states: tuple[str, ...] = WORKING_SET,
              clearance: str | None = None,
              compartments: frozenset[str] = frozenset(),
              case_id: UUID | None = None,
              limit: int = 100) -> list[Sample]:
        """The RE queue, filtered by the caller's own labels composed with each sample's case.

        Both halves are needed. A sample can be classified above its case, so the case gate alone is not
        enough; and it can sit below its case, because the router's `classification` defaults to AMBER and
        `lab.sample` has no `enforce_tlp_floor` trigger, so the sample's own labels alone are not enough
        either. `submit()` raises the row to the case's floor and this composes at read time as well, so a
        case whose classification is raised later takes its samples with it.

        `clearance` is required: a default would silently hand everything to a caller who forgot it.

        `states` filters the queue and `case_id` narrows it to one case. Narrowing by case discloses
        nothing the unfiltered queue does not: the label predicate below is the gate either way.
        """
        unknown = [s for s in states if s not in QUEUE_STATES + (SUBMITTED,)]
        if unknown:
            raise SampleError(
                f"unknown sample state {unknown[0]!r}: the states are "
                f"{', '.join(QUEUE_STATES)}")
        if clearance is None:
            raise SampleError(
                "queue() needs the caller's clearance. It used to default to "
                "RED, so a caller that forgot became maximally privileged in "
                "silence, which is exactly how download() came to have no "
                "label check at all.")
        rows = self._c.execute(
            f"""SELECT {_SELECT} FROM lab.sample s
                 LEFT JOIN LATERAL iam.case_facts(s.case_id) c ON true
                WHERE s.state = ANY(%(states)s::lab.sample_state[])
                  AND (%(case)s::uuid IS NULL OR s.case_id = %(case)s::uuid)
                  AND {lab_gate()}
                ORDER BY s.submitted_at DESC LIMIT %(limit)s""",
            {"states": list(states), "case": case_id, "limit": limit,
             **gate_params(clearance, compartments)}).fetchall()
        return [_record(r) for r in rows]

    def visible(self, sample_id: UUID, *, clearance: str,
                compartments: frozenset[str] = frozenset()) -> Sample | None:
        """One sample, or None if the caller may not know it exists.

        The composition is written once here and once in `download()` rather than in the router, so a
        second caller cannot skip it. Returning None rather than raising keeps the router's answer
        identical to "no such sample": a status code must not be an existence oracle for a compartmented
        case.
        """
        row = self._c.execute(
            f"""SELECT {_SELECT} FROM lab.sample s
                 LEFT JOIN LATERAL iam.case_facts(s.case_id) c ON true
                WHERE s.id = %(id)s AND {lab_gate()}""",
            {"id": sample_id,
             **gate_params(clearance, compartments)}).fetchone()
        return _record(row) if row else None

    #: What a RESTORED row shows a reader of the sample record, and nothing else, so a key a future writer
    #: adds reaches the console only once it is named here. The row keeps, for whoever audits it, the host and
    #: the account the restore ran on, the store's host, the authority it ran under and the run's id.
    _RESTORED_DETAIL_KEYS = ("old_version_id", "new_version_id", "bucket", "adopted", "verified",
                             "hold_confirmed", "digests", "byte_size", "sha256", "via")

    def custody(self, sample_id: UUID, *, clearance: str | None = None,
                compartments: frozenset[str] = frozenset()) -> list[dict]:
        """The custody ledger, with who is in it.

        `actor_id`, `archive_format` and `detail` are returned so the ledger names its actors; `detail.event`
        tells the console which VIEWED_META row it is looking at. The actor's name and email come back, and
        for an assignment the assignee's too.

        `actor_kind` says whether a person or the product acted: a SYSTEM row has no actor (None, never the
        string 'None'), and the console says "NocTORnal (automated)" for it.

        An ANALYSED row whose analysis the reader cannot see (one derived from a rule set above their
        labels) keeps its person and time and loses its kind and analysis id, so the ledger stays complete
        without saying that a hidden rule set produced a finding here. The residual: the reader can count
        an analysis they cannot open.

        A RESTORED row is cut to `_RESTORED_DETAIL_KEYS`: where the restore ran and under what authority are
        for the audit log and the row itself, not for every reader of the sample.
        """
        rows = self._c.execute(
            """SELECT a.actor_id, a.action, a.occurred_at, a.archive_format,
                      a.detail, u.display_name, u.email,
                      an.display_name, an.email, a.actor_kind
                 FROM lab.sample_access a
                 LEFT JOIN iam.app_user u ON u.id = a.actor_id
                 LEFT JOIN iam.app_user an
                        ON a.action = 'ASSIGNED'
                       AND an.id::text = a.detail->>'analyst_id'
                WHERE a.sample_id = %s
                ORDER BY a.occurred_at DESC, a.id DESC""",
            (sample_id,)).fetchall()
        seen = None
        out = []
        for r in rows:
            detail = dict(r[4] or {})
            if r[1] == "RESTORED":
                detail = {k: v for k, v in detail.items() if k in self._RESTORED_DETAIL_KEYS}
            if r[1] == "ANALYSED" and detail.get("analysis_id"):
                if seen is None:
                    seen = {a["id"] for a in self.analyses(
                        sample_id, clearance=clearance,
                        compartments=compartments)}
                if detail["analysis_id"] not in seen:
                    detail.pop("analysis_id", None)
                    detail.pop("kind", None)
            out.append({"actor_id": str(r[0]) if r[0] else None,
                        "actor_kind": r[9], "action": r[1],
                        "occurred_at": r[2].isoformat(), "archive_format": r[3],
                        "detail": detail, "actor_name": r[5],
                        "actor_email": r[6], "event": detail.get("event"),
                        "analyst_name": r[7], "analyst_email": r[8]})
        return out

    def derived_gaps(self, samples: list[Sample]) -> dict[str, list[dict]]:
        """The gaps computed when a page of samples is read. The router drops any stored entry whose step
        is in `DERIVED_GAP_STEPS` (legacy rows) and appends these.

        Computed from the sample's screening outcome and file type and never stored, because a later list
        import changes them. Not screened says nothing was compared; screened says exact hashes only; a
        container says its members were not compared.

        Once an archive is expanded its members are samples, each screened on its own, so "members were not
        compared" stops being true for those members. It stays true for an entry that was refused with bytes
        behind it (a traversal name, an encrypted member, one over a cap) and for a whole archive that was
        refused, failed, is pending or was never expanded. So the gap is dropped only on the record of a
        finished expansion that left nothing uncompared, and otherwise says how many entries were not."""
        from noctornal_api.screening import screening_gaps
        archives = [s.id for s in samples if s.file_type in ARCHIVE_FILE_TYPES]
        finished = self._finished_expansions(archives) if archives else {}
        out = {}
        for s in samples:
            gaps = screening_gaps(s.screening_outcome, s.file_type)
            if s.file_type in ARCHIVE_FILE_TYPES:
                gaps = _archive_members_gap(
                    gaps, s.triage_gaps, finished.get(str(s.id), False))
            out[str(s.id)] = gaps
        return out

    def _finished_expansions(self, ids: list[UUID]) -> dict[str, int | None]:
        """Per archive whose expansion ran to its end (a finding with neither a refusal nor a failure), how
        many entries were refused with bytes behind them: None when the finding does not say."""
        rows = self._c.execute(
            """SELECT DISTINCT ON (sample_id) sample_id::text,
                      findings #>> '{counts,unscreened}'
                 FROM lab.sample_analysis
                WHERE sample_id = ANY(%s::uuid[]) AND kind = 'ARCHIVE'
                  AND findings ->> 'failure' IS NULL
                  AND findings ->> 'refusal' IS NULL
                ORDER BY sample_id, created_at DESC""",
            ([str(i) for i in ids],)).fetchall()
        return {r[0]: (int(r[1]) if r[1] is not None and r[1].isdigit()
                       else None) for r in rows}

    def static_triage_summaries(self, ids) -> dict[str, dict]:
        """The latest static-triage run of each sample in a page, for the
        queue and the card (`lab_triage.static_triage_summaries`)."""
        from noctornal_api.lab_triage import static_triage_summaries
        return static_triage_summaries(self._c, ids)
