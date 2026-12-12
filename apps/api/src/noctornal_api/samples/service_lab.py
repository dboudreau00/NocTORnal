"""Lab state: assignment, analyses, machine findings, detonation requests and proposed selectors."""
from __future__ import annotations

from uuid import UUID

from psycopg.types.json import Json

from noctornal_api.cases import CONTENT_READ_ONLY_STATES
from noctornal_api.samples.constants import (
    _NODE_FOR_SELECTOR,
    MACHINE_PRODUCERS,
    PROPOSAL_ORIGINS,
    REJECTED,
)
from noctornal_api.samples.errors import (
    SampleCaseReadOnly,
    SampleError,
)
from noctornal_api.samples.records import (
    _RETURNING,
    Sample,
    _record,
)
from noctornal_api.security.access import tlp_from_name


class ServiceLab:
    """Lab state."""

    # -- queue -------------------------------------------------------------

    def assign(self, sample_id: UUID, *, analyst_id: UUID,
               actor_id: UUID) -> Sample:
        self._refuse_if_screening_match(sample_id)
        self._refuse_if_case_read_only(sample_id)
        row = self._c.execute(
            """UPDATE lab.sample
                  SET assigned_to = %s, assigned_at = now(), state = 'ASSIGNED'
                WHERE id = %s AND state IN ('QUARANTINED','TRIAGED')
            RETURNING """ + _RETURNING,
            (analyst_id, sample_id)).fetchone()
        if row is None:
            raise SampleError(
                "only a quarantined or triaged sample can be assigned")
        self._access(sample_id, actor_id, "ASSIGNED",
                     {"analyst_id": str(analyst_id)})
        return _record(row)

    def record_analysis(self, sample_id: UUID, *, analyst_id: UUID, kind: str,
                        findings: dict | None = None,
                        extracted_selectors: list | None = None,
                        yara_hits: list[str] | None = None,
                        family_assessment: str | None = None,
                        confidence: str | None = None,
                        narrative: str | None = None,
                        tool: str | None = None,
                        tool_version: str | None = None,
                        derived_from_version_id: UUID | None = None) -> UUID:
        """Record an analyst's finding. Findings are machine-readable by construction.

        `derived_from_version_id` names the YARA rule set version an analyst's assessment was taken from
        ("Use as family assessment"): stored on the row so it is read through that set's labels as well as
        the sample's, and never labelled below the finding it came from. The set's key never goes into
        free text. The custody row names the analysis by id and, for such a row, not its kind.

        `family_assessment` without a `confidence` is refused by a CHECK constraint: a family attribution
        is an assessment, and one without a confidence is a fact wearing an assessment's clothes. Reaching
        the graph is a separate, deliberate step: it becomes a `core.assertion` like everything else
        (invariant 1), never a column stamped on an actor.

        Refused for a sample whose case is read-only: an attribution dated after `closed_at` is
        post-closure material the rule exists to keep out.
        """
        self._refuse_if_screening_match(sample_id)
        self._refuse_if_case_read_only(sample_id)
        if kind not in {"STATIC", "YARA", "MANUAL_RE", "SANDBOX", "VENDOR"}:
            raise SampleError(f"unknown analysis kind {kind!r}")
        if family_assessment and not confidence:
            raise SampleError(
                "a family attribution is an assessment, not a fact: give it a "
                "confidence or do not record it")
        row = self._c.execute(
            """INSERT INTO lab.sample_analysis
                   (sample_id, kind, analyst_id, tool, tool_version, findings,
                    extracted_selectors, yara_hits, family_assessment,
                    confidence, narrative, yara_ruleset_version_id)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
               RETURNING id""",
            (sample_id, kind, analyst_id, tool, tool_version,
             Json(findings or {}), Json(extracted_selectors or []),
             yara_hits, family_assessment, confidence, narrative,
             derived_from_version_id)).fetchone()
        self._c.execute(
            "UPDATE lab.sample SET state = 'IN_ANALYSIS' "
            "WHERE id = %s AND state = 'ASSIGNED'", (sample_id,))
        detail = {"analysis_id": str(row[0])}
        if derived_from_version_id is None:
            detail["kind"] = kind
        self._access(sample_id, analyst_id, "ANALYSED", detail)
        return row[0]

    def record_machine_analysis(self, sample_id: UUID, *, kind: str,
                                tool: str, tool_version: str | None,
                                findings: dict,
                                extracted_selectors: list | None = None,
                                yara_hits: list[str] | None = None,
                                narrative: str | None = None,
                                run_id: UUID | None = None,
                                yara_ruleset_version_id: UUID | None = None
                                ) -> UUID:
        """A finding the product made, not a person.

        Runs inside the caller's transaction. Refuses a rejected sample and one whose case is read-only,
        like an analyst's record. It never moves the sample's state (triage's move to TRIAGED is the
        runner's own, conditional statement), never writes custody (the caller wrote SCANNED for the bytes
        it read), and never writes `core.*` or `collect.*`: a machine proposes nothing on its own."""
        if kind not in MACHINE_PRODUCERS:
            raise SampleError(f"unknown machine analysis kind {kind!r}")
        row = self._c.execute(
            """SELECT s.state, c.status FROM lab.sample s
                 LEFT JOIN LATERAL iam.case_facts(s.case_id) c ON true
                WHERE s.id = %s""", (sample_id,)).fetchone()
        if row is None:
            raise SampleError("no such sample")
        if row[0] == REJECTED:
            raise SampleError("a rejected sample takes no new findings")
        if row[1] in CONTENT_READ_ONLY_STATES:
            raise SampleCaseReadOnly(
                "the sample's case is closed, and a closed case takes no new "
                "content")
        out = self._c.execute(
            """INSERT INTO lab.sample_analysis
                   (sample_id, kind, analyst_id, origin, run_id, tool,
                    tool_version, findings, extracted_selectors, yara_hits,
                    narrative, yara_ruleset_version_id)
               VALUES (%s, %s, NULL, 'machine', %s, %s, %s, %s, %s, %s, %s, %s)
               RETURNING id""",
            (sample_id, kind, run_id, tool, tool_version, Json(findings),
             Json(extracted_selectors or []), yara_hits, narrative,
             yara_ruleset_version_id)).fetchone()
        return out[0]

    #: The composed labels of one sample, as a CTE the two people lists
    #: below share. A person offered in either list must be able to see the
    #: sample at the labels it is actually handled at, or they are named on
    #: a record they cannot open.
    _EFFECTIVE = """
        WITH s AS (
          SELECT greatest(s.classification,
                          coalesce(c.classification, s.classification)) AS tlp,
                 s.compartments || coalesce(c.compartments, '{}') AS comps,
                 s.case_id
            FROM lab.sample s
            LEFT JOIN LATERAL iam.case_facts(s.case_id) c ON true
           WHERE s.id = %(sample)s)"""

    def eligible_assignees(self, sample_id: UUID) -> list[dict]:
        """Who a sample can be assigned to: an active account holding `sample.analyse` whose own clearance
        and compartments reach the sample at its composed labels.

        The console offers this list and `assign` refuses anybody not on it, so a valid but wrong uuid
        cannot assign the sample to somebody who could not open it.
        """
        rows = self._c.execute(
            self._EFFECTIVE + """
            SELECT DISTINCT u.id, u.display_name, u.email
              FROM s, iam.app_user u
              JOIN iam.user_role ur ON ur.user_id = u.id
              JOIN iam.role_permission rp ON rp.role_key = ur.role_key
             WHERE rp.permission_key = 'sample.analyse' AND u.is_active
               AND u.tlp_clearance >= s.tlp
               AND s.comps <@ coalesce(u.compartments, '{}')
             ORDER BY u.display_name, u.email""",
            {"sample": sample_id}).fetchall()
        return [{"id": str(r[0]), "name": r[1], "email": r[2]} for r in rows]

    def detonation_authorisers(self, sample_id: UUID, *,
                               exclude: UUID | None = None,
                               only: UUID | None = None) -> list[dict]:
        """Who may sign off a non-private detonation of this sample.

        docs/11: "require case owner sign-off for anything non-private". So a lead investigator (an
        unexpired CASE_OWNER assignment) on the sample's own case; for a sample with no case, an account
        holding the CASE_OWNER role. Active, cleared to see the sample, and never the person asking: a
        sign-off by the requester is one person, and two-person controls stay two people.

        `only` narrows the list to one person, so "is this person eligible now" is the same SQL as the
        list: the sandbox sign-off, its listing and the worker's re-check all ask it.

        The case's leads are read through `iam.case_leads` (0191), once per statement: the analyst who
        asks is seldom on the case, and the assignments are not theirs to read.
        """
        rows = self._c.execute(
            self._EFFECTIVE + """
            SELECT u.id, u.display_name, u.email
              FROM s, iam.app_user u
             WHERE u.is_active
               AND u.id IS DISTINCT FROM %(exclude)s
               AND (%(only)s::uuid IS NULL OR u.id = %(only)s::uuid)
               AND u.tlp_clearance >= s.tlp
               AND s.comps <@ coalesce(u.compartments, '{}')
               AND CASE WHEN s.case_id IS NOT NULL THEN u.id IN (
                         SELECT l.user_id
                           FROM s AS here, iam.case_leads(here.case_id) AS l(user_id))
                        ELSE EXISTS (
                         SELECT 1 FROM iam.user_role ur
                          WHERE ur.user_id = u.id AND ur.role_key = 'CASE_OWNER')
                   END
             ORDER BY u.display_name, u.email""",
            {"sample": sample_id, "exclude": exclude, "only": only}).fetchall()
        return [{"id": str(r[0]), "name": r[1], "email": r[2]} for r in rows]

    def request_detonation(self, sample_id: UUID, *, requested_by: UUID,
                           target: str, exposure_level: str,
                           authorised_by: UUID | None = None,
                           note: str | None = None) -> UUID:
        """Record a detonation request. Nothing is submitted anywhere.

        docs/11: do not build a sandbox, integrate with one. What is built is the authorisation record,
        because detonation is an overt act: operators watch public sandboxes for their own samples and treat
        a submission as a signal they have been noticed, which can end an operation that took months.

        The authoriser of a non-private detonation must be somebody else, and somebody
        `detonation_authorisers` lists: a lead investigator on the sample's case who can see it. The CHECK
        constraint only asks that a name be there; this makes it the right name.

        Refused for a sample whose case is read-only.
        """
        self._refuse_if_screening_match(sample_id)
        self._refuse_if_case_read_only(sample_id)
        if exposure_level not in {"NONE", "VENDOR", "PUBLIC"}:
            raise SampleError(f"unknown exposure level {exposure_level!r}")
        if exposure_level != "NONE" and (authorised_by is None or not note):
            raise SampleError(
                "anything that leaves the building needs a named authoriser "
                "and a note: submitting to a vendor or public sandbox exposes "
                "the sample AND your interest in it")
        if exposure_level != "NONE":
            if authorised_by == requested_by:
                raise SampleError(
                    "you cannot authorise your own detonation: the sign-off "
                    "is the control, and a second person has to give it")
            allowed = {a["id"] for a in self.detonation_authorisers(
                sample_id, exclude=requested_by)}
            if str(authorised_by) not in allowed:
                raise SampleError(
                    "the authoriser must be an active lead investigator on "
                    "this sample's case (for a sample with no case, a lead "
                    "investigator) who is cleared to see the sample")
        # Always PENDING, whatever the exposure. A record-only row cannot change afterwards (0103's guard),
        # so writing a VENDOR or PUBLIC row as AUTHORISED would record a lead investigator's agreement they
        # never gave. The named person is told instead.
        row = self._c.execute(
            """INSERT INTO lab.detonation
                   (sample_id, target, exposure_level, authorised_by,
                    authorisation_note, requested_by, status)
               VALUES (%s, %s, %s, %s, %s, %s, 'PENDING')
               RETURNING id""",
            (sample_id, target, exposure_level, authorised_by, note,
             requested_by)).fetchone()
        self._access(sample_id, requested_by, "DETONATED",
                     {"target": target, "exposure_level": exposure_level})
        if exposure_level != "NONE":
            from noctornal_api import notify_events
            notify_events.detonation_named(
                self._c, detonation_id=row[0], sample_id=sample_id,
                named_id=authorised_by, requester_id=requested_by,
                target=target, exposure_level=exposure_level)
        return row[0]

    def analyses(self, sample_id: UUID, *, clearance: str | None = None,
                 compartments: frozenset[str] = frozenset()) -> list[dict]:
        """Every recorded analysis the reader may see, with who recorded it by name and the tool's
        version, or, for a machine row, what produced it.

        A row derived from a YARA rule set (a machine YARA row, or an analyst's assessment taken from one)
        is returned only when the ceiling given reaches the set's classification and compartments. With no
        ceiling such rows are hidden, so the label dimension fails closed. Hidden rows are neither returned
        nor counted."""
        rows = self._c.execute(
            """SELECT a.id, a.kind, a.analyst_id, a.tool, a.findings,
                      a.extracted_selectors, a.yara_hits, a.family_assessment,
                      a.confidence, a.narrative, a.created_at, a.tool_version,
                      u.display_name, u.email, a.origin, a.run_id,
                      a.yara_ruleset_version_id, r.key, v.version,
                      r.classification, r.compartments, r.display_name
                 FROM lab.sample_analysis a
                 LEFT JOIN iam.app_user u ON u.id = a.analyst_id
                 LEFT JOIN lab.yara_ruleset_version v
                        ON v.id = a.yara_ruleset_version_id
                 LEFT JOIN lab.yara_ruleset r ON r.id = v.ruleset_id
                WHERE a.sample_id = %(sample)s
                  AND (a.yara_ruleset_version_id IS NULL
                       OR (%(clearance)s::core.tlp IS NOT NULL
                           AND r.classification <= %(clearance)s::core.tlp
                           AND r.compartments <@ %(held)s::text[]))
                ORDER BY a.created_at DESC""",
            {"sample": sample_id, "clearance": clearance,
             "held": sorted(compartments or ())}).fetchall()
        out = []
        for r in rows:
            item = {"id": str(r[0]), "kind": r[1],
                    "analyst_id": str(r[2]) if r[2] else None, "tool": r[3],
                    "findings": r[4], "extracted_selectors": r[5],
                    "yara_hits": r[6] or [], "family_assessment": r[7],
                    "confidence": r[8], "narrative": r[9],
                    "created_at": r[10].isoformat(),
                    "tool_version": r[11],
                    "analyst_name": r[12], "analyst_email": r[13],
                    "origin": r[14],
                    "run_id": str(r[15]) if r[15] else None,
                    "yara_ruleset_version_id": str(r[16]) if r[16] else None}
            if r[14] == "machine":
                item["produced_by"] = (MACHINE_PRODUCERS.get(r[1], r[1])
                                       + " (automated)")
            if r[16]:
                item["ruleset"] = {"key": r[17], "version": r[18],
                                   "display_name": r[21],
                                   "classification": r[19],
                                   "compartments": sorted(r[20] or [])}
            out.append(item)
        return out

    def analysis(self, sample_id: UUID, analysis_id: UUID, *,
                 clearance: str | None = None,
                 compartments: frozenset[str] = frozenset()) -> dict | None:
        """One analysis of one sample the reader may see, or None."""
        return next((a for a in self.analyses(sample_id, clearance=clearance,
                                              compartments=compartments)
                     if a["id"] == str(analysis_id)), None)

    def propose_extracted_selector(self, sample: Sample, analysis_id: UUID,
                                   index: int, *, actor_id: UUID | None,
                                   clearance: str | None = None,
                                   compartments: frozenset[str] = frozenset(),
                                   found: dict | None = None,
                                   origin: str | None = None) -> dict:
        """Put one selector a lab analysis extracted into the sample's case triage queue, as a proposal.
        Never into the graph.

        docs/11: "Findings flow back as assertions". This is the "propose as assertion" path: machines and
        the lab propose, the case's analysts dispose.

        The row is resolved under the caller's ceiling, so a finding the caller cannot see is "no such
        analysis" however its id was learned. Its origin picks the proposal's (`PROPOSAL_ORIGINS`): an
        analyst's row proposes as `lab/analysis`, a static-triage row as `lab/static-triage`, which an
        analyst clicks for; the machine never proposes on its own. `found` and `origin` are how
        `_propose_entry` (the seam a machine finding calls with a row it resolved itself) comes in.

        Refused for a sample with no case, for a case that is closed or archived (read-only for content),
        and for a sample, or a rule set the row derives from, carrying a compartment its case does not,
        because an accepted proposal is written with the case's compartments and would shed that
        restriction. The classification is the strictest of the sample's, the case's and the rule set's:
        an accepted element is never labelled below the material it came from.

        The answer is the same whether a proposal was queued, one was already there in any state, or the
        case already holds the entity: `{"sent": True, "label": ...}` and nothing else. A malware analyst
        holds no case access, can record an analysis with any selector value, and then propose it; a
        distinguishing answer (a node id, "already proposed (rejected)", the case's code) would let a role
        barred from case content probe the case graph one value at a time. What actually happened is written
        to the audit trail, SYSTEM when no person asked, and the case's own analysts see the queue.
        """
        from noctornal_ontology.definition import SELECTOR_TYPES
        from noctornal_ontology.normalisers import normalise, redact_url_credentials

        from noctornal_api.proposals import KIND_NODE, ProposalStore

        self._refuse_if_screening_match(sample.id)
        if found is None:
            found = self.analysis(sample.id, analysis_id, clearance=clearance,
                                  compartments=compartments)
            if found is not None:
                origin = PROPOSAL_ORIGINS.get(
                    (found["origin"],
                     None if found["origin"] == "analyst" else found["kind"]))
                if origin is None:
                    raise SampleError(
                        "findings of this kind are not proposed from the Lab")
        if sample.case_id is None:
            raise SampleError(
                "this sample is not attached to a case, so there is no triage "
                "queue to propose into")
        # Read through iam.case_facts: Lab analysts hold no case assignment, so row-level security hides
        # core."case" from them, and its labels and read-only state must still compose.
        case = self._c.execute(
            "SELECT status, classification, compartments "
            "FROM iam.case_facts(%s)", (sample.case_id,)).fetchone()
        if case is None:
            raise SampleError("no such case")
        status, case_tlp, case_comps = case
        # The shared set, not a literal copy of it: a copy is how a state gets added in one place and
        # missed in another.
        if status in CONTENT_READ_ONLY_STATES:
            # Not named by its code: the Lab shows a case the caller cannot
            # open as "a case you cannot open", and this refusal must not
            # be the way its code leaks.
            raise SampleCaseReadOnly(
                "the sample's case is closed, and a closed case takes no new "
                "content; it has to be reopened before anything is proposed "
                "into it")
        extra = sorted(frozenset(sample.compartments)
                       - frozenset(case_comps or []))
        if extra:
            raise SampleError(
                "this sample carries compartments its case does not ("
                + ", ".join(extra) + "), and an accepted proposal would be "
                "written without them. Record it in the case by hand, with "
                "the compartments it needs.")
        if found is None:
            raise SampleError("no such analysis on this sample")
        ruleset = found.get("ruleset") or {}
        extra = sorted(frozenset(ruleset.get("compartments") or [])
                       - frozenset(case_comps or []))
        if extra:
            raise SampleError(
                "the rule set this finding came from carries compartments the "
                "sample's case does not, and an accepted proposal would be "
                "written without them. Record it in the case by hand, with "
                "the compartments it needs.")
        entries = found["extracted_selectors"] or []
        if not 0 <= index < len(entries):
            raise SampleError("that analysis has no selector at that position")
        entry = entries[index]
        if not isinstance(entry, dict):
            raise SampleError(
                "that entry was recorded without a selector type, so it "
                "cannot be proposed; record it again with its type")
        kind = str(entry.get("selector_type") or entry.get("type") or "").upper()
        raw = str(entry.get("value") or "").strip()
        known = {s.key: s for s in SELECTOR_TYPES}
        if kind not in known or not raw:
            raise SampleError(
                "that entry does not name a known selector type and a value")
        try:
            norm = normalise(kind, raw)
        except (KeyError, ValueError) as exc:
            raise SampleError(
                f"the {known[kind].display_name.lower()} {raw!r} does not "
                f"normalise: {exc}") from exc
        node_type = _NODE_FOR_SELECTOR.get(kind, "SELECTOR")
        analysis_id = found["id"]
        audit = {"analysis_id": str(analysis_id), "index": index,
                 "selector_type": kind, "origin": origin}
        sent = {"sent": True, "label": norm}
        # Already proposed on this case (in any state), or already an entity: the extraction path's rule.
        # A second click must not stack up a duplicate for somebody to reject. Both answer exactly as a new
        # proposal does (see the docstring); only the audit trail says which it was.
        queued = self._c.execute(
            """SELECT id, state FROM collect.proposal
                WHERE case_id = %s AND kind = %s
                  AND payload->>'label' = %s
                  AND payload->'attrs'->>'selector_type' = %s
                LIMIT 1""",
            (sample.case_id, KIND_NODE, norm, kind)).fetchone()
        if queued:
            self._audit("SAMPLE_SELECTOR_PROPOSED", sample_id=sample.id,
                        actor_id=actor_id,
                        detail={**audit, "outcome": "already_proposed",
                                "proposal_id": str(queued[0])})
            return sent
        exists = self._c.execute(
            """SELECT id FROM core.node
                WHERE case_id = %s AND node_type = %s AND label = %s
                  AND deleted_at IS NULL LIMIT 1""",
            (sample.case_id, node_type, norm)).fetchone()
        if exists:
            self._audit("SAMPLE_SELECTOR_PROPOSED", sample_id=sample.id,
                        actor_id=actor_id,
                        detail={**audit, "outcome": "already_in_graph",
                                "node_id": str(exists[0])})
            return sent
        levels = [tlp_from_name(sample.classification), tlp_from_name(case_tlp)]
        if ruleset.get("classification"):
            levels.append(tlp_from_name(ruleset["classification"]))
        classification = max(levels).name
        proposal_id = ProposalStore(self._c).propose(
            case_id=sample.case_id, kind=KIND_NODE, origin=origin,
            payload={"node_type": node_type, "label": norm,
                     "classification": classification,
                     # Accept copies attrs onto the entity, so the value as the analysis recorded it is
                     # kept without a URL's password or token: the label (`norm`) was clean, the raw
                     # value was not.
                     "attrs": {"selector_type": kind,
                               "raw_value": redact_url_credentials(raw),
                               "sample_id": str(sample.id),
                               "analysis_id": str(analysis_id)}},
            rationale=self._proposal_rationale(sample, found, entry))
        self._audit("SAMPLE_SELECTOR_PROPOSED", sample_id=sample.id,
                    actor_id=actor_id,
                    detail={**audit, "outcome": "queued",
                            "proposal_id": str(proposal_id)})
        return sent

    def _proposal_rationale(self, sample: Sample, found: dict,
                            entry: dict) -> str:
        """Why the case's analysts are being shown this value, in words."""
        when = found["created_at"][:10]
        if found.get("origin") == "machine" and found.get("kind") == "SANDBOX":
            findings = found.get("findings") or {}
            return (f"Observed by the sandbox {findings.get('sandbox') or 'CAPEv2'} "
                    f"(CAPE task {findings.get('task_id')}) "
                    + ("in the payload configuration it extracted"
                       if entry.get("source") == "config"
                       else "while the sample ran")
                    + f", recorded {when} (UTC). A lab finding about the "
                    f"sample, not yet a claim about any actor.")
        if found.get("origin") == "machine" and found.get("kind") == "STATIC":
            return (f"Computed by NocTORnal static triage (automated) with "
                    f"{found.get('tool_version') or 'its recorded tools'}, "
                    f"recorded {when} (UTC). A lab finding about the sample, "
                    f"not yet a claim about any actor.")
        who = (found.get("analyst_name") or found.get("analyst_email")
               or found.get("produced_by") or "an analyst")
        tool = found.get("tool")
        return (
            f"Extracted by {who} in a {found['kind'].lower()} analysis of "
            f"sample {sample.sha256[:16]}"
            + (f" with {tool}" if tool else "")
            + f", recorded {when} (UTC). "
            + (f"Why: {entry['why']}. " if entry.get("why") else "")
            + "A lab finding about the sample, not yet a claim about any "
              "actor.")

    def _propose_entry(self, sample: Sample, found: dict | None, index: int,
                       *, actor_id: UUID | None, origin: str) -> dict:
        """The seam a machine finding proposes through: a row the caller resolved itself, and the origin
        its proposal carries.

        The sandbox calls this with actor None for its configured auto-propose. The refusals, labels and
        uniform answer are `propose_extracted_selector`'s, which holds the body so there is one."""
        return self.propose_extracted_selector(
            sample, UUID(found["id"]) if found else None, index,
            actor_id=actor_id, found=found, origin=origin)

    def detonations(self, sample_id: UUID) -> list[dict]:
        """Every detonation request against this sample.

        Requests, not results: this module submits nothing itself (the sandbox worker sends SUBMIT rows).
        The authorisation is captured before anything could be sent, because detonation is an overt act:
        operators watch public sandboxes for their own samples and treat a submission as a signal they
        have been noticed.

        `authorised_by` is joined to an email rather than left as a uuid: the point of the column is that a
        named human agreed, and a name a reviewer has to look up separately is one they will not.
        """
        # SUBMIT rows are sent by the sandbox worker, so `submitted` is derived from the row.
        rows = self._c.execute(
            """SELECT d.id, d.target, d.exposure_level, d.status,
                      d.requested_at, d.submitted_at, d.external_ref,
                      d.authorisation_note, r.email, a.email, d.mode,
                      d.network_route, d.route_class, d.machine,
                      d.machine_class, d.signoff_required,
                      d.signoff_expires_at, so.email, d.signed_off_at,
                      d.signoff_decision, d.submit_outcome, d.external_status,
                      d.last_error, d.completed_at, d.analysis_id,
                      cb.email, d.requested_by, d.authorised_by, d.options,
                      r.display_name, a.display_name
                 FROM lab.detonation d
                 JOIN iam.app_user r ON r.id = d.requested_by
                 LEFT JOIN iam.app_user a ON a.id = d.authorised_by
                 LEFT JOIN iam.app_user so ON so.id = d.signed_off_by
                 LEFT JOIN iam.app_user cb ON cb.id = d.cancelled_by
                WHERE d.sample_id = %s
                ORDER BY d.requested_at DESC""", (sample_id,)).fetchall()

        def iso(value):
            return value.isoformat() if value else None
        return [{"id": str(r[0]), "target": r[1], "exposure_level": r[2],
                 "status": r[3], "requested_at": iso(r[4]),
                 "submitted_at": iso(r[5]), "external_ref": r[6],
                 "authorisation_note": r[7],
                 "requested_by": r[8], "authorised_by": r[9],
                 "mode": r[10], "network_route": r[11], "route_class": r[12],
                 "machine": r[13], "machine_class": r[14],
                 "signoff_required": r[15], "signoff_expires_at": iso(r[16]),
                 "signed_off_by": r[17], "signed_off_at": iso(r[18]),
                 "signoff_decision": r[19], "submit_outcome": r[20],
                 "external_status": r[21], "last_error": r[22],
                 "completed_at": iso(r[23]),
                 "analysis_id": str(r[24]) if r[24] else None,
                 "cancelled_by": r[25],
                 "requested_by_id": str(r[26]),
                 "authorised_by_id": str(r[27]) if r[27] else None,
                 "options": r[28] or {},
                 "requested_by_name": r[29], "authorised_by_name": r[30],
                 # Stated on every row: a RECORD_ONLY row went nowhere, and
                 # a SUBMIT row went out once its send was committed,
                 # unless nothing of it reached the sandbox.
                 "submitted": bool(r[5]) and r[20] != "NOT_SENT"}
                for r in rows]
