"""Submission: the one door a sample enters through."""
from __future__ import annotations

import os
from uuid import UUID

from psycopg.types.json import Json

from noctornal_api.objectstore.custody import restricted_refusal
from noctornal_api.samples.constants import (
    MAX_SAMPLE_BYTES,
)
from noctornal_api.samples.errors import (
    PolicyNotDeclared,
    SampleError,
)
from noctornal_api.samples.lab_gate import (
    _may_see,
)
from noctornal_api.samples.policy import (
    policy_declared,
)
from noctornal_api.samples.preservation import (
    _xor_stream,
)
from noctornal_api.samples.records import (
    _RETURNING,
    Sample,
    _record,
)
from noctornal_api.samples.triage import (
    triage,
)
from noctornal_api.security import envelope
from noctornal_api.security.access import AccessResolutionError, tlp_from_name


class ServiceSubmit:
    """Submission."""

    # -- ingest ------------------------------------------------------------

    def submit(self, data: bytes, *, submitted_by: UUID,
               case_id: UUID | None = None,
               original_filename: str | None = None,
               source_note: str | None = None,
               classification: str = "AMBER",
               compartments: frozenset[str] = frozenset(),
               visible_to_clearance: str | None = None,
               visible_to_compartments: frozenset[str] = frozenset(),
               parent_sample_id: UUID | None = None,
               archive_path: str | None = None,
               ) -> Sample:
        """Land a sample in QUARANTINE, run static triage, encrypt at rest.

        `parent_sample_id` and `archive_path` make the submission a member of an archive sample:
        `lab_archive` brings a member in through this path, so it gets the upload's envelope, screening,
        custody, triage queue and rules, plus the two columns and a SYSTEM custody row saying it was
        expanded rather than submitted by the person named.

        Refuses outright unless a prohibited-content policy has been declared.

        `visible_to_*` are the submitter's labels, used only to decide how much the duplicate refusal may
        say. They default to None, meaning "say nothing", so a caller that omits them leaks nothing.
        """
        declared, detail = policy_declared()
        if not declared:
            raise PolicyNotDeclared(detail)
        if not data:
            raise SampleError("an empty submission is not a sample")
        if len(data) > MAX_SAMPLE_BYTES:
            raise SampleError(
                f"sample exceeds {MAX_SAMPLE_BYTES} bytes; a submission that "
                f"large is a disk image or a mistake")
        # Validated here, before anything is written. The router takes `classification` as a free `Form`
        # string that lands in a `core.tlp` column; a label the system cannot parse is a bad request,
        # not a database error after the bytes have gone to the object store.
        try:
            tlp_from_name(classification)
        except AccessResolutionError as exc:
            raise SampleError(str(exc)) from exc

        # Apply the case's floor. `lab.sample` is the one labelled table with no `enforce_tlp_floor`
        # trigger, and the router's `classification` defaults to AMBER, so an analyst attaching a sample
        # from a RED, compartmented case would otherwise get an AMBER row with no compartments. The floor
        # is raised rather than refused: an analyst who leaves a form field alone gets the safe default
        # instead of an error. Migration 0043 attaches the floor trigger as the backstop.
        if case_id is not None:
            # Read through iam.case_facts: Lab analysts hold no case assignment, so row-level security
            # hides core."case" from them, and its labels and read-only state must still compose.
            case = self._c.execute(
                "SELECT classification, compartments FROM iam.case_facts(%s)",
                (case_id,)).fetchone()
            if case is None:
                raise SampleError("no such case")
            classification = max(tlp_from_name(classification),
                                 tlp_from_name(case[0])).name
            compartments = frozenset(compartments) | frozenset(case[1] or [])
        # AMBER_STRICT and RED never leave the boundary (invariant 8): neither the sample store nor the store
        # a rejected sample is preserved in may be one operated outside the deployment, unless counsel's
        # written decision is recorded (`objectstore.custody`, docs/22). Asked before anything is written.
        for role in ("sample", "preserve"):
            refused = restricted_refusal(role, classification)
            if refused:
                raise SampleError(refused)

        result = triage(data)
        digest_hex = result.sha256.hex()

        # Screened once the hashes exist and before the duplicate check and any write, so every attempt
        # to bring listed material in is an event. A hash lookup reads no bytes.
        from noctornal_api import screening
        verdict = screening.screen_digests(
            self._c, sha256=result.sha256, sha1=result.sha1, md5=result.md5)
        if verdict.outcome == screening.MATCH:
            self._isolate_submission(
                data, result, verdict, submitted_by=submitted_by,
                case_id=case_id, original_filename=original_filename,
                source_note=source_note, classification=classification,
                compartments=compartments, policy_reference=detail,
                parent_sample_id=parent_sample_id, archive_path=archive_path)

        existing = self._c.execute(
            """SELECT s.id, greatest(s.classification,
                                     coalesce(c.classification,
                                              s.classification)),
                      s.compartments || coalesce(c.compartments, '{}'),
                      s.screening_outcome
                 FROM lab.sample s
                 LEFT JOIN LATERAL iam.case_facts(s.case_id) c ON true
                WHERE s.sha256 = %s""", (result.sha256,)).fetchone()
        if existing is not None and existing[3] == screening.MATCH:
            # A matched row stays matched after its list is retired,
            # and it is invisible to everyone, so "already held; link the
            # existing record" followed by a 404 would be the oracle.
            raise SampleError(
                "this submission was not accepted. If you believe it is new, "
                "raise it with the lab. A duplicate of something you may "
                "not see is refused without saying so, because the refusal "
                "would otherwise answer a question the access gate does not.")
        if existing is not None:
            # Deduplicate on content, as evidence does: two analysts finding the same binary is a finding
            # about the actors, not a reason for two copies of live malware.
            #
            # The refusal is an existence oracle: it discloses that this deployment already holds the
            # hash, which in a compartmented case means somebody else is working the same intrusion. So
            # the useful message goes only to a caller who could have seen the existing row, and everyone
            # else gets "not accepted". That narrows the answer without closing it: refused (409) against
            # accepted (201) is still one bit for a caller who holds the file. It is inherent in content
            # dedupe and a stated residual in docs/17.
            if _may_see(existing[1], existing[2], visible_to_clearance,
                        visible_to_compartments):
                raise SampleError(
                    f"this sample is already held (sha256 "
                    f"{digest_hex[:16]}...); link the existing record rather "
                    f"than storing it twice")
            raise SampleError(
                "this submission was not accepted. If you believe it is new, "
                "raise it with the lab. A duplicate of something you may "
                "not see is refused without saying so, because the refusal "
                "would otherwise answer a question the access gate does not.")

        # Per-sample data key, envelope-encrypted with the same scheme
        # persona credentials and TOTP secrets use.
        data_key = os.urandom(32)
        key_blob, key_id = envelope.encrypt(data_key.hex())
        ciphertext = _xor_stream(data, data_key)

        storage_key = f"samples/{digest_hex[:2]}/{digest_hex}"
        bucket = os.environ.get("SAMPLE_BUCKET", "noctornal-samples")

        # Row first, then bytes. If the ciphertext went into the object-locked bucket before the INSERT,
        # any failure in between would leave live malware that no row names and that nobody, root
        # included, can delete. Reversed, a storage failure rolls the row back and retains nothing, and
        # every validation error fires before a byte leaves the process. The residual window (put
        # succeeds, COMMIT fails) is narrow and detectable: a bucket object whose digest matches no row.
        screened = verdict.outcome == screening.NO_MATCH
        with self._c.transaction():
            row = self._c.execute(
                """INSERT INTO lab.sample
                       (case_id, sha256, sha1, md5, original_filename,
                        byte_size, storage_key, storage_bucket,
                        data_key_ciphertext, data_key_id, state, file_type,
                        entropy, triage_gaps, submitted_by, source_note,
                        classification, compartments, screening_outcome,
                        screened_at, screening_list_seq,
                        parent_sample_id, archive_path)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s,
                           'QUARANTINED', %s, %s, %s, %s, %s, %s, %s, %s,
                           CASE WHEN %s THEN now() END, %s, %s, %s)
                   RETURNING """ + _RETURNING,
                (case_id, result.sha256, result.sha1, result.md5,
                 original_filename, result.byte_size, storage_key, bucket,
                 key_blob, key_id, result.file_type, result.entropy,
                 Json(result.gaps), submitted_by, source_note, classification,
                 sorted(compartments), verdict.outcome, screened,
                 verdict.list_seq, parent_sample_id, archive_path),
            ).fetchone()
            sample = _record(row)
            if screened:
                # The one NO_MATCH record a submission writes; a pass
                # writes only counts, so the results do not grow with
                # every pass.
                self._c.execute(
                    """INSERT INTO lab.screening_result
                           (id, sample_id, sha256, trigger, actor_id, outcome,
                            lists_consulted, list_seq)
                       VALUES (gen_random_uuid(), %s, %s, 'SUBMISSION', %s,
                               'NO_MATCH', %s::uuid[], %s)""",
                    (sample.id, result.sha256, submitted_by,
                     [str(x) for x in verdict.lists_consulted],
                     verdict.list_seq))
            if self._storage is not None:
                self._storage.put(storage_key, ciphertext)
            if parent_sample_id is not None:
                # Cut from an archive by the product, on nobody's request: a SYSTEM row, which 0078
                # allows for VIEWED_META, naming the archive and the path.
                self._access(sample.id, None, "VIEWED_META",
                             {"event": "expanded",
                              "parent_sample_id": str(parent_sample_id),
                              "archive_path": archive_path,
                              "policy_reference": detail})
            else:
                self._access(sample.id, submitted_by, "VIEWED_META",
                             {"event": "submitted", "policy_reference": detail})
            # Queued in the same transaction as the row: a sample that exists always has its triage
            # coming, and a rolled-back one leaves no run behind. The run itself happens later, outside
            # this request (`lab_triage`).
            from noctornal_api.lab_triage import enqueue
            enqueue(self._c, sample.id, trigger="SUBMIT")
        return sample
