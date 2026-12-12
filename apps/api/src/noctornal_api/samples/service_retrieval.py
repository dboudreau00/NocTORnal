"""Retrieving a preserved sample: the two-person authorisation and the retrieval ticket."""
from __future__ import annotations

import hashlib
from datetime import timedelta
from uuid import UUID

from noctornal_api.iam_admin import IamAdminService
from noctornal_api.samples.archive import (
    archive,
)
from noctornal_api.samples.constants import (
    MAX_AUTHORISATION_DAYS,
    RETRIEVE_PERMISSION,
    STORE_PRESERVATION,
    TICKET_RETRIEVAL,
)
from noctornal_api.samples.errors import (
    AuthorisationRequired,
    SampleError,
)
from noctornal_api.samples.lab_gate import (
    _require_clearance,
    gate_params,
    lab_gate,
)
from noctornal_api.samples.origins import (
    _mint_split,
    origin_split,
)
from noctornal_api.samples.tickets import (
    DownloadTicket,
)


class ServiceRetrieval:
    """Retrieving a preserved sample."""

    # -- preserved samples: two people to get one back out (0063) ---------

    def resolve_account(self, value: str) -> UUID:
        """An account named by id or by email, for the authorisation form.

        The Security Officer granting a retrieval knows the person, not
        their uuid, and the detonation form's "user id of the person"
        field is the example of what that costs. Active accounts only: an
        authorisation for a disabled account authorises nobody and would
        read, later, as though it had."""
        text = (value or "").strip()
        if not text:
            raise SampleError("name the person being authorised")
        try:
            row = self._c.execute(
                "SELECT id FROM iam.app_user WHERE id = %s AND is_active",
                (UUID(text),)).fetchone()
        except ValueError:
            row = self._c.execute(
                "SELECT id FROM iam.app_user "
                "WHERE lower(email) = lower(%s) AND is_active",
                (text,)).fetchone()
        if row is None:
            raise SampleError(f"no active account is {text!r}")
        return row[0]

    def grant_preservation_authorisation(
            self, sample_id: UUID, *, granted_to: UUID, granted_by: UUID,
            scope_note: str, legal_basis: str,
            duration: timedelta = timedelta(days=7)) -> UUID:
        """Authorise one named person to retrieve one preserved sample.

        Modelled on `IngestService.grant_pii_authorisation`: time-boxed, justified, two humans. The
        granting and the granted person cannot be one person (a CHECK in 0063 as well as this refusal),
        the scope has a length floor because a blanket authorisation is not one, the legal basis is
        mandatory, and the window is capped at thirty days.

        The grantee must hold `sample.preserved.retrieve` now. An authorisation for somebody whose role
        cannot use it authorises nothing, and telling the Security Officer at the time lets them pick the
        right person.
        """
        if granted_to == granted_by:
            raise SampleError(
                "a retrieval authorisation needs two people: authorising "
                "yourself is not an authorisation, it is the control removed")
        if len((scope_note or "").strip()) <= 20:
            raise SampleError(
                "say what may be retrieved and why. A blanket authorisation "
                "is not one, and this is the text somebody defends later.")
        if not (legal_basis or "").strip():
            raise SampleError("a legal basis is mandatory")
        if duration <= timedelta(0) or duration > timedelta(
                days=MAX_AUTHORISATION_DAYS):
            raise SampleError(
                f"an authorisation lasts between a moment and "
                f"{MAX_AUTHORISATION_DAYS} days")
        sample = self.get(sample_id)
        if sample is None:
            raise SampleError("no such sample")
        if sample.screening_outcome == "MATCH":
            # Such material leaves only outside the product.
            raise SampleError(
                "this sample matched a prohibited-content list. Material "
                "preserved because of such a match is released only outside "
                "this product, on counsel's instruction.")
        if not sample.preserved_key:
            raise SampleError(
                "only a preserved sample can be authorised for retrieval; "
                "this one is not in the preservation store")
        if not IamAdminService(self._c).holds_global_permission(
                granted_to, RETRIEVE_PERMISSION):
            raise SampleError(
                f"that account does not hold {RETRIEVE_PERMISSION} (the case "
                f"owner role carries it), so an authorisation would authorise "
                f"nothing")
        row = self._c.execute(
            """INSERT INTO lab.preservation_authorisation
                   (sample_id, granted_to, granted_by, scope_note, legal_basis,
                    expires_at)
               VALUES (%s, %s, %s, %s, %s, now() + %s)
               RETURNING id, expires_at""",
            (sample_id, granted_to, granted_by, scope_note.strip(),
             legal_basis.strip(), duration)).fetchone()
        self._audit("SAMPLE_PRESERVED_AUTHORISATION_GRANTED",
                    actor_id=granted_by, sample_id=sample_id,
                    detail={"authorisation_id": str(row[0]),
                            "granted_to": str(granted_to),
                            "scope": scope_note.strip(),
                            "legal_basis": legal_basis.strip(),
                            "expires_at": row[1].isoformat()})
        return row[0]

    def revoke_preservation_authorisation(self, authorisation_id: UUID, *,
                                          sample_id: UUID,
                                          actor_id: UUID) -> None:
        """End an authorisation early. A column, never a DELETE: 0063's
        trigger refuses both a delete and an un-revoke."""
        row = self._c.execute(
            """UPDATE lab.preservation_authorisation
                  SET revoked_at = now(), revoked_by = %s
                WHERE id = %s AND sample_id = %s AND revoked_at IS NULL
            RETURNING id""", (actor_id, authorisation_id, sample_id)).fetchone()
        if row is None:
            raise SampleError(
                "no unrevoked authorisation with that id on this sample")
        self._audit("SAMPLE_PRESERVED_AUTHORISATION_REVOKED",
                    actor_id=actor_id, sample_id=sample_id,
                    detail={"authorisation_id": str(authorisation_id)})

    def preservation_authorisations(self, sample_id: UUID) -> list[dict]:
        """Every authorisation ever granted on this sample, newest first, with names rather than uuids.

        The point of the record is that a named person allowed a named person, and a reviewer who has to
        look the ids up separately will not."""
        # An authorisation on a matched sample is void by derivation: 0063's CHECK makes every revocation
        # name a person and a screening pass has none, so it is reported dead rather than revoked, and
        # every door refuses it (the grant, the mint, the redemption through retrieve_preserved, and the
        # retrieval).
        rows = self._c.execute(
            """SELECT a.id, a.granted_to, gt.display_name, gt.email,
                      gb.display_name, gb.email, a.scope_note, a.legal_basis,
                      a.created_at, a.expires_at, a.revoked_at, rb.email,
                      a.retrieval_count,
                      a.revoked_at IS NULL AND a.expires_at > now(),
                      s.screening_outcome = 'MATCH'
                 FROM lab.preservation_authorisation a
                 JOIN lab.sample s ON s.id = a.sample_id
                 JOIN iam.app_user gt ON gt.id = a.granted_to
                 JOIN iam.app_user gb ON gb.id = a.granted_by
                 LEFT JOIN iam.app_user rb ON rb.id = a.revoked_by
                WHERE a.sample_id = %s
                ORDER BY a.created_at DESC""", (sample_id,)).fetchall()
        return [{"id": str(r[0]), "granted_to": str(r[1]),
                 "granted_to_name": r[2], "granted_to_email": r[3],
                 "granted_by_name": r[4], "granted_by_email": r[5],
                 "scope_note": r[6], "legal_basis": r[7],
                 "created_at": r[8].isoformat(),
                 "expires_at": r[9].isoformat(),
                 "revoked_at": r[10].isoformat() if r[10] else None,
                 "revoked_by_email": r[11], "retrieval_count": r[12],
                 "live": bool(r[13]) and not r[14],
                 "void_reason": "screening_match" if r[14] else None}
                for r in rows]

    def preserved_for_authorisation(self, *, clearance: str | None,
                                    compartments: frozenset[str] = frozenset(),
                                    limit: int = 100) -> list[dict]:
        """The Security Officer's list: every preserved sample the officer's labels reach, with its
        authorisations, and nothing of its content.

        The officer's half of the two-person retrieval cannot live only in the Lab's sample card, which
        needs `sample.read`; SECURITY_OFFICER holds none (Security Officers read no case content).

        Returned is what an authorisation is about and no more: which sample (hash, size, labels), where it
        is held and since when, whether a legal hold covers it, the case's code (the label the break-glass
        review queue already shows the same officer), and who has been authorised. No filename, source
        note, rejection reason, analysis or custody: those are the case's content, and the officer decides
        on the request and its legal basis, not the material. The label composition is `queue()`'s and the
        same gate the authorise route applies, so a sample listed here is one the officer can act on.
        """
        if clearance is None:
            raise SampleError(
                "the preserved-sample list needs the caller's clearance; a "
                "default would list every compartment to whoever forgot it")
        # The officer's list opts out of LAB_EXCLUSIONS: what the Lab hides from analysts is still
        # material the officer governs.
        rows = self._c.execute(
            f"""SELECT s.id, s.sha256, s.byte_size, s.preserved_bucket,
                       s.preserved_key, s.preserved_at,
                       s.legal_hold OR coalesce(c.legal_hold, false), c.code,
                       greatest(s.classification,
                                coalesce(c.classification, s.classification)),
                       s.screening_outcome = 'MATCH'
                  FROM lab.sample s
                  LEFT JOIN LATERAL iam.case_facts(s.case_id) c ON true
                 WHERE s.preserved_key IS NOT NULL
                   AND {lab_gate(exclusions=False)}
                 ORDER BY s.preserved_at DESC LIMIT %(limit)s""",
            {"limit": limit,
             **gate_params(clearance, compartments)}).fetchall()
        return [{"id": str(r[0]), "sha256": bytes(r[1]).hex(),
                 "byte_size": r[2], "preserved_bucket": r[3],
                 "preserved_key": r[4], "preserved_at": r[5].isoformat(),
                 "legal_hold": bool(r[6]), "case_code": r[7],
                 "classification": r[8],
                 # A matched sample's authorisations are void and the console offers no Authorise or
                 # Revoke for it.
                 "screening_match": bool(r[9]),
                 "authorisations": self.preservation_authorisations(r[0])}
                for r in rows]

    def live_preservation_authorisation(self, user_id: UUID,
                                        sample_id: UUID) -> UUID | None:
        row = self._c.execute(
            """SELECT id FROM lab.preservation_authorisation a
                WHERE granted_to = %s AND sample_id = %s
                  AND revoked_at IS NULL AND expires_at > now()
                  -- F13, void by derivation on a matched sample.
                  -- Asked positively (S1, 2026-09-25): under row-level
                  -- security a NOT EXISTS over a sample the caller cannot
                  -- see is true, and a matched sample's authorisation would
                  -- read as live; a sample that cannot be read now answers
                  -- "no live authorisation".
                  AND EXISTS (SELECT 1 FROM lab.sample s
                               WHERE s.id = a.sample_id
                                 AND s.screening_outcome <> 'MATCH')
                ORDER BY expires_at DESC LIMIT 1""",
            (user_id, sample_id)).fetchone()
        return row[0] if row else None

    def _refuse_retrieval(self, sample_id: UUID, actor_id: UUID, reason: str,
                          message: str, *, stage: str,
                          error: type[SampleError] = SampleError,
                          session_id: UUID | None = None,
                          ip_hash: bytes | None = None) -> None:
        """Audit a refused retrieval, then raise.

        Every refusal is written, not only the missing authorisation: "who tried to get a held sample out,
        and why were they stopped" is a question a Security Officer must be able to answer years later.
        The caller is always an authenticated account, so unlike an unknown download ticket this cannot be
        used to append to the audit chain anonymously. Autocommit, so the row survives the raise.
        """
        self._audit("SAMPLE_PRESERVED_RETRIEVAL_REFUSED", actor_id=actor_id,
                    sample_id=sample_id, outcome="DENIED",
                    session_id=session_id, ip_hash=ip_hash,
                    detail={"reason": reason, "stage": stage})
        raise error(message)

    def _retrievable(self, sample_id: UUID, *, actor_id: UUID,
                     clearance: str | None, compartments: frozenset[str],
                     stage: str, session_id: UUID | None = None,
                     ip_hash: bytes | None = None) -> tuple:
        """The label and state half of a retrieval: the same composition
        `_downloadable` makes, then "is it preserved". Returns
        `(sha256, whether a data key is held, data_key_id, preserved_bucket,
        preserved_key, the version a retrieval reads)`: where a restore put the ciphertext when one
        did (`lab.sample_current_preserved_version`), else the version it was preserved as."""
        _require_clearance(clearance)
        row = self._c.execute(
            f"""SELECT s.sha256, NOT s.data_key_destroyed, s.data_key_id,
                       s.preserved_bucket, s.preserved_key,
                       lab.sample_current_preserved_version(s.id)
                  FROM lab.sample s
                  LEFT JOIN LATERAL iam.case_facts(s.case_id) c ON true
                 WHERE s.id = %(id)s AND {lab_gate()}""",
            {"id": sample_id,
             **gate_params(clearance, compartments)}).fetchone()
        if row is None or not self._listed_now_clear(sample_id):
            # A list imported since the last pass binds here too, answered as the sample the gate hides.
            self._refuse_retrieval(sample_id, actor_id, "not_visible",
                                   "no such sample", stage=stage,
                                   session_id=session_id, ip_hash=ip_hash)
        if not row[4]:
            self._refuse_retrieval(
                sample_id, actor_id, "not_preserved",
                "this sample is not in the preservation store, so there is "
                "nothing to retrieve. Only a sample rejected under the "
                "'preserve' disposition is held there.", stage=stage,
                session_id=session_id, ip_hash=ip_hash)
        return row

    def _require_live_authorisation(self, sample_id: UUID, actor_id: UUID, *,
                                    stage: str, session_id: UUID | None = None,
                                    ip_hash: bytes | None = None) -> UUID:
        authorisation = self.live_preservation_authorisation(actor_id,
                                                             sample_id)
        if authorisation is None:
            self._refuse_retrieval(
                sample_id, actor_id, "no_live_authorisation",
                "retrieving a preserved sample needs a live authorisation "
                "naming you, granted by a Security Officer, and you hold none "
                "for this sample. Ask one to authorise you: nobody may grant "
                "that to themselves, which is the point of it.",
                stage=stage, error=AuthorisationRequired,
                session_id=session_id, ip_hash=ip_hash)
        return authorisation

    def issue_retrieval_ticket(self, sample_id: UUID, *, actor_id: UUID,
                               clearance: str | None = None,
                               compartments: frozenset[str] = frozenset(),
                               session_id: UUID | None = None,
                               ip_hash: bytes | None = None,
                               request_origin: str | None = None
                               ) -> DownloadTicket:
        """The retrieval's half of the 0061 hand-off: a one-shot, sixty-second ticket, minted on the
        application origin and spent at the sample origin's download path.

        A retrieval is sample bytes, so invariant 10 applies exactly as to a download: they come from the
        separate origin or not at all, and the sample process serves the download path and nothing else.
        Reusing that path and its ticket avoids opening a second door on the one process the split exists
        to keep narrow. The ticket carries `purpose = 'preserved_retrieval'`, so it cannot be spent as a
        download.

        Refuses (and audits the refusal) unless the caller holds a live authorisation for this sample. The
        redemption checks it again, because an authorisation revoked inside the sixty seconds must bite
        before a byte moves.
        """
        split = _mint_split(request_origin)
        self._retrievable(sample_id, actor_id=actor_id, clearance=clearance,
                          compartments=compartments, stage="mint",
                          session_id=session_id, ip_hash=ip_hash)
        authorisation = self._require_live_authorisation(
            sample_id, actor_id, stage="mint", session_id=session_id,
            ip_hash=ip_hash)
        return self._mint_ticket(
            sample_id, actor_id=actor_id, session_id=session_id,
            ip_hash=ip_hash, purpose=TICKET_RETRIEVAL,
            audit_action="SAMPLE_RETRIEVAL_TICKET_ISSUED",
            sample_origin=split.sample,
            extra={"authorisation_id": str(authorisation)})

    def retrieve_preserved(self, sample_id: UUID, *, actor_id: UUID,
                           request_origin: str | None = None,
                           clearance: str | None = None,
                           compartments: frozenset[str] = frozenset(),
                           ticket_id: UUID | None = None
                           ) -> tuple[bytes, str]:
        """A preserved sample, in the same encrypted archive a download produces, under a live
        authorisation somebody else granted.

        Never plaintext: the held ciphertext is opened with the kept data key, re-verified against the
        recorded SHA-256 (a mismatch raises the same recorded tamper alarm a download does), and wrapped by
        `archive()`, whose password is an interlock and not confidentiality. The legal hold is not touched:
        nothing in `PreservationStorage` can lift one, and this reads the held version in place.

        Written down on both outcomes. Every refusal is an audit row (`SAMPLE_PRESERVED_RETRIEVAL_REFUSED`,
        with the reason); a success is a custody row naming the authorisation and the store, an audit row,
        and one more on the authorisation's retrieval count.
        """
        _require_clearance(clearance)
        split = origin_split(this=request_origin)
        if not split.serves_here:
            self._refuse_retrieval(sample_id, actor_id, "origin_split",
                                   split.refusal, stage="retrieve")
        row = self._retrievable(sample_id, actor_id=actor_id,
                                clearance=clearance,
                                compartments=compartments, stage="retrieve")
        authorisation = self._require_live_authorisation(
            sample_id, actor_id, stage="retrieve")
        if self._preservation is None:
            raise SampleError("the preservation store is not configured")
        if not row[1]:
            raise SampleError("this sample has no data key; it cannot be read")

        _sha256, _key_held, _key_id, bucket, key, version = row
        # The download's tamper discipline, through the one path that decrypts, verifies and records the
        # alarm on its own.
        data = self._verified_plaintext(sample_id, actor_id=actor_id,
                                        store=STORE_PRESERVATION)
        digest = hashlib.sha256(data).hexdigest()

        custody = {"source": "preservation_store", "origin": split.sample,
                   "preserved_bucket": bucket, "preserved_key": key,
                   "preserved_version_id": version,
                   "authorisation_id": str(authorisation)}
        if ticket_id is not None:
            custody["via"] = "ticket"
            custody["ticket_id"] = str(ticket_id)
        with self._c.transaction():
            self._c.execute(
                "UPDATE lab.preservation_authorisation "
                "SET retrieval_count = retrieval_count + 1 WHERE id = %s",
                (authorisation,))
            self._access(sample_id, actor_id, "DOWNLOADED", custody,
                         archive_format="ZIP_INFECTED")
            self._audit("SAMPLE_PRESERVED_RETRIEVED", actor_id=actor_id,
                        sample_id=sample_id,
                        detail={k: v for k, v in custody.items()
                                if k != "origin"})
        return archive(data, digest), digest
