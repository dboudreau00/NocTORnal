"""Download and tickets: the verified plaintext, the download and the one-shot ticket's mint and redemption."""
from __future__ import annotations

import hashlib
import hmac
from datetime import timedelta
from uuid import UUID

import psycopg

from noctornal_api.iam_admin import IamAdminService
from noctornal_api.samples.archive import (
    archive,
)
from noctornal_api.samples.constants import (
    _PURPOSE_PERMISSION,
    DOWNLOAD_PERMISSION,
    DOWNLOAD_TICKET_TTL_SECONDS,
    REJECTED,
    RETRIEVE_PERMISSION,
    STORE_PRESERVATION,
    STORE_WORKING,
    TICKET_DOWNLOAD,
    log,
)
from noctornal_api.samples.errors import (
    SampleError,
    SampleIntegrityError,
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
from noctornal_api.samples.preservation import (
    _xor_stream,
)
from noctornal_api.samples.tickets import (
    _TICKET_REFUSED,
    _UNKNOWN_TICKET,
    DownloadTicket,
    Redemption,
    _unknown_tickets,
    new_download_ticket,
)
from noctornal_api.security import envelope
from noctornal_api.security.tokens import hash_token


class ServiceDownload:
    """Download and tickets."""

    #: The refusal each store's tamper alarm raises, word for word what the
    #: download and the retrieval said before they shared this path.
    _INTEGRITY_REFUSAL = {
        STORE_WORKING: (
            "sample integrity check failed: stored bytes do not match the "
            "recorded sha256. This is a tamper alarm, not a transient error. "
            "It has been written to the custody ledger and the audit log, "
            "and the bytes have NOT been served."),
        STORE_PRESERVATION: (
            "preserved sample integrity check failed: the held bytes do not "
            "match the recorded sha256. This is a tamper alarm, not a "
            "transient error. It has been written to the custody ledger and "
            "the audit log, and nothing has been served."),
    }

    def _integrity_alarm(self, sample_id: UUID, *, actor_id: UUID | None,
                         recorded: bytes, computed: bytes, store: str,
                         extra: dict | None = None) -> None:
        """Record a failed integrity check: a custody VIEWED_META row and a SAMPLE_INTEGRITY_ALARM audit row.

        Written in their own transaction so they survive the raise that follows: an audit row rolled back
        with the failure it records is not an audit row. SYSTEM when nobody asked for the read (scheduled
        triage)."""
        detail = {"event": "integrity_check_failed",
                  "recorded_sha256": bytes(recorded).hex(),
                  "computed_sha256": bytes(computed).hex(),
                  "store": store, **(extra or {})}
        with self._c.transaction():
            self._access(sample_id, actor_id, "VIEWED_META", detail)
            self._audit("SAMPLE_INTEGRITY_ALARM", sample_id=sample_id,
                        actor_id=actor_id, outcome="DENIED",
                        detail={k: v for k, v in detail.items()
                                if k != "event"})

    def _verified_plaintext(self, sample_id: UUID, *, actor_id: UUID | None,
                            store: str = STORE_WORKING,
                            max_bytes: int | None = None,
                            extra: dict | None = None) -> bytes:
        """The sample's plaintext, decrypted and verified against its recorded SHA-256, or a refusal.

        The one path that decrypts a sample for use: the download, the preserved retrieval, the
        static-triage runner and the sandbox dispatch. It makes no label or state decision: every caller
        gates first (the download through `_downloadable`, the retrieval through `_retrievable`, the runner
        through its claim). A mismatch writes the alarm on its own (`_integrity_alarm`) and raises
        `SampleIntegrityError` with the store's sentence.

        Refuses to run inside an open transaction, because there the alarm's `transaction()` is a SAVEPOINT
        that rolls back with the raise and the alarm would vanish silently. Refuses a destroyed data key
        and, when `max_bytes` is given, a larger sample, before anything is fetched.

        `_adopt_held_copy` is the one decryption that does not come here: its mismatch means "this held
        object is not this sample's copy", which it refuses by name, not a tamper of a known copy.
        """
        if self._c.info.transaction_status != psycopg.pq.TransactionStatus.IDLE:
            raise RuntimeError("the integrity alarm must commit on its own; "
                               "call this outside a transaction")
        if store not in self._INTEGRITY_REFUSAL:
            raise ValueError(f"unknown store {store!r}")
        # The key through its definer (0180), which answers it to the system
        # role, to the sample origin on the sample its spent ticket names and
        # to a holder of sample.download or sample.analyse within reach; to
        # anyone else it is no key, and the read is refused below.
        row = self._c.execute(
            """SELECT s.storage_key, k.data_key_ciphertext, k.data_key_id,
                      s.sha256, s.byte_size, s.preserved_bucket,
                      s.preserved_key, lab.sample_current_preserved_version(s.id)
                 FROM lab.sample s
                 LEFT JOIN LATERAL lab.sample_data_key(s.id) k ON true
                WHERE s.id = %s""", (sample_id,)).fetchone()
        if row is None:
            raise SampleError("no such sample")
        (storage_key, key_blob, key_id, recorded, size, bucket, held_key,
         version) = row
        if not key_blob:
            raise SampleError("this sample has no data key; it cannot be read")
        if max_bytes is not None and size > max_bytes:
            raise SampleError(
                f"this sample is {size} bytes, above the {max_bytes} bytes this "
                f"read allows; nothing was read")
        if store == STORE_WORKING:
            if self._storage is None:
                raise SampleError("sample storage is not configured")
            where = {"storage_key": storage_key}
            data_key = bytes.fromhex(envelope.decrypt(bytes(key_blob),
                                                      key_id=key_id))
            ciphertext = self._storage.get(storage_key)
        else:
            if self._preservation is None:
                raise SampleError("the preservation store is not configured")
            if not held_key:
                raise SampleError("this sample is not in the preservation store")
            where = {"preserved_key": held_key}
            data_key = bytes.fromhex(envelope.decrypt(bytes(key_blob),
                                                      key_id=key_id))
            ciphertext = self._preservation.get(held_key, version_id=version,
                                                bucket=bucket)
        data = _xor_stream(ciphertext, data_key)
        del ciphertext
        computed = hashlib.sha256(data).digest()
        if computed != bytes(recorded):
            # Re-verified on EVERY read and failing closed, the same
            # discipline as the evidence read path: a sample whose bytes
            # changed is a storage fault or a tamper, and neither is a
            # thing to hand to an analyst or a parser.
            self._integrity_alarm(sample_id, actor_id=actor_id,
                                  recorded=bytes(recorded), computed=computed,
                                  store=store, extra={**where, **(extra or {})})
            raise SampleIntegrityError(self._INTEGRITY_REFUSAL[store])
        # The buffer `_xor_stream` filled, not a copy of it: a copy would
        # double the peak for the largest sample the runner reads.
        return data

    # -- egress ------------------------------------------------------------

    def download(self, sample_id: UUID, *, actor_id: UUID,
                 request_origin: str | None = None,
                 clearance: str | None = None,
                 compartments: frozenset[str] = frozenset(),
                 ticket_id: UUID | None = None
                 ) -> tuple[bytes, str]:
        """The encrypted archive, and only from the separate origin.

        Which origin this process is serving comes from configuration (`origin_split()`), read here so a
        second caller cannot skip it. `request_origin` exists for the service tests, which stand a call on
        one process or the other by passing the origin that process would be configured as; it is not
        where a request arrived, and nothing in the HTTP layer passes it (the Host header is
        client-supplied). Serving hostile bytes from the app origin means an escape runs with the analyst's
        session on the case file (docs/11).

        The caller's clearance is required. The router gates on `require_global("sample.download")` plus
        step-up, which knows nothing about a case or an element, so without a label check `queue()` and
        `detail()` would hide an over-classified sample that this path then handed over.

        The case's labels are composed in as well: a sample can be classified above its case, and a sample
        submitted with the router's AMBER default sits below a RED case with nothing to catch it
        (`lab.sample` has no `enforce_tlp_floor` trigger, unlike node, edge and evidence).

        `ticket_id` names the one-shot ticket that authorised this copy, when one did (0061). It is
        recorded in the custody row and nowhere else: how an analyst proved they could take a copy of a
        live binary is part of what `lab.sample_access` answers. The clearance handed in is always the live
        one: for a ticket, the holder's ceiling read at redemption, not the one at mint.
        """
        # Ahead of the origin split, and it has to stay ahead of it: a caller who forgot the argument
        # must be told that, not handed a deployment refusal about origins. `_downloadable` asks again:
        # the guard belongs to the decision, and the mint reaches the decision by another door.
        _require_clearance(clearance)
        split = origin_split(this=request_origin)
        if not split.serves_here:
            raise SampleError(split.refusal)
        configured = split.sample

        self._downloadable(sample_id, clearance=clearance,
                           compartments=compartments)
        # Re-verified on every read, failing closed, and the failure recorded rather than merely raised:
        # `_verified_plaintext` decrypts, checks and writes the alarm in its own transaction.
        data = self._verified_plaintext(sample_id, actor_id=actor_id,
                                        store=STORE_WORKING)
        digest = hashlib.sha256(data).hexdigest()

        # `via` is derived rather than passed: a ticket id means the authority was a ticket, and two
        # parameters that can disagree about one fact let a custody row say something untrue.
        custody = {"origin": configured}
        if ticket_id is not None:
            custody["via"] = "ticket"
            custody["ticket_id"] = str(ticket_id)
        self._access(sample_id, actor_id, "DOWNLOADED", custody,
                     archive_format="ZIP_INFECTED")
        return archive(data, digest), digest

    def _downloadable(self, sample_id: UUID, *, clearance: str | None,
                      compartments: frozenset[str] = frozenset()) -> tuple:
        """The decision that stands between a caller and a live binary, in one place because two endpoints
        make it.

        Returns `(storage_key, whether a data key is held, data_key_id, sha256, state)` for a sample this
        caller may take a copy of, and raises otherwise. `issue_download_ticket` calls it and discards the
        row: it needs the refusal, so a ticket is never minted for a sample its holder could not have
        downloaded directly.

        Five parts:

        1. the caller's clearance is stated rather than assumed;
        2. the sample exists and is readable at that clearance, with its case's labels composed in
           (stricter classification, union of compartments, as `deps.effective_labels` does for a node).
           Applied in the query, so a caller who may not read it gets "no such sample", the same answer a
           nonexistent id gets: a status code must not be an existence oracle;
        3. its compartments are ones the caller is read into;
        4. it was not REJECTED, whose bytes are destroyed by definition;
        5. it still has a data key, without which there is nothing to decrypt.
        """
        _require_clearance(clearance)
        row = self._c.execute(
            f"""SELECT s.storage_key, NOT s.data_key_destroyed, s.data_key_id,
                       s.sha256, s.state, s.preserved_key, c.status::text
                  FROM lab.sample s
                  LEFT JOIN LATERAL iam.case_facts(s.case_id) c ON true
                 WHERE s.id = %(id)s AND {lab_gate()}""",
            {"id": sample_id,
             **gate_params(clearance, compartments)}).fetchone()
        if row is None:
            raise SampleError("no such sample")
        if row[6] == "PURGED":
            # A purged case's material is not handed out, whether or not its retention sweep has reached
            # this sample yet.
            raise SampleError(
                "this sample's case has been purged, so its material is not "
                "released through the download")
        if row[4] == REJECTED:
            # Three different answers since 0063, because "its bytes
            # destroyed" was the only sentence this had and it became false
            # for two of the three dispositions.
            if row[5]:
                raise SampleError(
                    "this sample was rejected and preserved: its bytes are in "
                    "the preservation store under a legal hold, and they are "
                    "released only as a preserved-sample retrieval, which "
                    "needs a live authorisation from a Security Officer "
                    "naming you.")
            if not row[1]:
                raise SampleError(
                    "this sample was rejected and its bytes destroyed")
            raise SampleError(
                "this sample was rejected. Its bytes were left where they "
                "were when the rejection was recorded, and a rejected sample "
                "is not released through the download.")
        if not row[1]:
            raise SampleError("this sample has no data key; it cannot be read")
        if not self._listed_now_clear(sample_id):
            raise SampleError("no such sample")
        return row

    def _listed_now_clear(self, sample_id: UUID) -> bool:
        """Whether the sample is clear of any hash list imported since it was last screened.

        A newly imported list binds before a ticket is minted or a byte is read, not when a later pass
        reaches the sample. A caller refuses with `no such sample`, the answer a matched (excluded) sample
        already gets."""
        from noctornal_api import screening
        return screening.bytes_may_move(self._c, sample_id)

    # -- the hand-off between the two origins (0061) -----------------------

    def issue_download_ticket(self, sample_id: UUID, *, actor_id: UUID,
                              clearance: str | None = None,
                              compartments: frozenset[str] = frozenset(),
                              session_id: UUID | None = None,
                              ip_hash: bytes | None = None,
                              request_origin: str | None = None
                              ) -> DownloadTicket:
        """Mint a one-shot, sixty-second authority to download one sample.

        Minted on the application origin under the caller's ordinary session, and redeemed on the sample
        origin. A `__Host-` cookie cannot travel there, and a standing session credential must not. The
        ticket confers authority over this sample and nothing else, once, and expires whether used or not.

        Refuses on two configuration grounds before it looks at anything:

        - `split_problem`: the control is off, the configured value is not an origin, or it is a second
          name for the application's. A ticket whose `download_url` points at an origin that refuses every
          download is worse than a refusal here, because it would surface as the console's "did not
          complete";
        - this process is the sample origin. No analyst session runs there, and minting on it would put
          the session exactly where the split says none may be. `app.py`'s `_allowed_on_sample_origin`
          already 404s this path on that process; this check does not depend on a regular expression in
          another file agreeing.

        Then the same decision `download()` makes, through `_downloadable`, so the mint cannot authorise
        what the download would refuse.
        """
        split = _mint_split(request_origin)
        self._downloadable(sample_id, clearance=clearance,
                           compartments=compartments)
        return self._mint_ticket(sample_id, actor_id=actor_id,
                                 session_id=session_id, ip_hash=ip_hash,
                                 purpose=TICKET_DOWNLOAD,
                                 audit_action="SAMPLE_DOWNLOAD_TICKET_ISSUED",
                                 sample_origin=split.sample)

    def _mint_ticket(self, sample_id: UUID, *, actor_id: UUID,
                     session_id: UUID | None, ip_hash: bytes | None,
                     purpose: str, audit_action: str,
                     sample_origin: str | None,
                     extra: dict | None = None) -> DownloadTicket:
        """The one INSERT both mints share (0063 split it out of
        `issue_download_ticket` when the retrieval ticket arrived), so the
        hash, the database-clock expiry and the issue audit cannot drift
        between a download and a retrieval."""
        raw = new_download_ticket()
        # The expiry is set by the database and compared against the database clock at redemption: a
        # second clock (the API host's) inside a sixty-second window gives tickets expired on arrival or
        # outliving their audit row. The TTL crosses as a `timedelta`, which psycopg adapts to `interval`,
        # so the addition is `timestamptz + interval`; `make_interval(secs => %s)` would leave an integer
        # parameter to resolve against an overloaded function.
        row = self._c.execute(
            """INSERT INTO lab.download_ticket
                   (token_hash, sample_id, user_id, session_id, expires_at,
                    ip_hash, purpose)
               VALUES (%s, %s, %s, %s, now() + %s, %s, %s)
               RETURNING id, expires_at""",
            (hash_token(raw), sample_id, actor_id, session_id,
             timedelta(seconds=DOWNLOAD_TICKET_TTL_SECONDS),
             ip_hash, purpose)).fetchone()
        # Audited as an ISSUE, not as custody. `lab.sample_access` is the
        # record of who took a copy, its action set is closed, and a
        # ticket is not a copy -- the custody row is written when the
        # bytes are actually served, and it names this ticket.
        detail = {"ticket_id": str(row[0]),
                  "expires_at": row[1].isoformat(),
                  "ttl_seconds": DOWNLOAD_TICKET_TTL_SECONDS,
                  "sample_origin": sample_origin}
        if purpose != TICKET_DOWNLOAD:
            detail["purpose"] = purpose
        detail.update(extra or {})
        self._audit(audit_action, actor_id=actor_id,
                    sample_id=sample_id, session_id=session_id,
                    ip_hash=ip_hash, detail=detail)
        return DownloadTicket(id=row[0], raw=raw, sample_id=sample_id,
                              user_id=actor_id, expires_at=row[1])

    def redeem_download_ticket(self, presented: str, *, sample_id: UUID,
                               ip_hash: bytes | None = None
                               ) -> Redemption:
        """Spend a ticket. Returns `(user_id, ticket_id, purpose)`; raises on anything else.

        The purpose (0063) says whether the bytes come from the working store or, for a preserved sample,
        the preservation store; it is read from the row, never from the request.

        One statement decides it. The predicate and the write are the same `UPDATE ... RETURNING`, so two
        simultaneous presentations of one ticket cannot both find `redeemed_at IS NULL`: the row lock
        serialises them and exactly one gets a row back.

        `sample_id` is part of the predicate, not a check afterwards: a ticket presented on the path of a
        different sample matches no row, so it is refused and not spent. Burning it would let anyone
        who reaches this endpoint invalidate a ticket they cannot use.

        Expiry is `expires_at > now()`, the database's clock on both sides of the hand-off, and the row is
        not deleted: an exhausted ticket is evidence for as long as the retention pass leaves it.

        ## The account is re-read here; the session is not

        A live ticket is not an authority on its own: an account deactivated, or stripped of
        `sample.download`, inside the sixty-second window must not receive the archive. `_still_authorised`
        re-asks the mint's question (active account, verb held through a global role) on this process
        before the bytes move. The sample's labels against the holder's live ceiling are also re-read:
        `routers/samples.download` calls `user_ceiling` and `_downloadable` runs again.

        The session is deliberately not re-derived (whether it still exists, was revoked, or would satisfy
        step-up now). That is the residual 0061 states: this origin cannot resolve a session without a
        third copy of a check `http/deps.py` keeps in exactly two places, whereas the account is one row
        and one join away from the ticket.
        """
        digest = hash_token(presented or "")
        # That statement, as the definer (0180): the request role reads no
        # ticket's hash and writes no ticket.
        row = self._c.execute(
            """SELECT id, user_id, session_id, token_hash, purpose
                 FROM lab.spend_sample_ticket(%s, %s)""",
            (digest, sample_id)).fetchone()
        if row is None:
            # Why it failed goes in the audit and never in the answer. "Already redeemed" would tell the
            # holder of a stolen ticket that it was real and that someone else got there first, the oracle
            # `deps.current_user` refuses to be about sessions.
            reason, holder = self._ticket_refusal(digest, sample_id)
            if reason == _UNKNOWN_TICKET:
                # One of the five reasons is not audited at all. An unknown ticket names nobody and
                # evidences nothing, and it is the one refusal a caller with no credential can produce on
                # demand (`ticket=x` posted at this origin). Writing a row would make `audit.event`
                # (append-only, hash-chained, serialised by an advisory lock) appendable by anyone who can
                # reach the sample process, with nothing able to remove it; `RateLimiter.should_audit`
                # refuses its own denials for the same reason. The record is a counted log line, as
                # `routers/live.py` does for a pre-accept refusal, and the `sample.download` limit bounds
                # how many strings a source may send. The other four reasons name a real ticket and user
                # and still write a row, which a security officer must be able to find years later.
                counted = _unknown_tickets.note()
                if counted is not None:
                    log.warning(
                        "download ticket presented that matches no row (%d "
                        "since the last line). Unaudited by design: this "
                        "refusal needs no credential, so a row per attempt "
                        "would let the caller append to the audit chain at "
                        "will.", counted)
            else:
                self._audit("SAMPLE_DOWNLOAD_TICKET_REFUSED", actor_id=holder,
                            sample_id=sample_id, outcome="DENIED",
                            ip_hash=ip_hash, detail={"reason": reason})
            raise SampleError(_TICKET_REFUSED)
        # The ticket is spent, so the connection can be bound to its holder and the rows below keep the
        # holder as their actor: the database attributes a request-role row only to the user its
        # connection is bound to (0150). A holder whose account is no longer active binds to nobody, and
        # that row is demoted to an unverified claim in its detail.
        from noctornal_api.db import bind_ticket
        bind_ticket(self._c, presented)
        if not hmac.compare_digest(bytes(row[3]), digest):
            # Cannot fire against the predicate above, by design: the equality that granted this row was
            # the database's, and this is the comparison this process makes on the bytes it got back
            # before serving a live binary. If the WHERE clause is ever loosened (a prefix lookup, a
            # join, a LIKE), a partial match stops here instead of becoming a download.
            self._audit("SAMPLE_DOWNLOAD_TICKET_REFUSED", actor_id=row[1],
                        sample_id=sample_id, outcome="DENIED", ip_hash=ip_hash,
                        detail={"reason": "hash_mismatch_after_lookup"})
            raise SampleError(_TICKET_REFUSED)
        # The ticket is already spent here, and the account check below can still refuse. Spending first
        # keeps one-shot a single statement, the only way two simultaneous presentations cannot both
        # succeed, and a ticket presented by a holder who just lost their authority should not survive
        # to be presented again if the deactivation is reversed. Unlike a wrong-sample guess, only
        # somebody actually holding the string can make this presentation.
        holder = row[1]
        # The permission re-read belongs to the ticket's PURPOSE (0063): a
        # retrieval ticket was minted under `sample.preserved.retrieve`,
        # which the retriever's role holds and `sample.download` is not.
        permission = _PURPOSE_PERMISSION[row[4]]
        if not self._still_authorised(holder, permission):
            self._audit("SAMPLE_DOWNLOAD_TICKET_REFUSED", actor_id=holder,
                        sample_id=sample_id, session_id=row[2],
                        outcome="DENIED", ip_hash=ip_hash,
                        detail={"reason": self._authority_refusal(
                                    holder, permission),
                                # The row was spent by the UPDATE above, so
                                # the ledger and the audit agree about a
                                # ticket that reads as redeemed and served
                                # nothing.
                                "ticket_id": str(row[0]), "spent": True})
            raise SampleError(_TICKET_REFUSED)
        redeemed = {"ticket_id": str(row[0])}
        if row[4] != TICKET_DOWNLOAD:
            redeemed["purpose"] = row[4]
        self._audit("SAMPLE_DOWNLOAD_TICKET_REDEEMED", actor_id=holder,
                    sample_id=sample_id, session_id=row[2], ip_hash=ip_hash,
                    detail=redeemed)
        return Redemption(holder, row[0], row[4])

    def _still_authorised(self, user_id: UUID,
                          permission: str = DOWNLOAD_PERMISSION) -> bool:
        """Is the ticket's holder still an active account holding the permission through a global role?

        Reuses `IamAdminService.holds_global_permission`, which is "the same question
        `deps.require_global` asks, without the step-up freshness clause"; a second copy of the join is how
        a path ends up with a check its sibling lacks.

        That method must not authorise a write, because step-up exists to re-challenge writes. This is not
        a write and the step-up it omits was not skipped: `require_global` and `require_step_up` ran at the
        mint, less than `DOWNLOAD_TICKET_TTL_SECONDS` ago, a tighter bound than `STEP_UP_FRESHNESS`. What
        cannot be re-asked here is whether the session that satisfied it is still live: the residual 0061
        states.
        """
        return IamAdminService(self._c).holds_global_permission(
            user_id, permission)

    def _authority_refusal(self, user_id: UUID,
                           permission: str = DOWNLOAD_PERMISSION) -> str:
        """Which half of `_still_authorised` said no, for the audit only.

        A second read on the refusal path alone, for `_ticket_refusal`'s reason: a disabled account and a
        revoked permission are different things to ask somebody about, and one reason string would send a
        security officer to the wrong one.
        """
        row = self._c.execute(
            "SELECT is_active FROM iam.app_user WHERE id = %s",
            (user_id,)).fetchone()
        if row is None or not row[0]:
            return "account_deactivated"
        if permission == RETRIEVE_PERMISSION:
            return "retrieve_permission_revoked"
        return "download_permission_revoked"

    def _ticket_refusal(self, digest: bytes,
                        sample_id: UUID) -> tuple[str, UUID | None]:
        """Why a redemption matched nothing, for the audit row only.

        A second read on the refusal path alone: replay, a stale tab and a ticket aimed at the wrong sample
        are three different events and only one is an attack. The holder comes back too, so the audit row
        names a user when there is one to name.
        """
        row = self._c.execute(
            """SELECT user_id, sample_id, redeemed_at, expired
                 FROM lab.ticket_by_hash(%s)""",
            (digest,)).fetchone()
        if row is None:
            # The one reason with no user behind it, and the one the
            # caller reaches with no credential -- so it is counted rather
            # than audited. Named, because its consumer branches on it.
            return _UNKNOWN_TICKET, None
        if row[2] is not None:
            return "already_redeemed", row[0]
        if row[3]:
            return "expired", row[0]
        if row[1] != sample_id:
            return "issued_for_another_sample", row[0]
        # Live, unspent, for this sample, and the UPDATE still matched
        # nothing: another request redeemed it between the two statements.
        return "redeemed_concurrently", row[0]
