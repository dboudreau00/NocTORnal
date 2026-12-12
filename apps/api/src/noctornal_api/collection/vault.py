"""The persona vault (invariant 7): the one place a persona's credential is opened."""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from uuid import UUID

import psycopg
from psycopg.types.json import Json

from noctornal_api.collection.errors import (
    CollectionNotFound,
    PersonaUnavailable,
)
from noctornal_api.collection.persona import (
    _TERMINAL,
    BURNED,
    COOLDOWN,
    HEALTHY,
    LOCKED,
    MACHINE_HOLD_REASONS,
    MACHINE_LOCK_CODES,
    PERSONA_PLATFORMS,
    PERSONA_USABLE_SQL,
    PERSONA_VISIBLE_SQL,
    Lease,
    _persona_hold_sentence,
    _secret_leaves,
    _utc,
    persona_exit_refusal,
)
from noctornal_api.collection.source_rows import (
    _SOURCE_VISIBLE_HELD,
    _held,
)
from noctornal_api.pinned_http import (
    CollectionError,
    secret_in_scope,
)
from noctornal_api.security import persona_envelope


class PersonaVault:
    """Envelope-encrypted persona credentials.

    There is deliberately no `get_secret()` (invariant 7, see the module docstring): `lease()` hands
    the plaintext to a block and drops it, and `use()` is a thin wrapper over it.

    A persona is one account on one platform, created here with no credential (an operator enrols it
    on the server). The machine's holds and locks are written by `signal` alone, a credential the
    platform moved is resealed by compare-and-set, `destroy_secret` stops a persona for good, and
    every write names its actor, the system when there is none.
    """

    def __init__(self, conn: psycopg.Connection):
        self._c = conn

    # -- creating and enrolling -------------------------------------------

    def create(self, *, handle: str, platform: str,
               egress_profile_id: UUID, fingerprint: dict | None = None,
               notes: str | None = None, venue_source_id: UUID | None = None,
               owner_user_id: UUID | None = None,
               actor_id: UUID | None) -> dict:
        """A persona with no credential. docs/04: one persona, one egress profile. A profile any
        other persona holds, in any status, is refused, because two personas seen from one exit are
        linked by any competent site and a burnt persona's exit is the one a site has already
        noticed. So a burnt persona keeps its exit for good: there is no status that hands an exit
        on.

        A profile that cannot carry persona traffic (`persona_capable` is false: no exit, this
        host's own address, or the passive default) is refused here, with the proxy's own sentence,
        so an operator is not told a persona is ready that could never leave."""
        handle = (handle or "").strip()
        if not 2 <= len(handle) <= 64:
            raise CollectionError("A handle is between 2 and 64 characters.")
        if platform not in PERSONA_PLATFORMS:
            raise CollectionError(
                f"No persona can be an account on {platform!r}.")
        profile = self._c.execute(
            "SELECT is_active, persona_capable, exit_kind, is_passive_default "
            "FROM collect.egress_profile WHERE id = %s",
            (egress_profile_id,)).fetchone()
        if profile is None or not profile[0]:
            raise CollectionNotFound(
                "no such egress profile, or it is retired")
        taken = self._c.execute(
            "SELECT 1 FROM collect.collection_account "
            "WHERE egress_profile_id = %s LIMIT 1",
            (egress_profile_id,)).fetchone()
        if taken is not None:
            raise CollectionError(
                "This egress profile already carries a persona. Two personas "
                "sharing an exit can be linked by any competent site, so one "
                "persona, one egress profile.")
        # The other half of the rule `_check_binding` holds. A persona-less source (a public forum
        # or web read) bound to this profile reads from this exit, so a persona placed on it would
        # be seen from the same address as that public read and the two linked. collect.source is
        # not under row-level security (the egress proxy reads it), so a source above the caller's
        # clearance is counted too, and the sentence names no kind of source.
        carried = self._c.execute(
            "SELECT 1 FROM collect.source WHERE egress_profile_id = %s LIMIT 1",
            (egress_profile_id,)).fetchone()
        if carried is not None:
            raise CollectionError(
                "This egress profile already carries a public read. A persona "
                "and a public read must not share an exit.")
        if not profile[1]:
            raise CollectionError(persona_exit_refusal(profile[2], profile[3]))
        from psycopg.types.json import Jsonb
        row = self._c.execute(
            """INSERT INTO collect.collection_account
                   (source_id, handle, persona_notes, egress_profile_id,
                    fingerprint_profile, status, owner_user_id, platform,
                    status_changed_at)
               VALUES (%s, %s, %s, %s, %s, 'HEALTHY', %s, %s, now())
               RETURNING id""",
            (venue_source_id, handle, (notes or "").strip() or None,
             egress_profile_id, Jsonb(fingerprint or {}), owner_user_id,
             platform)).fetchone()
        self._audit(actor_id, "PERSONA_CREATED", row[0],
                    {"platform": platform,
                     "egress_profile_id": str(egress_profile_id)})
        return {"id": str(row[0]), "handle": handle, "platform": platform,
                "egress_profile_id": str(egress_profile_id),
                "status": HEALTHY, "credential_stored": False}

    def store(self, persona_id: UUID, secret: str, *,
              actor_id: UUID | None, detail: dict | None = None) -> None:
        """Seal a credential. A machine lock (the platform refused the old credential) clears in the
        same UPDATE, because a new credential enrolled after the lock is the one thing that lifts
        it. The clock is `clock_timestamp()`, never the transaction's, so the rotation time is
        always after a lock signalled earlier in the same session.

        Sealed under the persona ring, never the TOTP ring: in production only the collector holds
        it, so an enrolment runs there."""
        ciphertext, key_id = persona_envelope.encrypt(secret)
        updated = self._c.execute(
            """UPDATE collect.collection_account
                  SET secret_ciphertext = %s, secret_key_id = %s,
                      secret_rotated_at = clock_timestamp(),
                      machine_lock_code = NULL, machine_lock_at = NULL
                WHERE id = %s""", (ciphertext, key_id, persona_id)).rowcount
        if updated != 1:
            raise CollectionNotFound("no such persona")
        self._audit(actor_id, "PERSONA_SECRET_STORED", persona_id,
                    dict(detail or {}))

    def destroy_secret(self, persona_id: UUID, *, actor_id: UUID | None,
                       reason: str, detail: dict | None = None) -> None:
        """Destroy a persona's credential. Zero bytes rather than NULL,
        which security/sealed.py already reads as absent. The account id is
        kept: it is who the persona was. Stopping is always allowed, so no
        authority is asked."""
        if not (reason or "").strip():
            raise CollectionError("Destroying a credential has to say why.")
        updated = self._c.execute(
            """UPDATE collect.collection_account
                  SET secret_ciphertext = ''::bytea, secret_key_id = NULL
                WHERE id = %s""", (persona_id,)).rowcount
        if updated != 1:
            raise CollectionNotFound("no such persona")
        self._audit(actor_id, "PERSONA_SECRET_DESTROYED", persona_id,
                    {"reason": reason.strip(), **dict(detail or {})})
        self._drop_forum_session(persona_id, actor_id,
                                 "the credential was destroyed")

    def _drop_forum_session(self, persona_id: UUID, actor_id: UUID | None,
                            why: str) -> None:
        """A stopped persona holds no sealed forum session. A session cookie is a credential
        (invariant 7, `forum_session`), so every way a persona stops clears it: a destroyed
        credential, a burn, a lock by a person or by the platform. Database only and always
        possible: the board's own sign-out is a network act (`forum_member.sign_out_persona`) that
        may not be reached, and this does not wait for it. Audited when something was held; silent
        when nothing was."""
        from noctornal_api import forum_session

        if forum_session.clear_session(self._c, persona_id):
            self._audit(actor_id, "PERSONA_FORUM_SESSION_CLEARED", persona_id,
                        {"why": why})

    # -- using -------------------------------------------------------------

    def _refusal(self, row, *, stopping: bool) -> str | None:
        """Why the credential may not be opened, or None. Sentences never name a source.

        Whether it may be opened is PERSONA_USABLE_SQL's answer (row[6]) and nothing else, so the
        lease cannot open a persona the gate and the due list refuse. The branches below only choose
        the sentence."""
        _secret, _kid, status, cooldown, hold_until, lock_code, usable = row
        if stopping or usable:
            return None
        now = datetime.now(timezone.utc)
        if status in _TERMINAL:
            return (f"this persona is {status} and must not be used "
                    f"again: re-using one a forum admin has already "
                    f"flagged is how you burn the next one too")
        if cooldown and cooldown > now:
            return (f"this persona is cooling down until "
                    f"{cooldown.isoformat()}; a persona active 24/7 is a "
                    f"bot and reads as one")
        sentence, _until = _persona_hold_sentence(
            {"status": status, "cooldown_until": cooldown,
             "hold_until": hold_until, "lock_code": lock_code}, now)
        return sentence

    @contextmanager
    def lease(self, persona_id: UUID, *, actor_id: UUID | None, purpose: str,
              run_id: UUID | None = None, stopping: bool = False):
        """Yield a Lease for the duration of a block, then drop it.

        Refuses on status and on a live machine hold or lock. A stopping lease (a logout of a
        duplicated session) opens whatever the status or the machine holds and refuses only a
        missing credential: logging a session out is the one use a locked or burnt persona still
        needs.

        For exactly as long as the block runs, `redact` knows the whole credential and every string
        leaf of a JSON credential, verbatim and in its wire forms. On exit, whether or not the block
        raised, a credential the block resealed is written back by compare-and-set against the bytes
        read at entry (sealed.rewrap_table's rule): one row changed is PERSONA_SECRET_RESEALED, none
        is PERSONA_SECRET_RESEAL_SKIPPED and the newer credential wins. `secret_rotated_at` is not
        touched: a platform moving a session is not a rotation."""
        row = self._c.execute(
            f"""SELECT a.secret_ciphertext, a.secret_key_id, a.status,
                       a.cooldown_until, a.machine_hold_until,
                       a.machine_lock_code, {PERSONA_USABLE_SQL}
                  FROM collect.collection_account a WHERE a.id = %s""",
            (persona_id,)).fetchone()
        if row is None:
            raise CollectionError("no such persona")
        refusal = self._refusal(row, stopping=stopping)
        if refusal:
            raise PersonaUnavailable(refusal)
        if not row[0]:
            raise CollectionError("this persona has no stored credential")
        read_at_entry = bytes(row[0])
        # The persona ring alone, and no other ring on any path. Every way the credential can fail
        # to open is a PersonaUnavailable with a sentence that names the fix, so a poll records
        # BLOCKED and an act answers 409 rather than a 500: no key in this process, a process that
        # may not hold it (the API in production), a credential still sealed under the TOTP ring
        # (named, never opened with it), a key id this ring lacks, a key that changed under its id,
        # and bytes that are no envelope.
        try:
            secret = persona_envelope.decrypt(read_at_entry, key_id=row[1])
        except (persona_envelope.PersonaKeyError,
                *persona_envelope.UNOPENABLE) as exc:
            raise PersonaUnavailable(
                persona_envelope.refusal_sentence(exc, row[1])) from None
        # Audited once the credential has opened and before the block gets it, so the use is on
        # record before any use is made, and a poll refused for want of a usable key (every five
        # minutes per source, until the move or the key is fixed) writes no event for a use that
        # never happened.
        self._audit(actor_id, "PERSONA_USED", persona_id,
                    {"purpose": purpose,
                     "run_id": str(run_id) if run_id else None,
                     "stopping": stopping})
        lease = Lease(secret)
        try:
            with secret_in_scope(secret, *_secret_leaves(secret)):
                yield lease
        finally:
            new = lease._new
            lease._new = None
            try:
                if new is not None and new != secret:
                    self._reseal(persona_id, new, read_at_entry, lease,
                                 purpose=purpose, run_id=run_id)
            finally:
                # Python cannot guarantee the string is gone, and pretending
                # otherwise would be worse than saying so: the real control
                # is that it never left this frame.
                del secret
                lease._value = ""
                self._c.execute(
                    "UPDATE collect.collection_account SET last_used_at = now() "
                    "WHERE id = %s", (persona_id,))

    def _reseal(self, persona_id: UUID, new: str, read_at_entry: bytes,
                lease: Lease, *, purpose: str, run_id: UUID | None) -> None:
        ciphertext, key_id = persona_envelope.encrypt(new)
        changed = self._c.execute(
            """UPDATE collect.collection_account
                  SET secret_ciphertext = %s, secret_key_id = %s
                WHERE id = %s AND secret_ciphertext = %s""",
            (ciphertext, key_id, persona_id, read_at_entry)).rowcount
        lease.resealed = changed == 1
        self._audit(None, "PERSONA_SECRET_RESEALED" if changed == 1
                    else "PERSONA_SECRET_RESEAL_SKIPPED", persona_id,
                    {"purpose": purpose,
                     "run_id": str(run_id) if run_id else None})

    @contextmanager
    def use(self, persona_id: UUID, *, actor_id: UUID | None, purpose: str):
        """Yield the plaintext for the duration of a block, then drop it.

        Every use is audited with a purpose, because docs/05 requires "every persona use" to be
        logged and a use with no stated purpose is not reviewable. It is `lease()` underneath, so
        there is one code path.
        """
        with self.lease(persona_id, actor_id=actor_id, purpose=purpose) as held:
            yield held.value

    # -- the machine's transitions -----------------------------------------

    def signal(self, persona_id: UUID, *, reason: str,
               hold_until: datetime | None = None,
               hold_reason: str | None = None,
               lock_code: str | None = None,
               run_id: UUID | None = None) -> bool:
        """A transition the PLATFORM imposed, never a person's decision.

        Writes the machine columns only and never `status`: a hold extends
        (greatest of the two) and lapses by time; a lock replaces an
        earlier lock's code and clears only through `store()` of a new
        credential. BURNED stays a human decision with a reason. Audited as
        the system. Returns whether anything changed."""
        if hold_until is None and lock_code is None:
            raise CollectionError("a signal carries a hold or a lock")
        if hold_until is not None and hold_reason not in MACHINE_HOLD_REASONS:
            raise CollectionError(f"unknown hold reason {hold_reason!r}")
        if lock_code is not None and lock_code not in MACHINE_LOCK_CODES:
            raise CollectionError(f"unknown lock code {lock_code!r}")
        changed = False
        if hold_until is not None:
            changed |= self._c.execute(
                """UPDATE collect.collection_account
                      SET machine_hold_until = greatest(
                              coalesce(machine_hold_until, %s), %s),
                          machine_hold_reason = %s
                    WHERE id = %s
                      AND (machine_hold_until IS NULL
                           OR machine_hold_until < %s
                           OR machine_hold_reason IS DISTINCT FROM %s)""",
                (hold_until, hold_until, hold_reason, persona_id, hold_until,
                 hold_reason)).rowcount == 1
        if lock_code is not None:
            changed |= self._c.execute(
                """UPDATE collect.collection_account
                      SET machine_lock_code = %s,
                          machine_lock_at = clock_timestamp()
                    WHERE id = %s""", (lock_code, persona_id)).rowcount == 1
            self._drop_forum_session(persona_id, None,
                                     f"the platform locked the persona "
                                     f"({lock_code})")
        self._audit(None, "PERSONA_MACHINE_LOCK" if lock_code
                    else "PERSONA_MACHINE_HOLD", persona_id,
                    {"reason": reason,
                     "hold_until": hold_until.isoformat() if hold_until else None,
                     "hold_reason": hold_reason, "lock_code": lock_code,
                     "run_id": str(run_id) if run_id else None,
                     "by": "adapter"})
        return changed

    # -- the human's transitions -------------------------------------------

    def set_status(self, persona_id: UUID, status: str, *, actor_id: UUID,
                   reason: str | None = None,
                   cooldown: timedelta | None = None,
                   clearance: str | None = None, compartments=None) -> dict:
        """Move a persona through the lifecycle.

        BURNED is terminal and requires a reason: the reason is what stops the next analyst quietly
        reusing it.

        Gated on the caller's ceiling against every source the persona is registered on or bound to,
        exactly as `personas()` lists them, so an AMBER holder cannot burn, lock or unlock a persona
        whose chats or boards are RED. `clearance=None` is the worker path and applies no filter. A
        row that does not exist or is hidden is refused with `CollectionNotFound`,
        indistinguishably, and the UPDATE's row count is checked as well as the SELECT before it, so
        a row that vanished or was relabelled between the two is refused rather than half-recorded.

        This writes `status`, `status_changed_at` and `cooldown_until` and never a machine column.
        BURNED and LOCKED are reachable whatever the platform holds (stopping is always allowed);
        HEALTHY under a live machine hold or lock changes the human status only, and the answer says
        the persona stays paused. A COOLDOWN with no end is a person's open rest and reads as
        unusable through PERSONA_USABLE_SQL until a person lifts it.
        """
        if status not in {HEALTHY, COOLDOWN, LOCKED, BURNED}:
            raise CollectionError(f"unknown persona status {status!r}")
        if status == BURNED and not (reason or "").strip():
            raise CollectionError(
                "a burn has to say what burnt it: without a reason the next "
                "analyst has nothing to avoid repeating")
        params = {"id": persona_id, "clearance": clearance,
                  "held": _held(compartments)}
        current = self._c.execute(
            f"""SELECT a.status, a.machine_hold_until, a.machine_lock_code
                  FROM collect.collection_account a
                 WHERE a.id = %(id)s AND {PERSONA_VISIBLE_SQL}""",
            params).fetchone()
        if current is None:
            raise CollectionNotFound(
                "no such persona, or it is above your clearance")
        if current[0] == BURNED and status != BURNED:
            raise CollectionError(
                "a burnt persona does not come back: reusing one a forum "
                "admin has already flagged burns the next one too")
        until = (datetime.now(timezone.utc) + cooldown) if cooldown else None
        updated = self._c.execute(
            f"""UPDATE collect.collection_account a
                   SET status = %(status)s, cooldown_until = %(until)s,
                       burn_reason = %(reason)s, status_changed_at = now()
                 WHERE a.id = %(id)s AND {PERSONA_VISIBLE_SQL}""",
            {**params, "status": status, "until": until,
             "reason": (reason or "").strip() or None}).rowcount
        if updated != 1:
            raise CollectionNotFound(
                "no such persona, or it is above your clearance")
        self._audit(actor_id, f"PERSONA_{status}", persona_id,
                    {"reason": reason, "cooldown_until":
                     until.isoformat() if until else None})
        if status in (LOCKED, BURNED):
            self._drop_forum_session(persona_id, actor_id,
                                     f"the persona was set {status}")
        notice = None
        if status == HEALTHY:
            now = datetime.now(timezone.utc)
            if current[2]:
                notice = ("This persona stays locked until a new credential "
                          "is enrolled: its platform refused the old one.")
            elif current[1] and current[1] > now:
                notice = (f"The platform asked this persona to wait until "
                          f"{_utc(current[1])}: it stays paused until then, "
                          f"whatever its status.")
        return {"persona_id": str(persona_id), "status": status,
                "notice": notice}

    # -- reading -----------------------------------------------------------

    def visible(self, persona_id: UUID, *, clearance: str | None,
                compartments=None) -> bool:
        """Whether `clearance` and the reader's compartments may see this
        persona (the set_status rule)."""
        return self._c.execute(
            f"""SELECT 1 FROM collect.collection_account a
                 WHERE a.id = %(id)s AND {PERSONA_VISIBLE_SQL}""",
            {"id": persona_id, "clearance": clearance,
             "held": _held(compartments)}).fetchone() is not None

    def personas(self, *, clearance: str | None = None,
                 compartments=None) -> list[dict]:
        """Persona health, never a secret, under the set_status predicate.

        Every column is named explicitly rather than selected with `*`, so adding a secret-bearing
        column later cannot quietly start returning it; `credential_stored` says whether one is
        sealed and nothing about it. Each row names its venue source, and the predicate also hides a
        persona bound to any source above the caller. `clearance=None` applies no filter (the
        worker).

        The authority state is taken among authorities within the caller's clearance only, the live
        one first: a RED authority over an AMBER persona says nothing to an AMBER caller.
        """
        params = {"clearance": clearance, "held": _held(compartments)}
        rows = self._c.execute(
            f"""SELECT a.id, a.handle, s.name, s.base_url, a.status,
                       a.last_used_at, a.burn_reason, a.cooldown_until,
                       a.approved_by, a.secret_rotated_at, a.platform,
                       a.platform_uid, a.egress_profile_id, e.name,
                       a.machine_hold_until, a.machine_hold_reason,
                       a.machine_lock_code,
                       a.fingerprint_profile->>'active_window_utc',
                       coalesce(a.fingerprint_profile ? 'user_agent', false),
                       a.secret_stored,
                       (SELECT count(*) FROM collect.source b
                         WHERE b.collection_account_id = a.id AND b.is_active
                           AND (%(clearance)s::core.tlp IS NULL
                                OR (b.classification <= %(clearance)s::core.tlp
                                    AND b.compartments <@ %(held)s::text[])))
                  FROM collect.collection_account a
                  LEFT JOIN collect.source s ON s.id = a.source_id
                  LEFT JOIN collect.egress_profile e ON e.id = a.egress_profile_id
                 WHERE {PERSONA_VISIBLE_SQL}
                 ORDER BY a.status, a.handle""",
            params).fetchall()
        from noctornal_api.collection_authority import CollectionAuthorityService
        states = CollectionAuthorityService(self._c).states_for_personas(
            [r[0] for r in rows], clearance=clearance, compartments=compartments)
        return [
            {"id": str(r[0]), "handle": r[1], "source_name": r[2],
             "source_url": r[3], "status": r[4],
             "last_used_at": r[5].isoformat() if r[5] else None,
             "burn_reason": r[6],
             "cooldown_until": r[7].isoformat() if r[7] else None,
             "approved": r[8] is not None,
             "secret_rotated_at": r[9].isoformat() if r[9] else None,
             "platform": r[10], "platform_uid": r[11],
             "egress_profile_id": str(r[12]) if r[12] else None,
             "egress_profile_name": r[13],
             "machine_hold_until": r[14].isoformat() if r[14] else None,
             "machine_hold_reason": r[15], "machine_lock_code": r[16],
             "active_window_utc": r[17], "has_browser_identity": bool(r[18]),
             "credential_stored": bool(r[19]), "sources_bound": r[20],
             "authority": states.get(r[0])}
            for r in rows]

    def egress_profiles(self, *, clearance: str | None,
                        compartments=None) -> list[dict]:
        """THE listing persona and source forms pick an exit from.

        Counts only what the caller may see, and one boolean for the rest
        rather than a hidden count, which would be a count oracle.
        `available` is false when any persona holds the profile, with no
        reason given when that persona is hidden: that one bit of presence
        is the deployment's accepted PRESENCE disclosure (docs/16 D2,
        docs/05). Never the sealed endpoint or its key id."""
        params = {"clearance": clearance, "held": _held(compartments)}
        rows = self._c.execute(
            f"""SELECT e.id, e.name, e.kind, e.region, e.is_active,
                       EXISTS (SELECT 1 FROM collect.collection_account h
                                WHERE h.egress_profile_id = e.id),
                       (SELECT count(*) FROM collect.collection_account a
                         WHERE a.egress_profile_id = e.id
                           AND {PERSONA_VISIBLE_SQL}),
                       (SELECT count(*) FROM collect.source s
                         WHERE s.egress_profile_id = e.id
                           AND (%(clearance)s::core.tlp IS NULL
                                OR (s.classification <= %(clearance)s::core.tlp
                                    AND s.compartments <@ %(held)s::text[]))),
                       (SELECT coalesce(array_agg(DISTINCT a.platform::text), '{{}}')
                          FROM collect.collection_account a
                         WHERE a.egress_profile_id = e.id
                           AND a.platform IS NOT NULL
                           AND {PERSONA_VISIBLE_SQL}),
                       EXISTS (SELECT 1 FROM collect.collection_account a
                                WHERE a.egress_profile_id = e.id
                                  AND NOT {PERSONA_VISIBLE_SQL})
                       OR EXISTS (SELECT 1 FROM collect.source s
                                   WHERE s.egress_profile_id = e.id
                                     AND %(clearance)s::core.tlp IS NOT NULL
                                     AND (s.classification > %(clearance)s::core.tlp
                                          OR NOT s.compartments <@ %(held)s::text[])),
                       EXISTS (SELECT 1 FROM collect.source hs
                                WHERE hs.egress_profile_id = e.id)
                  FROM collect.egress_profile e
                 ORDER BY e.is_active DESC, e.name""", params).fetchall()
        return [{"id": str(r[0]), "name": r[1], "kind": r[2], "region": r[3],
                 "is_active": r[4], "available": bool(r[4]) and not r[5],
                 # What a persona may be placed on. `available` stays as it is because a public read
                 # may share an exit with another public read; a persona may share it with neither,
                 # and a source above the caller's clearance counts without being named.
                 "persona_available": bool(r[4]) and not r[5] and not r[10],
                 "personas": r[6], "sources": r[7],
                 "persona_platforms": sorted(r[8] or []),
                 "some_above_clearance": bool(r[9])}
                for r in rows]

    def check_egress_separation(self, source_id: UUID, *,
                                clearance: str | None = None,
                                compartments=None) -> list[dict]:
        """docs/04: one persona, one egress profile. Two personas sharing an exit IP can be
        correlated by any competent forum admin, and you lose both at once.

        Not a database constraint over existing rows, which may already share: `create()` refuses a
        taken exit for every new persona and the egress proxy refuses a shared profile. This reports
        what is left: two live personas on one profile against the same source, and a persona-less
        binding of the source that uses the exit of a live persona registered on or bound to it,
        which links the public read to the persona just as surely.

        With a `clearance`, a source above it (or one that does not exist) is refused rather than
        answered with an empty list, because the route's notice says an empty result means no shared
        egress was found.

        A persona the caller may not see (PERSONA_VISIBLE_SQL) is never named here, as it is not in
        personas() or set_status. `handles` lists the visible ones, `persona_count` counts them, and
        `some_hidden` is one bit, never a count: the correlation risk to the visible persona is
        real, and the bit is the presence the exit listing already discloses. An entry in which the
        caller can see nobody is left out.
        """
        if clearance is not None:
            visible = self._c.execute(
                f"""SELECT 1 FROM collect.source s
                     WHERE s.id = %(id)s AND {_SOURCE_VISIBLE_HELD}""",
                {"id": source_id, "clearance": clearance,
                 "held": _held(compartments)}).fetchone()
            if visible is None:
                raise CollectionNotFound(
                    "no such source, or it is above your clearance")
        params = {"source": source_id, "clearance": clearance,
                  "held": _held(compartments)}
        rows = self._c.execute(
            f"""SELECT a.egress_profile_id,
                       array_agg(a.handle ORDER BY a.handle)
                           FILTER (WHERE {PERSONA_VISIBLE_SQL}),
                       bool_or(NOT {PERSONA_VISIBLE_SQL})
                  FROM collect.collection_account a
                 WHERE a.source_id = %(source)s
                   AND a.egress_profile_id IS NOT NULL
                   AND a.status NOT IN ('BURNED', 'LOCKED')
                 GROUP BY a.egress_profile_id HAVING count(*) > 1""",
            params).fetchall()
        findings = [self._separation_finding(
                        r[0], r[1], r[2],
                        "two live personas share an exit against one source; "
                        "a forum admin correlating them loses you both")
                    for r in rows if r[1]]
        # Registered on the source (its venue). A persona bound to it cannot be here as well: a
        # source carries a persona or an exit, never both (source_one_egress_binding). The source's
        # own public read is a party the caller can see, so an entry whose persona is hidden is
        # kept, without the handle.
        shared = self._c.execute(
            f"""SELECT s.egress_profile_id,
                       array_agg(a.handle ORDER BY a.handle)
                           FILTER (WHERE {PERSONA_VISIBLE_SQL}),
                       bool_or(NOT {PERSONA_VISIBLE_SQL})
                  FROM collect.source s
                  JOIN collect.collection_account a
                    ON a.egress_profile_id = s.egress_profile_id
                   AND a.source_id = s.id
                 WHERE s.id = %(source)s AND s.egress_profile_id IS NOT NULL
                   AND a.status NOT IN ('BURNED', 'LOCKED')
                 GROUP BY s.egress_profile_id""", params).fetchall()
        findings.extend(
            self._separation_finding(
                r[0], r[1], r[2],
                "a public read and a persona share an exit against one "
                "source; the site can link them")
            for r in shared)
        # The persona need not be registered on this source: any live persona holding the exit a
        # persona-less source reads through is seen from the same address.
        elsewhere = self._c.execute(
            f"""SELECT s.egress_profile_id,
                       array_agg(a.handle ORDER BY a.handle)
                           FILTER (WHERE {PERSONA_VISIBLE_SQL}),
                       bool_or(NOT {PERSONA_VISIBLE_SQL})
                  FROM collect.source s
                  JOIN collect.collection_account a
                    ON a.egress_profile_id = s.egress_profile_id
                   AND a.source_id IS DISTINCT FROM s.id
                 WHERE s.id = %(source)s AND s.egress_profile_id IS NOT NULL
                   AND s.collection_account_id IS NULL
                   AND a.status NOT IN ('BURNED', 'LOCKED')
                 GROUP BY s.egress_profile_id""", params).fetchall()
        findings.extend(
            self._separation_finding(
                r[0], r[1], r[2],
                "a public read and a persona share an exit; the site can "
                "link them")
            for r in elsewhere if r[1] or r[2])
        return findings

    @staticmethod
    def _separation_finding(profile_id, handles, some_hidden: bool,
                            risk: str) -> dict:
        handles = list(handles or [])
        return {"egress_profile_id": str(profile_id),
                "persona_count": len(handles), "handles": handles,
                "some_hidden": bool(some_hidden), "risk": risk}

    def _audit(self, actor_id: UUID | None, action: str, persona_id: UUID,
               detail: dict) -> None:
        """actor_kind SYSTEM with a NULL actor when there is no person behind the write (the cron,
        an adapter's signal), the evidence.py pattern: a nil UUID recorded as a USER would be a
        person who does not exist."""
        self._c.execute(
            """INSERT INTO audit.event
                   (actor_id, actor_kind, action, object_type, object_id, detail)
               VALUES (%s, %s, %s, 'collection_account', %s, %s)""",
            (actor_id, "USER" if actor_id else "SYSTEM", action, persona_id,
             Json(detail)))
