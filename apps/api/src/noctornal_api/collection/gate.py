"""The persona gate: the six steps every persona act passes, the lock it holds and the outcome it records."""
from __future__ import annotations

import contextlib
import math
import random
import time
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from uuid import UUID

import psycopg

from noctornal_api.collection.contract import (
    Adapter,
    _attr,
)
from noctornal_api.collection.errors import (
    CollectionBusy,
    CollectionNotFound,
    EgressUnavailable,
    PersonaResting,
    PersonaSuspended,
    PersonaUnavailable,
    RateLimited,
    WorkAbandoned,
)
from noctornal_api.collection.persona import (
    HOLD_ABANDONED,
    HOLD_RATE_LIMITED,
    PERSONA_USABLE_SQL,
    PERSONA_VISIBLE_SQL,
    Lease,
    _persona_hold_sentence,
    _utc,
    active_window,
    header_text_problem,
    window_opening,
)
from noctornal_api.collection.routing import (
    _route_for_persona,
    _route_secret,
)
from noctornal_api.collection.schedule import (
    RateLimiter,
)
from noctornal_api.collection.service_support import (
    CONFIRMER_SENTENCE,
)
from noctornal_api.collection.source_rows import (
    _held,
)
from noctornal_api.collection.vault import (
    PersonaVault,
)
from noctornal_api.egress_policy import (
    EgressRoute,
)
from noctornal_api.pinned_http import (
    CollectionError,
)
from noctornal_api.wording import count_of


@dataclass
class PersonaContext:
    """What an attended act or a persona poll holds while the persona is in
    use: who it is, the authority that allows the act, the route and the
    lease (None when the act needs no credential)."""

    persona_id: UUID
    handle: str
    platform: str | None
    platform_uid: str | None
    fingerprint: dict
    authority: object | None
    route: EgressRoute | None
    lease: Lease | None


#: The persona lock's name space, the idiom `_POLL_LOCK` uses.
_PERSONA_LOCK = "collect.persona"


class PersonaGate:
    """The six steps between a request to use a persona and the credential.

    (1) check: the row exists and the caller may see it (set_status's predicate; a hidden persona is
        CollectionNotFound before the lock and before any audit row), it is an account on the
        adapter's platform, and it may be used now (PERSONA_USABLE_SQL, with a sentence for why
        not);
    (2) lock: one runner per persona, because one credential used by two connections at once is what
        a platform reads as a stolen one;
    (3) window: its active hours in UTC;
    (4) authority: a live confirmed authority and the confirmer check;
    (5) pace: the per-persona gap;
    (6) the route and the lease.

    A stopping gate (a logout, a destroy) checks only existence, visibility, platform and the exit:
    stopping is always allowed. `clearance` None is the worker's (the cron) and nobody else's: an
    authenticated host script passes its operator's ceiling.
    """

    def __init__(self, conn: psycopg.Connection, persona_id: UUID, *,
                 actor_id: UUID | None, clearance: str | None, purpose: str,
                 source_id: UUID | None, need: str | None,
                 platform: str | None, run_id: UUID | None = None,
                 stopping: bool = False, needs_secret: bool = True,
                 needs_browser_identity: bool = False, min_gap_s: float = 0.0,
                 sleep=time.sleep, adapter=None, compartments=None):
        # Enforced, not only said: no ceiling is the worker's reading and sees every persona, so a
        # person reaching the gate without their ceiling is a caller that forgot it, and is refused
        # before anything is read.
        if clearance is None and actor_id is not None:
            raise CollectionError(
                "A person's use of a persona is checked against that "
                "person's clearance, and none was given.")
        self._c = conn
        self.persona_id = persona_id
        self.actor_id = actor_id
        self.clearance = clearance
        #: The reader's own compartments: a persona bound to a source under a key they do not hold
        #: is hidden from them.
        self.compartments = compartments
        self.purpose = purpose
        self.source_id = source_id
        self.need = need
        self.platform = platform
        self.run_id = run_id
        self.stopping = stopping
        self.needs_secret = needs_secret
        self.needs_browser_identity = needs_browser_identity
        self.min_gap_s = min_gap_s
        self._sleep = sleep
        self.adapter = adapter
        self.row: dict | None = None
        self._locked = False

    def check(self) -> dict:
        row = self._c.execute(
            f"""SELECT a.id, a.handle, a.platform::text, a.platform_uid,
                       a.status, a.cooldown_until, a.machine_hold_until,
                       a.machine_lock_code, a.egress_profile_id,
                       a.secret_stored,
                       a.fingerprint_profile, {PERSONA_USABLE_SQL}
                  FROM collect.collection_account a
                 WHERE a.id = %(id)s AND {PERSONA_VISIBLE_SQL}""",
            {"id": self.persona_id, "clearance": self.clearance,
             "held": _held(self.compartments)}).fetchone()
        if row is None:
            raise CollectionNotFound(
                "no such persona, or it is above your clearance")
        persona = {"id": row[0], "handle": row[1], "platform": row[2],
                   "platform_uid": row[3], "status": row[4],
                   "cooldown_until": row[5], "hold_until": row[6],
                   "lock_code": row[7], "egress_profile_id": row[8],
                   "credential": row[9], "fingerprint": dict(row[10] or {}),
                   "usable": row[11], "visible": True}
        if self.platform is not None and persona["platform"] != self.platform:
            raise PersonaUnavailable(
                f"This persona is a {persona['platform']} account and this "
                f"source is read by a {self.platform} adapter."
                if persona["platform"] else
                f"This persona is not placed on any platform, and this is "
                f"done by a {self.platform} adapter.")
        if persona["egress_profile_id"] is None:
            raise PersonaUnavailable(
                "This persona has no egress profile, so it cannot reach anything.")
        if self.stopping:
            self.row = persona
            return persona
        if not persona["usable"]:
            now = datetime.now(timezone.utc)
            sentence, until = _persona_hold_sentence(persona, now)
            refused = PersonaUnavailable(sentence)
            # A wait the platform imposed is answered to an attended act as the platform's wait,
            # with its end in UTC; attended_answer reads this.
            if (until is not None and until == persona["hold_until"]):
                refused.platform_wait_until = until
            raise refused
        if self.needs_secret and not persona["credential"]:
            raise PersonaUnavailable("This persona has no credential enrolled.")
        if self.needs_browser_identity and header_text_problem(
                "browser identity", persona["fingerprint"].get("user_agent"),
                low=1, high=400):
            raise PersonaUnavailable(
                "This persona has no browser identity recorded, so it cannot "
                "read over the web.")
        self.row = persona
        return persona

    def lock(self) -> None:
        held = self._c.execute(
            "SELECT pg_try_advisory_lock(hashtextextended(%s, 0))",
            (f"{_PERSONA_LOCK}:{self.persona_id}",)).fetchone()[0]
        if not held:
            raise CollectionBusy(
                "this persona is already in use by another runner; nothing "
                "was done")
        self._locked = True

    def window(self, now: datetime | None = None) -> None:
        if self.stopping or self.row is None:
            return
        now = now or datetime.now(timezone.utc)
        try:
            window = active_window(self.row["fingerprint"].get("active_window_utc"))
        except ValueError:
            window = None
        opening = window_opening(window, now) if window else None
        if opening is not None:
            raise PersonaResting(
                f"This persona is outside its active hours until "
                f"{opening.strftime('%H:%M')} UTC.", until=opening)

    def authority(self):
        """The live authority for the act, and the confirmer check: a
        person who confirmed it does not use it. Skipped when stopping."""
        if self.stopping:
            return None
        from noctornal_api.collection_authority import (
            AuthorityError,
            CollectionAuthorityService,
        )

        service = CollectionAuthorityService(self._c)
        live = service.require(persona_id=self.persona_id,
                               source_id=self.source_id,
                               need=self.need or "PUBLIC_READ",
                               actor_id=self.actor_id,
                               clearance=self.clearance)
        if self.actor_id is not None and self.actor_id in (
                live.confirmed_by, live.target_confirmed_by):
            raise AuthorityError(CONFIRMER_SENTENCE)
        return live

    def pace(self) -> None:
        RateLimiter(self._c, sleep=self._sleep).wait_persona(
            self.persona_id, self.min_gap_s)

    def route(self) -> EgressRoute:
        if self.run_id is not None:
            context = f"run:{self.run_id}"
        elif self.stopping:
            context = f"stop:{self.persona_id}"
        else:
            context = f"act:{self.persona_id}"
        return _route_for_persona(self._c, self.row, context=context)

    def lease(self, *, run_id: UUID | None = None):
        if not self.needs_secret:
            return contextlib.nullcontext(None)
        return PersonaVault(self._c).lease(
            self.persona_id, actor_id=self.actor_id, purpose=self.purpose,
            run_id=run_id or self.run_id, stopping=self.stopping)

    def release(self) -> None:
        """Release the persona lock, guarded exactly as run_once's source
        lock is: an exception from here must not replace the real one."""
        if not self._locked:
            return
        self._locked = False
        try:
            self._c.execute(
                "SELECT pg_advisory_unlock(hashtextextended(%s, 0))",
                (f"{_PERSONA_LOCK}:{self.persona_id}",))
        except Exception:  # noqa: BLE001 - must not mask the real failure
            import logging

            logging.getLogger("noctornal.collection").warning(
                "persona unlock failed for %s", self.persona_id, exc_info=True)


@contextmanager
def persona_locked(conn: psycopg.Connection, persona_id: UUID):
    """Hold the persona's advisory lock for a block, the lock
    `PersonaGate.lock` takes, or raise `CollectionBusy` before the block
    runs. For an act that commits something before its persona act and must
    not leave it behind when the persona is busy: the collector requeues a
    busy act, and a retry that finds the first attempt's commit reports the
    wrong outcome. A session lock is re-entrant on its own connection, so
    the gate the act opens inside takes it again and gives back its own
    hold only."""
    key = f"{_PERSONA_LOCK}:{persona_id}"
    held = conn.execute("SELECT pg_try_advisory_lock(hashtextextended(%s, 0))",
                        (key,)).fetchone()[0]
    if not held:
        raise CollectionBusy(
            "this persona is already in use by another runner; nothing was done")
    try:
        yield
    finally:
        try:
            conn.execute("SELECT pg_advisory_unlock(hashtextextended(%s, 0))", (key,))
        except Exception:  # noqa: BLE001 - must not mask the real failure
            import logging

            logging.getLogger("noctornal.collection").warning(
                "persona unlock failed for %s", persona_id, exc_info=True)


def record_outcome(conn: psycopg.Connection, *, persona_id: UUID | None,
                   source_id: UUID | None, run_id: UUID | None,
                   exc: BaseException, adapter=None) -> datetime | None:
    """The persona's side of a platform's answer, for runs and attended
    acts alike, always while the persona lock is held (so a wait the
    platform imposed is on the persona before anything else can use it).
    Returns the end of a hold it placed.

    RateLimited: a RATE_LIMITED machine hold of the asked wait plus 10
    percent and 5 to 30 seconds. PersonaSuspended: a machine lock with its
    code, a notification to the collection managers who may see the
    persona, and for a credential in use from two places an alert to the
    security officers. WorkAbandoned: an ABANDONED hold of the adapter's
    abandon_cooldown_s, so no second session starts while the first may
    still be open."""
    if persona_id is None:
        return None
    vault = PersonaVault(conn)
    now = datetime.now(timezone.utc)
    if isinstance(exc, RateLimited):
        until = now + timedelta(seconds=exc.retry_after_s * 1.1
                                + random.uniform(5, 30))
        vault.signal(persona_id, reason=str(exc), hold_until=until,
                     hold_reason=HOLD_RATE_LIMITED, run_id=run_id)
        return until
    if isinstance(exc, PersonaSuspended):
        from noctornal_api import notify_events

        vault.signal(persona_id, reason=str(exc), lock_code=exc.lock_code,
                     run_id=run_id)
        notify_events.persona_suspended(conn, persona_id=persona_id,
                                        reason=str(exc))
        if exc.alert_officers:
            vault._audit(None, "PERSONA_CREDENTIAL_ALERT", persona_id,
                         {"lock_code": exc.lock_code,
                          "run_id": str(run_id) if run_id else None})
            notify_events.persona_credential_alert(conn, persona_id=persona_id)
        return None
    if isinstance(exc, WorkAbandoned):
        seconds = float(_attr(adapter, "abandon_cooldown_s")
                        if adapter is not None else Adapter.abandon_cooldown_s)
        until = now + timedelta(seconds=seconds)
        vault.signal(persona_id, reason=str(exc), hold_until=until,
                     hold_reason=HOLD_ABANDONED, run_id=run_id)
        return until
    return None


def _platform_wait_answer(until: datetime | None) -> str:
    if until is None:
        return "The platform asked this persona to wait. Nothing was done."
    return (f"The platform asked this persona to wait until {_utc(until)}. "
            f"Nothing was done.")


def attended_answer(exc: BaseException) -> tuple[int, str] | None:
    """The fixed status and sentence an attended act's route answers with, never a library's text;
    None for an exception that is not a persona or authority outcome (the route's own handling
    applies).

    The sentences carry the wait's end in UTC and the rest in minutes: persona_session puts the hold
    record_outcome placed on the exception as `hold_until`, and the gate puts a live platform hold
    on its refusal as `platform_wait_until`. Either missing, the sentence says less rather than
    guess."""
    from noctornal_api.collection_authority import AuthorityError, AuthorityMissing

    if isinstance(exc, RateLimited):
        return 409, _platform_wait_answer(getattr(exc, "hold_until", None))
    if isinstance(exc, PersonaSuspended):
        return 409, ("The platform refused this persona's credential. Nothing "
                     "was done, and the persona is locked until a new "
                     "credential is enrolled.")
    if isinstance(exc, WorkAbandoned):
        until = getattr(exc, "hold_until", None)
        if until is None:
            return 504, ("The platform did not answer in time. The persona "
                         "rests so no second session starts while the first "
                         "may still be open.")
        seconds = (until - datetime.now(timezone.utc)).total_seconds()
        minutes = max(1, math.ceil(seconds / 60))
        return 504, (f"The platform did not answer in time. The persona rests "
                     f"for {count_of(minutes, 'minute', 'minutes')} so no "
                     f"second session starts while the first may still be "
                     f"open.")
    if isinstance(exc, PersonaUnavailable) and getattr(
            exc, "platform_wait_until", None) is not None:
        return 409, _platform_wait_answer(exc.platform_wait_until)
    if isinstance(exc, (PersonaResting, PersonaUnavailable, CollectionBusy,
                        AuthorityMissing, AuthorityError, EgressUnavailable)):
        return 409, str(exc)
    if isinstance(exc, CollectionNotFound):
        return 404, "no such persona, or it is above your clearance"
    return None


@contextmanager
def persona_session(conn: psycopg.Connection, persona_id: UUID, *,
                    actor_id: UUID | None, clearance: str | None, purpose: str,
                    source_id: UUID | None, need: str, platform: str | None,
                    run_id: UUID | None = None, stopping: bool = False,
                    needs_secret: bool = True,
                    needs_browser_identity: bool = False,
                    min_gap_s: float = 0.0, adapter=None, sleep=time.sleep,
                    compartments=None):
    """An attended persona act (a chat lookup, a join, an enrolment, a
    logout): the six steps of PersonaGate in order, yielding a
    PersonaContext. A platform's answer raised inside the block goes
    through record_outcome BEFORE the persona is unlocked, and is then
    re-raised for the route to answer with `attended_answer`."""
    gate = PersonaGate(conn, persona_id, actor_id=actor_id,
                       clearance=clearance, purpose=purpose,
                       source_id=source_id, need=need, platform=platform,
                       run_id=run_id, stopping=stopping,
                       needs_secret=needs_secret,
                       needs_browser_identity=needs_browser_identity,
                       min_gap_s=min_gap_s, sleep=sleep, adapter=adapter,
                       compartments=compartments)
    row = gate.check()
    gate.lock()
    try:
        gate.window()
        live = gate.authority()
        gate.pace()
        route = gate.route()
        with _route_secret(route), gate.lease() as lease:
            context = PersonaContext(
                persona_id=persona_id, handle=row["handle"],
                platform=row["platform"], platform_uid=row["platform_uid"],
                fingerprint=dict(row["fingerprint"] or {}), authority=live,
                route=route, lease=lease)
            try:
                yield context
            except (RateLimited, PersonaSuspended, WorkAbandoned) as exc:
                # The end of the hold rides on the exception so the route's attended_answer can say
                # it in UTC.
                exc.hold_until = record_outcome(
                    conn, persona_id=persona_id, source_id=source_id,
                    run_id=run_id, exc=exc, adapter=adapter)
                raise
    finally:
        gate.release()
