"""What may be polled and when: the refusal causes, the schedule, held sources and interrupted runs."""
from __future__ import annotations

import random
from datetime import datetime, timedelta, timezone
from uuid import UUID

from noctornal_api.collection.contract import (
    SourceRow,
    _attr,
)
from noctornal_api.collection.persona import (
    PERSONA_USABLE_SQL,
    PERSONA_VISIBLE_SQL,
    _persona_hold_sentence,
    _persona_ref,
    active_window,
    window_opening,
)
from noctornal_api.collection.schedule import (
    _poll_lock_key,
    next_due_at,
)
from noctornal_api.collection.service_support import (
    EGRESS_NONE_SENTENCE,
    EGRESS_RETIRED_SENTENCE,
    INTERRUPTED_RUN_SENTENCE,
)
from noctornal_api.collection.source_rows import (
    _SOURCE_COLUMNS,
    _SOURCE_VISIBLE_HELD,
    _SOURCE_WIDTH,
    _held,
    _row_to_source,
)
from noctornal_api.wording import count_of


def _feed_floor_refusal(source) -> tuple[str, str] | None:
    """Invariant 8's floor for a source whose adapter enforces no collection authority (RSS and
    WEB): reading a source is itself a boundary crossing (decision 103), so AMBER_STRICT and RED are
    not polled by the collector. Only adapters with `requires_authority` reach `ceiling_refusal`, so
    without this a feed labelled RED would be fetched from this deployment's own address on every
    poll. AMBER is the highest a collection may carry; no per-kind ceiling is declared for feeds."""
    from noctornal_api.egress import Destination, can_egress
    decision = can_egress(source.classification, Destination.COLLECTION_TARGET,
                          destination_ceiling="AMBER")
    if decision.allowed:
        return None
    return ServiceSchedule.CAUSE_ABOVE_CEILING, (
        f"This source is labelled TLP:{source.classification}, which never "
        f"leaves this platform, so it is collected by hand, not by the "
        f"collector.")


class ServiceSchedule:
    """What may be polled and when."""

    # -- what may be polled -------------------------------------------------

    #: The causes `refusal_cause` names, for the readiness row's counts.
    CAUSE_KIND = "kind"

    CAUSE_BINDING = "binding"

    CAUSE_INACTIVE = "inactive"

    CAUSE_NO_CEILING = "no_ceiling"

    CAUSE_ABOVE_CEILING = "above_ceiling"

    CAUSE_NO_EGRESS = "no_egress"

    CAUSE_PERSONA = "persona"

    CAUSE_ADAPTER = "adapter"

    def _refusal(self, source: SourceRow, adapter) -> str | None:
        """Why this source is not read at all, before any lock, run row or
        network (step 3 of run_once's order), or None. The same answer
        creates the held list's REFUSED rows, so the schedule and the poll
        cannot disagree. Never about the caller: the confirmer's refusal is
        run_once's."""
        found = self.refusal_cause(source, adapter)
        return found[1] if found else None

    def refusal_cause(self, source: SourceRow, adapter
                      ) -> tuple[str, str] | None:
        """(cause, sentence) for `_refusal`, or None. The cause is one of
        the CAUSE_ names, so the readiness row counts causes rather than
        parsing sentences."""
        from noctornal_api.collection_authority import (
            AUTHORITY_KINDS,
            ceiling_refusal,
            source_ceiling,
        )

        requires = bool(_attr(adapter, "requires_authority"))
        kinds = frozenset(_attr(adapter, "source_kinds") or ())
        if source.kind in AUTHORITY_KINDS and not requires:
            return self.CAUSE_KIND, (
                "This source is a forum or Telegram source and its parser "
                "does not enforce collection authority, so it is not read.")
        if kinds and source.kind not in kinds:
            return self.CAUSE_KIND, (
                f"This source is a {source.kind} source, and the "
                f"{source.parser_key} parser does not read that kind.")
        platform = _attr(adapter, "persona_platform")
        if platform is None and source.collection_account_id is not None:
            return self.CAUSE_BINDING, (
                "This source is bound to a persona, and its parser reads "
                "without one.")
        if platform is not None and source.collection_account_id is None:
            return self.CAUSE_BINDING, (
                "This source is read by a persona, and none is bound to it.")
        # Before the feed's own early answer (`not requires` below), so a deactivated feed is not
        # fetched by Poll now.
        if not source.is_active:
            return self.CAUSE_INACTIVE, "This source is deactivated."
        if not requires:
            return _feed_floor_refusal(source)
        refusal = ceiling_refusal(source)
        if refusal:
            declared, _sentence = source_ceiling(source.kind)
            return (self.CAUSE_NO_CEILING if declared is None
                    else self.CAUSE_ABOVE_CEILING), refusal
        if source.collection_account_id is None:
            profile = source.egress_profile_id
            if profile is None:
                return self.CAUSE_NO_EGRESS, EGRESS_NONE_SENTENCE
        else:
            persona = self._c.execute(
                "SELECT platform::text, egress_profile_id "
                "FROM collect.collection_account WHERE id = %s",
                (source.collection_account_id,)).fetchone()
            if persona is None:
                return self.CAUSE_PERSONA, (
                    "The persona this source is read as no longer exists.")
            if persona[0] != platform:
                return self.CAUSE_PERSONA, (
                    f"This persona is a {persona[0]} account and this source "
                    f"is read by a {platform} adapter."
                    if persona[0] else
                    f"This persona is not placed on any platform, and this "
                    f"source is read by a {platform} adapter.")
            profile = persona[1]
            if profile is None:
                return self.CAUSE_NO_EGRESS, (
                    "This persona has no egress profile, so it cannot reach "
                    "anything.")
        active = self._c.execute(
            "SELECT is_active FROM collect.egress_profile WHERE id = %s",
            (profile,)).fetchone()
        if active is None or not active[0]:
            return self.CAUSE_NO_EGRESS, EGRESS_RETIRED_SENTENCE
        own = _attr(adapter, "refusal")(self._c, source)
        return (self.CAUSE_ADAPTER, own) if own else None

    def _schedule(self, *, now: datetime, rng: random.Random | None,
                  clearance: str | None, compartments=None
                  ) -> tuple[list[dict], list[dict]]:
        """(due, held) in `next_due_at` order. One read of the sources, the
        persona rows of the bound ones and the authority coverage, so the
        cron's pass is three queries however many sources there are."""
        from noctornal_api.collection_authority import CollectionAuthorityService

        rows = self._c.execute(
            f"""SELECT {_SOURCE_COLUMNS}, s.poll_interval_s, s.jitter_pct,
                       s.last_ok_at, s.consecutive_failures, s.health,
                       s.next_due_at
                  FROM collect.source s
                 WHERE s.is_active AND {_SOURCE_VISIBLE_HELD}
                 ORDER BY s.next_due_at NULLS FIRST""",
            {"clearance": clearance, "held": _held(compartments)}).fetchall()
        candidates: list[tuple[SourceRow, tuple, datetime]] = []
        for row in rows:
            source = _row_to_source(row)
            (interval, jitter, last_ok, failures, health,
             when) = row[_SOURCE_WIDTH:_SOURCE_WIDTH + 6]
            if when is None:
                # A source added before 0042, or one whose schedule was
                # never set. Roll it ONCE and persist, rather than treating
                # a missing schedule as "not due" and never polling it.
                when = next_due_at(last_ok, interval, jitter, now=now, rng=rng)
                self._c.execute(
                    "UPDATE collect.source SET next_due_at = %s WHERE id = %s",
                    (when, source.id))
            if when <= now:
                candidates.append((source, (interval, jitter, failures,
                                            health), when))
        personas = self._persona_rows(
            [s.collection_account_id for s, _r, _w in candidates
             if s.collection_account_id is not None], clearance=clearance,
            compartments=compartments)
        authority_sources = [
            s for s, _r, _w in candidates
            if (a := self._adapters.get(s.parser_key)) is not None
            and _attr(a, "requires_authority")]
        uncovered = (CollectionAuthorityService(self._c, self._adapters)
                     .uncovered_map(authority_sources, clearance=clearance)
                     if authority_sources else {})
        due: list[dict] = []
        held: list[dict] = []
        for source, (interval, jitter, failures, health), when in candidates:
            adapter = self._adapters.get(source.parser_key)
            persona = personas.get(source.collection_account_id)
            entry = {
                "id": source.id, "kind": source.kind, "name": source.name,
                "base_url": source.base_url, "max_rps": source.max_rps,
                "parser_key": source.parser_key, "due_at": when.isoformat(),
                "consecutive_failures": failures, "health": health,
                "requires_authority": bool(
                    adapter is not None and _attr(adapter, "requires_authority")),
                "run_seconds": (float(_attr(adapter, "run_seconds"))
                                if adapter is not None else None),
                "persona": _persona_ref(persona),
                "egress_profile_id": (str(source.egress_profile_id)
                                      if source.egress_profile_id else None),
            }
            if adapter is None:
                # Kept on the due list, as it always was: the poll refuses
                # it by name and the cron's exit code says so every pass.
                due.append(entry)
                continue
            hold = self._hold(source, adapter, persona, uncovered, now=now,
                              interval=interval, jitter=jitter, when=when,
                              rng=rng)
            if hold is None:
                due.append(entry)
            else:
                held.append({"id": source.id, "name": source.name,
                             "kind": source.kind, **hold,
                             "persona": _persona_ref(persona)})
        return due, held

    def _hold(self, source: SourceRow, adapter, persona: dict | None,
              uncovered: dict, *, now: datetime, interval: int, jitter: int,
              when: datetime, rng) -> dict | None:
        """Why a due source waits on a person, or None when it may be
        polled. A held source is not polled and not rescheduled, so it
        cannot fill a pass's --limit slots, and it is due the moment the
        person acts; the one exception is a persona resting outside its
        active hours (below)."""
        refusal = self._refusal(source, adapter)
        if refusal:
            return {"reason": "REFUSED", "sentence": refusal, "until": None}
        if not _attr(adapter, "requires_authority"):
            return None
        if persona is not None:
            if not persona["usable"]:
                sentence, until = _persona_hold_sentence(persona, now)
                return {"reason": "PERSONA", "sentence": sentence,
                        "until": until.isoformat() if until else None}
            try:
                window = active_window(persona["window"])
            except ValueError:
                window = None
            opening = window_opening(window, now) if window else None
            if opening is not None:
                # A night's rest must not end in every source firing on the first cron pass after
                # the opening, at the same time every day (the regular signature docs/04 forbids):
                # the next due time moves to the opening plus a jitter of its own. This is the
                # second write due_sources makes, beside rolling a missing schedule.
                spread = min(interval * max(jitter, 0) / 100.0, 3600.0)
                generator = rng or random.Random()
                moved = opening + timedelta(
                    seconds=generator.uniform(0, spread) if spread > 0 else 0)
                if when < opening:
                    self._c.execute(
                        "UPDATE collect.source SET next_due_at = %s "
                        "WHERE id = %s", (moved, source.id))
                return {"reason": "PERSONA",
                        "sentence": (f"This persona is outside its active "
                                     f"hours until "
                                     f"{opening.strftime('%H:%M')} UTC."),
                        "until": opening.isoformat()}
        sentence = uncovered.get(source.id)
        if sentence:
            return {"reason": "AUTHORITY", "sentence": sentence, "until": None}
        return None

    def _persona_rows(self, ids: list[UUID], *, clearance: str | None,
                      compartments=None) -> dict[UUID, dict]:
        if not ids:
            return {}
        rows = self._c.execute(
            f"""SELECT a.id, a.handle, a.status, a.cooldown_until,
                       a.machine_hold_until, a.machine_lock_code,
                       a.fingerprint_profile->>'active_window_utc',
                       {PERSONA_USABLE_SQL},
                       {PERSONA_VISIBLE_SQL}, a.egress_profile_id
                  FROM collect.collection_account a
                 WHERE a.id = ANY(%(ids)s)""",
            {"ids": list(ids), "clearance": clearance,
             "held": _held(compartments)}).fetchall()
        return {r[0]: {"id": r[0], "handle": r[1], "status": r[2],
                       "cooldown_until": r[3], "hold_until": r[4],
                       "lock_code": r[5], "window": r[6], "usable": r[7],
                       "visible": r[8], "egress_profile_id": r[9]}
                for r in rows}

    def due_sources(self, *, now: datetime | None = None,
                    rng: random.Random | None = None,
                    clearance: str | None = None, compartments=None) -> list[dict]:
        """What is ready to poll. Reports; does not act.

        Nothing loops here: a collector that runs itself on a timer nobody watches is how a persona
        gets burnt at 3am (decisions 30, 46). Nor does it roll the schedule. The schedule is stored,
        rolled once when a run finishes, and read as-is; recomputing `next_due_at` on every call
        would re-roll it whenever anybody looks, and frequent polling would collapse the variance
        toward the floor, the regular cadence jitter exists to avoid.

        Only what may be polled is reported. A source that would be refused before any request,
        whose persona cannot be used now, or that no confirmed authority covers is left out and
        reported by `held_sources` instead, so it cannot fill a pass or be recorded as a failure.

        `clearance=None`, the default and the scheduler's reading, applies no classification filter.
        An HTTP caller passes its own ceiling, and a source labelled above it is not reported as
        due: its name and URL are what the label protects.
        """
        due, _held_rows = self._schedule(now=now or datetime.now(timezone.utc),
                                         rng=rng, clearance=clearance,
                                         compartments=compartments)
        return due

    def held_sources(self, *, clearance: str | None = None,
                     now: datetime | None = None, compartments=None) -> list[dict]:
        """The due sources that wait on a person: REFUSED (a ceiling to
        declare, an exit to bind), PERSONA (a persona to rest or replace)
        or AUTHORITY (an authority to confirm), each with its sentence. An
        AUTHORITY sentence is generic whenever the nearest authority is
        above the caller's ceiling, and a persona the caller may not
        see is 'a persona you cannot see'."""
        _due, held = self._schedule(now=now or datetime.now(timezone.utc),
                                    rng=None, clearance=clearance,
                                    compartments=compartments)
        return held

    def due_and_held(self, *, clearance: str | None = None,
                     now: datetime | None = None,
                     rng: random.Random | None = None, compartments=None
                     ) -> tuple[list[dict], list[dict]]:
        """Both answers from one reading of the schedule: the cron's pass. Asking due_sources and
        then held_sources reads it twice, and the first reading moves a source whose persona is
        outside its active hours to the window's opening, so the second would no longer see it as
        due and the pass would under-count `held`."""
        return self._schedule(now=now or datetime.now(timezone.utc),
                              rng=rng, clearance=clearance,
                              compartments=compartments)

    def held_count(self) -> int:
        """A count of held sources from a reading of its own. The cron
        uses due_and_held instead, for the reason given there."""
        return len(self.held_sources())

    def mark_interrupted_runs(self) -> int:
        """Finish every run still RUNNING whose poll is no longer running: FAILED, class
        Interrupted, with the sentence INTERRUPTED_RUN_SENTENCE. Returns how many. Called at the
        start of a pass, between polls and never inside one (a session lock is re-entrant on its own
        connection).

        A poll stopped where Python cannot unwind it (the collector sends its poll child SIGTERM and
        the child installs no handler; an out-of-memory kill; a host that lost power) never reaches
        the handler that finishes its row, and the row is committed RUNNING before the first
        request. A poll holds its source's advisory lock (`run_once`) for exactly as long as it
        runs, and a session lock ends with its connection, so a RUNNING run whose source's lock is
        free is being polled by no one. A lock somebody holds is a live poll, and its run is left
        alone.

        It is not counted against the source's health and the source is not rescheduled: nothing
        about the source failed, and its `next_due_at` is never rolled, so the same pass polls it
        again."""
        marked = 0
        for (source_id,) in self._c.execute(
                "SELECT DISTINCT source_id FROM collect.collection_run "
                "WHERE status = 'RUNNING'").fetchall():
            held = self._c.execute(
                "SELECT pg_try_advisory_lock(hashtextextended(%s, 0))",
                (_poll_lock_key(source_id),)).fetchone()[0]
            if not held:
                continue
            try:
                marked += len(self._c.execute(
                    """UPDATE collect.collection_run
                          SET status = 'FAILED', finished_at = now(),
                              error_class = 'Interrupted', error_detail = %s
                        WHERE source_id = %s AND status = 'RUNNING'
                    RETURNING id""",
                    (INTERRUPTED_RUN_SENTENCE, source_id)).fetchall())
            finally:
                self._c.execute(
                    "SELECT pg_advisory_unlock(hashtextextended(%s, 0))",
                    (_poll_lock_key(source_id),))
        if marked:
            import logging

            logging.getLogger("noctornal.collection").warning(
                "%s left RUNNING by a poll that ended, marked FAILED, Interrupted",
                count_of(marked, "collection run was", "collection runs were"))
        return marked

    def poll_seconds(self, source_id: UUID) -> float:
        """The wall clock a poll of this source may take: the adapter's
        run_seconds for an authority adapter, 0 for any other, so the cron
        reserves a long poll's budget without changing how RSS passes are
        clocked."""
        row = self._c.execute(
            "SELECT parser_key FROM collect.source WHERE id = %s",
            (source_id,)).fetchone()
        adapter = self._adapters.get(row[0]) if row else None
        if adapter is None or not _attr(adapter, "requires_authority"):
            return 0.0
        return float(_attr(adapter, "run_seconds"))

    def _reschedule(self, source_id: UUID, *,
                    rng: random.Random | None = None) -> datetime:
        """Roll the next due time ONCE, after a poll, and store it."""
        row = self._c.execute(
            "SELECT poll_interval_s, jitter_pct FROM collect.source "
            "WHERE id = %s", (source_id,)).fetchone()
        when = next_due_at(datetime.now(timezone.utc), row[0], row[1], rng=rng)
        self._c.execute(
            "UPDATE collect.source SET next_due_at = %s WHERE id = %s",
            (when, source_id))
        return when
