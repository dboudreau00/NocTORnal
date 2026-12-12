"""Scheduling arithmetic and the poll lock: the jittered due time, the per-source rate limiter and
the result of one run."""
from __future__ import annotations

import random
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from uuid import UUID

import psycopg


def next_due_at(last_ok: datetime | None, interval_s: int, jitter_pct: int,
                *, now: datetime | None = None,
                rng: random.Random | None = None) -> datetime:
    """When to poll next, with jitter as a percentage of the interval.

    docs/04 asks for jitter for operational security, not courtesy: a collector that polls exactly
    every 300 seconds is one a competent forum admin picks out of an access log in an afternoon, and
    a burnt persona is expensive and slow to replace. Jitter is symmetric around the interval rather
    than added to it, because only ever adding makes the minimum gap the interval, which is still a
    signature.
    """
    now = now or datetime.now(timezone.utc)
    if last_ok is None:
        # A source that has never been polled is due now, not one interval from now: waiting first
        # leaves a newly added source idle for its whole period, and somebody concludes the
        # collector is broken.
        return now
    base = last_ok + timedelta(seconds=interval_s)
    if jitter_pct <= 0:
        return base
    generator = rng or random.Random()
    spread = interval_s * (jitter_pct / 100.0)
    return base + timedelta(seconds=generator.uniform(-spread, spread))


class RateLimiter:
    """Per-source `max_rps`, spaced rather than bursted.

    docs/04 asks for it globally through Redis; this is the durable half. A burst that respects an
    average is still a burst, and a burst is what gets noticed.

    The state is `collect.source.last_request_at`, not the instance, because `CollectionService` is
    constructed per request: the column survives the process and is shared between workers. A Redis
    token bucket would be an optimisation, not a fix.
    """

    def __init__(self, conn: psycopg.Connection | None = None, *,
                 sleep=time.sleep, clock=time.monotonic):
        self._c = conn
        self._last: dict[UUID, float] = {}
        self._sleep = sleep
        self._clock = clock

    def wait(self, source_id: UUID, max_rps: float) -> float:
        if max_rps <= 0:
            return 0.0
        gap = 1.0 / max_rps
        delay = 0.0
        if self._c is not None:
            # `now()` is the TRANSACTION timestamp in Postgres and would
            # be identical for two calls in one transaction; clock_timestamp
            # is the wall clock, which is what a gap between requests means.
            row = self._c.execute(
                """SELECT extract(epoch FROM
                              clock_timestamp() - last_request_at)
                     FROM collect.source WHERE id = %s""",
                (source_id,)).fetchone()
            elapsed = float(row[0]) if row and row[0] is not None else None
            if elapsed is not None and elapsed < gap:
                # A stamp ahead of the clock (it stepped back) waits the whole gap, never none.
                delay = gap - max(elapsed, 0.0)
                self._sleep(delay)
            self._c.execute(
                "UPDATE collect.source SET last_request_at = clock_timestamp() "
                "WHERE id = %s", (source_id,))
            return delay

        # No connection: in-process only, which is what the unit tests use
        # and what a caller gets if they construct this by hand. Kept so
        # the class is still testable without a database, and NOT the
        # default anywhere real.
        now = self._clock()
        previous = self._last.get(source_id)
        if previous is not None and now - previous < gap:
            delay = gap - (now - previous)
            self._sleep(delay)
        self._last[source_id] = self._clock()
        return delay

    def wait_persona(self, persona_id: UUID, min_gap_s: float) -> float:
        """The gap between two requests made as one persona, whatever source they read: the platform
        sees one account, so the gap is the account's. Measured on
        collection_account.last_request_at with clock_timestamp(), exactly as `wait` measures a
        source, so it survives the process and is shared between workers. Zero or less does
        nothing."""
        if min_gap_s <= 0:
            return 0.0
        delay = 0.0
        if self._c is None:
            key = ("persona", persona_id)
            now = self._clock()
            previous = self._last.get(key)
            if previous is not None and now - previous < min_gap_s:
                delay = min_gap_s - (now - previous)
                self._sleep(delay)
            self._last[key] = self._clock()
            return delay
        row = self._c.execute(
            """SELECT extract(epoch FROM clock_timestamp() - last_request_at)
                 FROM collect.collection_account WHERE id = %s""",
            (persona_id,)).fetchone()
        elapsed = float(row[0]) if row and row[0] is not None else None
        if elapsed is not None and elapsed < min_gap_s:
            # As `wait`: a stamp ahead of the clock waits the whole gap.
            delay = min_gap_s - max(elapsed, 0.0)
            self._sleep(delay)
        self._c.execute(
            "UPDATE collect.collection_account "
            "SET last_request_at = clock_timestamp() WHERE id = %s",
            (persona_id,))
        return delay


@dataclass
class RunResult:
    run_id: UUID
    items_seen: int = 0
    items_new: int = 0
    items_deleted: int = 0
    watch_hits: int = 0
    error: str | None = None
    #: Things the run could not do while otherwise succeeding, as `lab.sample.triage_gaps` does. A
    #: watch whose regex will not compile is the case this exists for: it matches nothing, for ever,
    #: and without this the run is indistinguishable from one where the pattern simply did not fire.
    warnings: list[str] = field(default_factory=list)
    #: What the run wants known that is not a fault: a walk that
    #: stopped at its budget, documents with no retention clock.
    notes: list[str] = field(default_factory=list)
    #: One of collect.run_status: OK, PARTIAL, FAILED, BLOCKED or
    #: RATE_LIMITED.
    status: str = "OK"
    #: The sentence a BLOCKED run stores on its source.
    blocked_reason: str | None = None


#: Serialises the poll of one source across processes (see `run_once`). Keyed on the source rather
#: than one lock for the whole collector, because two different sources should poll at the same
#: time: they are different sites, politeness is already per source (`max_rps` and
#: `collect.source.last_request_at`), and a single global lock would make the runner's throughput
#: the slowest feed's fetch timeout, the failure where a cron entry starts overlapping itself.
#:
#: Session-scoped (`pg_try_advisory_lock`), not transaction-scoped, for the reason
#: `transports._DRAIN_LOCK` states: `db.connect()` is autocommit, so a `pg_advisory_xact_lock` would
#: be released by the very statement that took it and would guard nothing. The name is hashed with
#: `hashtextextended(..., 0)`, the idiom the drain lock and migrations 0013 and 0024 use.
_POLL_LOCK = "collect.run_once"


def _poll_lock_key(source_id: UUID) -> str:
    """The lock name for one source.

    The id goes INSIDE the name rather than into a second key argument:
    `hashtextextended` takes text and returns the single bigint the
    one-argument form of `pg_try_advisory_lock` wants, and mixing the two
    forms would split the lock space in two -- the two-argument form has a
    keyspace of its own, and a lock taken in one is invisible to the other.
    """
    return f"{_POLL_LOCK}:{source_id}"
