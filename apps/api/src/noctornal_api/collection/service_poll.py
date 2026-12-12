"""One poll: `run_once` and the steps it takes around the adapter's fetch."""
from __future__ import annotations

import contextlib
import random
from datetime import datetime, timedelta, timezone
from uuid import UUID

import psycopg
from psycopg.types.json import Jsonb

from noctornal_api.collection.contract import (
    MAX_NOTES,
    MAX_REQUEST_LOG,
    FetchResult,
    SourceRow,
    _attr,
)
from noctornal_api.collection.errors import (
    CollectionBusy,
    CursorTooLarge,
    EgressUnavailable,
    PersonaSuspended,
    PersonaUnavailable,
    RateLimited,
    SourceBlocked,
    SourceRefused,
    WorkAbandoned,
)
from noctornal_api.collection.gate import (
    PersonaGate,
    record_outcome,
)
from noctornal_api.collection.routing import (
    _route_for_source,
    _route_secret,
)
from noctornal_api.collection.run_warnings import (
    EGRESS_DIRECT_NOTE,
)
from noctornal_api.collection.schedule import (
    RunResult,
    _poll_lock_key,
)
from noctornal_api.collection.service_support import (
    CONFIRMER_SENTENCE,
    SUSPENDED_SOURCE_SENTENCE,
)
from noctornal_api.collection.source_rows import (
    _source_row,
)
from noctornal_api.pinned_http import (
    CollectionError,
    DestinationRefused,
    RouteUnavailable,
    redact,
)


class ServicePoll:
    """One poll, from the lock to the settled run."""

    # -- one poll -----------------------------------------------------------

    def run_once(self, source_id: UUID, *, actor_id: UUID | None,
                 persona_id: UUID | None = None,
                 watch_id: UUID | None = None,
                 clearance: str | None = None, compartments=None) -> RunResult:
        """One poll. Every outcome that got as far as the lock is a `collection_run` row, including
        the failures: parser health is only knowable if failures are recorded as carefully as
        successes.

        `clearance` is the caller's own ceiling, and a source above it is refused as
        `CollectionNotFound`, indistinguishably from one that does not exist (a failing poll would
        otherwise return the SSRF guard's messages, which quote the host). `None` is the worker's
        reading and applies no filter. `actor_id` is who pressed Poll now; None is the system (the
        cron), and persona use it causes is audited as the system, never as a nil UUID.

        One poll of one source at a time: a per-source advisory lock (`pg_try_advisory_lock`,
        session scoped because this connection is autocommit) is taken after the clearance check, so
        "busy" is not an existence oracle. The loser returns at once with `CollectionBusy` and
        writes nothing.

        The order (other docstrings refer to these steps by number):

        1. the source under the ceiling, and its adapter;
        2. the persona argument: a persona-less parser takes none, and a persona parser reads as the
           bound persona only;
        3. every refusal about configuration (`_refusal`) and the confirmer's (a person who
           confirmed the covering authority does not run it), before any lock, run row or network;
        4. the source lock;
        5. the persona gate's check, lock and hours;
        6. the resume cursor, read after the lock;
        7. the run row (start time, persona, exit, requester), committed before the route is
           resolved because the egress proxy reads it from its own connection (autocommit; a caller
           inside a transaction is refused);
        8. the authority (missing: BLOCKED);
        9. the adapter's plan;
        10. the egress route, RSS included (the passive default, so RSS keeps working once a proxy
            is configured);
        11. RSS's one wait;
        12. the persona lease and the fetch;
        13. the outcome;
        14. one persist transaction with a savepoint per item;
        15. a persist failure is FAILED and re-raised;
        16. the lease, the persona lock and the source lock are released;
        17. the adapter settles every outcome that wrote a run row.
        """
        from noctornal_api.collection_authority import (
            AuthorityError,
            CollectionAuthorityService,
        )

        if self._c.info.transaction_status != psycopg.pq.TransactionStatus.IDLE:
            raise CollectionError(
                "a poll runs on a connection with no transaction open: its "
                "run row is committed before the route is resolved, so the "
                "egress proxy can read it")
        source = _source_row(self._c, source_id, clearance, compartments)
        adapter = self._adapters.get(source.parser_key)
        if adapter is None:
            raise CollectionError(
                f"no adapter registered for parser_key {source.parser_key!r}")
        platform = _attr(adapter, "persona_platform")
        requires = bool(_attr(adapter, "requires_authority"))
        if platform is None:
            if persona_id is not None:
                raise CollectionError("This source is read without a persona.")
        elif persona_id is not None and persona_id != source.collection_account_id:
            raise CollectionError("This source is read by another persona.")
        persona_id = source.collection_account_id if platform is not None else None

        refusal = self._refusal(source, adapter)
        if refusal:
            raise SourceRefused(refusal)
        authority = (CollectionAuthorityService(self._c, self._adapters)
                     if requires else None)
        need = _attr(adapter, "authority_need")(source) if requires else None
        if (requires and actor_id is not None
                and authority.confirmer_runs(persona_id, source.id, actor_id,
                                             need=need)):
            raise AuthorityError(CONFIRMER_SENTENCE)

        # Taken AFTER the clearance check above, and it must stay there: if
        # a caller who is not cleared for this source could tell "busy"
        # from "no such source", the lock would be the existence oracle
        # that check closed.
        held = self._c.execute(
            "SELECT pg_try_advisory_lock(hashtextextended(%s, 0))",
            (_poll_lock_key(source_id),)).fetchone()[0]
        if not held:
            raise CollectionBusy(
                "this source is already being polled by another runner; "
                "nothing was done")
        try:
            gate = None
            persona_row = None
            if persona_id is not None:
                gate = PersonaGate(
                    self._c, persona_id, actor_id=actor_id,
                    clearance=clearance, purpose="poll", source_id=source.id,
                    need=need, platform=platform, needs_secret=True,
                    needs_browser_identity=bool(_attr(adapter, "persona_http")),
                    min_gap_s=float(_attr(adapter, "persona_min_gap_s") or 0),
                    sleep=self._sleep, adapter=adapter,
                    compartments=compartments)
                persona_row = gate.check()
                gate.lock()
            try:
                if gate is not None:
                    gate.window()
                return self._poll(source, adapter, actor_id=actor_id,
                                  watch_id=watch_id, persona_row=persona_row,
                                  gate=gate, need=need, authority=authority)
            finally:
                if gate is not None:
                    gate.release()
        finally:
            # A session lock outlives the statement that took it, so an exception escaping the poll
            # (the persist handler re-raises one on purpose) would otherwise strand the lock for the
            # life of the connection, and this source would be unpollable until the process that
            # held it exited.
            #
            # Guarded because this is SQL in a bare `finally`: when the connection is what failed,
            # this statement raises too, and an exception from a `finally` replaces the one
            # unwinding through it, so the caller would read an OperationalError from
            # pg_advisory_unlock and never see the defect that ended the poll. Swallowing is right:
            # a session lock lives and dies with its session, so a connection too broken to run this
            # has already released the lock. Logged rather than silent, because a healthy connection
            # that refuses the unlock would mean the lock really is stranded.
            try:
                self._c.execute(
                    "SELECT pg_advisory_unlock(hashtextextended(%s, 0))",
                    (_poll_lock_key(source_id),))
            except Exception:  # noqa: BLE001 - must not mask the real failure
                import logging

                logging.getLogger("noctornal.collection").warning(
                    "advisory unlock failed for source %s; if the connection "
                    "is still usable the poll lock is stranded until this "
                    "process exits", source_id, exc_info=True)

    def _resume_point(self, source: SourceRow) -> tuple[dict, str | None]:
        """The input cursor and etag: the latest FINISHED run's, never a
        run started before `cursor_reset_at`. Every finished run stores the
        cursor to resume from, so the latest one always holds the resume
        point. Read after the lock, so two polls never read the same one."""
        row = self._c.execute(
            """SELECT cursor, etag FROM collect.collection_run
                WHERE source_id = %s AND status <> 'RUNNING'
                  AND (%s::timestamptz IS NULL OR started_at > %s)
                ORDER BY started_at DESC NULLS LAST, id DESC LIMIT 1""",
            (source.id, source.cursor_reset_at,
             source.cursor_reset_at)).fetchone()
        if row is None:
            return {}, None
        return dict(row[0] or {}), row[1]

    def _poll(self, source: SourceRow, adapter, *, actor_id: UUID | None,
              watch_id: UUID | None, persona_row: dict | None,
              gate, need: str | None, authority) -> RunResult:
        """Steps 6 to 17 of run_once, with the source (and persona) locked."""
        from noctornal_api.collection_authority import AuthorityMissing
        from noctornal_api.collection_context import PersonaContext, RunContext

        requires = bool(_attr(adapter, "requires_authority"))
        persona_id = persona_row["id"] if persona_row else None
        input_cursor, previous_etag = self._resume_point(source)
        if persona_row is not None:
            exit_profile = persona_row["egress_profile_id"]
        elif requires:
            exit_profile = source.egress_profile_id
        else:
            # The passive default: its id is the egress proxy's to know, and a passive run records
            # NULL, which is what the proxy's run check requires of one.
            exit_profile = None
        run_id = self._c.execute(
            """INSERT INTO collect.collection_run
                   (source_id, watch_id, collection_account_id,
                    egress_profile_id, status, parser_version, started_at,
                    cursor, requested_by)
               VALUES (%s, %s, %s, %s, 'RUNNING', %s, clock_timestamp(), %s,
                       %s) RETURNING id""",
            (source.id, watch_id, persona_id, exit_profile,
             str(_attr(adapter, "version")), Jsonb(input_cursor),
             actor_id)).fetchone()[0]
        result = RunResult(run_id=run_id)
        notes: list[str] = []
        state = {"requests": [], "raw_keys": []}

        try:
            with contextlib.ExitStack() as stack:
                live = None
                try:
                    if requires:
                        live = authority.require(persona_id=persona_id,
                                                 source_id=source.id, need=need)
                        self._c.execute(
                            """UPDATE collect.collection_run
                                  SET authority_id = %s, authority_target_id = %s
                                WHERE id = %s""",
                            (live.authority_id, live.target_id, run_id))
                    _attr(adapter, "plan")(self._c, source, persona_row)
                    route = _route_for_source(self._c, source, persona_row,
                                              adapter=adapter, run_id=run_id)
                except AuthorityMissing as exc:
                    return self._blocked(result, source, "AuthorityMissing",
                                         str(exc), state, notes, adapter,
                                         persona_id)
                except SourceBlocked as exc:
                    return self._blocked(result, source, "SourceBlocked",
                                         str(exc), state, notes, adapter,
                                         persona_id)
                except EgressUnavailable as exc:
                    return self._blocked(result, source, "EgressUnavailable",
                                         str(exc), state, notes, adapter,
                                         persona_id)
                stack.enter_context(_route_secret(route))
                if requires and not route.proxied:
                    notes.append(EGRESS_DIRECT_NOTE)
                if not requires:
                    self._limiter.wait(source.id, source.max_rps)
                lease = None
                if gate is not None:
                    try:
                        lease = stack.enter_context(gate.lease(run_id=run_id))
                    except PersonaUnavailable as exc:
                        return self._blocked(result, source,
                                             "PersonaUnavailable", str(exc),
                                             state, notes, adapter, persona_id)
                context = None
                if requires:
                    persona_ctx = None
                    if persona_row is not None:
                        persona_ctx = PersonaContext(
                            persona_id=persona_id,
                            handle=persona_row["handle"],
                            platform=persona_row["platform"],
                            platform_uid=persona_row["platform_uid"],
                            fingerprint=dict(persona_row["fingerprint"] or {}),
                            authority=live, route=route, lease=lease)
                    context = RunContext(
                        source=source, run_id=run_id, adapter=adapter,
                        route=route, persona=persona_ctx,
                        fetcher=self._fetcher, limiter=self._limiter)
                try:
                    fetched = self._fetch(adapter, source, context, route,
                                          input_cursor, previous_etag)
                except RateLimited as exc:
                    until = record_outcome(self._c, persona_id=persona_id,
                                           source_id=source.id, run_id=run_id,
                                           exc=exc, adapter=adapter)
                    self._capture(context, state, notes)
                    floor = datetime.now(timezone.utc) + timedelta(
                        seconds=exc.retry_after_s * 1.1 + random.uniform(5, 30))
                    self._finish(result, source, status="RATE_LIMITED",
                                 error_class="RateLimited", detail=str(exc),
                                 state=state, notes=notes, count_failure=False,
                                 next_due_floor=max(floor, until or floor))
                    return self._settled(adapter, source, persona_id, result)
                except PersonaSuspended as exc:
                    record_outcome(self._c, persona_id=persona_id,
                                   source_id=source.id, run_id=run_id,
                                   exc=exc, adapter=adapter)
                    self._capture(context, state, notes)
                    return self._blocked(result, source, "PersonaSuspended",
                                         str(exc), state, notes, adapter,
                                         persona_id,
                                         blocked=SUSPENDED_SOURCE_SENTENCE)
                except (SourceBlocked, EgressUnavailable) as exc:
                    self._capture(context, state, notes)
                    return self._blocked(result, source, type(exc).__name__,
                                         str(exc), state, notes, adapter,
                                         persona_id)
                except (RouteUnavailable, DestinationRefused) as exc:
                    # docs/20 section 9: a route refusal on any poll, RSS included, is BLOCKED,
                    # never a failure counted against a feed's health.
                    self._capture(context, state, notes)
                    return self._blocked(result, source, "EgressUnavailable",
                                         redact(str(exc)), state, notes,
                                         adapter, persona_id)
                except WorkAbandoned as exc:
                    record_outcome(self._c, persona_id=persona_id,
                                   source_id=source.id, run_id=run_id,
                                   exc=exc, adapter=adapter)
                    self._capture(context, state, notes)
                    self._finish(result, source, status="FAILED",
                                 error_class="WorkAbandoned", detail=str(exc),
                                 state=state, notes=notes, count_failure=True)
                    return self._settled(adapter, source, persona_id, result)
                except Exception as exc:  # noqa: BLE001 - every failure is a row
                    self._capture(context, state, notes)
                    self._finish(result, source, status="FAILED",
                                 error_class=type(exc).__name__,
                                 detail=self._failure_text(exc, requires),
                                 state=state, notes=notes, count_failure=True)
                    return self._settled(adapter, source, persona_id, result)
                self._capture(context, state, notes)
                if fetched.secret_update and lease is not None:
                    # As soon as fetch returns, so a credential the platform
                    # moved is kept even when the persist then fails.
                    lease.reseal(fetched.secret_update)
                return self._persist_or_fail(source, adapter, fetched, result,
                                             state, notes, input_cursor,
                                             persona_id, watch_id)
        except BaseException as exc:
            # Anything that escaped the outcome handling above (the persist
            # failure re-raises on purpose) has already finished its row;
            # a failure before the fetch that did not is finished here, so
            # no run is stranded at RUNNING. Guarded, because a connection
            # that failed would raise again here and replace the real error.
            try:
                still = self._c.execute(
                    "SELECT status FROM collect.collection_run WHERE id = %s",
                    (run_id,)).fetchone()
                if still is not None and still[0] == "RUNNING":
                    self._finish(result, source, status="FAILED",
                                 error_class=type(exc).__name__,
                                 detail=self._failure_text(exc, requires),
                                 state=state, notes=notes, count_failure=True)
                    self._settled(adapter, source, persona_id, result)
            except Exception:  # noqa: BLE001 - must not mask the real failure
                import logging

                logging.getLogger("noctornal.collection").warning(
                    "could not finish run %s after a failure", run_id,
                    exc_info=True)
            raise

    def _fetch(self, adapter, source: SourceRow, context, route,
               input_cursor: dict, previous_etag: str | None) -> FetchResult:
        """The adapter's fetch. An authority adapter gets its RunContext
        (and the previous run's etag); RSS is called as it always was, with
        its route. The context's shared deadline is entered for the fetch
        and exited when it ends."""
        fetch_fn = _attr(adapter, "fetch")
        if context is None:
            fetched = fetch_fn(base_url=source.base_url,
                               cursor=dict(input_cursor), etag=None,
                               context=None, route=route)
        else:
            with context:
                fetched = fetch_fn(base_url=source.base_url,
                                   cursor=dict(input_cursor),
                                   etag=previous_etag, context=context,
                                   route=route)
        if not isinstance(fetched, FetchResult):
            raise CollectionError("the adapter returned no FetchResult")
        return fetched

    @staticmethod
    def _failure_text(exc: BaseException, requires: bool) -> str:
        """What a FAILED run stores. For an authority adapter only this
        codebase's own sentences are stored: a library's text never reaches
        a row (it can carry a session or an exit's address). Redacted
        either way, because a persona's password lands in an HTTP error
        body far more often than anybody expects."""
        if requires and not isinstance(exc, CollectionError):
            return f"The adapter failed with {type(exc).__name__}."
        return redact(str(exc))[:2000]

    @staticmethod
    def _capture(context, state: dict, notes: list[str]) -> None:
        """The RunContext's request log and budget notes onto the run."""
        if context is None:
            return
        state["requests"] = context.logged()
        for note in context.notes():
            if note not in notes:
                notes.append(note)

    def _finish(self, result: RunResult, source: SourceRow, *, status: str,
                error_class: str | None, detail: str | None, state: dict,
                notes: list[str], count_failure: bool,
                blocked_reason: str | None = None,
                next_due_floor: datetime | None = None) -> None:
        """Finalise a run that did not persist: the row (with its request
        log, once), the source, the schedule. The request log is written on
        EVERY outcome, so the custody record never depends on success."""
        detail = redact(detail or "")[:2000] or None
        self._c.execute(
            """UPDATE collect.collection_run
                  SET status = %s, finished_at = now(), error_class = %s,
                      error_detail = %s, requests = %s, notes = %s
                WHERE id = %s""",
            (status, error_class, detail,
             Jsonb(state["requests"][:MAX_REQUEST_LOG]), notes[:MAX_NOTES],
             result.run_id))
        if blocked_reason is not None:
            self._c.execute(
                """UPDATE collect.source SET blocked_reason = %s,
                          blocked_at = now() WHERE id = %s""",
                (redact(blocked_reason)[:2000], source.id))
        if count_failure:
            self._record_failure(source.id, error_class or "Error")
        # Rescheduled on failure too. A source that only reschedules on
        # success is one that retries as fast as the scheduler runs the
        # moment it breaks -- which is a hammering pattern aimed at a site
        # that has just started refusing us.
        when = self._reschedule(source.id)
        if next_due_floor is not None and next_due_floor > when:
            self._c.execute(
                "UPDATE collect.source SET next_due_at = %s WHERE id = %s",
                (next_due_floor, source.id))
        result.status = status
        result.error = detail
        result.notes = list(notes[:MAX_NOTES])
        result.blocked_reason = (redact(blocked_reason)[:2000]
                                 if blocked_reason else None)

    def _blocked(self, result: RunResult, source: SourceRow, error_class: str,
                 sentence: str, state: dict, notes: list[str], adapter,
                 persona_id, *, blocked: str | None = None) -> RunResult:
        """A BLOCKED run: the attempt happened and could not read. The
        source carries the reason, no failure is counted, and the run keeps
        the input cursor (it stores none of its own)."""
        self._finish(result, source, status="BLOCKED", error_class=error_class,
                     detail=sentence, state=state, notes=notes,
                     count_failure=False, blocked_reason=blocked or sentence)
        return self._settled(adapter, source, persona_id, result)

    def _settled(self, adapter, source: SourceRow, persona_id,
                 result: RunResult) -> RunResult:
        """adapter.settle, once per outcome that wrote a run row, after the
        run is final and the source rescheduled, in its own transaction.
        Its exception is logged by class name and never changes the run."""
        try:
            with self._c.transaction():
                _attr(adapter, "settle")(
                    self._c, source_id=source.id, persona_id=persona_id,
                    run_id=result.run_id, status=result.status,
                    error=result.error)
        except Exception as exc:  # noqa: BLE001 - never changes the run
            import logging

            logging.getLogger("noctornal.collection").warning(
                "adapter %s settle raised %s", _attr(adapter, "key"),
                type(exc).__name__)
        return result

    def _persist_or_fail(self, source: SourceRow, adapter,
                         fetched: FetchResult, result: RunResult, state: dict,
                         notes: list[str], input_cursor: dict,
                         persona_id, watch_id) -> RunResult:
        """Step 14, and its failure. Everything after the fetch is inside a handler for the same
        reason as in `analytics_runs`: the run row is inserted 'RUNNING' on an autocommit
        connection, so it is already committed and survives whatever unwinds above it.

        Re-raised, not swallowed: a fetch failure is an expected outcome (the site is down) and
        returns a result; a failure to persist what was fetched is a defect, and the caller must not
        be told the poll succeeded. A cursor over its cap is the adapter's defect and is recorded,
        not raised."""
        try:
            self._persist(source, adapter, fetched, result, state, notes,
                          input_cursor, persona_id, watch_id)
        except Exception as exc:
            for key in list(state["raw_keys"]):
                self._delete_unused_raw(key)
            result.items_new = 0
            result.items_deleted = 0
            result.watch_hits = 0
            if isinstance(exc, CursorTooLarge):
                self._finish(result, source, status="FAILED",
                             error_class="CursorTooLarge", detail=str(exc),
                             state=state, notes=notes, count_failure=True)
                return self._settled(adapter, source, persona_id, result)
            self._finish(result, source, status="FAILED",
                         error_class=type(exc).__name__,
                         detail=f"persist: {redact(str(exc))[:1990]}",
                         state=state, notes=notes, count_failure=True)
            self._settled(adapter, source, persona_id, result)
            raise
        return self._settled(adapter, source, persona_id, result)

    def _record_failure(self, source_id: UUID, error_class: str) -> None:
        """Parser health. docs/04 asks for drift alerting, and the signal is
        consecutive failures rather than a rate: a parser that broke this
        morning fails every time, and a rate over a week hides that."""
        self._c.execute(
            """UPDATE collect.source
                  SET consecutive_failures = consecutive_failures + 1,
                      health = CASE
                        WHEN consecutive_failures + 1 >= 5 THEN 'BROKEN'
                        WHEN consecutive_failures + 1 >= 2 THEN 'DEGRADED'
                        ELSE 'OK' END
                WHERE id = %s""", (source_id,))
