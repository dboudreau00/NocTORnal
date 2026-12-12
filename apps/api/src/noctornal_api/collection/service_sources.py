"""Sources and runs: listing, creating and binding a source, and reading its runs."""
from __future__ import annotations

from uuid import UUID

from psycopg.types.json import Jsonb

from noctornal_api.collection.contract import (
    _attr,
)
from noctornal_api.collection.errors import (
    CollectionNotFound,
)
from noctornal_api.collection.persona import (
    BURNED,
    PERSONA_VISIBLE_SQL,
    _persona_ref,
)
from noctornal_api.collection.service_support import (
    SOURCE_KINDS,
    _address_problem,
    _str,
)
from noctornal_api.collection.source_rows import (
    _SOURCE_COLUMNS,
    _SOURCE_VISIBLE_HELD,
    _SOURCE_WIDTH,
    _held,
    _row_to_source,
    _source_row,
)
from noctornal_api.pinned_http import (
    CollectionError,
)
from noctornal_api.wording import count_of


class ServiceSources:
    """Sources and their runs."""

    # -- sources ------------------------------------------------------------

    def sources(self, *, clearance: str | None, compartments=None) -> list[dict]:
        """Every source the caller may see, with who reads it, through which
        exit, its authority state and the refusal it would meet. A persona
        the caller may not see is not named."""
        from noctornal_api.collection_authority import CollectionAuthorityService

        rows = self._c.execute(
            f"""SELECT {_SOURCE_COLUMNS}, s.health, e.name
                  FROM collect.source s
                  LEFT JOIN collect.egress_profile e ON e.id = s.egress_profile_id
                 WHERE {_SOURCE_VISIBLE_HELD}
                 ORDER BY s.is_active DESC, s.name""",
            {"clearance": clearance, "held": _held(compartments)}).fetchall()
        sources = [(_row_to_source(r), r[_SOURCE_WIDTH], r[_SOURCE_WIDTH + 1])
                   for r in rows]
        personas = self._persona_rows(
            [s.collection_account_id for s, _h, _e in sources
             if s.collection_account_id], clearance=clearance,
            compartments=compartments)
        states = CollectionAuthorityService(self._c, self._adapters) \
            .states_for_sources([s.id for s, _h, _e in sources],
                                clearance=clearance)
        out = []
        for source, health, egress_name in sources:
            adapter = self._adapters.get(source.parser_key)
            requires = bool(adapter is not None
                            and _attr(adapter, "requires_authority"))
            out.append({
                "id": str(source.id), "kind": source.kind, "name": source.name,
                "base_url": source.base_url, "parser_key": source.parser_key,
                "classification": source.classification,
                "compartments": sorted(source.compartments),
                "is_active": source.is_active, "health": health,
                "persona": _persona_ref(personas.get(source.collection_account_id)),
                "egress_profile": ({"id": str(source.egress_profile_id),
                                    "name": egress_name}
                                   if source.egress_profile_id else None),
                "requires_authority": requires,
                "authority": states.get(source.id) if requires else None,
                "blocked_reason": source.blocked_reason,
                "refusal": (self._refusal(source, adapter)
                            if adapter is not None else
                            "This source has no parser, so nothing polls it."
                            if not source.parser_key else
                            f"No parser in this build is called "
                            f"{source.parser_key}."),
            })
        return out

    def create_source(self, *, kind: str, name: str, base_url: str | None,
                      parser_key: str, classification: str,
                      default_reliability: str = "F",
                      poll_interval_s: int = 900, jitter_pct: int = 25,
                      max_rps: float = 0.2, parser_config: dict | None = None,
                      collection_account_id: UUID | None = None,
                      egress_profile_id: UUID | None = None,
                      actor_id: UUID, clearance: str,
                      ceiling_env=None, compartments=(),
                      held_compartments=None) -> dict:
        """A new source. Every refusal is a sentence (CollectionError, a 400), except a persona or
        exit the caller may not see (CollectionNotFound, a 404). A source is created with no
        schedule, so it is due at once; a forum or Telegram source then waits on its authority
        before anything is read.

        `compartments` file the source, and everything it collects, under those keys: the creator
        must hold every one (`held_compartments`, their own), and the keys must be registered (the
        compartments_registered trigger refuses the rest)."""
        from noctornal_api.collection_authority import (
            AUTHORITY_KINDS,
            source_ceiling,
        )
        from noctornal_api.security.access import (
            AccessResolutionError,
            tlp_from_name,
        )

        adapter = self._adapters.get(parser_key)
        if adapter is None:
            raise CollectionError(f"No parser in this build is called {parser_key}.")
        if kind not in SOURCE_KINDS:
            raise CollectionError(f"{kind} is not a source kind.")
        name = (name or "").strip()
        if not 3 <= len(name) <= 200:
            raise CollectionError("A source's name is between 3 and 200 characters.")
        config = dict(parser_config or {})
        if base_url is not None:
            problem = _address_problem(base_url)
            if problem:
                raise CollectionError(problem)
        problems = (list(_attr(adapter, "validate_source")(base_url, config))
                    + list(_attr(adapter, "validate_config")(config)))
        if problems:
            raise CollectionError(" ".join(problems))
        import json as _json
        if len(_json.dumps(config).encode("utf-8")) > 16000:
            raise CollectionError("The parser settings are larger than 16 KiB.")
        requires = bool(_attr(adapter, "requires_authority"))
        kinds = frozenset(_attr(adapter, "source_kinds") or ())
        if kinds and kind not in kinds:
            raise CollectionError(
                f"The {parser_key} parser does not read {kind} sources.")
        if kind in AUTHORITY_KINDS and not requires:
            raise CollectionError(
                "A forum or Telegram source needs a parser that enforces "
                "collection authority.")
        minimum = int(_attr(adapter, "min_interval_s") or 0)
        if poll_interval_s < minimum:
            raise CollectionError(
                f"This parser polls a source at most once every "
                f"{count_of(minimum, 'second', 'seconds')}.")
        cap = float(_attr(adapter, "max_rps_cap") or 1.0)
        if not 0 < max_rps <= cap:
            raise CollectionError(
                f"This parser sends at most {cap:g} requests per second.")
        if not 0 <= jitter_pct <= 90:
            raise CollectionError("The jitter is between 0 and 90 percent.")
        try:
            label = tlp_from_name(classification)
            ceiling_self = tlp_from_name(clearance)
        except AccessResolutionError as exc:
            raise CollectionError(f"{classification} is not a TLP name.") from exc
        if label > ceiling_self:
            raise CollectionError(
                f"You cannot label a source above your own TLP:{clearance} "
                f"clearance.")
        if requires:
            declared, _sentence = source_ceiling(kind, ceiling_env)
            if declared is not None and label > tlp_from_name(declared):
                raise CollectionError(
                    f"This source would be labelled TLP:{classification}, "
                    f"above the TLP:{declared} ceiling declared for {kind} "
                    f"sources, so it would never be read by the collector. "
                    f"Collect it by hand into its case instead.")
        self._check_binding(adapter, collection_account_id, egress_profile_id,
                            clearance=clearance,
                            compartments=held_compartments)
        keys = frozenset(str(k) for k in (compartments or ()))
        if keys and not keys <= frozenset(held_compartments or ()):
            raise CollectionError(
                "You cannot file a source under a compartment you do not hold.")
        row = self._c.execute(
            """INSERT INTO collect.source
                   (kind, name, base_url, default_reliability, classification,
                    poll_interval_s, jitter_pct, max_rps, parser_key,
                    parser_config, collection_account_id, egress_profile_id,
                    compartments)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s::text[])
               RETURNING id""",
            (kind, name, base_url, default_reliability, classification,
             poll_interval_s, jitter_pct, max_rps, parser_key, Jsonb(config),
             collection_account_id, egress_profile_id, sorted(keys))).fetchone()
        self._audit(actor_id, "SOURCE_CREATED", "source", row[0],
                    {"kind": kind, "parser_key": parser_key,
                     "classification": classification,
                     "compartments": sorted(keys)})
        return {"id": str(row[0]), "kind": kind, "name": name,
                "parser_key": parser_key, "classification": classification,
                "compartments": sorted(keys), "requires_authority": requires}

    def _check_binding(self, adapter, persona_id: UUID | None,
                       egress_profile_id: UUID | None, *,
                       clearance: str | None, compartments=None) -> None:
        """The binding rules create_source and bind_source share: a
        persona of the adapter's platform, visible, not burnt, with no exit
        beside it; or, for a persona-less authority
        adapter, an active exit no persona holds; and no binding at all for
        a parser that needs no authority (RSS reads through the passive
        default)."""
        platform = _attr(adapter, "persona_platform")
        requires = bool(_attr(adapter, "requires_authority"))
        if persona_id is not None:
            if platform is None:
                raise CollectionError("This source is read without a persona.")
            if egress_profile_id is not None:
                raise CollectionError(
                    "A persona reads through its own egress profile.")
            row = self._c.execute(
                f"""SELECT a.platform::text, a.status
                      FROM collect.collection_account a
                     WHERE a.id = %(id)s AND {PERSONA_VISIBLE_SQL}""",
                {"id": persona_id, "clearance": clearance,
                 "held": _held(compartments)}).fetchone()
            if row is None:
                raise CollectionNotFound(
                    "no such persona, or it is above your clearance")
            if row[0] != platform:
                raise CollectionError(
                    f"This source is read by a {_attr(adapter, 'key')} "
                    f"adapter, which needs a {platform} persona.")
            if row[1] == BURNED:
                raise CollectionError(
                    "This persona is burnt and must not be used again.")
            return
        if platform is not None:
            raise CollectionError("This source is read by a persona.")
        if egress_profile_id is None:
            return
        if not requires:
            raise CollectionError(
                "RSS sources read through the passive default egress profile.")
        profile = self._c.execute(
            "SELECT is_active FROM collect.egress_profile WHERE id = %s",
            (egress_profile_id,)).fetchone()
        if profile is None or not profile[0]:
            raise CollectionNotFound("no such egress profile, or it is retired")
        carried = self._c.execute(
            "SELECT 1 FROM collect.collection_account "
            "WHERE egress_profile_id = %s LIMIT 1",
            (egress_profile_id,)).fetchone()
        if carried is not None:
            raise CollectionError(
                "This egress profile carries a persona. A public read and a "
                "persona must not share an exit.")

    def bind_source(self, source_id: UUID, *, persona_id: UUID | None,
                    egress_profile_id: UUID | None, reason: str,
                    reset_cursor: bool, actor_id: UUID,
                    clearance: str | None, compartments=None) -> dict:
        """Who reads a source and through which exit.
        Authority targets recorded for the old binding stop covering the
        source at once (require() reads the current binding), and the
        answer says so."""
        reason = (reason or "").strip()
        if not 5 <= len(reason) <= 500:
            raise CollectionError(
                "A binding change has to say why, in 5 to 500 characters.")
        source = _source_row(self._c, source_id, clearance, compartments)
        adapter = self._adapters.get(source.parser_key)
        if adapter is None:
            raise CollectionError(
                f"No parser in this build is called {source.parser_key}.")
        self._check_binding(adapter, persona_id, egress_profile_id,
                            clearance=clearance, compartments=compartments)
        self._c.execute(
            """UPDATE collect.source
                  SET collection_account_id = %s, egress_profile_id = %s,
                      cursor_reset_at = CASE WHEN %s THEN clock_timestamp()
                                             ELSE cursor_reset_at END
                WHERE id = %s""",
            (persona_id, egress_profile_id, bool(reset_cursor), source_id))
        self._audit(actor_id, "SOURCE_BINDING_CHANGED", "source", source_id,
                    {"from_persona": _str(source.collection_account_id),
                     "to_persona": _str(persona_id),
                     "from_egress": _str(source.egress_profile_id),
                     "to_egress": _str(egress_profile_id),
                     "reason": reason, "reset_cursor": bool(reset_cursor)})
        requires = bool(_attr(adapter, "requires_authority"))
        return {"source_id": str(source_id),
                "persona_id": _str(persona_id),
                "egress_profile_id": _str(egress_profile_id),
                "reset_cursor": bool(reset_cursor),
                "notice": ("The new binding needs its own confirmed authority "
                           "for this source before the next poll."
                           if requires else None)}

    def set_source_active(self, source_id: UUID, *, active: bool, reason: str,
                          actor_id: UUID, clearance: str | None,
                          compartments=None) -> dict:
        """Deactivate or activate a source, with a reason, audited. There is
        no route that edits a source's address, kind or parser."""
        reason = (reason or "").strip()
        if not 5 <= len(reason) <= 500:
            raise CollectionError(
                "A source's activation has to say why, in 5 to 500 characters.")
        _source_row(self._c, source_id, clearance, compartments)
        self._c.execute(
            "UPDATE collect.source SET is_active = %s WHERE id = %s",
            (bool(active), source_id))
        self._audit(actor_id,
                    "SOURCE_ACTIVATED" if active else "SOURCE_DEACTIVATED",
                    "source", source_id, {"reason": reason})
        return {"source_id": str(source_id), "is_active": bool(active)}

    # -- health and history -------------------------------------------------

    def unhealthy_sources(self, *, clearance: str | None = None,
                          compartments=None) -> list[dict]:
        """Sources that have actually failed, not sources nobody has polled.

        `WHERE health <> 'OK'` would list every newly added source next to a parser that genuinely
        broke, because a source that has never run carries the default health with zero failures.
        Never-polled sources are reported separately. A source whose last poll was BLOCKED is listed
        too, with its reason: nothing is being read from it, and the reason is what somebody has to
        act on.

        `clearance` as in `due_sources`: None is the worker and filters nothing; a TLP name hides
        sources labelled above it, and a source filed under a compartment the reader does not hold
        is hidden too, so the list never names a compartmented source or its blocked reason to a
        reader without the key.
        """
        rows = self._c.execute(
            f"""SELECT s.id, s.name, s.health, s.consecutive_failures,
                       s.last_ok_at, s.blocked_reason
                  FROM collect.source s
                 WHERE s.is_active
                   AND (s.consecutive_failures > 0
                        OR (s.health <> 'OK' AND s.last_ok_at IS NOT NULL)
                        OR s.blocked_reason IS NOT NULL)
                   AND {_SOURCE_VISIBLE_HELD}
                 ORDER BY s.consecutive_failures DESC""",
            {"clearance": clearance, "held": _held(compartments)}).fetchall()
        return [{"id": str(r[0]), "name": r[1], "health": r[2],
                 "consecutive_failures": r[3],
                 "last_ok_at": r[4].isoformat() if r[4] else None,
                 "blocked_reason": r[5],
                 "note": "a parser that stopped matching is usually the site "
                         "changing its markup, and it fails silently unless "
                         "somebody is watching this"}
                for r in rows]

    def never_polled_sources(self, *, clearance: str | None = None,
                             compartments=None) -> list[dict]:
        """Active, configured, and never successfully collected from.

        Not an error and not healthy either. A source somebody added and nobody ever ran is the
        quiet way a collection plan turns out to have been aspirational.

        `clearance` as in `due_sources`: None filters nothing, a TLP name hides sources labelled
        above it, and so does a compartment the reader does not hold.
        """
        rows = self._c.execute(
            f"""SELECT s.id, s.name, s.kind, s.created_at,
                       s.consecutive_failures
                  FROM collect.source s
                 WHERE s.is_active AND s.last_ok_at IS NULL
                   AND s.consecutive_failures = 0
                   AND {_SOURCE_VISIBLE_HELD}
                 ORDER BY s.created_at""",
            {"clearance": clearance, "held": _held(compartments)}).fetchall()
        return [{"id": str(r[0]), "name": r[1], "kind": r[2],
                 "created_at": r[3].isoformat() if r[3] else None,
                 "consecutive_failures": r[4],
                 "note": "configured but never collected from"}
                for r in rows]

    _RUN_COLUMNS = (
        "r.id, r.source_id, r.started_at, r.finished_at, r.status::text, "
        "r.items_seen, r.items_new, r.http_status, r.error_class, "
        "r.error_detail, s.name, r.collection_account_id, r.egress_profile_id, "
        "CASE WHEN %(clearance)s::core.tlp IS NULL "
        "OR ca.classification <= %(clearance)s::core.tlp "
        "THEN r.authority_id END, "
        "r.requested_by, u.display_name, r.items_deleted, r.notes, "
        "jsonb_array_length(r.requests)")

    _RUN_FROM = (
        "FROM collect.collection_run r "
        "JOIN collect.source s ON s.id = r.source_id "
        "LEFT JOIN collect.collection_authority ca ON ca.id = r.authority_id "
        "LEFT JOIN iam.app_user u ON u.id = r.requested_by")

    def _run_dict(self, r, personas: dict) -> dict:
        return {"id": str(r[0]), "source_id": str(r[1]),
                "started_at": r[2].isoformat() if r[2] else None,
                "finished_at": r[3].isoformat() if r[3] else None,
                "status": r[4], "items_seen": r[5], "items_new": r[6],
                "http_status": r[7], "error_class": r[8], "error_detail": r[9],
                "source_name": r[10],
                "persona": _persona_ref(personas.get(r[11])),
                "egress_profile_id": _str(r[12]),
                "authority_id": _str(r[13]),
                "requested_by": _str(r[14]),
                "requested_by_name": r[15] if r[14] else "the system",
                "items_deleted": r[16], "notes": list(r[17] or []),
                "request_count": r[18]}

    def runs(self, *, source_id: UUID | None = None, limit: int = 50,
             clearance: str | None = None, compartments=None) -> list[dict]:
        """Recent polls, successes and failures alike, newest first.

        Joined to the source and filtered by the caller's ceiling on its label: a run names its
        source, and a failed run's error quotes the fetch. An explicit `source_id` above the ceiling
        is answered with an empty list, not refused, because an empty run history means "no polls
        matched" whether the source was never polled, is above the ceiling or is not a source at
        all, and the three are identical to the caller.

        Ordered by the start time, with runs whose start was never recorded last (the index
        collection_run_started_idx). Each row says who asked for it (the system for the cron), the
        persona (unnamed when the caller may not see it), the exit, the authority (only when that
        authority is within the caller's clearance, so a RED authority over an AMBER source leaks no
        id) and how many requests its custody log holds.
        """
        rows = self._c.execute(
            f"""SELECT {self._RUN_COLUMNS} {self._RUN_FROM}
                 WHERE (%(source)s::uuid IS NULL OR r.source_id = %(source)s)
                   AND {_SOURCE_VISIBLE_HELD}
                 ORDER BY r.started_at DESC NULLS LAST, r.id DESC
                 LIMIT %(limit)s""",
            {"source": source_id, "clearance": clearance,
             "held": _held(compartments), "limit": limit}).fetchall()
        personas = self._persona_rows([r[11] for r in rows if r[11]],
                                      clearance=clearance,
                                      compartments=compartments)
        return [self._run_dict(r, personas) for r in rows]

    def run_detail(self, run_id: UUID, *, clearance: str | None,
                   compartments=None) -> dict:
        """One run with its request log, read under the SOURCE's label:
        CollectionNotFound above it, indistinguishable from a missing id."""
        row = self._c.execute(
            f"""SELECT {self._RUN_COLUMNS}, r.requests, r.cursor
                  {self._RUN_FROM}
                 WHERE r.id = %(run)s AND {_SOURCE_VISIBLE_HELD}""",
            {"run": run_id, "clearance": clearance,
             "held": _held(compartments)}).fetchone()
        if row is None:
            raise CollectionNotFound("no such run, or it is above your clearance")
        personas = self._persona_rows([row[11]] if row[11] else [],
                                      clearance=clearance,
                                      compartments=compartments)
        detail = self._run_dict(row, personas)
        detail["requests"] = list(row[19] or [])
        return detail
