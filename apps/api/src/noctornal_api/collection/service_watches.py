"""Watches: matching a stored item against them, the hits, and the analyst's edits."""
from __future__ import annotations

from uuid import UUID

from psycopg.types.json import Json

from noctornal_api import watch_regex
from noctornal_api.collection.contract import (
    Item,
)
from noctornal_api.collection.errors import (
    CollectionConflict,
    CollectionNotFound,
)
from noctornal_api.collection.service_support import (
    _MATCH_LABEL,
    MIN_SUPPRESS_REASON_LENGTH,
    _ItemInvalid,
)
from noctornal_api.collection.source_rows import (
    _SOURCE_VISIBLE_HELD,
    _held,
    _source_row,
)
from noctornal_api.collection.watch_rules import (
    _WATCH_CAST_OF,
    _WATCH_CHAT_REF,
    _WATCH_COLUMN_OF,
    _WATCH_COLUMNS,
    _WATCH_EDITABLE,
    _WATCH_TERM_FIELDS,
    WATCH_MAX_PER_CASE,
    WATCH_MAX_REF_CHARS,
    WATCH_TARGET_KINDS,
    WATCH_TELEGRAM_CHAT,
    _check_watch_terms,
    _clean_watch_name,
    _clean_watch_priority,
    _clean_watch_terms,
    _clean_watch_window,
    _watch_dict,
    _watch_line,
    _watch_shape,
    _watch_texts,
)
from noctornal_api.pinned_http import (
    CollectionError,
)


class ServiceWatches:
    """Watch matching during a poll, and the watches and hits an analyst works with."""

    def _watches(self, source_id: UUID) -> list[tuple]:
        """The active watches of one source, on the collector's connection: `collect.watch` is under
        row-level security (0124) and the poll, a manual run and a pasted capture read it as the
        COLLECTION system purpose, which sees every case's watches. The target kind and reference
        ride along so the matcher can scope a chat watch without a second read."""
        return self._c.execute(
            """SELECT id, case_id, keywords, selector_watch, regexes,
                      priority, suppress_window_s, target_kind, target_ref
                 FROM collect.watch
                WHERE source_id = %s AND is_active""", (source_id,)).fetchall()

    def _match_watches(self, source_id: UUID, run_id: UUID, item: Item,
                       watches: list[tuple],
                       broken: dict[tuple[UUID, str], str],
                       misaimed: dict[UUID, str] | None = None,
                       regex_verdicts: "watch_regex.Verdicts | None" = None,
                       hit_watch_ids: set[UUID] | None = None) -> int:
        """Keyword, selector and regex matching into `watch_hit`, for one item, inside its
        savepoint.

        Suppression is applied here rather than at notification time, because docs/04 wants repeated
        hits on the same thread collapsed into one with a running count, and a suppression applied
        after the row is written still fills the table.

        A selector equal to the item's author_uid records 'author:<uid>', and each
        `meta['match_ids']` entry equal to a selector records '<label>:<id>'. The hit is written
        with ON CONFLICT DO NOTHING and counted only when a row went in, so a post re-fetched after
        its suppression window never raises a unique violation or wedges the source. Purged
        documents are never matched. A broken pattern is reported once per run in `broken`.

        A forum post's signature is kept beside its text and matched on its own, with a reason of
        `signature_keyword:`, `signature_selector:` or `signature_regex:`, so the analyst can tell a
        post that says a thing from an author whose signature does. A TELEGRAM_CHAT watch fires only
        on a message collected from the chat it names, with `chat:<id>` leading its reasons, and
        with no term of any kind fires on every message of that chat. A chat watch that names
        another chat, or meets an item that is no Telegram message, matches nothing and is reported
        once per run in `misaimed`.

        A watch that wrote a hit is added to `hit_watch_ids`, so the run stamps `last_hit_at` on
        those watches and on no other.
        """
        haystack, sig_haystack = _watch_texts(item)
        meta = item.meta if isinstance(item.meta, dict) else {}
        telegram = meta.get("telegram_message")
        chat = telegram.get("chat_durable_id") if isinstance(telegram, dict) else None
        uid = (item.author_uid or "").strip()
        match_ids = item.meta.get("match_ids") if isinstance(item.meta, dict) else None
        typed = []
        if isinstance(match_ids, dict):
            typed = [(label, value.strip()) for label, value in match_ids.items()
                     if isinstance(label, str) and _MATCH_LABEL.match(label)
                     and isinstance(value, str) and value.strip()]
        if regex_verdicts is None:
            # Called without the run's verdicts (a direct caller): the same
            # bounded matcher, for this one item. Never `re` in this process.
            regex_verdicts = self._regex_for_item(watches, haystack, sig_haystack,
                                                  broken)
        hits = 0
        document = None
        for watch in watches:
            (watch_id, _case_id, keywords, selectors, regexes, priority,
             suppress, target_kind, target_ref) = watch
            matched: list[str] = []
            chat_watch = target_kind == WATCH_TELEGRAM_CHAT
            if chat_watch and (not isinstance(chat, str) or chat != target_ref):
                if misaimed is not None:
                    misaimed[watch_id] = (
                        f"targets Telegram chat {target_ref} and this source "
                        + ("reads another chat" if isinstance(chat, str)
                           else "reads no Telegram chat")
                        + ", so it matches nothing here")
                continue
            for needle in (keywords or []):
                if needle and needle.lower() in haystack:
                    matched.append(f"keyword:{needle}")
                if needle and sig_haystack and needle.lower() in sig_haystack:
                    matched.append(f"signature_keyword:{needle}")
            for needle in (selectors or []):
                if needle and needle.lower() in haystack:
                    matched.append(f"selector:{needle}")
                if needle and sig_haystack and needle.lower() in sig_haystack:
                    matched.append(f"signature_selector:{needle}")
                exact = (needle or "").strip()
                if exact and uid and exact == uid:
                    matched.append(f"author:{uid}")
                for label, value in typed:
                    if exact and exact == value:
                        matched.append(f"{label}:{value}")
            for pattern in (regexes or []):
                # A watch with a broken pattern must not stop the other watches from matching, and
                # must not be silent: a watch is a standing tasking, and swallowed it reads exactly
                # like a quiet one. The pattern is matched (or reported, redacted: an operator
                # watching for a leaked credential puts that credential in the pattern, and the
                # report is stored) before this transaction begins; a pattern that failed has no
                # verdict and matches nothing here.
                if not pattern or pattern in regex_verdicts.failed:
                    continue
                if regex_verdicts.hits.get((pattern, haystack)):
                    matched.append(f"regex:{pattern}")
                if sig_haystack and regex_verdicts.hits.get((pattern, sig_haystack)):
                    matched.append(f"signature_regex:{pattern}")
            if chat_watch:
                # The chat leads, and a watch with no term at all is a watch
                # on the chat itself: it fires on every message there. A
                # watch with terms fires only when one of them matched.
                named = any(n for n in (*(keywords or ()), *(selectors or ()),
                                        *(regexes or ())))
                if matched or not named:
                    matched.insert(0, f"chat:{target_ref}")
            if not matched:
                continue
            if document is None:
                document = self._c.execute(
                    """SELECT id FROM collect.document
                        WHERE source_id = %s AND external_id = %s
                          AND purged_at IS NULL
                        ORDER BY version DESC LIMIT 1""",
                    (source_id, item.external_id)).fetchone()
                if document is None:
                    return hits
            if self._suppressed(watch_id, item.thread_ref
                                or item.external_id, suppress):
                continue
            inserted = self._c.execute(
                """INSERT INTO collect.watch_hit
                       (watch_id, document_id, matched_on, score)
                   VALUES (%s, %s, %s, %s)
                   ON CONFLICT (watch_id, document_id) DO NOTHING
                   RETURNING id""",
                # `score` is inverted from `priority`: docs/04 numbers
                # priority 1 as the most urgent, and a score wants the
                # opposite sense so ORDER BY score DESC is the queue.
                (watch_id, document[0], Json(matched),
                 10 - (priority or 3))).fetchone()
            if inserted is not None:
                hits += 1
                if hit_watch_ids is not None:
                    hit_watch_ids.add(watch_id)
        return hits

    def _regex_verdicts(self, items: list[Item], watches: list[tuple], *, adapter,
                        categories: tuple[str, ...]) -> "watch_regex.Verdicts":
        """Every watch regex over every item's text, matched in bounded
        children and BEFORE the persist transaction. The text is the cleaned
        item's, as `_match_watches` reads it. No watch with a regex, or no
        item, starts nothing."""
        patterns = list(dict.fromkeys(
            p for watch in watches for p in (watch[4] or []) if p))
        if not patterns or not items:
            return watch_regex.Verdicts()
        texts: list[str] = []
        for item in items:
            try:
                clean, _naive = self._validate_item(item, adapter=adapter,
                                                    categories=categories)
            except _ItemInvalid:
                continue  # skipped, with its warning, by the persist loop
            haystack, signature = _watch_texts(clean)
            texts.append(haystack)
            if signature:
                texts.append(signature)
        return watch_regex.run({pattern: texts for pattern in patterns})

    @staticmethod
    def _regex_for_item(watches: list[tuple], haystack: str, sig_haystack: str,
                        broken: dict[tuple[UUID, str], str]
                        ) -> "watch_regex.Verdicts":
        texts = [haystack] + ([sig_haystack] if sig_haystack else [])
        patterns = list(dict.fromkeys(
            p for watch in watches for p in (watch[4] or []) if p))
        verdicts = (watch_regex.run({pattern: texts for pattern in patterns})
                    if patterns else watch_regex.Verdicts())
        for watch in watches:
            for pattern in (watch[4] or []):
                failed = verdicts.failed.get(pattern)
                if failed is not None:
                    broken[(watch[0], pattern)] = failed[1]
        return verdicts

    def _suppressed(self, watch_id: UUID, thread: str | None,
                    window_s: int | None) -> bool:
        if not window_s or not thread:
            return False
        row = self._c.execute(
            """SELECT 1 FROM collect.watch_hit wh
                 JOIN collect.document d ON d.id = wh.document_id
                WHERE wh.watch_id = %s
                  AND coalesce(d.thread_ref, d.external_id) = %s
                  AND wh.created_at > now() - (%s || ' seconds')::interval
                LIMIT 1""", (watch_id, thread, window_s)).fetchone()
        return row is not None

    def watch_hits(self, case_id: UUID, *, clearance: str,
                   compartments: frozenset[str] = frozenset(),
                   unacknowledged_only: bool = False,
                   limit: int = 100) -> list[dict]:
        """What the watches on this case matched.

        Case-scoped, because `collect.watch` carries `case_id` even though the document it matched
        does not. Unacknowledged first, then by score: a hit nobody has looked at outranks a
        higher-scoring one somebody has dealt with. A suppressed hit is returned, carrying its
        reason: hiding it would make a watch that is drowning look like one that is quiet.

        Filtered on the document's label only, unlike `documents()` and `SearchService.search`,
        which also check the source's label. The case scope is why: a row is here because a watch
        somebody put on this case matched, the route is gated on `collection.read` against that
        case, and the analyst who configured the watch is already entitled to know it fired.
        `external_url` carries the source's host, so a source reclassified RED after collection
        stays reachable this way to the people on the case; `create_watch` closes that at creation,
        since a watch goes only on a source its creator can see.
        """
        rows = self._c.execute(
            """SELECT h.id, h.watch_id, w.name, h.document_id, d.title,
                      left(d.body_text, 240), d.external_url,
                      d.author_handle, d.posted_at, h.matched_on, h.score,
                      h.created_at, h.notified_at, h.suppressed,
                      h.suppress_reason, h.acknowledged_by,
                      h.acknowledged_at, d.classification::text
                 FROM collect.watch_hit h
                 JOIN collect.watch w ON w.id = h.watch_id
                 JOIN collect.document d ON d.id = h.document_id
                WHERE w.case_id = %s
                  AND d.purged_at IS NULL
                  AND d.classification <= %s::core.tlp
                  AND d.compartments <@ %s::text[]
                  AND (NOT %s OR h.acknowledged_at IS NULL)
                ORDER BY (h.acknowledged_at IS NULL) DESC,
                         h.score DESC NULLS LAST, h.created_at DESC
                LIMIT %s""",
            (case_id, clearance, sorted(compartments), unacknowledged_only,
             limit)).fetchall()
        return [{"id": str(r[0]), "watch_id": str(r[1]), "watch_name": r[2],
                 "document_id": str(r[3]), "title": r[4], "excerpt": r[5],
                 "external_url": r[6], "author_handle": r[7],
                 "posted_at": r[8].isoformat() if r[8] else None,
                 "matched_on": r[9],
                 "score": float(r[10]) if r[10] is not None else None,
                 "created_at": r[11].isoformat() if r[11] else None,
                 "notified_at": r[12].isoformat() if r[12] else None,
                 "suppressed": r[13], "suppress_reason": r[14],
                 "acknowledged_by": str(r[15]) if r[15] else None,
                 "acknowledged_at": r[16].isoformat() if r[16] else None,
                 "classification": r[17]}
                for r in rows]

    def acknowledge_hit(self, case_id: UUID, hit_id: UUID, *, user_id: UUID,
                        clearance: str,
                        compartments: frozenset[str] = frozenset()) -> dict:
        """Mark a hit as looked at. Idempotent, and it does not re-stamp.

        `acknowledged_at` is set once. Re-acknowledging would rewrite when somebody first saw it,
        and that timestamp is the only evidence of how long a hit sat unread.

        `case_id` is the case in the ROUTE, and it must be the case the watch belongs to, as for
        `suppress_hit`: the gate authorised the caller against that case, and row security admits a
        hit in any case the caller is assigned to, whatever the role there.

        The clearance check is inside the UPDATE rather than in a prior SELECT, so there is no
        window between deciding and writing, and a hit on a document above the caller's clearance is
        not merely hidden from the list but unacknowledgeable. `d.purged_at IS NULL` is the same
        predicate on the other axis: `watch_hits` drops hits on purged documents, so acknowledging
        one would stamp a row no list will ever show again, a write reported as a success that no
        reader can observe.
        """
        row = self._c.execute(
            """UPDATE collect.watch_hit h
                  SET acknowledged_by = coalesce(h.acknowledged_by, %s),
                      acknowledged_at = coalesce(h.acknowledged_at, now())
                 FROM collect.watch w, collect.document d
                WHERE h.id = %s AND w.id = h.watch_id AND w.case_id = %s
                  AND d.id = h.document_id
                  AND d.purged_at IS NULL
                  AND d.classification <= %s::core.tlp
                  AND d.compartments <@ %s::text[]
            RETURNING h.id, h.acknowledged_by, h.acknowledged_at""",
            (user_id, hit_id, case_id, clearance, sorted(compartments))).fetchone()
        if row is None:
            raise CollectionError(
                "no such watch hit on this case, or it is above your clearance")
        return {"id": str(row[0]), "acknowledged_by": str(row[1]),
                "acknowledged_at": row[2].isoformat() if row[2] else None}

    # Creating a watch. The caller's gate (the case, `collection.read` and the global
    # `watch.manage`) has already run; these are the part of the decision that needs the data, and
    # they say in words why a reference is refused (a TELEGRAM_CHAT watch needs a typed chat id,
    # which the database also holds, 0130).

    def create_watch(self, case_id: UUID, *, source_id: UUID, name: str,
                     target_kind: str, target_ref: str, keywords=None,
                     selectors=None, regexes=None, priority: int = 3,
                     suppress_window_s: int = 3600, actor_id: UUID,
                     clearance: str, compartments=None) -> dict:
        """A new watch on this case, owned by the person who made it.

        Every refusal is a sentence (CollectionError, a 400), except a source the caller may not see
        (CollectionNotFound, the 404 a random id gets) and a name the case already holds
        (CollectionConflict, a 409). The source must be one the caller can see, by label and
        compartments: what the watch matches is what the source's documents carry, and whoever
        tasked it must be entitled to read the source.

        A watch of any kind but TELEGRAM_CHAT with no keyword, selector or pattern matches nothing
        (docs/04) and a silent watch reads exactly like a quiet one, so it is refused here rather
        than left to a warning on some later poll. A TELEGRAM_CHAT watch with none is the documented
        "every message of the chat" and is allowed; it names, by its typed id, the chat its source
        reads, since aimed at another chat it would match nothing. Patterns are parsed here, so a
        typo is refused now and not found as a PARTIAL run later, and are never matched here
        (matching is the bounded child's, `watch_regex`).

        The audit row carries the counts and never the terms: the audit trail is read by people who
        have no access to the case's content.
        """
        name = _clean_watch_name(name)
        if target_kind not in WATCH_TARGET_KINDS:
            raise CollectionError(
                "A watch looks at one of " + ", ".join(WATCH_TARGET_KINDS) + ".")
        chat_watch = target_kind == WATCH_TELEGRAM_CHAT
        ref = _watch_line(target_ref, "A watch's target", 1, WATCH_MAX_REF_CHARS)
        if chat_watch and not _WATCH_CHAT_REF.fullmatch(ref):
            raise CollectionError(
                "A Telegram chat is named by its typed id, c:<number> for a "
                "channel or a supergroup and g:<number> for a basic group, "
                "never by an @username: a username is recycled.")
        terms = _clean_watch_terms(keywords, selectors, regexes)
        _check_watch_terms(chat_watch, terms)
        priority = _clean_watch_priority(priority)
        suppress_window_s = _clean_watch_window(suppress_window_s)
        source = _source_row(self._c, source_id, clearance, compartments)
        if chat_watch:
            if source.kind != "TELEGRAM":
                raise CollectionError(
                    "A Telegram chat watch goes on a Telegram source.")
            chat = self._c.execute(
                "SELECT durable_id FROM collect.telegram_chat "
                "WHERE source_id = %s", (source_id,)).fetchone()
            if chat is None or chat[0] != ref:
                raise CollectionError(
                    (f"This source reads Telegram chat {chat[0]}. "
                     if chat else "This source has no Telegram chat recorded. ")
                    + "A chat watch fires only on a message collected from "
                    "the chat it names, so it has to name that one.")
        # What the case holds already. Read, not locked: two creators at one
        # moment may each pass, and the worst of that is two watches with one
        # name.
        on_case = self._c.execute(
            "SELECT count(*), bool_or(lower(name) = lower(%s)) "
            "FROM collect.watch WHERE case_id = %s",
            (name, case_id)).fetchone()
        if on_case[1]:
            raise CollectionConflict(
                "This case already has a watch with that name.")
        if on_case[0] >= WATCH_MAX_PER_CASE:
            raise CollectionError(
                f"A case carries at most {WATCH_MAX_PER_CASE} watches.")
        with self._c.transaction():
            row = self._c.execute(
                """INSERT INTO collect.watch
                       (case_id, source_id, name, target_kind, target_ref,
                        keywords, selector_watch, regexes, priority,
                        suppress_window_s, owner_user_id)
                   VALUES (%s, %s, %s, %s, %s, %s::text[], %s::text[],
                           %s::text[], %s, %s, %s)
                RETURNING id, created_at""",
                (case_id, source_id, name, target_kind, ref,
                 terms[0] or None, terms[1] or None, terms[2] or None,
                 priority, suppress_window_s, actor_id)).fetchone()
            self._audit(actor_id, "WATCH_CREATED", "watch", row[0],
                        {"source_id": str(source_id),
                         "target_kind": target_kind,
                         "keywords": len(terms[0]), "selectors": len(terms[1]),
                         "regexes": len(terms[2]), "priority": priority,
                         "suppress_window_s": suppress_window_s},
                        case_id=case_id)
        return _watch_dict((row[0], source_id, source.name, source.kind,
                            source.is_active, name, target_kind, ref,
                            terms[0], terms[1], terms[2], priority,
                            suppress_window_s, True, row[1], None))

    def watches(self, case_id: UUID, *, clearance: str,
                compartments=None) -> list[dict]:
        """The watches on this case whose source the reader may see.

        A watch on a source above the reader is left out, as that source is
        from every other list: hidden is missing, and its name and kind are
        what would otherwise be shown. The case is the caller's, already
        gated; `collect.watch` is under row-level security (0124), so the
        request connection reads only a case it may read as well."""
        rows = self._c.execute(
            f"""SELECT {_WATCH_COLUMNS}
                  FROM collect.watch w
                  JOIN collect.source s ON s.id = w.source_id
                 WHERE w.case_id = %(case)s AND {_SOURCE_VISIBLE_HELD}
                 ORDER BY w.is_active DESC, lower(w.name), w.created_at
                 LIMIT {2 * WATCH_MAX_PER_CASE}""",
            {"case": case_id, "clearance": clearance,
             "held": _held(compartments)}).fetchall()
        return [_watch_dict(r) for r in rows]

    # Stopping and resuming a watch. The same two checks as creating one have already run (the
    # global `watch.manage`, then the case's own gate), and any collection manager on the case may
    # stop or resume any watch of it: `owner_user_id` stays the creator, and the audit row names
    # who acted. A watch is stopped by `is_active = false`, never by a delete (hits point at it),
    # and who stopped it and when is the audit row, not a column.

    def _watch_for_change(self, case_id: UUID, watch_id: UUID, clearance: str,
                          compartments=None) -> tuple:
        """The watch as `_WATCH_COLUMNS` reads it, or CollectionNotFound. A watch that does not
        exist, one on another case and one whose source sits above the caller get one sentence, so
        the 404 says nothing about which: hidden is missing, as in the list."""
        row = self._c.execute(
            f"""SELECT {_WATCH_COLUMNS}
                  FROM collect.watch w
                  JOIN collect.source s ON s.id = w.source_id
                 WHERE w.id = %(watch)s AND w.case_id = %(case)s
                   AND {_SOURCE_VISIBLE_HELD}""",
            {"watch": watch_id, "case": case_id, "clearance": clearance,
             "held": _held(compartments)}).fetchone()
        if row is None:
            raise CollectionNotFound(
                "no such watch on this case, or its source is above your "
                "clearance")
        return row

    def stop_watch(self, case_id: UUID, watch_id: UUID, *, actor_id: UUID,
                   clearance: str, compartments=None) -> tuple[dict, bool]:
        """Stop a watch: the collector and the feed scoring read only active watches, so a stopped
        one matches nothing from its source's next poll. Its old hits stay listed.

        Idempotent: a watch already stopped comes back with `changed` False and writes no audit
        row, as `acknowledge_hit` does not re-stamp. A poll already under way read its watches
        before this and may still raise hits from the one just stopped."""
        return self._set_watch_active(case_id, watch_id, False, actor_id=actor_id,
                                      clearance=clearance, compartments=compartments)

    def resume_watch(self, case_id: UUID, watch_id: UUID, *, actor_id: UUID,
                     clearance: str, compartments=None) -> tuple[dict, bool]:
        """Task a stopped watch again. Its terms were valid when stored and are not checked again;
        its source is read for visibility as for a stop."""
        return self._set_watch_active(case_id, watch_id, True, actor_id=actor_id,
                                      clearance=clearance, compartments=compartments)

    def _set_watch_active(self, case_id: UUID, watch_id: UUID, active: bool, *,
                          actor_id: UUID, clearance: str,
                          compartments=None) -> tuple[dict, bool]:
        row = self._watch_for_change(case_id, watch_id, clearance, compartments)
        with self._c.transaction():
            moved = self._c.execute(
                """UPDATE collect.watch SET is_active = %s
                    WHERE id = %s AND case_id = %s
                      AND is_active IS DISTINCT FROM %s
                RETURNING id""",
                (active, watch_id, case_id, active)).fetchone()
            if moved is not None:
                # In the transaction that wrote it, so the change and its record stand or fall
                # together. The detail is where the watch is aimed, never what it matches.
                self._audit(actor_id, "WATCH_RESUMED" if active else "WATCH_STOPPED",
                            "watch", watch_id,
                            {"source_id": str(row[1]), "target_kind": row[6]},
                            case_id=case_id)
        watch = _watch_dict(row)
        watch["is_active"] = active
        return watch, moved is not None

    # Editing a watch. Name, the three term lists, priority and the repeat window can change.
    # The source, the kind and the target cannot: they say what the watch is, a chat watch's
    # reference is its matching scope (0130 holds its shape), and to aim a watch somewhere else is
    # to stop it and make a new one. A list in a change replaces the stored list whole, and `[]`
    # clears it.

    def edit_watch(self, case_id: UUID, watch_id: UUID, *, changes: dict, actor_id: UUID,
                   clearance: str, compartments=None) -> tuple[dict, list[str]]:
        """Change what a watch matches or how it is thinned. Returns the watch and the names of
        the fields that really changed, in `_WATCH_EDITABLE` order.

        What the change touches obeys every rule a created watch does, through the same helpers,
        and the watch that results must still obey the rule that a watch other than a Telegram chat
        carries a term. A field left out is not read again: a watch made before a rule was written
        can still have its priority changed. A change that changes nothing writes nothing and no
        audit row.

        The write is a compare-and-set on the columns this reads, so two managers who edit one watch
        at one moment cannot overwrite each other without either knowing: the later one is a
        CollectionConflict and nothing is written. The poll's own stamp on `last_hit_at` is outside
        that, so a running poll never fails an edit. The audit row carries the fields that changed
        and the counts and numbers before and after, never a term and never the name."""
        if not changes:
            raise CollectionError(
                "Say what to change: a name, keywords, selectors, patterns, a "
                "priority or a repeat window.")
        if any(key not in _WATCH_EDITABLE for key in changes):
            raise CollectionError(
                "The source and what a watch looks at cannot be changed. To "
                "aim a watch somewhere else, stop it and add a new one.")
        row = self._watch_for_change(case_id, watch_id, clearance, compartments)
        chat_watch = row[6] == WATCH_TELEGRAM_CHAT
        for key in _WATCH_TERM_FIELDS:
            if key in changes and changes[key] is None:
                raise CollectionError("Send a list, [] to clear it, not null.")
        old = {"name": row[5], "keywords": list(row[8] or []),
               "selectors": list(row[9] or []), "regexes": list(row[10] or []),
               "priority": row[11], "suppress_window_s": row[12]}
        new = dict(old)
        if "name" in changes:
            new["name"] = _clean_watch_name(changes["name"])
        cleaned = _clean_watch_terms(*(changes.get(key) for key in _WATCH_TERM_FIELDS))
        for key, terms in zip(_WATCH_TERM_FIELDS, cleaned, strict=True):
            if key in changes:
                new[key] = terms
        if any(key in changes for key in _WATCH_TERM_FIELDS):
            _check_watch_terms(chat_watch, [new[key] for key in _WATCH_TERM_FIELDS])
        if "priority" in changes:
            new["priority"] = _clean_watch_priority(changes["priority"])
        if "suppress_window_s" in changes:
            new["suppress_window_s"] = _clean_watch_window(changes["suppress_window_s"])
        if "name" in changes and self._c.execute(
                "SELECT 1 FROM collect.watch WHERE case_id = %s "
                "AND lower(name) = lower(%s) AND id <> %s",
                (case_id, new["name"], watch_id)).fetchone():
            raise CollectionConflict(
                "This case already has a watch with that name.")
        changed = [key for key in _WATCH_EDITABLE
                   if key in changes and new[key] != old[key]]
        if not changed:
            return _watch_dict(row), []
        sets = ", ".join(f"{_WATCH_COLUMN_OF[key]} = %({key})s{_WATCH_CAST_OF.get(key, '')}"
                         for key in changed)
        values = {key: (new[key] or None) if key in _WATCH_TERM_FIELDS else new[key]
                  for key in changed}
        with self._c.transaction():
            moved = self._c.execute(
                f"""UPDATE collect.watch SET {sets}
                     WHERE id = %(id)s AND case_id = %(case)s
                       AND (name, keywords, selector_watch, regexes, priority,
                            suppress_window_s)
                           IS NOT DISTINCT FROM
                           (%(was_name)s, %(was_keywords)s::text[],
                            %(was_selectors)s::text[], %(was_regexes)s::text[],
                            %(was_priority)s, %(was_window)s)
                 RETURNING id""",
                {**values, "id": watch_id, "case": case_id, "was_name": row[5],
                 "was_keywords": row[8], "was_selectors": row[9], "was_regexes": row[10],
                 "was_priority": row[11], "was_window": row[12]}).fetchone()
            if moved is None:
                raise CollectionConflict(
                    "This watch was changed by someone else while you were "
                    "editing it. Reload it and try again.")
            self._audit(actor_id, "WATCH_EDITED", "watch", watch_id,
                        {"changed": changed, "before": _watch_shape(old),
                         "after": _watch_shape(new)},
                        case_id=case_id)
        fresh = list(row)
        fresh[5], fresh[8], fresh[9], fresh[10] = (
            new["name"], new["keywords"], new["selectors"], new["regexes"])
        fresh[11], fresh[12] = new["priority"], new["suppress_window_s"]
        return _watch_dict(fresh), changed

    def watch_sources(self, *, clearance: str, compartments=None) -> list[dict]:
        """The sources the caller can put a watch on, for the form: those
        they may see, a paused one marked, and a Telegram source with the
        typed id of the chat it reads, which is what a chat watch names."""
        rows = self._c.execute(
            f"""SELECT s.id, s.name, s.kind::text, s.is_active, c.durable_id
                  FROM collect.source s
                  LEFT JOIN collect.telegram_chat c ON c.source_id = s.id
                 WHERE {_SOURCE_VISIBLE_HELD}
                 ORDER BY s.is_active DESC, s.name
                 LIMIT 1000""",
            {"clearance": clearance, "held": _held(compartments)}).fetchall()
        return [{"id": str(r[0]), "name": r[1], "kind": r[2],
                 "is_active": bool(r[3]), "chat": r[4]} for r in rows]

    # The writers behind the Collected pane's suppression and triage controls. Every write is one
    # UPDATE whose WHERE carries the case (for hits), the clearance and `d.purged_at IS NULL`,
    # exactly as the matching read does: there is no window between deciding and writing, and a row
    # the caller may not see is not merely hidden but unwritable. Without the purge predicate a
    # write on a hit on a purged document would succeed, a 200 describing a change no list will ever
    # show. Every write is audited, because these columns record nothing about who changed them.

    def suppress_hit(self, case_id: UUID, hit_id: UUID, *, actor_id: UUID,
                     reason: str, clearance: str,
                     compartments: frozenset[str] = frozenset()) -> dict:
        """Take a hit out of the queue on somebody's say-so, with a reason.

        The reason is the whole point. A hit that vanished from the queue
        for no stated cause is exactly what the pane's "suppressed hits
        are shown with their reason" exists to prevent, so a blank or a
        three-letter one is refused here, for every caller, rather than by
        a validator on one route.

        Re-suppressing an already-suppressed hit replaces the reason. The
        latest reason is the one the next analyst needs, and the audit
        trail keeps the earlier ones.

        `case_id` is the case in the ROUTE, and it must be the case the
        watch belongs to. The route gate authorised the caller against
        that case, not against whatever case the hit is actually on.
        """
        reason = (reason or "").strip()
        if len(reason) < MIN_SUPPRESS_REASON_LENGTH:
            raise CollectionError(
                f"a suppression has to say why, in at least "
                f"{MIN_SUPPRESS_REASON_LENGTH} characters: without a reason "
                f"the next analyst cannot tell noise from something somebody "
                f"wanted gone")
        row = self._c.execute(
            """UPDATE collect.watch_hit h
                  SET suppressed = true, suppress_reason = %s
                 FROM collect.watch w, collect.document d
                WHERE h.id = %s AND w.id = h.watch_id AND w.case_id = %s
                  AND d.id = h.document_id
                  AND d.purged_at IS NULL
                  AND d.classification <= %s::core.tlp
                  AND d.compartments <@ %s::text[]
            RETURNING h.id, h.suppressed, h.suppress_reason""",
            (reason, hit_id, case_id, clearance,
             sorted(compartments))).fetchone()
        if row is None:
            raise CollectionNotFound(
                "no such watch hit on this case, or it is above your clearance")
        self._audit(actor_id, "WATCH_HIT_SUPPRESSED", "watch_hit", hit_id,
                    {"reason": reason}, case_id=case_id)
        return {"id": str(row[0]), "suppressed": row[1],
                "suppress_reason": row[2]}

    def unsuppress_hit(self, case_id: UUID, hit_id: UUID, *, actor_id: UUID,
                       clearance: str,
                       compartments: frozenset[str] = frozenset()) -> dict:
        """Put a hit back. Clears the reason too: a hit that is not
        suppressed but still carries a reason would render as both.

        Carries `d.purged_at IS NULL` for the same reason `suppress_hit`
        does: unsuppressing a hit the list will never show is a write
        reported as a success that changes nothing an analyst can see.
        """
        row = self._c.execute(
            """UPDATE collect.watch_hit h
                  SET suppressed = false, suppress_reason = NULL
                 FROM collect.watch w, collect.document d
                WHERE h.id = %s AND w.id = h.watch_id AND w.case_id = %s
                  AND d.id = h.document_id
                  AND d.purged_at IS NULL
                  AND d.classification <= %s::core.tlp
                  AND d.compartments <@ %s::text[]
            RETURNING h.id, h.suppressed, h.suppress_reason""",
            (hit_id, case_id, clearance, sorted(compartments))).fetchone()
        if row is None:
            raise CollectionNotFound(
                "no such watch hit on this case, or it is above your clearance")
        self._audit(actor_id, "WATCH_HIT_UNSUPPRESSED", "watch_hit", hit_id,
                    {}, case_id=case_id)
        return {"id": str(row[0]), "suppressed": row[1],
                "suppress_reason": row[2]}
