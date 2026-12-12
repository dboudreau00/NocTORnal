"""What one poll writes: documents, raw markup and the deletions an item's absence marks."""
from __future__ import annotations

import dataclasses
import json
from datetime import datetime
from uuid import UUID

import psycopg
from psycopg.types.json import Jsonb

from noctornal_api import watch_regex
from noctornal_api.collection.adapters import (
    document_categories,
)
from noctornal_api.collection.contract import (
    _NAMESPACED_ID,
    MAX_CURSOR_BYTES,
    MAX_ITEM_RAW_BYTES,
    MAX_NOTES,
    MAX_REQUEST_LOG,
    FetchResult,
    Item,
    SourceRow,
    _attr,
)
from noctornal_api.collection.errors import (
    CursorTooLarge,
)
from noctornal_api.collection.run_warnings import (
    _PARTIAL_ORDER,
    ITEM_SKIPPED,
    RAW_NOT_KEPT,
    WARNING_KINDS,
    WATCH_PATTERN,
    RunWarning,
)
from noctornal_api.collection.schedule import (
    RunResult,
)
from noctornal_api.collection.service_support import (
    _capped,
    _clean_text,
    _item_label,
    _ItemInvalid,
)
from noctornal_api.pinned_http import (
    redact,
)
from noctornal_api.wording import agree, count_of


class ServicePersist:
    """What one poll writes."""

    def _persist(self, source: SourceRow, adapter, fetched: FetchResult,
                 result: RunResult, state: dict, notes: list[str],
                 input_cursor: dict, persona_id, watch_id) -> None:
        """ONE transaction: a savepoint per item (validate, store, raw
        markup, commit_item, watch matching), then deletions, the adapter's
        per-run commit, the run row, the source and the schedule. A
        database refusal inside one item rolls back only that item and
        becomes ITEM_SKIPPED naming its id, so no single post, side-table
        CHECK or repeated watch hit can wedge a source."""
        from noctornal_api.retention import RetentionService

        items = list(fetched.items or [])
        result.items_seen = len(items)
        warnings = [w for w in (fetched.warnings or [])
                    if isinstance(w, RunWarning) and w.kind in WARNING_KINDS]
        clocked = bool(_attr(adapter, "retention_clock"))
        default_category = _attr(adapter, "default_category") or "FORUM_POST"
        keeps_raw = bool(_attr(adapter, "keeps_raw"))
        commit_item = _attr(adapter, "commit_item")
        rules = RetentionService(self._c).rules() if clocked else {}
        categories = document_categories()
        stored: dict[str, UUID] = {}
        existing: dict[str, UUID] = {}
        naive = 0
        unclocked: set[str] = set()
        raw_gaps = {"unconfigured": 0, "refused": 0}
        broken: dict[tuple[UUID, str], str] = {}
        misaimed: dict[UUID, str] = {}
        # The watches are read and every regex is matched before the transaction, in a bounded child
        # (watch_regex), so a pattern that never finishes holds no database transaction and is
        # stopped at its limit. A pattern that does not compile or is stopped is reported once per
        # run below.
        watches = self._watches(source.id)
        verdicts = self._regex_verdicts(items, watches, adapter=adapter,
                                        categories=categories)
        slow: dict[tuple[UUID, str], str] = {}
        hit_watches: set[UUID] = set()
        for watch in watches:
            for pattern in (watch[4] or []):
                failed = verdicts.failed.get(pattern)
                if failed is None:
                    continue
                (broken if failed[0] == watch_regex.COMPILE else slow)[
                    (watch[0], pattern)] = failed[1]
        with self._c.transaction():
            for item in items:
                put_key = None
                gap = None
                try:
                    with self._c.transaction():
                        clean, naive_time = self._validate_item(
                            item, adapter=adapter, categories=categories)
                        category = clean.category or default_category
                        retain_days = None
                        if clocked:
                            rule = rules.get(category)
                            if rule is not None:
                                retain_days = rule.retain_days
                        document_id, inserted = self._store_document(
                            source.id, result.run_id, watch_id, clean,
                            classification=source.classification,
                            category=category, retain_days=retain_days,
                            compartments=source.compartments)
                        if inserted and keeps_raw and clean.raw_html:
                            put_key, gap = self._attach_raw(
                                source.id, document_id, clean.raw_html)
                            if put_key is not None:
                                # Listed at once, so a failure that ends the
                                # whole persist deletes this object too.
                                state["raw_keys"].append(put_key)
                        commit_item(self._c, source_id=source.id,
                                    run_id=result.run_id,
                                    persona_id=persona_id, item=clean,
                                    document_id=document_id,
                                    inserted=inserted)
                        item_hit_watches: set[UUID] = set()
                        hits = self._match_watches(
                            source.id, result.run_id, clean, watches, broken,
                            misaimed, regex_verdicts=verdicts,
                            hit_watch_ids=item_hit_watches)
                except _ItemInvalid as exc:
                    warnings.append(RunWarning(ITEM_SKIPPED, (
                        f"Item {_item_label(item)} was skipped: {exc}")))
                    continue
                except (psycopg.DataError, psycopg.IntegrityError) as exc:
                    if put_key is not None:
                        state["raw_keys"].remove(put_key)
                        self._delete_unused_raw(put_key)
                    warnings.append(RunWarning(ITEM_SKIPPED, (
                        f"Item {_item_label(item)} was skipped: the database "
                        f"refused it ({type(exc).__name__}).")))
                    continue
                # Counted only once the item's savepoint is released: an item
                # that rolled back contributes nothing to the run's numbers.
                if inserted:
                    stored[clean.external_id] = document_id
                    result.items_new += 1
                else:
                    existing[clean.external_id] = document_id
                if gap:
                    raw_gaps[gap] += 1
                if clocked and retain_days is None:
                    unclocked.add(category)
                result.watch_hits += hits
                hit_watches |= item_hit_watches
                if naive_time:
                    naive += 1
            result.items_deleted = self._mark_deleted(
                source.id, fetched.deleted_external_ids or [])
            _attr(adapter, "commit")(
                self._c, source_id=source.id, run_id=result.run_id,
                persona_id=persona_id, stored=stored, existing=existing,
                fetched=fetched)
            if hit_watches:
                # Only the watches that wrote a hit in this run: a watch of the same source that
                # matched nothing (another case's, or one that is stopped) keeps its last hit.
                self._c.execute(
                    "UPDATE collect.watch SET last_hit_at = now() "
                    "WHERE id = ANY(%s::uuid[])", (sorted(hit_watches),))
            warnings.extend(RunWarning(WATCH_PATTERN, (
                f"watch {wid} has a regex that will not compile and therefore "
                f"matches nothing: {reason} (pattern {redact(pat)[:120]!r})"))
                for (wid, pat), reason in broken.items())
            warnings.extend(RunWarning(WATCH_PATTERN, (
                f"watch {wid} has a regex that was stopped and therefore "
                f"matched nothing in this run: {reason} "
                f"(pattern {redact(pat)[:120]!r})"))
                for (wid, pat), reason in slow.items())
            # A watch aimed at a chat this source does not read is as silent as a regex that will
            # not compile, and is reported the same way, once per run.
            warnings.extend(RunWarning(WATCH_PATTERN, f"watch {wid} {reason}.")
                            for wid, reason in misaimed.items())
            if raw_gaps["unconfigured"]:
                n = raw_gaps["unconfigured"]
                warnings.append(RunWarning(RAW_NOT_KEPT, (
                    f"Raw markup was not kept for "
                    f"{count_of(n, 'document', 'documents')}: object storage "
                    f"for collected pages is not configured, so "
                    f"{agree(n, 'it', 'they')} cannot be re-parsed.")))
            if raw_gaps["refused"]:
                n = raw_gaps["refused"]
                warnings.append(RunWarning(RAW_NOT_KEPT, (
                    f"Raw markup was not kept for "
                    f"{count_of(n, 'document', 'documents')}: the object "
                    f"store refused it, so {agree(n, 'it', 'they')} cannot "
                    f"be re-parsed.")))
            for category in sorted(unclocked):
                notes.append(f"No retention rule covers {category}, so these "
                             f"documents have no retention clock.")
            if naive:
                notes.append(
                    f"{count_of(naive, 'item', 'items')} carried a time with "
                    f"no zone, so {agree(naive, 'its', 'their')} posting time "
                    f"was not stored.")
            partial = [w for w in warnings if WARNING_KINDS[w.kind][1]]
            notes.extend(w.text for w in warnings
                         if not WARNING_KINDS[w.kind][1] and w.text not in notes)
            holds = any(WARNING_KINDS[w.kind][2] for w in warnings)
            cursor = fetched.cursor if isinstance(fetched.cursor, dict) else {}
            resume = input_cursor if (not cursor or holds) else cursor
            if len(json.dumps(resume, ensure_ascii=False, default=str)
                   .encode("utf-8")) > MAX_CURSOR_BYTES:
                raise CursorTooLarge(
                    "The adapter returned a reading position over 16 KiB, so "
                    "it was not stored and the next poll starts from the "
                    "previous one.")
            classes = {WARNING_KINDS[w.kind][0] for w in partial}
            error_class = next((c for c in _PARTIAL_ORDER if c in classes), None)
            result.warnings = [w.text for w in partial]
            result.notes = list(notes[:MAX_NOTES])
            result.status = "PARTIAL" if partial else "OK"
            self._c.execute(
                """UPDATE collect.collection_run
                      SET status = %s, finished_at = now(), items_seen = %s,
                          items_new = %s, items_deleted = %s, http_status = %s,
                          etag = %s, last_modified = %s, error_class = %s,
                          error_detail = %s, notes = %s, requests = %s,
                          cursor = %s
                    WHERE id = %s""",
                (result.status, result.items_seen, result.items_new,
                 result.items_deleted, fetched.http_status,
                 _capped(fetched.etag, 1000),
                 _capped(fetched.last_modified, 200), error_class,
                 "; ".join(result.warnings)[:2000] or None, result.notes,
                 Jsonb(state["requests"][:MAX_REQUEST_LOG]), Jsonb(resume),
                 result.run_id))
            drift = "ParserDrift" in classes
            self._c.execute(
                """UPDATE collect.source
                      SET last_ok_at = now(), blocked_reason = NULL,
                          blocked_at = NULL
                    WHERE id = %s""", (source.id,))
            if drift:
                # Two drifting polls read DEGRADED and put the source on the
                # unhealthy list: a parser that stopped matching is usually
                # the site changing its markup.
                self._record_failure(source.id, "ParserDrift")
            else:
                self._c.execute(
                    """UPDATE collect.source
                          SET consecutive_failures = 0, health = 'OK'
                        WHERE id = %s""", (source.id,))
            self._reschedule(source.id)

    def _validate_item(self, item: Item, *, adapter,
                       categories: tuple[str, ...]) -> tuple[Item, bool]:
        """The cleaned item, and whether its time had no zone. Anything
        the framework will not store is _ItemInvalid (ITEM_SKIPPED)."""
        external = item.external_id
        if not isinstance(external, str) or not external.strip():
            raise _ItemInvalid("it carries no id.")
        if "\x00" in external:
            raise _ItemInvalid("its id carries a NUL character.")
        if len(external) > 512:
            raise _ItemInvalid("its id is longer than 512 characters.")
        if _attr(adapter, "requires_authority") and not _NAMESPACED_ID.match(external):
            raise _ItemInvalid(
                "its id is not namespaced (for example post:123), so it "
                "could be taken for another kind of item.")
        if item.category is not None and item.category not in categories:
            raise _ItemInvalid("its category is not a document category.")
        if not isinstance(item.body, str):
            raise _ItemInvalid("its body is not text.")
        for name in ("title", "author_handle", "thread_ref", "parent_ref",
                     "author_uid", "url"):
            value = getattr(item, name)
            if value is not None and not isinstance(value, str):
                raise _ItemInvalid(f"its {name.replace('_', ' ')} is not text.")
        if item.raw_html is not None:
            if not isinstance(item.raw_html, (bytes, bytearray)):
                raise _ItemInvalid("its markup is not bytes.")
            if len(item.raw_html) > MAX_ITEM_RAW_BYTES:
                raise _ItemInvalid("its markup is larger than 1 MiB.")
        posted = item.posted_at
        naive = False
        if posted is not None:
            if not isinstance(posted, datetime):
                raise _ItemInvalid("its posting time is not a time.")
            if posted.tzinfo is None or posted.tzinfo.utcoffset(posted) is None:
                posted, naive = None, True
        clean = dataclasses.replace(
            item,
            external_id=_clean_text(external),
            url=_capped(_clean_text(item.url), 2048),
            title=_capped(_clean_text(item.title), 1000),
            body=_clean_text(item.body),
            author_handle=_capped(_clean_text(item.author_handle), 256),
            thread_ref=_capped(_clean_text(item.thread_ref), 512),
            parent_ref=_capped(_clean_text(item.parent_ref), 512),
            author_uid=_capped(_clean_text(item.author_uid), 512),
            posted_at=posted,
            raw_html=bytes(item.raw_html) if item.raw_html is not None else None)
        return clean, naive

    def _store_document(self, source_id: UUID, run_id: UUID,
                        watch_id: UUID | None, item: Item, *,
                        classification: str, category: str = "FORUM_POST",
                        retain_days: int | None = None,
                        compartments=frozenset()) -> tuple[UUID, bool]:
        """Deduped on content hash, versioned rather than overwritten. Returns (document id,
        inserted).

        `compartments` are the source's: every document a source collects inherits them, so a read
        under a compartment is read back under it by every document reader (decision 78).

        An edited forum post is a new version, not a correction: what the actor said and what they
        later said instead are both facts, and overwriting loses the more interesting one.

        The dedupe asks whether the content is the LATEST unpurged version's. A post edited from A to B
        and back to A is a third capture, because the forum now says A and the latest version must say
        so; matching any earlier version would return B's document for A's content, and a watch hit
        matched on A would be filed against B. The digest carries the external id, so the latest version
        of this item is the only one that can match.

        The dedupe reads unpurged rows only, so a re-fetch of a purged post is a new capture with a
        new clock (the purge replaces the digest with one not derived from the content, docs/00
        decision 74). A hit returns the latest version of that item and clears its deleted-upstream
        flag: the item is back. `retain_until` is set only from a retention rule's days.
        """
        digest = item.content_sha256
        latest = self._c.execute(
            """SELECT id, is_deleted_upstream, content_sha256 FROM collect.document
                WHERE source_id = %s AND external_id = %s
                  AND purged_at IS NULL
                ORDER BY version DESC LIMIT 1""",
            (source_id, item.external_id)).fetchone()
        if latest and bytes(latest[2]) == digest:
            if latest[1]:
                self._c.execute(
                    "UPDATE collect.document SET is_deleted_upstream = false "
                    "WHERE id = %s", (latest[0],))
            return latest[0], False
        previous = self._c.execute(
            """SELECT id, version FROM collect.document
                WHERE source_id = %s AND external_id = %s
                ORDER BY version DESC LIMIT 1""",
            (source_id, item.external_id)).fetchone()
        row = self._c.execute(
            """INSERT INTO collect.document
                   (source_id, collection_run_id, watch_id, external_id,
                    external_url, thread_ref, parent_ref, author_handle,
                    author_uid, posted_at, title, body_text, content_sha256,
                    version, supersedes_id, classification, category,
                    retain_until, compartments)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s,
                       %s, %s, %s, %s,
                       CASE WHEN %s::integer IS NULL THEN NULL
                            ELSE now() + make_interval(days => %s::integer) END,
                       %s::text[])
               RETURNING id""",
            (source_id, run_id, watch_id, item.external_id, item.url,
             item.thread_ref, item.parent_ref, item.author_handle,
             item.author_uid, item.posted_at, item.title, item.body, digest,
             (previous[1] + 1) if previous else 1,
             previous[0] if previous else None, classification, category,
             retain_days, retain_days, sorted(compartments or ()))).fetchone()
        return row[0], True

    def _attach_raw(self, source_id: UUID, document_id: UUID,
                    fragment: bytes) -> tuple[str | None, str | None]:
        """Put an item's scrubbed markup and point its new document at it:
        (key, None), or (None, 'unconfigured' | 'refused'). ONE order:
        the row was inserted with the key NULL, the
        object is put, then the key is written, all inside the item's
        savepoint, so a rollback leaves no row naming a missing object.

        The key's advisory lock is taken first, shared, and held to the end of the transaction, which is
        what keeps a purge from deleting the object between the put and the commit that makes the key
        visible to it (`rawstore.raw_key_lock`). Shared, so two collectors holding keys in opposite
        orders never wait on each other; it waits only while a purge is deleting that very key, which
        is the length of one object delete. A transaction is assumed: out of one, the lock would be
        released by the statement that took it and guard nothing."""
        from noctornal_api.collection_context import _scrub_raw
        from noctornal_api.rawstore import document_raw_key, raw_key_lock

        store = self.raw_store
        if store is None:
            return None, "unconfigured"
        data = _scrub_raw(fragment)
        key = document_raw_key(source_id, data)
        self._c.execute("SELECT pg_advisory_xact_lock_shared(hashtextextended(%s, 0))",
                        (raw_key_lock(key),))
        try:
            store.put(key, data)
        except Exception:  # noqa: BLE001 - a refused put is a named gap
            import logging

            logging.getLogger("noctornal.collection").warning(
                "raw markup put refused for one document", exc_info=True)
            return None, "refused"
        self._c.execute(
            "UPDATE collect.document SET body_html_key = %s WHERE id = %s",
            (key, document_id))
        return key, None

    def _delete_unused_raw(self, key: str) -> None:
        """Best effort: delete a raw object this run put, unless a committed
        document still names it (identical fragments share a key within one
        source). A failed delete is one log line naming the key: an
        unreferenced object is the recorded residual (docs/17)."""
        used = self._c.execute(
            """SELECT 1 FROM collect.document
                WHERE body_html_key = %s AND purged_at IS NULL LIMIT 1""",
            (key,)).fetchone()
        if used is not None or self.raw_store is None:
            return
        try:
            self.raw_store.delete(key)
        except Exception:  # noqa: BLE001 - best effort, logged
            import logging

            logging.getLogger("noctornal.collection").warning(
                "could not delete unreferenced raw object %s", key)

    def _mark_deleted(self, source_id: UUID, ids: list[str]) -> int:
        """Flag the LATEST version of each item the site no longer shows.
        The body stays: deletions are intelligence (docs/04). A flag rather
        than a new version, because a copy of an unchanged body would
        collide with the content-hash dedupe."""
        wanted = sorted({_clean_text(i) for i in ids
                         if isinstance(i, str) and i.strip() and len(i) <= 512})
        if not wanted:
            return 0
        return self._c.execute(
            """UPDATE collect.document d
                  SET is_deleted_upstream = true
                WHERE d.id IN (
                        SELECT DISTINCT ON (x.external_id) x.id
                          FROM collect.document x
                         WHERE x.source_id = %s AND x.external_id = ANY(%s)
                         ORDER BY x.external_id, x.version DESC)
                  AND d.purged_at IS NULL AND NOT d.is_deleted_upstream""",
            (source_id, wanted[:5000])).rowcount
