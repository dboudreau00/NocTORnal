"""Collected documents: the listing and the triage state."""
from __future__ import annotations

from datetime import datetime
from uuid import UUID

from noctornal_api.collection.errors import (
    CollectionNotFound,
)
from noctornal_api.collection.service_support import (
    TRIAGE_STATES,
)
from noctornal_api.pinned_http import (
    CollectionError,
)


class ServiceDocuments:
    """Collected documents."""

    # The read path. Everything above writes `collect.document` and `collect.watch_hit`; the methods
    # below read them back. `watch_hit.notified_at` has no writer: there is no notification kind for
    # a watch hit, and adding one belongs with the notification registry.
    #
    # Clearance is a parameter here rather than constructor state, unlike CommsService, because this
    # same class does the collecting and the collector has no user. A read method that inherited a
    # NULL clearance from a worker would return everything. The reader's `compartments` are a
    # parameter too, checked as `d.compartments <@` them in every read and reader's verb below;
    # unlike a missing clearance, a missing set fails closed: the default is the empty set, which
    # sees only documents that carry no compartment, so a caller that forgets to pass it hides
    # captures rather than exposing them.

    def documents(self, *, clearance: str,
                  compartments: frozenset[str] = frozenset(),
                  source_id: UUID | None = None,
                  triage_state: str | None = None,
                  since: datetime | None = None,
                  limit: int = 100,
                  with_hold_reason: bool = False) -> list[dict]:
        """Collected documents, newest first.

        `legal_hold_reason` is free text that can name the matter the hold serves, so it is returned
        only when `with_hold_reason` says the caller places and lifts document holds
        (retention.manage); every other reader sees `legal_hold` and None.

        Not case-scoped, because `collect.document` has no `case_id`: a document hangs off a source,
        and the same forum post is evidence in however many cases cite it. It is gated on the global
        `collection.read` and filtered by classification (default AMBER, can be higher). `body_text`
        is excerpted, because returning every body pulls megabytes to render twenty titles.

        Purged documents are excluded: `retention` empties `body_text` (NOT NULL, so `''`) and
        stamps `purged_at`, and a row whose text is gone would render as an empty document rather
        than a deletion, so `purged_at`, not the text, is the predicate.

        Both labels are checked, the document's and its source's. Every row carries `s.name` and
        `d.external_url`, the source's identity, and `_store_document` copies the source's label
        onto the document only at INSERT, so a source reclassified RED after collection would go on
        publishing the forum's name on documents still labelled AMBER. The labels answer different
        questions (how sensitive the post is, and how sensitive it is that we read that forum at
        all), and a row that discloses both must satisfy both.
        """
        rows = self._c.execute(
            """SELECT d.id, d.source_id, s.name, d.external_url, d.title,
                      left(d.body_text, 400), d.author_handle, d.posted_at,
                      d.captured_at, d.lang, d.version, d.triage_state,
                      d.classification::text, d.is_deleted_upstream,
                      length(d.body_text), d.compartments, s.kind::text,
                      d.author_uid, d.parent_ref, d.category, d.legal_hold,
                      d.legal_hold_reason
                 FROM collect.document d
                 JOIN collect.source s ON s.id = d.source_id
                WHERE d.purged_at IS NULL
                  AND d.classification <= %s::core.tlp
                  AND s.classification <= %s::core.tlp
                  AND d.compartments <@ %s::text[]
                  AND s.compartments <@ %s::text[]
                  AND (%s::uuid IS NULL OR d.source_id = %s)
                  AND (%s::text IS NULL OR d.triage_state = %s)
                  AND (%s::timestamptz IS NULL OR d.captured_at >= %s)
                ORDER BY coalesce(d.posted_at, d.captured_at) DESC
                LIMIT %s""",
            (clearance, clearance, sorted(compartments), sorted(compartments),
             source_id, source_id, triage_state, triage_state, since, since,
             limit)).fetchall()
        return [{"id": str(r[0]), "source_id": str(r[1]), "source_name": r[2],
                 "external_url": r[3], "title": r[4], "excerpt": r[5],
                 "author_handle": r[6],
                 "posted_at": r[7].isoformat() if r[7] else None,
                 "captured_at": r[8].isoformat() if r[8] else None,
                 "lang": r[9], "version": r[10], "triage_state": r[11],
                 "classification": r[12], "is_deleted_upstream": r[13],
                 # So a reader can tell a short post from a truncated one.
                 "body_length": r[14],
                 "truncated": (r[14] or 0) > 400,
                 "compartments": sorted(r[15] or []),
                 # The identity fields a forum or a chat carries, and the document-level hold.
                 "source_kind": r[16], "author_uid": r[17],
                 "parent_ref": r[18], "category": r[19],
                 "legal_hold": bool(r[20]),
                 "legal_hold_reason": r[21] if with_hold_reason else None}
                for r in rows]

    def set_document_triage(self, document_id: UUID, state: str, *,
                            actor_id: UUID, clearance: str,
                            compartments: frozenset[str] = frozenset()
                            ) -> dict:
        """Move a document between 0011's four triage states.

        Validated against `TRIAGE_STATES` because the column is bare `text`: a fifth value would be
        stored, would match no option in the pane's filter, and the document would vanish from every
        view without being deleted. LINKED is settable by hand deliberately: nothing automated links
        a document to the graph (see the `Adapter` docstring), so an analyst who has done it by hand
        is the only one who can say so.

        Not case-scoped, like `documents`: a document hangs off a source, not a case. Gated on
        clearance inside the UPDATE, on the document's label and on its source's, because triage is
        the reader's verb and has to be gated on exactly what the read is gated on; otherwise a
        document hidden from the list would still be triageable, and the 200-vs-404 split would be
        an existence oracle. Purged documents are untouchable: triaging a destroyed exhibit would
        resurrect it in the filtered list with an empty body.
        """
        if state not in TRIAGE_STATES:
            raise CollectionError(
                f"unknown triage state {state!r}: one of "
                f"{', '.join(TRIAGE_STATES)}")
        row = self._c.execute(
            """UPDATE collect.document d
                  SET triage_state = %s
                 FROM (SELECT id, triage_state FROM collect.document
                        WHERE id = %s) old,
                      collect.source s
                WHERE d.id = old.id AND s.id = d.source_id
                  AND d.purged_at IS NULL
                  AND d.classification <= %s::core.tlp
                  AND s.classification <= %s::core.tlp
                  AND d.compartments <@ %s::text[]
                  AND s.compartments <@ %s::text[]
            RETURNING d.id, old.triage_state, d.triage_state""",
            (state, document_id, clearance, clearance,
             sorted(compartments), sorted(compartments))).fetchone()
        if row is None:
            raise CollectionNotFound(
                "no such document, or it is above your clearance")
        self._audit(actor_id, "DOCUMENT_TRIAGED", "document", document_id,
                    {"from": row[1], "to": row[2]})
        return {"id": str(row[0]), "previous_state": row[1],
                "triage_state": row[2]}
