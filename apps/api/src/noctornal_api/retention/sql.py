"""The SQL fragments retention shares: what a case governs, a document chain, and what a hold covers."""
from __future__ import annotations




#: (foreign key, SELECT document_id, case_id, pins). `pins` is true for a
#: citation that pins the document whatever the holds say: an assertion that
#: is live, neither retracted nor replaced by a dated copy (docs/04,
#: "documents supporting an accepted assertion are pinned regardless of
#: retention"). The copy cites the same document, so it pins it while it
#: stands. A retracted or superseded assertion still cites for the case
#: hold. APPEND-ONLY, marked.
DOCUMENT_CITATIONS: tuple[tuple[str, str], ...] = (
    ("core.assertion.document_id",
     "SELECT a.document_id, a.case_id, "
     "a.retracted_at IS NULL AND a.superseded_at IS NULL "
     "FROM core.assertion a WHERE a.document_id IS NOT NULL"),
    ("collect.proposal.document_id",
     "SELECT p.document_id, p.case_id, false "
     "FROM collect.proposal p WHERE p.document_id IS NOT NULL"),
    ("comms.contact_block.document_id",
     "SELECT b.document_id, b.case_id, false "
     "FROM comms.contact_block b WHERE b.document_id IS NOT NULL"),
    ("core.tag_assignment.document_id",
     "SELECT ta.document_id, t.case_id, false FROM core.tag_assignment ta "
     "JOIN core.tag t ON t.id = ta.tag_id "
     "WHERE ta.document_id IS NOT NULL AND t.case_id IS NOT NULL"),
    ("collect.watch_hit.document_id",
     "SELECT h.document_id, w.case_id, false FROM collect.watch_hit h "
     "JOIN collect.watch w ON w.id = h.watch_id WHERE w.case_id IS NOT NULL"),
    # A document collected under a case's watch.
    ("collect.document.watch_id",
     "SELECT d2.id, w.case_id, false FROM collect.document d2 "
     "JOIN collect.watch w ON w.id = d2.watch_id WHERE w.case_id IS NOT NULL"),
)


#: Foreign keys onto a RUN or a SOURCE from a table that has a case_id, which cite every document that run or
#: source produced. Each is ALSO a leg of the hold: a registered key that is not followed would silently miss
#: the documents of a run a held case cites as evidence. APPEND-ONLY, marked.
DOCUMENT_RUN_AND_SOURCE_CITATIONS: dict[str, str] = {
    "core.evidence.collection_run_id": (
        "SELECT d3.id, e.case_id, false FROM core.evidence e "
        "JOIN collect.document d3 ON d3.collection_run_id = e.collection_run_id "
        "WHERE e.collection_run_id IS NOT NULL"),
}


#: Foreign keys onto a run or a source from a case table that do NOT cite
#: its documents, each with why. APPEND-ONLY, marked.
RUN_AND_SOURCE_REFERENCES_NOT_CITATIONS: dict[str, str] = {
    "core.assertion.source_id": (
        "names the source a claim came from, not a document; an assertion "
        "that rests on a document cites it through core.assertion.document_id"),
    "collect.watch.source_id": (
        "names the source a watch reads; the watch's hits and the documents "
        "collected under it are citation legs already"),
    "ingest.api_key.source_id": (
        "names the source a partner key submits as; ingest records are not "
        "collected documents"),
}


#: Foreign keys onto collect.document that are not case material, each with
#: why. APPEND-ONLY, marked: a side table (the forum adapters' forum_post and
#: forum_member, Telegram's telegram_message, the embeddings table) registers
#: here AND in DOCUMENT_PURGE_SCRUBS.
DOCUMENT_REFERENCES_NOT_CASE_MATERIAL: dict[str, str] = {
    "collect.document.supersedes_id": "the version chain itself",
    "collect.extraction.document_id": (
        "machine output about the document; it names no case"),
    "collect.document_embedding.document_id": (
        "the document's similarity vectors; they name no case"),
    "collect.forum_post.document_id": (
        "a forum post's signature, the posts it quotes and its reactions; "
        "they name no case"),
    "collect.forum_member.document_id": (
        "a forum member's profile fields; they name no case"),
    "collect.telegram_message.document_id": (
        "the capture record of a Telegram message; it names no case"),
}


#: Foreign key -> the statement that empties that side table's personal data
#: for purged documents (placeholder %(ids)s), or a reason starting
#: "holds no personal data". Every entry of DOCUMENT_REFERENCES_NOT_CASE_MATERIAL
#: except the version chain needs one. APPEND-ONLY, marked.
DOCUMENT_PURGE_SCRUBS: dict[str, str] = {
    # The selectors taken from the document (raw_value, norm_value) are the
    # document's personal data restated.
    "collect.extraction.document_id":
        "DELETE FROM collect.extraction WHERE document_id = ANY(%(ids)s)",
    # The vectors are derived from the content, so they go with it. The trigger on purged_at has already removed
    # them in this transaction; this states it where the rule is read.
    "collect.document_embedding.document_id":
        "DELETE FROM collect.document_embedding WHERE document_id = ANY(%(ids)s)",
    # A signature, reactor names and profile fields are the author's personal data, so they go with the text.
    "collect.forum_post.document_id":
        "DELETE FROM collect.forum_post WHERE document_id = ANY(%(ids)s)",
    "collect.forum_member.document_id":
        "DELETE FROM collect.forum_member WHERE document_id = ANY(%(ids)s)",
    # The typed ids and names of the people a message names: its guard (0106) allows exactly this, and only for
    # a purged document. The capture record itself stays.
    "collect.telegram_message.document_id":
        "UPDATE collect.telegram_message SET sender_uid = NULL, "
        "sender_handle_at_capture = NULL, post_author = NULL, "
        "fwd_from_uid = NULL, fwd_from_name = NULL, via_bot_uid = NULL "
        "WHERE document_id = ANY(%(ids)s)",
}


#: The version chain is exempt from the scrub rule by name.
_SCRUB_EXEMPT = frozenset({"collect.document.supersedes_id"})


_HOLD_REASON_DOCUMENT = "document-level legal hold"


_HOLD_REASON_CASE = "cited by a case under legal hold"


_HOLD_REASON_PIN = "supports an assertion that has not been retracted"


def _citations_sql() -> str:
    """Every citation leg as one relation (document_id, case_id, pins),
    each leg's columns named by position so a leg written with other
    names (or an expression) still lines up."""
    legs = [sql for _key, sql in DOCUMENT_CITATIONS]
    legs.extend(DOCUMENT_RUN_AND_SOURCE_CITATIONS.values())
    return " UNION ALL ".join(
        f"SELECT * FROM ({leg}) AS leg{i}(document_id, case_id, pins)"
        for i, leg in enumerate(legs))


def _versions_sql(alias: str, other: str = "v") -> str:
    """True when `other` is a version of the document `alias`: the same
    source and external id, or the document itself when it has none. One
    spelling for the hold predicate and the case-hold lift gate, so the two
    cannot disagree about which rows a citation holds."""
    return (f"(({alias}.external_id IS NULL AND {other}.id = {alias}.id) OR "
            f"({alias}.external_id IS NOT NULL "
            f"AND {other}.source_id = {alias}.source_id "
            f"AND {other}.external_id = {alias}.external_id))")


def _held_sql(alias: str = "d") -> str:
    """The hold reason of the document `alias`, or NULL: over EVERY version
    of it (the same source and external id; the document itself when it
    has none), a document-level hold, then a citing case under hold, then an
    live assertion's pin (not retracted, not replaced). The case is never named or counted."""
    versions = _versions_sql(alias)
    cited = _citations_sql()
    return (
        f"CASE WHEN EXISTS (SELECT 1 FROM collect.document v WHERE {versions} "
        f"AND v.legal_hold) THEN '{_HOLD_REASON_DOCUMENT}' "
        f"WHEN EXISTS (SELECT 1 FROM collect.document v JOIN ({cited}) c "
        f"ON c.document_id = v.id JOIN core.\"case\" k ON k.id = c.case_id "
        f"WHERE {versions} AND k.legal_hold) THEN '{_HOLD_REASON_CASE}' "
        f"WHEN EXISTS (SELECT 1 FROM collect.document v JOIN ({cited}) c "
        f"ON c.document_id = v.id WHERE {versions} AND c.pins) "
        f"THEN '{_HOLD_REASON_PIN}' END")


#: ONE hold predicate over the alias `d`, built once at import from the
#: registries above: `due()` and the purge's recheck both read it, so the
#: list and the act cannot disagree and there is no second predicate.
_DOCUMENT_HELD_SQL = _held_sql("d")


def case_material_sql(case_ref: str) -> str:
    """Every live item a case's hold governs, with its labels: one `(classification, compartments,
    outside)` row for each exhibit, ingest record, sample still in the Lab, lookup and lookup answer of
    the case, and for each collected document it cites or a version of one it cites. `outside` marks a
    document, which an account reads under its own ceiling and never the case's. A lookup carries no
    compartments.

    `case_ref` is a SQL expression this module writes (a parameter or a column). The case-hold lift's
    cover check, the labels its request is notified at and the drain's judgement of that notice all
    read this one relation (decision 229), so they cannot disagree about what a lift releases."""
    return f"""
        SELECT e.classification, e.compartments, false AS outside
          FROM core.evidence e
         WHERE e.case_id = {case_ref} AND e.purged_at IS NULL
        UNION ALL
        SELECT r.classification, r.compartments, false
          FROM ingest.record r
         WHERE r.case_id = {case_ref} AND r.purged_at IS NULL
        UNION ALL
        SELECT s.classification, s.compartments, false
          FROM lab.sample s
         WHERE s.case_id = {case_ref} AND s.state <> 'REJECTED'
        UNION ALL
        SELECT k.classification, '{{}}'::text[], false
          FROM ingest.lookup k
         WHERE k.case_id = {case_ref} AND k.purged_at IS NULL
        UNION ALL
        SELECT k.classification, '{{}}'::text[], false
          FROM ingest.lookup_result k
         WHERE k.case_id = {case_ref} AND k.purged_at IS NULL
        UNION ALL
        SELECT d.classification, d.compartments, true
          FROM collect.document d
         WHERE d.purged_at IS NULL
           AND d.id IN (SELECT s.id
                          FROM ({_citations_sql()}) c
                          JOIN collect.document v ON v.id = c.document_id
                          JOIN collect.document s ON {_versions_sql("v", "s")}
                         WHERE c.case_id = {case_ref})"""


def document_chain_sql(document_ref: str) -> str:
    """The labels a collected document's hold answers to: one `(classification, compartments)` row for
    every live version of the document `document_ref` names (the same source and external id, or the
    document itself when it has none) and one for its source. A hold covers every version (decision 74),
    so lifting one releases them all. `document_ref` is a SQL expression this module writes.

    The lift's cover of both people, the labels its request is notified at, and the drain's judgement
    of that notice all read this one relation (decision 229). A document that is not there yields no
    row, which a caller must read as nothing to judge and fail closed on."""
    return f"""
        SELECT v.classification, v.compartments
          FROM collect.document d
          JOIN collect.document v ON {_versions_sql("d", "v")}
         WHERE d.id = {document_ref} AND v.purged_at IS NULL
        UNION ALL
        SELECT s.classification, s.compartments
          FROM collect.document d
          JOIN collect.source s ON s.id = d.source_id
         WHERE d.id = {document_ref}"""


#: The one refusal for due raw markup with no store to delete it from,
#: said before the purge's transaction and again under its locks.
_NO_DOCUMENT_RAW_STORE = (
    "no store for collected raw markup is configured, so the markup of due "
    "documents cannot be destroyed. Refusing rather than marking them purged "
    "while their markup stays in the bucket.")


def _ceiling_parts(ceiling: tuple) -> tuple[str, list[str]]:
    """(clearance name, sorted compartments) of a (clearance, compartments)
    ceiling. An unknown label raises rather than passes: a ceiling that
    cannot be read covers nothing."""
    from noctornal_api.security.access import tlp_from_name

    clearance, held = ceiling
    clearance = clearance if isinstance(clearance, str) else clearance.name
    tlp_from_name(clearance)
    return clearance, sorted(set(held or ()))
