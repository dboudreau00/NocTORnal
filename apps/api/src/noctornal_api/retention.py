"""Retention and purge (docs/08).

Purge writes a tombstone to the audit log: what was destroyed, under what authority, by whom. The record of
destruction survives the data: a purge that leaves nothing behind is indistinguishable from data that was never
collected and from data somebody deleted to hide it.

## Four rules

**1. Legal hold beats everything, at three levels.** Case, exhibit and document each carry one, because a court
naming a single exhibit should not require freezing a whole case. Purge checks all three and refuses on any.

**2. A category clock may only ever be SHORTER than the case's.** A stealer log inside a two-year case is
third-party personal data belonging to thousands of people who are not the subject; it must not inherit that
case's authority. A rule that could EXTEND would let an ingest category outlive the basis the case was opened
under, so `effective_deadline` takes the earlier of the two and a test holds it to that.

**3. Out-of-schedule purge needs four eyes.** docs/08 says so and `evidence.purge` is an unconditional
dual-control operation (decision 44). The approval is consumed inside the purge transaction, so a crash cannot
leave a spent approval with nothing destroyed or a destruction with a reusable approval.

**4. What actually happened to the bytes is recorded, not assumed.** Evidence sits in MinIO COMPLIANCE-mode
object lock, which cannot be deleted before its retention expires even to satisfy a deletion order (docs/16
C2). So the tombstone carries a `storage_outcome` rather than reporting success because the database row
changed. `LOCKED_UNTIL_RETENTION` means the schedule says destroy, the object store refused, and somebody needs
to know that before they tell a court otherwise. A refused exhibit is NOT marked purged. On the SCHEDULED path
it stays due, and the sweep after the lock expires destroys it and writes its own DELETED record. On
`purge_out_of_schedule` there is no such sweep (`due()` returns only evidence whose case retention has
expired), so it warns that nothing will retry the row and that the four-eyes approval has been spent. A
keyless delete on a versioned bucket answers with a delete marker and success while every byte stays
retrievable, so the purge deletes by version id.

The counts that go with it (`storage_deleted` / `storage_locked` / `storage_failed`) are EXHIBIT ROWS, the unit
the tombstone's `object_count` and the governance router speak, and they add up to what was attempted. Per-key
object VERSION counts live in the warnings.

## What this module will not do

It does not run itself. There is no scheduler here (decision 30): `due()` reports what is expired and
`purge_due()` acts, and both are called by an operator, a cron entry or a test. A purge job on a timer nobody
watches is how data disappears on a Sunday.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from uuid import UUID

import psycopg
from psycopg.types.json import Json

from noctornal_api.evidence import is_retention_refusal, lock_exhibit_objects
from noctornal_api.wording import agree, count_of

log = logging.getLogger("noctornal.retention")

#: A category with no rule falls back to the case's own retention. Never
#: to "forever" and never to a default period -- an unknown category is a
#: gap in the taxonomy, and inventing a clock for it would hide that.
DEFAULT_CATEGORY = "UNKNOWN"

STORAGE_DELETED = "DELETED"
STORAGE_LOCKED = "LOCKED_UNTIL_RETENTION"
STORAGE_FAILED = "FAILED"
STORAGE_NA = "NOT_APPLICABLE"

def _is_retention_refusal(exc: Exception) -> bool:
    """Is this exception the store saying "the object is under a retention lock", and nothing else?

    One classifier, shared with `EvidenceStorage.delete_all_versions`; the rule and its live measurement are on
    `evidence.is_retention_refusal`. Kept under this name because it is the purge's half of a contract that
    `tests/test_evidence_lock_live_pg.py` reads from both sides.

    A bare `AccessDenied` or `InvalidRequest`, or `ObjectLockConfigurationNotFoundError` (the bucket has NO lock
    configuration), is not a lock: writing one into an append-only tombstone as LOCKED_UNTIL_RETENTION would
    claim the bytes become deletable when a retention expires, which they will not.
    """
    return is_retention_refusal(exc)


@dataclass(frozen=True)
class _StorageOutcome:
    """Per-EXHIBIT-ROW counts, not one verdict for a batch.

    `outcome` keeps the single string the tombstone column takes, and the counts are what the caller reports,
    so a partial refusal is distinguishable from a total one. Every row lands in exactly one of the three, so
    `deleted + locked + failed == len(rows)`: rows is the unit the tombstone's `object_count` and the governance
    router speak, and a counter that does not add up to the batch cannot tell an operator whether the rest went
    or were never tried. Summing `versions_removed` / `versions_locked` across keys instead would report an
    object destroyed for an exhibit that was intact and still readable.

    `warnings` names the keys the store had nothing under, refused for a reason that is not a lock, or refused
    under a lock, and carries the VERSION counts, which belong in prose beside the key they describe rather than
    in a counter published next to a row count.
    """
    outcome: str
    deleted: int = 0
    locked: int = 0
    failed: int = 0
    warnings: tuple[str, ...] = ()
    #: The exhibit each warning above is about, in the same order, so a warning can be left out of an answer to
    #: a caller who may not know of that exhibit.
    warning_about: tuple = ()
    #: Exhibits that came under a legal hold, their own or their case's, between the sweep and the purge's row
    #: locks, and were not touched. Not in the three counts.
    held: tuple = ()
    #: Exhibits another purge destroyed first, found under the same locks.
    gone: tuple = ()
    #: Exhibits a scheduled sweep found due whose case's retention date was extended before their locks were
    #: taken, so they are no longer due and were not touched. Not in the three counts.
    not_due: tuple = ()
    #: Which exhibits landed in each of the three counts, so each outcome
    #: gets a tombstone of its own (`RetentionService._evidence_tombstones`).
    deleted_ids: tuple = ()
    locked_ids: tuple = ()
    failed_ids: tuple = ()


#: The kinds of object a case hold can find destroyed behind it, in the order
#: `RetentionService._destroyed_so_far` counts them, and how each is said.
WAITED_KINDS = ("evidence", "ingest_record", "lookup", "lookup_result",
                "lookup_batch", "sample")
_WAITED_NOUNS = {
    "evidence": ("exhibit", "exhibits"),
    "ingest_record": ("ingest record", "ingest records"),
    "lookup": ("lookup", "lookups"),
    "lookup_result": ("lookup answer", "lookup answers"),
    "lookup_batch": ("lookup batch", "lookup batches"),
    "sample": ("sample", "samples"),
}


def _no_longer_due_warning(n: int, _total: int, one: str = "exhibit",
                           many: str = "exhibits") -> str:
    """What a scheduled purge says of what the sweep found due and the recheck under its locks did not: the
    case's retention date was extended in between, so it was kept."""
    return (f"{count_of(n, one, many)} {agree(n, 'was', 'were')} no longer due "
            f"when the purge reached {agree(n, 'it', 'them')}: the case's "
            f"retention date was extended between the sweep and the purge, so "
            f"{agree(n, 'it was', 'they were')} kept.")


def _waited_sentence(waited: dict[str, int]) -> str:
    """What a case hold says when a purge destroyed something while the hold waited for it. The hold stands from
    here on and cannot bring back what had gone, and a purge reads the hold again for everything it has not
    reached."""
    parts = [count_of(waited[kind], *_WAITED_NOUNS[kind])
             for kind in WAITED_KINDS if waited.get(kind)]
    said = (", ".join(parts[:-1]) + " and " + parts[-1]) if len(parts) > 1 \
        else parts[0]
    total = sum(waited.values())
    return (f"A purge or a sample rejection in this case was running when the "
            f"hold arrived and had already destroyed {said}. The hold cannot bring "
            f"{agree(total, 'it', 'them')} back. It stands from now on, and "
            f"everything not yet reached is kept.")


#: The most exhibits one out-of-schedule purge may name. Its rows and their case stay locked while the object
#: store deletes them one by one.
MAX_OUT_OF_SCHEDULE = 200


class RetentionError(Exception):
    pass


#: What a lift that names no approval is told, by the route and the service alike (decision 229).
LIFT_TAKES_TWO = (
    "lifting a legal hold takes two people: ask for a second signature first, a "
    "colleague cleared for what the hold covers approves it, and then you lift it "
    "with that approval")

#: What a lift is told when the colleague who approved it can no longer be its second person. One
#: sentence for every such reason, which the audit row names.
_SECOND_PERSON_GONE = (
    "this approval cannot be used now: the colleague who approved it is no longer "
    "active, no longer holds retention.manage here, or is no longer cleared for "
    "everything the lift releases. The hold stays and nothing was changed; ask "
    "for a new approval.")

_PURGE_SECOND_PERSON_GONE = (
    "this approval cannot be used now: the colleague who approved it is no longer "
    "active, no longer holds evidence.purge here, or is no longer cleared for every "
    "exhibit it destroys. Nothing was destroyed and the approval was not spent; ask "
    "for a new approval.")

_NOT_HELD_EXHIBIT = ("this exhibit is not under a legal hold of its own, so there "
                     "is nothing to lift")

_NOT_HELD_CASE = "this case is not under a legal hold, so there is nothing to lift"

_NOT_HELD_DOCUMENT = ("no version of this document is under a legal hold of its own, so "
                      "there is nothing to lift")


@dataclass(frozen=True)
class LiftApprover:
    """The colleague who approved a hold lift, as the lift judges them when it is spent (decision 229). An
    early purge judges its approver with the same shape, `permitted` then being evidence.purge on the case
    (`purge_out_of_schedule`).

    The route builds it on the system connection at the spend, from the approval's `decided_by`: whether
    ANOTHER account is still active, assigned and cleared is not the request role's to read (0109, 0177).
    `permitted` is the gate asked as a question: an active account holding retention.manage through a
    global role and on the case (their second factor was asked when they approved). `ceiling` is their
    (clearance, compartments) on the case and `document_ceiling` the same outside it, where a collected
    document is read. The service compares both with the material inside the lift's own transaction, so a
    clearance lowered since they approved voids the lift."""
    user_id: UUID
    permitted: bool
    ceiling: tuple | None
    document_ceiling: tuple | None = None


@dataclass(frozen=True)
class _Signed:
    """The approval a lift is about to spend, read under its row lock."""
    id: UUID
    requested_by: UUID
    decided_by: UUID
    decided_at: datetime

    def detail(self) -> dict:
        """Who asked and who approved, as ids and a time: the lift's audit row names both people."""
        return {"approval_request_id": str(self.id),
                "requested_by": str(self.requested_by),
                "approved_by": str(self.decided_by),
                "approved_at": self.decided_at.isoformat()}


class _LiftRefused(Exception):
    """A lift refused inside its transaction, so the transaction rolls back and the refusal is
    recorded after it."""

    def __init__(self, refusal: str):
        super().__init__(refusal)
        self.refusal = refusal


def _ceiling_dominates(ceiling: tuple | None, classification: str,
                       compartments) -> bool:
    """Whether a (clearance, compartments) ceiling admits an element at these labels. No ceiling admits
    nothing, and an unreadable label raises, failing closed."""
    from noctornal_api.security.access import tlp_from_name

    if ceiling is None:
        return False
    clearance, held = _ceiling_parts(ceiling)
    return (tlp_from_name(clearance) >= tlp_from_name(classification)
            and set(compartments or ()) <= set(held))


def _approver_refusal(signed: _Signed, approver: LiftApprover | None,
                      covered: bool) -> str | None:
    """Why the colleague who approved a lift cannot be its second person at the spend, or None. Facts
    about anyone but the approval's own approver judge nobody, so they refuse."""
    if approver is None or approver.user_id != signed.decided_by:
        return "approver_not_judged"
    if not approver.permitted:
        return "approver_no_longer_permitted"
    if not covered:
        return "approver_below_material"
    return None


#: The clock an ingest record gets when its category has NO rule at all. `ingest.py:_retain_until` stamps it;
#: the retention panel names it, so a category running on a period nobody chose is on screen beside the rules
#: somebody did.
UNRULED_RETAIN_DAYS = 365


@dataclass(frozen=True)
class Rule:
    category: str
    retain_days: int
    rationale: str
    confirmed_by: UUID | None
    confirmed_at: datetime | None

    @property
    def is_placeholder(self) -> bool:
        """True while nobody has confirmed this number.

        Purge WARNS on a placeholder rather than refusing. Refusing would
        make the first purge the moment somebody discovers the question,
        which is exactly when they are least able to answer it -- but
        running silently on a guessed retention period is how a guess
        becomes policy.
        """
        return self.confirmed_at is None


@dataclass
class DueItem:
    object_type: str
    object_id: UUID
    case_id: UUID | None
    deadline: datetime
    rule: str | None
    held: bool = False
    hold_reason: str | None = None
    #: The ingest or document category whose rule set the deadline, so the due list can say what is about to go.
    #: Exhibits carry none: their deadline is the case's.
    category: str | None = None


@dataclass
class PurgeResult:
    tombstones: list[UUID] = field(default_factory=list)
    #: Exhibits the purge ATTEMPTED, not the number destroyed. Only a row whose object the store confirmed
    #: removed is marked `purged_at`; `storage_deleted` is that number, and the two differ by exactly
    #: `storage_locked + storage_failed`. Kept as the attempt count because the evidence tombstones'
    #: `object_count`s, one per storage outcome, add up to the attempt too, and the two must agree.
    evidence_purged: int = 0
    documents_purged: int = 0
    #: Ingest (docs/17 F17(a)). Counted SEPARATELY rather than folded into a total: an exhibit and a partner's
    #: raw record have different authority behind their destruction, and a single number would hide which of the
    #: two an operator just destroyed.
    records_purged: int = 0
    dead_letters_purged: int = 0
    held_back: int = 0
    #: EXHIBIT ROWS the store refused because at least one version of the object is under a retention lock: the
    #: same unit as `evidence_purged`, not object versions. The per-key version detail is in `warnings`.
    storage_locked: int = 0
    #: EXHIBIT ROWS that failed to delete for a reason that is NOT a retention lock, kept apart from
    #: `storage_locked` so "the store did not answer" is not reported as "the object is under a lock".
    storage_failed: int = 0
    #: EXHIBIT ROWS the store confirmed it removed: exactly the rows this purge marked `purged_at`. Reported so
    #: the three add up to what was attempted: without it an operator reading `evidence_purged: 100,
    #: storage_locked: 3` cannot tell whether the other 97 went or were never tried. Never counts a row whose
    #: object was partly refused: a version removed from a key whose other version is locked destroys nothing,
    #: because the exhibit is still readable.
    storage_deleted: int = 0
    # Lookups, their answers and batches, emptied by the case clock and never deleted. Counted apart, like
    # records: a vendor's answer and an exhibit have different authority behind them.
    lookups_purged: int = 0
    lookup_results_purged: int = 0
    lookup_batches_purged: int = 0
    #: Lab samples of an expired case taken out of the working store the way the deployment disposes of a
    #: rejected sample.
    samples_purged: int = 0
    warnings: list[str] = field(default_factory=list)
    #: The objects each count above stands for, by the count's name, so an answer to a caller who may know of
    #: only some of them is drawn from these and not from the totals (`governance._answer_over`). Counted with
    #: `count`; never serialised. `skipped` is counted nowhere: it holds (kind, id) pairs of what the run passed
    #: over and says so in a warning (destroyed by another purge, or no longer due), so the answer can tell
    #: whether the caller may know of them.
    members: dict[str, list[UUID]] = field(default_factory=dict)
    #: The warnings that are about particular objects, by their index in
    #: `warnings`: how to say it for n of them (and n of the batch it counts
    #: them among), and which. A warning in none of these is about the run.
    scoped: dict[int, tuple] = field(default_factory=dict)
    #: Each tombstone written, with the objects it records.
    stones: dict[UUID, frozenset] = field(default_factory=dict)

    def count(self, name: str, ids) -> None:
        """Say which objects the count `name` stands for: their ids, and for
        `held_back`, which counts objects of every kind, (kind, id) pairs."""
        self.members.setdefault(name, []).extend(ids)

    def warn_about(self, say, members, universe=()) -> None:
        """A warning about `members`, among `universe` (the batch it counts
        them within, where it does). `say` is the sentence, or a function of
        (how many members, how many in the universe) that makes it."""
        text = say if callable(say) else (lambda _n, _u, _t=say: _t)
        self.scoped[len(self.warnings)] = (text, tuple(members), tuple(universe))
        self.warnings.append(text(len(members), len(universe)))


# ---------------------------------------------------------------------------
# Collected documents: what cites them, what holds them (docs/00 decision 74)
# ---------------------------------------------------------------------------
#
# The collector writes `collect.document.retain_until` for documents whose category has a retention rule, which
# arms the document leg of the purge. Decision 74: no code arms it without honouring legal hold on the
# document AND its case. A collected document has no case_id, so its cases are the cases that CITE it, through
# the foreign keys below. One registry, so the due list and the purge read the same predicate, and a catalogue
# test (test_collected_document_retention_pg.py) fails on any foreign key onto collect.document, or onto a run
# or a source from a case table, that is in none of these maps.
#
# A hold on, or a citation of, ANY version of a post holds every version: a court naming a post names its
# history.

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


class RetentionNotFound(RetentionError):
    """The document does not exist, is purged, or sits above the caller's
    labels, indistinguishably: a 404."""


class RetentionConflict(RetentionError):
    """The request is valid and cannot be done by this caller: a 409."""


class RetentionService:
    def __init__(self, conn: psycopg.Connection, storage=None,
                 document_raw=None, sample_stores=None):
        self._c = conn
        self._storage = storage
        # The store collected raw markup is deleted from when its
        # document is purged. None refuses a purge whose documents carry
        # markup, rather than recording a destruction that did not happen.
        self._document_raw = document_raw
        # A zero-argument callable returning (sample store, preservation store or None), called only when a purge
        # has samples to dispose of, so a case without any needs no sample credentials. None leaves due samples
        # due, and says so.
        self._sample_stores = sample_stores

    # -- rules -------------------------------------------------------------

    def rules(self) -> dict[str, Rule]:
        rows = self._c.execute(
            """SELECT category, retain_days, rationale, confirmed_by,
                      confirmed_at
                 FROM core.retention_rule ORDER BY category""").fetchall()
        return {r[0]: Rule(r[0], r[1], r[2], r[3], r[4]) for r in rows}

    def confirm_rule(self, category: str, *, retain_days: int, rationale: str,
                     confirmed_by: UUID) -> Rule:
        """Record that a human has actually decided this number.

        The point of the confirmation is not the number -- it is that
        somebody's id is attached to it. docs/16 D3 is the register entry
        this closes, and it closes only when the row says who.
        """
        if retain_days <= 0:
            raise RetentionError("a retention period has to be positive")
        self._c.execute(
            """INSERT INTO core.retention_rule
                   (category, retain_days, rationale, confirmed_by,
                    confirmed_at, updated_at)
               VALUES (%s, %s, %s, %s, now(), now())
               ON CONFLICT (category) DO UPDATE SET
                   retain_days = EXCLUDED.retain_days,
                   rationale = EXCLUDED.rationale,
                   confirmed_by = EXCLUDED.confirmed_by,
                   confirmed_at = EXCLUDED.confirmed_at,
                   updated_at = now()""",
            (category, retain_days, rationale, confirmed_by))
        self._audit(None, confirmed_by, "RETENTION_RULE_CONFIRMED",
                    {"category": category, "retain_days": retain_days})
        return self.rules()[category]

    def effective_deadline(self, case_retention: date | datetime,
                           category: str, captured_at: datetime) -> datetime:
        """The EARLIER of the case's own retention and the category's.

        A category rule may only shorten. Allowing it to extend would let
        an ingest category outlive the authority the case was opened
        under, which is the one direction that is never acceptable --
        holding something longer than your basis is the failure that ends
        up in a regulator's letter.
        """
        if isinstance(case_retention, date) and not isinstance(
                case_retention, datetime):
            case_deadline = datetime.combine(
                case_retention, datetime.min.time(), tzinfo=timezone.utc)
        else:
            case_deadline = case_retention
        rule = self.rules().get(category)
        if rule is None:
            return case_deadline
        category_deadline = captured_at + timedelta(days=rule.retain_days)
        return min(case_deadline, category_deadline)

    # -- what is expired ---------------------------------------------------

    def due(self, *, case_id: UUID | None = None,
            as_of: datetime | None = None, limit: int = 500,
            unattached_only: bool = False) -> list[DueItem]:
        """Everything past its retention, INCLUDING what is held.

        Held items are returned flagged rather than filtered out, because "nothing is due" and "eleven things
        are due and all of them are frozen by a court order" are different answers and an operator needs the
        second one.

        `unattached_only` leaves out everything that belongs to a case: the exhibits, lookups, answers, batches
        and samples, which all have one, and the ingest records attached to one. What is left is what no case's
        clock or hold governs: collected documents, dead letters and the records attached to no case, which is
        the deployment-wide sweep's. The filter is in the query and not applied after it, so a backlog of case
        records cannot fill the limit and starve the records that have none.
        """
        now = as_of or datetime.now(timezone.utc)
        items: list[DueItem] = []

        evidence = [] if unattached_only else self._c.execute(
            """SELECT e.id, e.case_id, c.retention_until, e.legal_hold,
                      e.legal_hold_reason, c.legal_hold
                 FROM core.evidence e
                 JOIN core."case" c ON c.id = e.case_id
                WHERE e.purged_at IS NULL
                  AND c.retention_until <= %s::date
                  AND (%s::uuid IS NULL OR e.case_id = %s)
                ORDER BY c.retention_until LIMIT %s""",
            (now, case_id, case_id, limit)).fetchall()
        for row in evidence:
            items.append(DueItem(
                object_type="evidence", object_id=row[0], case_id=row[1],
                deadline=datetime.combine(row[2], datetime.min.time(),
                                          tzinfo=timezone.utc),
                rule="case.retention_until",
                held=bool(row[3] or row[5]),
                hold_reason=row[4] or ("case-level legal hold" if row[5] else None)))

        # `collect.document` has NO case_id: a document hangs off a source and is material in however many cases
        # cite it. So a case-scoped sweep must not touch documents AT ALL, or `purge_due(case_id=X)` would
        # destroy deployment-wide documents and write the tombstone under case X, the cross-case destruction the
        # out-of-schedule router refuses by name.
        #
        # Decision 74: a due document is HELD when any version of it carries a document-level hold, is cited by
        # a case under legal hold, or supports an assertion that has not been retracted (`_DOCUMENT_HELD_SQL`,
        # the one predicate the purge rechecks under its locks). Held ones are ordered AFTER the unheld, so a
        # backlog of held documents cannot fill the limit and starve the sweep; purge_due counts them with a
        # query of its own.
        if case_id is None:
            documents = self._c.execute(
                f"""SELECT d.id, d.retain_until, d.category, held.reason
                     FROM collect.document d
                     CROSS JOIN LATERAL (SELECT {_DOCUMENT_HELD_SQL} AS reason) held
                    WHERE d.purged_at IS NULL AND d.retain_until IS NOT NULL
                      AND d.retain_until <= %s
                    ORDER BY (held.reason IS NOT NULL), d.retain_until
                    LIMIT %s""",
                (now, limit)).fetchall()
            for row in documents:
                items.append(DueItem(
                    object_type="document", object_id=row[0], case_id=None,
                    deadline=row[1], rule=f"retention_rule[{row[2]}]",
                    held=row[3] is not None, hold_reason=row[3],
                    category=row[2]))

        # Ingest. docs/17 F17(a): `ingest.record.retain_until` (migration 0033) and
        # `ingest.dead_letter.retain_until` (0040) carry the clock. The 90-day dead-letter default is the
        # shortest rule because unassessed third-party victim data deserves it.
        #
        # A case legal hold covers ingest records attached to that case: a hold that stopped at the schema
        # boundary would have a gap, and the ingest side is the material most likely to be the subject of one.
        #
        # A category clock only ever SHORTENS (rule 2 above): a record attached to a case falls due at the
        # earlier of its category stamp and the case's own retention instant, 00:00 UTC on that day. Read here,
        # so a record attached later, or a case whose date is brought forward, is covered too.
        records = self._c.execute(
            """SELECT r.id, r.case_id, d.deadline, r.category,
                      coalesce(c.legal_hold, false),
                      d.deadline < r.retain_until
                 FROM ingest.record r
                 LEFT JOIN core."case" c ON c.id = r.case_id
                 CROSS JOIN LATERAL (
                   SELECT CASE WHEN c.retention_until IS NULL THEN r.retain_until
                               ELSE least(r.retain_until,
                                          c.retention_until::timestamp
                                            AT TIME ZONE 'UTC') END AS deadline) d
                WHERE r.purged_at IS NULL AND r.retain_until IS NOT NULL
                  AND d.deadline <= %s
                  AND (%s::uuid IS NULL OR r.case_id = %s)
                  AND (NOT %s OR r.case_id IS NULL)
                ORDER BY d.deadline LIMIT %s""",
            (now, case_id, case_id, unattached_only, limit)).fetchall()
        for row in records:
            items.append(DueItem(
                object_type="ingest_record", object_id=row[0], case_id=row[1],
                deadline=row[2],
                rule=("case.retention_until" if row[5]
                      else f"retention_rule[{row[3]}]"),
                held=bool(row[4]),
                hold_reason="case-level legal hold" if row[4] else None,
                category=row[3]))

        # Dead letters have no case, so no case hold can reach them. They
        # are scoped out entirely when a case_id is named rather than
        # silently included in every case's sweep.
        if case_id is None:
            dead = self._c.execute(
                """SELECT dl.id, dl.retain_until, dl.redacted
                     FROM ingest.dead_letter dl
                    WHERE dl.purged_at IS NULL AND dl.retain_until IS NOT NULL
                      AND dl.retain_until <= %s
                    ORDER BY dl.retain_until LIMIT %s""",
                (now, limit)).fetchall()
            for row in dead:
                items.append(DueItem(
                    object_type="dead_letter", object_id=row[0], case_id=None,
                    deadline=row[1], rule="dead_letter[90d default]",
                    held=False,
                    hold_reason=None if row[2] else
                    "predates the redactor: still verbatim on disk"))
        # Lookups, answers and batches follow the CASE clock and the case's legal hold, as exhibits do. A
        # provider test (no case) is never selected.
        for object_type, table in (() if unattached_only else (
                ("lookup", "ingest.lookup"),
                ("lookup_result", "ingest.lookup_result"),
                ("lookup_batch", "ingest.lookup_batch"))):
            rows = self._c.execute(
                f"""SELECT x.id, x.case_id, c.retention_until, c.legal_hold
                      FROM {table} x JOIN core."case" c ON c.id = x.case_id
                     WHERE x.purged_at IS NULL AND c.retention_until <= %s::date
                       AND (%s::uuid IS NULL OR x.case_id = %s)
                     ORDER BY c.retention_until LIMIT %s""",
                (now, case_id, case_id, limit)).fetchall()
            for row in rows:
                items.append(DueItem(
                    object_type=object_type, object_id=row[0], case_id=row[1],
                    deadline=datetime.combine(row[2], datetime.min.time(),
                                              tzinfo=timezone.utc),
                    rule="case.retention_until", held=bool(row[3]),
                    hold_reason="case-level legal hold" if row[3] else None))
        if not unattached_only:
            items.extend(self._due_samples(case_id, now, limit))
        return items

    def _due_samples(self, case_id: UUID | None, now: datetime,
                     limit: int) -> list[DueItem]:
        """Lab samples still in the working store whose case's retention has expired, held ones flagged. docs/11:
        a record case's sample leaves only through the retention purge. A sample with no case has no case
        clock."""
        rows = self._c.execute(
            """SELECT s.id, s.case_id, c.retention_until, s.legal_hold,
                      c.legal_hold
                 FROM lab.sample s JOIN core."case" c ON c.id = s.case_id
                WHERE s.state <> 'REJECTED' AND c.retention_until <= %s::date
                  AND (%s::uuid IS NULL OR s.case_id = %s)
                ORDER BY c.retention_until LIMIT %s""",
            (now, case_id, case_id, limit)).fetchall()
        return [DueItem(
            object_type="sample", object_id=r[0], case_id=r[1],
            deadline=datetime.combine(r[2], datetime.min.time(),
                                      tzinfo=timezone.utc),
            rule="case.retention_until", held=bool(r[3] or r[4]),
            hold_reason=("sample-level legal hold" if r[3]
                         else "case-level legal hold" if r[4] else None))
            for r in rows]

    # -- purge -------------------------------------------------------------

    def purge_due(self, *, actor_id: UUID, authority: str,
                  case_id: UUID | None = None,
                  as_of: datetime | None = None,
                  dry_run: bool = False,
                  kinds: frozenset[str] | None = None,
                  unattached_only: bool = False) -> PurgeResult:
        """Destroy what is expired and not held, and write the tombstone.

        `authority` is mandatory and free text: the schedule, the policy reference, the instruction. A
        destruction whose authority nobody recorded cannot be defended later, and "the job ran" is not an
        authority.

        `kinds` narrows the sweep to the named `DueItem.object_type` values and nothing else; None, the default,
        is every family. It exists for `retention_sweep.py`, which must reach collected documents (the one
        family no case-scoped route can) without also destroying every case's exhibits under a tombstone that
        names no case.

        `unattached_only` is the same sweep's other half: a record attached to a case is that case's, with its
        clock and its hold, and a deployment-wide run must not reach it, so only what no case governs is
        considered (`due`). Dead letters and the records attached to no case are in that set; both carry a clock
        and neither can be held.

        The exhibits go first, each in a transaction of its own that marks it destroyed as soon as the store has
        deleted it, and the tombstone for the batch is written after them in another: the store's delete cannot
        be rolled back, so nothing that fails later may take a mark back. The documents, records, dead letters
        and lookups then share one transaction, in which every case they belong to has its hold read again under
        a share lock.
        """
        if not authority or not authority.strip():
            raise RetentionError(
                "a purge has to record its authority: the tombstone is the "
                "only thing that survives, and an unattributed destruction "
                "cannot be defended")

        result = PurgeResult()
        for category, rule in self.rules().items():
            if rule.is_placeholder:
                result.warnings.append(
                    f"retention for {category} is running on the placeholder "
                    f"period this software shipped with ({rule.retain_days} "
                    f"days) and has never been confirmed by a human. Confirm "
                    f"it on the Records pane, under Retention.")

        # A purge that reports `documents_purged: 0` without saying why would report a gap in the wiring as a
        # fact about the data. The collector sets `retain_until` at insert, and only for a document whose adapter
        # keeps a clock and whose category has a retention rule; RSS items and documents of an unruled category
        # have none, and a rule added later does not reach documents collected before it (a backfill is a
        # destruction decision, docs/17). Deliberately NOT derived here: that would arm a destruction path over
        # every document already collected, on the one code path whose mistakes are irreversible.
        unclocked = self._c.execute(
            "SELECT count(*) FROM collect.document "
            "WHERE purged_at IS NULL AND retain_until IS NULL").fetchone()[0]
        if unclocked:
            # Counts and pronouns agree rather than use a bracketed plural; every warning in this module is
            # printed to the operator verbatim.
            one = unclocked == 1
            result.warnings.append(
                f"{count_of(unclocked, 'collected document', 'collected documents')} "
                f"{agree(unclocked, 'has', 'have')} no retention clock (RSS "
                f"items, and documents whose category has no retention "
                f"rule), so {'it is' if one else 'they are'} invisible to "
                f"this sweep and never {agree(unclocked, 'expires', 'expire')}. "
                f"`documents_purged` counts only documents that have a "
                f"clock.")

        # One instant for the sweep and for every recheck of it under the locks, so an item is not due at
        # one and not at the other only because the clock moved.
        as_of = as_of or datetime.now(timezone.utc)
        items = self.due(case_id=case_id, as_of=as_of,
                         unattached_only=unattached_only)
        if kinds is not None:
            items = [i for i in items if i.object_type in kinds]
        actionable = [i for i in items if not i.held]
        result.held_back = sum(1 for i in items
                               if i.held and i.object_type != "document")
        result.count("held_back", [(i.object_type, i.object_id) for i in items
                                   if i.held and i.object_type != "document"])
        if case_id is None:
            # From its own count, not from the LIMITed list.
            result.held_back += self._held_document_count(as_of)

        evidence_ids = [i.object_id for i in actionable
                        if i.object_type == "evidence"]
        document_ids = [i.object_id for i in actionable
                        if i.object_type == "document"]
        record_ids = [i.object_id for i in actionable
                      if i.object_type == "ingest_record"]
        dead_ids = [i.object_id for i in actionable
                    if i.object_type == "dead_letter"]
        # Lookups, their answers and batches.
        lookup_ids = [i.object_id for i in actionable if i.object_type == "lookup"]
        result_ids = [i.object_id for i in actionable
                      if i.object_type == "lookup_result"]
        batch_ids = [i.object_id for i in actionable
                     if i.object_type == "lookup_batch"]
        sample_ids = [i.object_id for i in actionable
                      if i.object_type == "sample"]
        touched = ([case_id] if case_id else
                   [i.case_id for i in actionable if i.case_id is not None])

        if dry_run:
            # The counts are the whole point of a dry run: it does the full sweep and reports the figures, so a
            # preview of twelve exhibits about to be destroyed differs from a preview of a case with nothing due.
            # `dry_run` defaults to TRUE because destruction by default is what the router is designed against.
            result.evidence_purged = len(evidence_ids)
            result.documents_purged = len(document_ids)
            result.records_purged = len(record_ids)
            result.dead_letters_purged = len(dead_ids)
            # The dry run counts lookups and says what Jira keeps.
            result.lookups_purged = len(lookup_ids)
            result.lookup_results_purged = len(result_ids)
            result.lookup_batches_purged = len(batch_ids)
            result.samples_purged = len(sample_ids)
            self._jira_note(result, touched, actor_id=actor_id, dry_run=True)
            return result
        if not actionable:
            return result
        # BEFORE the transaction, and before the evidence leg asks the object store to delete anything: a
        # refusal from the document leg after `_purge_evidence` had deleted exhibit bytes in the same transaction
        # would roll back and unmark rows whose bytes were gone. Every due document is asked, held or not, so the
        # refusal cannot depend on a race it has not seen yet; the document leg keeps its own check under its
        # locks.
        if document_ids and self._document_raw is None:
            keyed = self._c.execute(
                """SELECT count(*) FROM collect.document
                    WHERE id = ANY(%s) AND body_html_key IS NOT NULL""",
                (document_ids,)).fetchone()[0]
            if keyed:
                raise RetentionError(_NO_DOCUMENT_RAW_STORE)

        # The exhibits first, each in a transaction of its own.
        if evidence_ids:
            self._purge_evidence_leg(evidence_ids, result, case_id=case_id,
                                     authority=authority, actor_id=actor_id,
                                     as_of=as_of)

        with self._c.transaction():
            # The case hold, read under a share lock on the case's row, for every case whose records, lookups or
            # samples this sweep is about to empty: a hold placed since the sweep keeps what the case clock
            # governs, and one placed after this waits for the purge to commit. Per case and not only for the
            # case a caller named, so a sweep that names none does not destroy what a hold committed since
            # `due()` read. The exhibits were claimed above, each reading its case's hold under its own locks.
            by_case = {i.object_id: i.case_id for i in actionable}
            clocked = (record_ids + lookup_ids + result_ids + batch_ids
                       + sample_ids)
            cases = ({case_id} if case_id is not None else
                     {by_case[i] for i in clocked if by_case.get(i) is not None})
            held_cases = {c for c in sorted(cases, key=str)
                          if self._case_held_now(c)}
            if held_cases:
                kept_ids = {i for i in clocked
                            if case_id in held_cases
                            or by_case.get(i) in held_cases}
                if kept_ids:
                    result.held_back += len(kept_ids)
                    kind_of = {i.object_id: i.object_type for i in actionable}
                    result.count("held_back",
                                 [(kind_of[i], i) for i in kept_ids])
                    result.warn_about(
                        lambda n, _u: (
                            f"the case came under a legal hold between the "
                            f"sweep and the purge, so nothing it holds was "
                            f"destroyed ({count_of(n, 'item', 'items')} kept)."
                            if case_id is not None else
                            f"{count_of(n, 'item', 'items')} came "
                            f"under a case's legal hold between the sweep and "
                            f"the purge and {agree(n, 'was', 'were')} "
                            f"kept."),
                        kept_ids)
                record_ids = [i for i in record_ids if i not in kept_ids]
                sample_ids = [i for i in sample_ids if i not in kept_ids]
                lookup_ids = [i for i in lookup_ids if i not in kept_ids]
                result_ids = [i for i in result_ids if i not in kept_ids]
                batch_ids = [i for i in batch_ids if i not in kept_ids]
            # The case date, read again now that every case is held FOR SHARE: a date extended since the
            # sweep keeps what it governs, as a hold does, and one extended after this waits for the commit.
            later = self._no_longer_due(record_ids, lookup_ids, result_ids,
                                        batch_ids, sample_ids, as_of)
            if later:
                later_ids = [i for i in clocked if i in later]
                kind_of = {i.object_id: i.object_type for i in actionable}
                result.count("skipped", [(kind_of[i], i) for i in later_ids])
                result.warn_about(
                    lambda n, _u: _no_longer_due_warning(n, _u, "item", "items"),
                    later_ids)
                record_ids = [i for i in record_ids if i not in later]
                sample_ids = [i for i in sample_ids if i not in later]
                lookup_ids = [i for i in lookup_ids if i not in later]
                result_ids = [i for i in result_ids if i not in later]
                batch_ids = [i for i in batch_ids if i not in later]
            if document_ids:
                # The row survives; the CONTENT does not. Keeping the row lets a later question about coverage
                # be answered ("we held 40 documents from that source and destroyed them on this date") without
                # holding the documents. `body_text` is NOT NULL (0011), so it is emptied rather than nulled,
                # and `purged_at` marks it destroyed. The holds are rechecked under locks, the raw markup and
                # the identities of uninvolved people go with the content, and the tombstone says what happened
                # to the markup (`_purge_documents`).
                self._purge_documents(document_ids, authority=authority,
                                      actor_id=actor_id, result=result)
                # No `embedding = NULL`: migration 0094 drops that column. The vectors live in
                # collect.document_embedding, whose trigger deletes them in the purge's own transaction when
                # purged_at changes.

            # Ingest records. The PAYLOAD goes; the row stays, as for a document, so "we held 4,000 records from
            # that feed and destroyed them on this date" can be answered without holding them. The victim
            # credentials attached to the record go with it, or the payload is destroyed and the credential it
            # named is not.
            if record_ids:
                self._c.execute(
                    "DELETE FROM ingest.victim_credential "
                    "WHERE record_id = ANY(%s)", (record_ids,))
                self._c.execute(
                    """UPDATE ingest.record
                          SET purged_at = now(), payload = '{}'::jsonb,
                              priority_detail = '{}'::jsonb
                        WHERE id = ANY(%s)""", (record_ids,))
                result.records_purged = len(record_ids)
                result.count("records_purged", record_ids)
                self._stone(
                    result, case_id=case_id, object_type="ingest_record",
                    ids=record_ids, authority=authority, actor_id=actor_id,
                    rule="retention_rule", storage_outcome=STORAGE_NA)

            if dead_ids:
                # `raw_fragment` is NOT NULL (0033), so it is replaced rather than blanked, and `redacted` is set
                # true in the same statement, because migration 0040's CHECK is re-evaluated on every UPDATE and a
                # pre-redactor row would otherwise be the ONE thing a purge cannot destroy.
                self._c.execute(
                    """UPDATE ingest.dead_letter
                          SET purged_at = now(),
                              raw_fragment = '[purged on retention]',
                              error_detail = NULL,
                              redacted = true
                        WHERE id = ANY(%s)""", (dead_ids,))
                result.dead_letters_purged = len(dead_ids)
                result.count("dead_letters_purged", dead_ids)
                self._stone(
                    result, case_id=None, object_type="dead_letter",
                    ids=dead_ids, authority=authority, actor_id=actor_id,
                    rule="dead_letter[90d default]",
                    storage_outcome=STORAGE_NA)
            # Lookups, answers and batches are emptied, never deleted.
            self._purge_lookups(result, lookup_ids, result_ids, batch_ids,
                                case_id=case_id, authority=authority,
                                actor_id=actor_id)
        if sample_ids:
            # After the transaction, each sample in its own: the disposition is a network copy and delete, and
            # must not run while this purge's audit rows hold the chain's global lock.
            self._purge_samples(sample_ids, authority=authority,
                                actor_id=actor_id, case_id=case_id,
                                result=result, as_of=as_of)
        self._jira_note(result, touched, actor_id=actor_id, dry_run=False)
        return result

    def _purge_evidence_leg(self, evidence_ids: list[UUID], result: PurgeResult, *,
                            case_id: UUID | None, authority: str,
                            actor_id: UUID, as_of: datetime) -> None:
        """The exhibits `purge_due` found due: destroyed one at a time, each in a transaction of its own
        (`_purge_evidence_each`), then the counts, the warnings and the tombstone.

        They are not in the transaction that empties the documents, records and lookups: the object store's
        delete cannot be rolled back, so a failure after a delete (a later exhibit, a later leg, the tombstone,
        the commit) would leave objects destroyed, their rows unmarked and every later sweep reporting "no
        object found". A case hold entered during a delete waits only for the exhibit in flight, and every
        exhibit after that reads it and is kept. So does a retention date extended since the sweep: each
        exhibit reads its case's date again under the same locks, at the sweep's instant `as_of`."""
        storage = self._purge_evidence_each(evidence_ids, actor_id=actor_id,
                                            rule="case.retention_until", due_by=as_of)
        outcome = storage.outcome
        if storage.held:
            # Reread under the rows' locks: a hold placed since the sweep keeps its exhibit, and is never
            # acknowledged on one destroyed.
            kept = len(storage.held)
            result.held_back += kept
            result.count("held_back", [("evidence", i) for i in storage.held])
            result.warn_about(
                lambda n, _u: (
                    f"{count_of(n, 'exhibit', 'exhibits')} came under a "
                    f"legal hold between the sweep and the purge and "
                    f"{agree(n, 'was', 'were')} kept."),
                storage.held)
            held_ids = set(storage.held)
            evidence_ids = [i for i in evidence_ids if i not in held_ids]
        if storage.gone:
            gone = set(storage.gone)
            result.count("skipped", [("evidence", i) for i in storage.gone])
            result.warn_about(
                lambda n, _u: (
                    f"{count_of(n, 'exhibit was', 'exhibits were')} "
                    f"already destroyed by another purge and "
                    f"{agree(n, 'was', 'were')} skipped."),
                storage.gone)
            evidence_ids = [i for i in evidence_ids if i not in gone]
        if storage.not_due:
            result.count("skipped", [("evidence", i) for i in storage.not_due])
            result.warn_about(_no_longer_due_warning, storage.not_due)
            not_due = set(storage.not_due)
            evidence_ids = [i for i in evidence_ids if i not in not_due]
        result.evidence_purged = len(evidence_ids)
        result.count("evidence_purged", evidence_ids)
        # All three counts, always: the batch verdict is the WORST outcome, not the only one, so a batch with one
        # lock and one transport failure reports both.
        result.storage_deleted = storage.deleted
        result.storage_locked = storage.locked
        result.storage_failed = storage.failed
        result.count("storage_deleted", storage.deleted_ids)
        result.count("storage_locked", storage.locked_ids)
        result.count("storage_failed", storage.failed_ids)
        if len(storage.warning_about) == len(storage.warnings):
            for text, about in zip(storage.warnings, storage.warning_about,
                                    strict=True):
                result.warn_about(text, (about,))
        else:
            result.warnings.extend(storage.warnings)
        if storage.locked:
            # The REFUSAL count in EXHIBIT ROWS, not the batch size
            # and not the number of object versions -- see
            # `_StorageOutcome`. The per-key version detail is in
            # the warnings copied above.
            result.warn_about(
                lambda n, total: (
                    f"{n} of {total} evidence "
                    f"rows are under a retention lock and could not be "
                    f"deleted. The retention schedule says destroy; the "
                    f"object store disagrees. Those rows are NOT marked "
                    f"purged and stay due, so the sweep after the lock "
                    f"expires finishes the job. Check the lock's expiry "
                    f"on the object store before telling anybody the "
                    f"bytes are gone."),
                storage.locked_ids, evidence_ids)
        if storage.failed:
            # Distinct from LOCKED on purpose: a lock is a lawful
            # refusal that will expire, a failure is a store that
            # did not answer -- or had nothing under the key -- and
            # somebody has to look before the next sweep retries it.
            result.warn_about(
                lambda n, total: (
                    f"{n} of {total} evidence "
                    f"objects could not be deleted, and NOT because of a "
                    f"retention lock. Those rows are NOT marked purged. "
                    f"The bytes may still be there; do not report this "
                    f"as a completed destruction."),
                storage.failed_ids, evidence_ids)
        if outcome == STORAGE_NA:
            # NO OBJECT STORE WAS CONTACTED AT ALL, and the caller has to be told. `RetentionService(conn)`
            # takes `storage=None` and the HTTP routers construct it that way, so every purge through the API
            # marks the rows purged and never reaches the bytes. The tombstone records NOT_APPLICABLE, which is
            # honest, but the response must say so too, or `evidence_purged: N` reads as "destroyed, no problems".
            result.warnings.append(
                "evidence rows are marked purged but NO OBJECT "
                "STORE WAS CONFIGURED for this purge, so the bytes "
                "were never touched. The record says destroyed; "
                "nothing asked the object store. Do not report this "
                "as a destruction.")

        if evidence_ids:
            # In a transaction of its own, after the marks are committed: a tombstone that cannot be written must
            # not take back the `purged_at` of objects the store has already deleted. Said loudly instead, because
            # these exhibits are no longer due and a second purge will not record them.
            try:
                with self._c.transaction():
                    self._evidence_tombstones(
                        result, storage, case_id=case_id, authority=authority,
                        actor_id=actor_id, rule="case.retention_until")
            except Exception as exc:
                # `from None`: a router replaces the message of an error chained to a database error
                # (`safe_detail`), and this one has to reach the operator. The cause is logged.
                log.error("exhibits were destroyed and marked purged but "
                          "their tombstone could not be written", exc_info=exc)
                raise RetentionError(
                    f"{count_of(len(evidence_ids), 'exhibit', 'exhibits')} "
                    f"{agree(len(evidence_ids), 'was', 'were')} destroyed and "
                    f"marked purged, but the tombstone that records it could "
                    f"not be written ({type(exc).__name__}). "
                    f"{agree(len(evidence_ids), 'It is', 'They are')} no "
                    f"longer due, so another purge will not write it: tell "
                    f"an administrator, because the purged_at stamps are "
                    f"the only record of this destruction.") from None

    def _purge_evidence_each(self, ids: list[UUID], *, actor_id: UUID,
                             rule: str, due_by: datetime) -> "_StorageOutcome":
        """`_purge_evidence` over `ids`, one exhibit per transaction, in id
        order. Each exhibit is claimed (its row and its case held, its holds
        and its case's retention date reread, the date against `due_by`),
        asked of the store and marked purged inside one transaction
        that commits before the next exhibit is touched; the answers are
        added up, so the three counts still account for the batch and the
        outcome is still the worst of them."""
        parts = []
        for evidence_id in sorted(set(ids)):
            with self._c.transaction():
                parts.append(self._purge_evidence([evidence_id], actor_id=actor_id,
                                                  rule=rule, due_by=due_by))
        locked = sum(p.locked for p in parts)
        failed = sum(p.failed for p in parts)
        return _StorageOutcome(
            outcome=(STORAGE_LOCKED if locked else
                     STORAGE_FAILED if failed else STORAGE_DELETED),
            deleted=sum(p.deleted for p in parts), locked=locked, failed=failed,
            warnings=tuple(w for p in parts for w in p.warnings),
            warning_about=tuple(a for p in parts for a in p.warning_about),
            held=tuple(h for p in parts for h in p.held),
            gone=tuple(g for p in parts for g in p.gone),
            not_due=tuple(n for p in parts for n in p.not_due),
            deleted_ids=tuple(i for p in parts for i in p.deleted_ids),
            locked_ids=tuple(i for p in parts for i in p.locked_ids),
            failed_ids=tuple(i for p in parts for i in p.failed_ids))

    def _stone(self, result: PurgeResult, **fields) -> None:
        """Write a tombstone and say, on the result, which objects it
        records (`PurgeResult.stones`): an answer to a caller who may know
        of only some of them leaves out a tombstone that records none of
        theirs."""
        stone = self._tombstone(**fields)
        result.tombstones.append(stone)
        result.stones[stone] = frozenset(fields["ids"])

    def _evidence_tombstones(self, result: PurgeResult,
                             storage: "_StorageOutcome", *,
                             case_id: UUID | None, authority: str,
                             actor_id: UUID, rule: str,
                             approval_request_id: UUID | None = None,
                             ) -> None:
        """One evidence tombstone per storage outcome, each counting the exhibits that had it: DELETED, then
        LOCKED_UNTIL_RETENTION, then FAILED, and none for an outcome no exhibit had.

        Each exhibit is destroyed on its own answer, so a sweep can have some locks ended and some not (a lock
        runs a year from lodging, so exhibits lodged in a case's last year are still locked when it falls due).
        One tombstone carrying the worst outcome for the whole batch would record the destroyed exhibits as
        locked, and the refused ones would be counted again by the sweep that later destroys them."""
        for outcome, ids in ((STORAGE_DELETED, storage.deleted_ids),
                             (STORAGE_LOCKED, storage.locked_ids),
                             (STORAGE_FAILED, storage.failed_ids)):
            if ids:
                self._stone(
                    result, case_id=case_id, object_type="evidence",
                    ids=list(ids), authority=authority, actor_id=actor_id,
                    rule=rule, approval_request_id=approval_request_id,
                    storage_outcome=outcome)

    def purge_out_of_schedule(self, *, actor_id: UUID, authority: str,
                              approval_request_id: UUID,
                              case_id: UUID,
                              evidence_ids: list[UUID],
                              approver: LiftApprover | None = None) -> PurgeResult:
        """Destroy specific exhibits BEFORE their retention expires.

        docs/08 requires dual control for this, and `evidence.purge` is an unconditional four-eyes operation
        (decision 44). The approval is consumed INSIDE this transaction: split them and a crash leaves either a
        spent approval with nothing destroyed, or a destruction with a reusable approval still outstanding. The
        second is the bad direction.

        The colleague who approved it is judged again when it is spent, as a hold lift's is: `approver` is
        them as the route reads them now, and they must still hold evidence.purge on the case and be cleared
        for every exhibit as it stands under the purge's locks, or nothing is destroyed, the approval stays
        unspent and the refusal is audited (DUAL_CONTROL_APPLY_REFUSED) where the rollback cannot take it.
        None judges nobody and refuses.
        """
        from noctornal_api.approvals import ApprovalError, ApprovalService, record_out_of_band

        if not evidence_ids:
            raise RetentionError("nothing selected")
        if len(evidence_ids) > MAX_OUT_OF_SCHEDULE:
            raise RetentionError(
                f"an out-of-schedule purge names at most {MAX_OUT_OF_SCHEDULE} "
                f"exhibits, because their rows stay locked while each is "
                f"destroyed. Split the destruction into several approvals.")
        held = self._c.execute(
            """SELECT count(*) FROM core.evidence e
                 JOIN core."case" c ON c.id = e.case_id
                WHERE e.id = ANY(%s) AND (e.legal_hold OR c.legal_hold)""",
            (evidence_ids,)).fetchone()[0]
        if held:
            # Checked BEFORE the approval is consumed, so a refused purge
            # does not also burn somebody's signature.
            raise RetentionError(
                f"{held} of the selected exhibits are under legal hold. A "
                f"hold overrides all deletion, everywhere. Lift the hold "
                f"first: that takes a written reason from somebody cleared "
                f"for the exhibit, and it is audited.")

        payload = {"case_id": str(case_id),
                   "evidence_ids": sorted(str(e) for e in evidence_ids),
                   "authority": authority.strip()}
        result = PurgeResult()
        try:
            with self._c.transaction():
                # The order matters. The rows and their case are locked and the holds reread before any byte is
                # destroyed, and a hold that arrived since the check above refuses the whole purge. The approval
                # is checked and locked without an audit row, the bytes go, and the spend and the tombstone, the
                # only audited writes, come last: an audit row holds the chain's global lock to COMMIT, so
                # spending first would make every audited write in the deployment wait out the store deletes. The
                # spend still commits with the destruction, and cannot fail once its row is locked.
                signed = self._lock_approval(approval_request_id, actor_id=actor_id,
                                             operation="evidence.purge",
                                             case_id=case_id, payload=payload)
                # The approver, judged against every exhibit's labels as they stand under the locks the
                # destruction takes (case rows, then exhibit rows, each in id order, as the claim takes them),
                # before any byte goes.
                labels = self._exhibit_labels_locked(evidence_ids)
                refusal = _approver_refusal(
                    signed, approver,
                    approver is not None and len(labels) == len(set(evidence_ids))
                    and all(_ceiling_dominates(approver.ceiling, cls, comps)
                            for cls, comps in labels))
                if refusal:
                    raise _LiftRefused(refusal)
                storage = self._purge_evidence(evidence_ids, refuse_held=True,
                                               actor_id=actor_id,
                                               rule="out-of-schedule")
                ApprovalService(self._c).consume(
                    approval_request_id, actor_id=actor_id,
                    operation="evidence.purge", case_id=case_id,
                    payload=payload)
                # Every count and every warning about an exhibit is registered against it, so the route can
                # answer a caller over only the exhibits they may know of: a warning names the storage key,
                # which carries the exhibit's digest.
                if storage.gone:
                    gone = set(storage.gone)
                    result.count("skipped", [("evidence", i) for i in storage.gone])
                    result.warn_about(
                        lambda n, _u: (
                            f"{count_of(n, 'exhibit was', 'exhibits were')} "
                            f"already destroyed by another purge and "
                            f"{agree(n, 'was', 'were')} skipped."),
                        storage.gone)
                    evidence_ids = [i for i in evidence_ids if i not in gone]
                result.evidence_purged = len(evidence_ids)
                result.count("evidence_purged", evidence_ids)
                # Refusal counts, not the batch size -- and on the one path
                # that writes an out-of-schedule tombstone, which is the
                # most consequential record this module produces.
                result.storage_locked = storage.locked
                result.storage_failed = storage.failed
                result.storage_deleted = storage.deleted
                result.count("storage_deleted", storage.deleted_ids)
                result.count("storage_locked", storage.locked_ids)
                result.count("storage_failed", storage.failed_ids)
                if len(storage.warning_about) == len(storage.warnings):
                    for text, about in zip(storage.warnings,
                                           storage.warning_about, strict=True):
                        result.warn_about(text, (about,))
                else:
                    result.warnings.extend(storage.warnings)
                if storage.locked or storage.failed:
                    # THIS PATH HAS NO NEXT SWEEP. `_purge_evidence` leaves a refused row unmarked, and
                    # `purge_due` tells the operator it stays due so the sweep after the lock expires finishes
                    # the job. That is false here: `due()` gates evidence on `case.retention_until <= now`, and an
                    # out-of-schedule purge is by definition of exhibits whose retention has NOT expired. So a
                    # court-ordered early destruction refused by a COMPLIANCE lock must say that every byte
                    # remains, the row is visible and on no sweep, and the four-eyes approval is spent.
                    def kept_warning(kept: int, total: int) -> str:
                        one = kept == 1
                        return (
                            f"{kept} of "
                            f"{count_of(total, 'exhibit', 'exhibits')} "
                            f"still {'has its' if one else 'have their'} "
                            f"bytes in the object store, so "
                            f"{'that row is' if one else 'those rows are'} NOT "
                            f"marked purged. Unlike the scheduled sweep, nothing "
                            f"will retry {'it' if one else 'them'}: `due()` "
                            f"returns only evidence whose case retention has "
                            f"expired, and this purge is out of schedule, so "
                            f"{'that exhibit is' if one else 'those exhibits are'} "
                            f"not due and will not come back due when the lock "
                            f"lifts. "
                            f"The four-eyes approval has been CONSUMED and "
                            f"cannot be reused: a second attempt needs a new "
                            f"one. A tombstone recording the refusal was "
                            f"written. Do not report this as a completed "
                            f"destruction.")
                    result.warn_about(
                        kept_warning,
                        storage.locked_ids + storage.failed_ids, evidence_ids)
                if evidence_ids:
                    self._evidence_tombstones(
                        result, storage, case_id=case_id, authority=authority,
                        actor_id=actor_id, rule="out-of-schedule",
                        approval_request_id=approval_request_id)
        except _LiftRefused as refused:
            record_out_of_band(
                self._c, action="DUAL_CONTROL_APPLY_REFUSED", actor_id=actor_id,
                object_type="approval_request", object_id=approval_request_id,
                case_id=case_id,
                detail={"reason": refused.refusal, "operation": "evidence.purge",
                        "approved_by": str(approver.user_id) if approver else None})
            raise RetentionConflict(_PURGE_SECOND_PERSON_GONE) from None
        except ApprovalError as exc:
            raise RetentionError(str(exc)) from exc
        # The early destruction most likely to follow a court order says what Jira keeps too.
        self._jira_note(result, [case_id], actor_id=actor_id, dry_run=False)
        return result

    # -- internals ---------------------------------------------------------

    def _jira_note(self, result: PurgeResult, case_ids, *, actor_id: UUID,
                   dry_run: bool) -> None:
        """Jira issues outlive NocTORnal's retention. When the cases a purge touched have issues there, the purge
        says so (dry runs included) and a real purge records it."""
        from noctornal_api import jira
        note = jira.purge_note(self._c, case_ids, actor_id=actor_id, dry_run=dry_run)
        if note:
            result.warnings.append(note)

    def _exhibit_labels_locked(self, ids: list[UUID]) -> list[tuple[str, list[str]]]:
        """(classification, compartments) of each exhibit, read with its case row held FOR SHARE and its own
        row FOR UPDATE, in the order `_claim_for_destruction` takes them, so the labels cannot move before
        the caller's transaction ends. The exhibits' object locks come first, before any row lock (see
        `_claim_for_destruction`)."""
        wanted = sorted(set(ids))
        lock_exhibit_objects(self._c, wanted)
        self._c.execute(
            """SELECT c.id FROM core."case" c
                WHERE c.id IN (SELECT e.case_id FROM core.evidence e WHERE e.id = ANY(%s))
                ORDER BY c.id FOR SHARE""", (wanted,))
        return [(r[0], list(r[1] or [])) for r in self._c.execute(
            """SELECT classification::text, compartments FROM core.evidence
                WHERE id = ANY(%s) ORDER BY id FOR UPDATE""", (wanted,)).fetchall()]

    def _no_longer_due(self, record_ids, lookup_ids, result_ids, batch_ids,
                       sample_ids, as_of: datetime) -> set[UUID]:
        """Of the case-clocked items a sweep chose, those its case's retention date no longer makes due at
        `as_of`, read with the same predicates as `due()`. Called with the cases held FOR SHARE. A record keeps
        its own category clock, so a later case date leaves it due when that clock has run out; a sample is
        read here and again under its own row lock (`_purge_samples`)."""
        later: set[UUID] = set()
        if record_ids:
            later |= {r[0] for r in self._c.execute(
                """SELECT r.id FROM ingest.record r
                     JOIN core."case" c ON c.id = r.case_id
                    WHERE r.id = ANY(%s)
                      AND least(r.retain_until,
                                c.retention_until::timestamp AT TIME ZONE 'UTC') > %s""",
                (record_ids, as_of)).fetchall()}
        for ids, table in ((lookup_ids, "ingest.lookup"),
                           (result_ids, "ingest.lookup_result"),
                           (batch_ids, "ingest.lookup_batch"),
                           (sample_ids, "lab.sample")):
            if ids:
                later |= {r[0] for r in self._c.execute(
                    f"""SELECT x.id FROM {table} x JOIN core."case" c ON c.id = x.case_id
                         WHERE x.id = ANY(%s) AND c.retention_until > %s::date""",
                    (ids, as_of)).fetchall()}
        return later

    def _case_held_now(self, case_id: UUID) -> bool:
        """The case's legal hold, read under a share lock on its row: a hold written before this is seen, one
        written after waits for the caller's transaction to commit. Only inside a transaction."""
        row = self._c.execute(
            'SELECT legal_hold FROM core."case" WHERE id = %s FOR SHARE',
            (case_id,)).fetchone()
        return bool(row and row[0])

    def _lock_approval(self, request_id: UUID, *, actor_id: UUID,
                       operation: str, case_id: UUID | None,
                       payload: dict) -> _Signed:
        """An approval of `operation`, verified and locked FOR UPDATE without spending it, so nothing is
        destroyed or lifted on an approval that would then fail to spend, and no audit row (and so no chain
        lock) is written before the store deletes. A request that does not qualify is handed to `consume`,
        which refuses with its one sentence and records why on a connection of its own: this transaction has
        audited nothing yet. Returns who asked and who approved."""
        from noctornal_api.approvals import ApprovalService, payload_hash

        row = self._c.execute(
            """SELECT id, requested_by, decided_by, decided_at
                 FROM core.approval_request
                WHERE id = %s AND state = 'APPROVED' AND expires_at > now()
                  AND requested_by = %s AND operation = %s
                  AND case_id IS NOT DISTINCT FROM %s AND payload_hash = %s
                FOR UPDATE""",
            (request_id, actor_id, operation, case_id,
             payload_hash(operation, case_id, payload))).fetchone()
        if row is None:
            ApprovalService(self._c).consume(
                request_id, actor_id=actor_id, operation=operation,
                case_id=case_id, payload=payload)
            raise RetentionError("this approval cannot be used for this "
                                 "operation")
        return _Signed(id=row[0], requested_by=row[1], decided_by=row[2],
                       decided_at=row[3])

    def _purge_samples(self, sample_ids: list[UUID], *, authority: str,
                       actor_id: UUID, case_id: UUID | None,
                       result: PurgeResult, as_of: datetime) -> None:
        """An expired case's samples leave the working store the way this deployment disposes of a rejected
        sample (`NOCTORNAL_REJECTED_SAMPLE_DISPOSITION`: preserved under a legal hold by default, or destroyed),
        through `SampleService.reject`, the one path that disposes of a sample, which rereads every hold under
        the sample's row lock. Its refusal for a read-only case does not apply here: docs/11 names this purge as
        the way a closed case's material leaves. A sample that cannot be disposed of stays due and is named in a
        warning; one tombstone per disposition records the rest.

        The case's retention date is read again where the rejection checks the case's state, before anything
        moves and again under the sample's row lock (with the case row held FOR SHARE when the bytes are
        destroyed), so a date extended since the sweep keeps the sample."""
        from noctornal_api.samples import (
            DESTROY,
            SampleError,
            SampleService,
            rejected_sample_disposition,
        )

        class _NoLongerDue(SampleError):
            pass

        class _ForRetention(SampleService):
            def _refuse_if_case_read_only(self, sample_id):
                later = self._c.execute(
                    """SELECT 1 FROM lab.sample s JOIN core."case" c ON c.id = s.case_id
                        WHERE s.id = %s AND c.retention_until > %s::date""",
                    (sample_id, as_of)).fetchone()
                if later is not None:
                    raise _NoLongerDue("the case's retention date was extended")

        try:
            disposition = rejected_sample_disposition()
            if self._sample_stores is None:
                raise SampleError("no sample store is configured for this purge")
            storage, preservation = self._sample_stores()
        except Exception as exc:  # noqa: BLE001 - reported, and the samples stay due
            result.warn_about(
                # `exc` is unbound once this block ends, and the sentence is
                # said again later for a caller who may know of fewer.
                lambda n, _u, _why=str(exc): (
                    f"{count_of(n, 'sample', 'samples')} of this "
                    f"case {agree(n, 'is', 'are')} due and "
                    f"{agree(n, 'was', 'were')} not disposed of: "
                    f"{_why} {agree(n, 'It stays', 'They stay')} in "
                    f"the Lab and due, so the next purge tries again."),
                sample_ids)
            return
        service = _ForRetention(self._c, storage, preservation)
        reason = f"Retention purge under: {authority.strip()}"
        done: list[UUID] = []
        later: list[UUID] = []
        for sample_id in sample_ids:
            try:
                service.reject(sample_id, actor_id=actor_id, reason=reason,
                               purge_bytes=True)
            except _NoLongerDue:
                later.append(sample_id)
                continue
            except SampleError as exc:
                result.warn_about(
                    f"sample {sample_id} was not disposed of and stays due: "
                    f"{exc}", (sample_id,))
                continue
            done.append(sample_id)
        if later:
            result.count("skipped", [("sample", i) for i in later])
            result.warn_about(
                lambda n, _u: _no_longer_due_warning(n, _u, "sample", "samples"), later)
        result.samples_purged = len(done)
        result.count("samples_purged", done)
        if not done:
            return
        destroyed = disposition == DESTROY
        if not destroyed:
            result.warn_about(
                lambda n, _u: (
                    f"{count_of(n, 'sample was', 'samples were')} moved "
                    f"into the preservation store under a legal hold, as this "
                    f"deployment disposes of rejected samples: out of the Lab "
                    f"and no longer downloadable, but not destroyed."),
                done)
        self._stone(
            result, case_id=case_id, object_type="sample", ids=done,
            authority=authority, actor_id=actor_id,
            rule="case.retention_until",
            storage_outcome=STORAGE_DELETED if destroyed else STORAGE_NA)

    def _purge_lookups(self, result: PurgeResult, lookup_ids, result_ids, batch_ids,
                       *, case_id, authority: str, actor_id: UUID) -> None:
        """Lookups, answers and batches of an expired case. A lookup still waiting or queued is first cancelled,
        so an emptied row can never be sent; a SENDING row is left until it settles. Values, notes and bodies
        go; every row, fingerprint and attempt stays, with one tombstone per type."""
        if lookup_ids:
            self._c.execute(
                """UPDATE ingest.lookup SET state = 'CANCELLED', refusal = 'purged'
                    WHERE id = ANY(%s) AND state IN ('AWAITING_SIGNOFF', 'QUEUED')""",
                (lookup_ids,))
            done = self._c.execute(
                """UPDATE ingest.lookup
                      SET query_value = '',
                          authorisation_note = CASE WHEN authorisation_note IS NULL
                                                    THEN NULL ELSE '' END,
                          signoff_note = CASE WHEN signoff_note IS NULL THEN NULL
                                              ELSE '' END,
                          error_detail = NULL,
                          refusal = CASE WHEN refusal IS NULL THEN NULL
                                         ELSE 'purged' END,
                          purged_at = now()
                    WHERE id = ANY(%s) AND state <> 'SENDING' RETURNING id""",
                (lookup_ids,)).fetchall()
            ids = [r[0] for r in done]
            result.lookups_purged = len(ids)
            result.count("lookups_purged", ids)
            if ids:
                self._stone(
                    result, case_id=case_id, object_type="lookup", ids=ids,
                    authority=authority, actor_id=actor_id,
                    rule="case.retention_until", storage_outcome=STORAGE_NA)
        if result_ids:
            self._c.execute(
                """UPDATE ingest.lookup_result
                      SET raw_body = ''::bytea, summary = '{}'::jsonb,
                          interpret_error = NULL, purged_at = now()
                    WHERE id = ANY(%s)""", (result_ids,))
            result.lookup_results_purged = len(result_ids)
            result.count("lookup_results_purged", result_ids)
            self._stone(
                result, case_id=case_id, object_type="lookup_result",
                ids=result_ids, authority=authority, actor_id=actor_id,
                rule="case.retention_until", storage_outcome=STORAGE_NA)
        if batch_ids:
            self._c.execute(
                """UPDATE ingest.lookup_batch
                      SET note = '', cancel_reason = CASE WHEN cancel_reason IS NULL
                                                         THEN NULL ELSE '' END,
                          purged_at = now()
                    WHERE id = ANY(%s)""", (batch_ids,))
            result.lookup_batches_purged = len(batch_ids)
            result.count("lookup_batches_purged", batch_ids)
            self._stone(
                result, case_id=case_id, object_type="lookup_batch",
                ids=batch_ids, authority=authority, actor_id=actor_id,
                rule="case.retention_until", storage_outcome=STORAGE_NA)

    def _purge_evidence(self, ids: list[UUID], *,
                        refuse_held: bool = False, actor_id: UUID | None = None,
                        rule: str | None = None,
                        due_by: datetime | None = None) -> "_StorageOutcome":
        """Ask the object store, then mark ONLY the rows whose bytes went.

        ## The holds are reread under locks

        Each exhibit is locked FOR UPDATE, with its case FOR SHARE, and its holds are reread under those locks
        BEFORE its delete (`_claim_for_destruction`): a hold already written keeps its exhibit (returned in
        `held`, or the whole call refused when `refuse_held`), and a hold written later waits for this
        transaction and then finds the exhibit destroyed (`set_legal_hold` refuses a purged row; 0142 refuses it
        in the database too). The document leg does the same (decision 74). The transaction is the caller's:
        `purge_due` calls this once per exhibit (`_purge_evidence_each`), so a hold waits for one exhibit and not
        for the sweep, and the exhibit's mark is committed before the next is touched; `purge_out_of_schedule`
        calls it once for the whole batch, because the approval is spent with the destruction.

        ## Only confirmed rows are marked

        1. The store is asked through `delete_all_versions()`, which enumerates the versions and reports a
           refusal as a refusal. The evidence bucket is versioned (forced by `--with-lock`), so a keyless
           `delete()` inserts a delete marker and returns success with every version still retrievable by
           version id; it is used only for a store without `delete_all_versions` (the test stubs; nothing in
           production).

        2. A row marked purged on a REFUSAL would vanish from every read path and from `due()`, so nothing would
           retry it and the bytes would sit in the bucket forever under a tombstone saying
           LOCKED_UNTIL_RETENTION. So only a row whose object the store confirmed removed is marked. When the
           caller is `purge_due`, a refused or failed row stays due, and the sweep after the lock expires
           finishes the job and writes its own DELETED record. That is not true of `purge_out_of_schedule`:
           `due()` gates evidence on `case.retention_until <= now`, and that purge exists for exhibits whose
           retention has NOT expired, so a row it leaves unmarked is on no sweep, and that path says so in a
           warning of its own.

        The COUNTS are per EXHIBIT ROW, and are mapped, never `VersionedDeleteResult.outcome`: that property
        says DESTROYED / NOTHING_TO_DELETE, and the tombstone CHECK (migration 0032) takes only the `STORAGE_*`
        words in this module. A key with any locked version is locked (the exhibit is still readable, so
        nothing was destroyed for it however many other versions went); a key with nothing locked and nothing
        removed is failed, because a row that says an exhibit was written while the store has nothing is a
        disagreement to investigate, not a destruction to record; a key the store emptied is deleted, and only
        those rows are marked. Anything `delete_all_versions` raises is a failure it did not recognise as a
        lock, and is counted as one. Every row lands in exactly one counter, so the three add up to the batch.
        The version counts are kept in the warning that names the key they belong to.

        A store without `delete_all_versions` is asked through `delete()`, and its exception, if any, is
        classified by `_is_retention_refusal`.
        """
        if self._storage is None and ids:
            # REFUSE. NOT_APPLICABLE would be a lie for evidence. (`and ids`: with nothing to destroy there is
            # nothing to lie about, and a refusal for a no-op would be its own confusion.)
            #
            # `core.evidence.storage_key` is NOT NULL and `EvidenceService.ingest` commits a row only with its
            # bytes stored, so every exhibit HAS an object and the question always applies. Both governance
            # routers construct `RetentionService(conn)` with no storage, so returning STORAGE_NA would mark rows
            # `purged_at`, hide the exhibit from every read path, leave the bytes intact in MinIO, and have the
            # tombstone, the record designed to outlive the data, assert the object store was not applicable.
            #
            # NOT_APPLICABLE is correct for documents, ingest records and dead letters further down, whose
            # content is nulled in the database and never had an object.
            #
            # Refusing rather than degrading follows `ingest.py:_with_raw`, which 503s when the raw store is
            # missing instead of accepting bytes it will drop; here the cost would be a false record of
            # destruction rather than lost intake.
            raise RetentionError(
                "no evidence object store is configured, so the exhibit "
                "bytes cannot be destroyed. Refusing rather than marking "
                "the rows purged and writing a tombstone that says the "
                "material is gone while it is still in the bucket.")
        # Locked, then reread, before EACH exhibit is destroyed (see the
        # docstring): `rows` claims them one at a time, so the check and
        # the delete it permits sit under one lock.
        held_ids: list[UUID] = []
        gone_ids: list[UUID] = []
        not_due_ids: list[UUID] = []
        rows = self._claim_for_destruction(ids, refuse_held=refuse_held,
                                           held=held_ids, gone=gone_ids,
                                           due_by=due_by, not_due=not_due_ids)
        # COUNTED, not collapsed: a single verdict for the batch would record `storage_locked =
        # len(evidence_ids)`, so one refusal in a hundred and a hundred refusals would write the same number into
        # an append-only tombstone that cannot be corrected afterwards. A bare `except Exception` mapped to
        # LOCKED_UNTIL_RETENTION would also claim a retention lock for a connection reset; STORAGE_FAILED is for
        # that.
        deleted = locked = failed = 0
        destroyed_ids: list[UUID] = []
        locked_ids: list[UUID] = []
        failed_ids: list[UUID] = []
        warnings: list[str] = []
        # The exhibit each warning is about, in step with `warnings`.
        warned: list[UUID] = []
        for evidence_id, key in rows:
            if hasattr(self._storage, "delete_all_versions"):
                try:
                    r = self._storage.delete_all_versions(key)
                except Exception as exc:  # noqa: BLE001 - counted, not hidden
                    # Not a lock (the method returns those as a count) and not a deletion: an unrecognised
                    # refusal or a store that did not answer. The key is named because on the scheduled path the
                    # next sweep will retry it and somebody should know why; on the out-of-schedule path nothing
                    # will, which is why that caller adds a warning of its own.
                    failed += 1
                    failed_ids.append(evidence_id)
                    warned.append(evidence_id)
                    warnings.append(
                        f"object store refused storage_key {key!r} for a "
                        f"reason that is not a retention lock "
                        f"({type(exc).__name__}: {exc}); the row is not "
                        f"marked purged")
                    continue
                if r.versions_locked:
                    # Bytes remain, so this ROW is a refusal whatever else went: locked wins over removed, or an
                    # exhibit with one version removed and one refused would report `storage_deleted: 1` while
                    # its row stays unpurged and every byte stays readable.
                    #
                    # The VERSION counts go in a warning naming the key, not in a counter the router publishes
                    # next to a row count.
                    locked += 1
                    locked_ids.append(evidence_id)
                    warned.append(evidence_id)
                    warnings.append(
                        f"{r.versions_locked} of "
                        f"{count_of(r.versions_seen, 'version', 'versions')} "
                        f"of storage_key {key!r} "
                        f"{agree(r.versions_locked, 'is', 'are')} under a "
                        f"retention lock "
                        f"({r.versions_removed} removed); the exhibit's bytes "
                        f"remain, so nothing was destroyed for it and the row "
                        f"is not marked purged")
                    continue
                if r.versions_removed == 0:
                    failed += 1
                    failed_ids.append(evidence_id)
                    warned.append(evidence_id)
                    warnings.append(
                        f"no object found for storage_key {key!r}: the store "
                        f"holds no bytes under it "
                        f"({count_of(r.versions_seen, 'version', 'versions')} "
                        f"listed, "
                        f"{agree(r.versions_seen, 'not', 'none of them')} an "
                        f"object), so "
                        f"nothing was destroyed and the row is not marked "
                        f"purged. The database says an exhibit was written; "
                        f"the object store has nothing.")
                    continue
                # One row, one count. `deleted` is len(destroyed_ids) by
                # construction, which is what makes it the number of rows
                # this method marked `purged_at`.
                deleted += 1
                destroyed_ids.append(evidence_id)
                continue
            try:
                self._storage.delete(key)
            except Exception as exc:  # noqa: BLE001 - a refusal IS the answer
                if _is_retention_refusal(exc):
                    locked += 1
                    locked_ids.append(evidence_id)
                else:
                    failed += 1
                    failed_ids.append(evidence_id)
                continue
            deleted += 1
            destroyed_ids.append(evidence_id)
        if destroyed_ids:
            # ONLY these. A row marked purged while its bytes are in the bucket is the false record this method
            # exists to end. A row left unmarked is due again on the next SCHEDULED sweep;
            # `purge_out_of_schedule` has no such sweep behind it and warns instead, because `due()` never
            # returns an exhibit whose case retention has not expired.
            #
            # The row keeps what names it: its title, which the register and the custody trail call the
            # tombstone's exhibit by, and the hashes, size, media type and storage key that say what was
            # lodged. What it said goes with the bytes, in the same update: the description, the source
            # address and the extracted text, which a reader of the register or the search would otherwise
            # read from an exhibit the product reports destroyed. The vectors are the trigger's
            # (`evidence_vectors_follow` deletes them when `purged_at` moves). The full-text vector is
            # emptied in a statement of its own, because `evidence_tsv_update` rebuilds it from the title
            # whenever the description or the text changes, and would put the title and nothing else back
            # over a NULL set in the same update. Both run in the caller's transaction.
            self._c.execute(
                """UPDATE core.evidence
                      SET purged_at = now(), description = NULL, source_url = NULL,
                          extracted_text = NULL
                    WHERE id = ANY(%s)""", (destroyed_ids,))
            self._c.execute(
                "UPDATE core.evidence SET search_tsv = NULL "
                "WHERE id = ANY(%s) AND purged_at IS NOT NULL", (destroyed_ids,))
            if actor_id is not None:
                # The exhibit's own custody trail ends with its destruction, in the transaction that marks it, so
                # "who touched this exhibit, and when" says who destroyed it. The tombstone counts the batch;
                # this names the exhibit. Written after every delete, so the chain's lock is not held while the
                # store answers.
                self._c.execute(
                    """INSERT INTO core.evidence_custody
                           (evidence_id, action, actor_id, detail)
                       SELECT x, 'DESTROYED', %s, %s FROM unnest(%s::uuid[]) AS x""",
                    (actor_id, Json({"rule": rule,
                                     "storage_outcome": STORAGE_DELETED}),
                     destroyed_ids))
        if locked:
            outcome = STORAGE_LOCKED
        elif failed:
            outcome = STORAGE_FAILED
        else:
            outcome = STORAGE_DELETED
        return _StorageOutcome(outcome=outcome, deleted=deleted,
                               locked=locked, failed=failed,
                               warnings=tuple(warnings),
                               warning_about=tuple(warned),
                               held=tuple(held_ids),
                               gone=tuple(gone_ids),
                               not_due=tuple(not_due_ids),
                               deleted_ids=tuple(destroyed_ids),
                               locked_ids=tuple(locked_ids),
                               failed_ids=tuple(failed_ids))

    def _claim_for_destruction(self, ids: list[UUID], *, refuse_held: bool,
                               held: list, gone: list,
                               due_by: datetime | None = None,
                               not_due: list | None = None):
        """Yield `(id, storage_key)` for each exhibit that may be destroyed now, having locked it and its case
        and read its holds under those locks. The caller destroys what it is handed before asking for the next,
        so every delete is preceded by a read of the holds that nobody can change until the transaction ends: a
        hold already written is seen and keeps its exhibit, one written after waits for the transaction and then
        finds the exhibit destroyed (`set_legal_hold` refuses a purged row, and 0142 refuses it in the
        database).

        Scheduled sweep (`refuse_held` False): one exhibit at a time, in id order, each in a transaction of its
        own (`_purge_evidence_each`). A court order entered while the sweep is part way through lands at once on
        every exhibit the sweep has not reached; it waits only on the exhibit in flight. So does a case hold,
        which takes the case row FOR UPDATE: it is read by every exhibit after the one being destroyed.

        Out-of-schedule purge (`refuse_held` True): every row and case locked first, in the same order, and the
        whole batch refused if any of it came under a hold since the check that preceded the approval, so
        nothing is destroyed and the approval is not spent. Case rows before exhibit rows, each in id order, so
        two transactions never take them in opposite orders. `core.evidence.case_id` is fixed once lodged
        (0140), so reading it unlocked to find the cases is safe.

        `due_by`, the scheduled sweep's instant, also has the case's retention date read again under the same
        locks: an exhibit whose case's date was extended since `due()` chose it is no longer due, is appended
        to `not_due` and is not handed out. A case edit writes the case row, which is held FOR SHARE here, so
        a date already extended is read and one extended later waits for the exhibit in flight. The store's
        lock on the exhibit is lengthened only after the date commits (`EvidenceService.extend_locks`), so the
        date and not the lock is what keeps an exhibit whose old lock has run out. The out-of-schedule purge
        passes none: it destroys exhibits whose date has not come."""
        wanted = sorted(set(ids))
        batches = [wanted] if refuse_held else [[i] for i in wanted]
        for batch in batches:
            # The object lock before any row lock: a restore holds it while it writes the store and then takes
            # the row, so a destruction that held the row and waited for the lock would wait on the restore
            # while the restore waited on it. Once the lock is ours no restore is between its read of the row
            # and its put, and one that starts waits until this transaction ends and then finds the exhibit
            # purged, or still held by the store's lock.
            lock_exhibit_objects(self._c, batch)
            self._c.execute(
                """SELECT c.id FROM core."case" c
                    WHERE c.id IN (SELECT e.case_id FROM core.evidence e
                                    WHERE e.id = ANY(%s))
                    ORDER BY c.id FOR SHARE""", (batch,))
            self._c.execute(
                "SELECT id FROM core.evidence WHERE id = ANY(%s) "
                "ORDER BY id FOR UPDATE", (batch,))
            current = self._c.execute(
                """SELECT e.id, e.storage_key, e.purged_at IS NOT NULL,
                          e.legal_hold OR c.legal_hold,
                          %s::timestamptz IS NULL OR c.retention_until <= %s::date
                     FROM core.evidence e JOIN core."case" c ON c.id = e.case_id
                    WHERE e.id = ANY(%s) ORDER BY e.id""",
                (due_by, due_by, batch)).fetchall()
            gone.extend(r[0] for r in current if r[2])
            held.extend(r[0] for r in current if r[3] and not r[2])
            if not_due is not None:
                not_due.extend(r[0] for r in current
                               if not r[2] and not r[3] and not r[4])
            if held and refuse_held:
                raise RetentionError(
                    f"{len(held)} of the selected exhibits came under a legal "
                    f"hold since this purge was checked. A hold "
                    f"overrides all deletion: nothing was destroyed and the "
                    f"approval was not spent.")
            for r in current:
                if not r[2] and not r[3] and r[4]:
                    yield r[0], r[1]

    # -- collected documents (docs/00 decision 74) --------------

    def _held_document_count(self, now: datetime) -> int:
        """Due documents that a hold keeps, counted on their own rather than
        from the LIMITed due list, so a backlog of held documents is
        reported in full and cannot hide in the limit."""
        return self._c.execute(
            f"""SELECT count(*) FROM collect.document d
                 WHERE d.purged_at IS NULL AND d.retain_until IS NOT NULL
                   AND d.retain_until <= %s
                   AND ({_DOCUMENT_HELD_SQL}) IS NOT NULL""",
            (now,)).fetchone()[0]

    def document_backlog(self, as_of: datetime | None = None
                         ) -> tuple[int, int, datetime | None]:
        """(collected documents past their clock, how many of those no hold keeps, the oldest deadline among
        those), counts and a date only.

        The hold is `_DOCUMENT_HELD_SQL`, the one predicate `due()` and the purge's recheck read, so what the
        sweep's dry run and the readiness row report is what the sweep would act on: a second statement of the
        rule could drift from it. Uncapped on purpose (a LIMITed list would hide a backlog in its limit); the
        predicate is evaluated only for rows already past their clock, so a deployment with nothing due pays for
        one index range scan."""
        now = as_of or datetime.now(timezone.utc)
        row = self._c.execute(
            f"""SELECT count(*), count(*) FILTER (WHERE held.reason IS NULL),
                       min(d.retain_until) FILTER (WHERE held.reason IS NULL)
                  FROM collect.document d
                  CROSS JOIN LATERAL (SELECT {_DOCUMENT_HELD_SQL} AS reason) held
                 WHERE d.purged_at IS NULL AND d.retain_until IS NOT NULL
                   AND d.retain_until <= %s""", (now,)).fetchone()
        return int(row[0]), int(row[1]), row[2]

    def unattached_backlog(self, as_of: datetime | None = None
                           ) -> tuple[int, int, datetime | None]:
        """(dead letters past their clock, ingest records attached to no case past theirs, the oldest deadline
        of the two), counts and a date only.

        The other half of what the deployment-wide sweep reaches. Neither can be held (a case hold reaches a
        record only through its case, and a dead letter has none), so every one counted here is one a sweep
        would destroy. Counted by the predicates `due` selects them with, on the connection this service runs
        on, uncapped for the reason `document_backlog` gives."""
        now = as_of or datetime.now(timezone.utc)
        row = self._c.execute(
            """SELECT (SELECT count(*) FROM ingest.dead_letter dl
                        WHERE dl.purged_at IS NULL
                          AND dl.retain_until IS NOT NULL
                          AND dl.retain_until <= %(now)s),
                      (SELECT count(*) FROM ingest.record r
                        WHERE r.purged_at IS NULL AND r.case_id IS NULL
                          AND r.retain_until IS NOT NULL
                          AND r.retain_until <= %(now)s),
                      least((SELECT min(dl.retain_until) FROM ingest.dead_letter dl
                              WHERE dl.purged_at IS NULL
                                AND dl.retain_until IS NOT NULL
                                AND dl.retain_until <= %(now)s),
                            (SELECT min(r.retain_until) FROM ingest.record r
                              WHERE r.purged_at IS NULL AND r.case_id IS NULL
                                AND r.retain_until IS NOT NULL
                                AND r.retain_until <= %(now)s))""",
            {"now": now}).fetchone()
        return int(row[0]), int(row[1]), row[2]

    def _purge_documents(self, ids: list[UUID], *, authority: str,
                         actor_id: UUID, result: "PurgeResult") -> None:
        """The document leg, inside purge_due's transaction.

        (a) EVERY version of every candidate is locked FOR UPDATE, the mode
        that conflicts with the key-share lock a new citation's foreign key
        takes on the version it cites (FOR NO KEY UPDATE does not), then the
        cases citing any of them FOR SHARE, so a hold placed on a document
        or on a citing case, or a new citation of any version, waits for
        this transaction and a purge cannot race a hold; (b) the hold is
        rechecked under those locks and anything now held is kept; (c) raw
        markup is deleted with its document unless another unpurged
        document still names the object or a collector is attaching it to one
        (`rawstore.raw_key_lock`), a failed delete keeps the document
        (it stays due) and names the key, and raw markup due with no store
        configured is refused rather than recorded as destroyed; (d) the row
        survives with its content, digest, title, address and author
        identities emptied; (e) every registered side table is scrubbed;
        (f) identity watch matches are scrubbed; (g) the tombstone names
        only what was purged and what happened to its markup."""
        versions = self._c.execute(
            """SELECT v.id FROM collect.document v
                WHERE EXISTS (
                        SELECT 1 FROM collect.document d
                         WHERE d.id = ANY(%s)
                           AND ((d.external_id IS NULL AND v.id = d.id)
                                OR (d.external_id IS NOT NULL
                                    AND v.source_id = d.source_id
                                    AND v.external_id = d.external_id)))
                ORDER BY v.id FOR UPDATE""", (ids,)).fetchall()
        version_ids = [r[0] for r in versions]
        self._c.execute(
            f"""SELECT k.id FROM core."case" k
                 WHERE k.id IN (SELECT c.case_id FROM ({_citations_sql()}) c
                                 WHERE c.document_id = ANY(%s))
                 ORDER BY k.id FOR SHARE""", (version_ids,))
        unheld = [r[0] for r in self._c.execute(
            f"""SELECT d.id FROM collect.document d
                 WHERE d.id = ANY(%s) AND d.purged_at IS NULL
                   AND ({_DOCUMENT_HELD_SQL}) IS NULL""", (ids,)).fetchall()]
        kept = len(ids) - len(unheld)
        if kept:
            result.held_back += kept
            result.warnings.append(
                f"{count_of(kept, 'collected document', 'collected documents')} "
                f"came under a legal hold between the sweep and the purge and "
                f"{agree(kept, 'was', 'were')} kept.")
        keys = self._c.execute(
            """SELECT d.id, d.body_html_key FROM collect.document d
                WHERE d.id = ANY(%s) AND d.body_html_key IS NOT NULL""",
            (unheld,)).fetchall()
        failed_ids: set[UUID] = set()
        deleted_ids: set[UUID] = set()
        shared = 0
        attaching = 0
        if keys and self._document_raw is None:
            raise RetentionError(_NO_DOCUMENT_RAW_STORE)
        for document_id, key in keys:
            # The key is held from the existence check to the delete's answer. The check reads committed
            # rows, so it cannot see a document a collector has inserted and not yet committed, and the
            # collector puts the object before it names the key: without the lock the delete takes the
            # object the new document is about to name. A collector in flight holds the same lock to the end
            # of its transaction, so a key this cannot have is one being attached right now, and is kept.
            # Session scoped, and given back as soon as the delete has answered. Nothing else waits on a
            # lock while it is held (the check is a plain read), so a collector's wait on it is only the
            # length of one object delete, and a lock held to the end of this transaction, which goes on
            # to write the audit chain, would be the opening for a deadlock with a collector's.
            if not self._claim_raw_key(key):
                attaching += 1
                continue
            try:
                still = self._c.execute(
                    """SELECT 1 FROM collect.document d
                        WHERE d.body_html_key = %s AND d.purged_at IS NULL
                          AND NOT (d.id = ANY(%s)) LIMIT 1""",
                    (key, unheld)).fetchone()
                if still is not None:
                    shared += 1
                    continue
                try:
                    self._document_raw.delete(key)
                    deleted_ids.add(document_id)
                except Exception as exc:  # noqa: BLE001 - counted, and the row kept
                    failed_ids.add(document_id)
                    result.warnings.append(
                        f"the object store refused to delete collected markup "
                        f"{key!r} ({type(exc).__name__}); its document is not "
                        f"marked purged and stays due, so the next sweep retries.")
            finally:
                self._release_raw_key(key)
        if shared:
            result.warnings.append(
                f"{count_of(shared, 'markup object is', 'markup objects are')} "
                f"still used by other documents and "
                f"{agree(shared, 'was', 'were')} kept.")
        if attaching:
            result.warnings.append(
                f"{count_of(attaching, 'markup object is', 'markup objects are')} "
                f"being attached to a document that collection is storing and "
                f"{agree(attaching, 'was', 'were')} kept.")
        targets = [i for i in unheld if i not in failed_ids]
        if not targets:
            return
        purged = [r[0] for r in self._c.execute(
            """UPDATE collect.document
                  SET purged_at = now(),
                      content_sha256 = sha256(convert_to('purged:' || id::text, 'UTF8')),
                      body_text = '', title = NULL, external_url = NULL,
                      author_handle = NULL, author_uid = NULL,
                      body_html_key = NULL, search_tsv = NULL
                WHERE id = ANY(%s) AND purged_at IS NULL
            RETURNING id""", (targets,)).fetchall()]
        if not purged:
            return
        for statement in DOCUMENT_PURGE_SCRUBS.values():
            if statement.lstrip().upper().startswith("HOLDS NO PERSONAL DATA"):
                continue
            self._c.execute(statement, {"ids": purged})
        self._c.execute(
            """UPDATE collect.watch_hit h
                  SET matched_on = (
                        SELECT coalesce(jsonb_agg(
                                 CASE WHEN e.v ~ '^(keyword|selector|regex|signature_keyword|signature_selector|signature_regex|chat):'
                                      THEN to_jsonb(e.v)
                                      ELSE to_jsonb(split_part(e.v, ':', 1)
                                                    || ':[purged]') END
                                 ORDER BY e.o), '[]'::jsonb)
                          FROM jsonb_array_elements_text(h.matched_on)
                               WITH ORDINALITY AS e(v, o))
                WHERE h.document_id = ANY(%s)
                  AND jsonb_typeof(h.matched_on) = 'array'""", (purged,))
        result.documents_purged += len(purged)
        # One tombstone per outcome, as for exhibits: a refused sibling is not purged and so is in neither, and
        # a document whose markup is shared or absent had no object of its own to destroy.
        removed = [i for i in purged if i in deleted_ids]
        no_object = [i for i in purged if i not in deleted_ids]
        for outcome, stone_ids in ((STORAGE_DELETED, removed),
                                   (STORAGE_NA, no_object)):
            if stone_ids:
                self._stone(
                    result, case_id=None, object_type="document",
                    ids=stone_ids, authority=authority, actor_id=actor_id,
                    rule="retention_rule", storage_outcome=outcome)

    def _claim_raw_key(self, key: str) -> bool:
        """Take the advisory lock a raw-markup key's two parties share, or say a collector has it. Never
        waits: a purge that waited on a collector would hold its document locks for the length of the
        collector's transaction."""
        from noctornal_api.rawstore import raw_key_lock
        return bool(self._c.execute(
            "SELECT pg_try_advisory_lock(hashtextextended(%s, 0))",
            (raw_key_lock(key),)).fetchone()[0])

    def _release_raw_key(self, key: str) -> None:
        """Give the key back. Guarded because this is SQL in a `finally`: when the connection is what
        failed, an error from here would replace the one unwinding through it, and a session lock lives and
        dies with its session, so a connection too broken to run this has already released it."""
        from noctornal_api.rawstore import raw_key_lock
        try:
            self._c.execute("SELECT pg_advisory_unlock(hashtextextended(%s, 0))",
                            (raw_key_lock(key),))
        except Exception:  # noqa: BLE001 - must not mask the real failure
            log.warning("advisory unlock failed for a collected markup key; if the connection is "
                        "still usable the lock is stranded until this process exits", exc_info=True)

    def set_document_legal_hold(self, document_id: UUID, *, actor_id: UUID,
                                on: bool, reason: str | None, clearance: str,
                                compartments: frozenset[str] = frozenset(),
                                approval_request_id: UUID | None = None,
                                approver: LiftApprover | None = None) -> dict:
        """A hold a person places on a collected document, and every earlier version of it. The named document
        must be unpurged and within the caller's labels, on its own label, its source's and its compartments, or
        it is RetentionNotFound (a 404 indistinguishable from a missing id): a document the caller may not see is
        not merely hidden but unholdable. When any version is above the caller, nothing is written (409): labels
        gate writes too. Placing OR lifting needs a reason, and the audit keeps the prior reason and placer.

        Every version is locked FOR UPDATE, in the purge's order, BEFORE the named document is read and before
        anything is written. A hold that waited on a purge's version locks would otherwise write, and report, a
        hold on the row the purge had just destroyed. Read after the wait, a destroyed document is the same 404
        as a missing one, and only unpurged versions are written or counted.

        Placing is one person's act. Lifting takes two (decision 229): the lifter spends a
        `legal_hold.lift_document` approval raised against the versions held as they stand, and `approver`, the
        colleague who approved it, must still hold retention.manage and collection.read and still be cleared for
        every version and the source (`_lift_document_hold`)."""
        reason = (reason or "").strip()
        if len(reason) < 5:
            raise RetentionError(
                "a legal hold has to say what it rests on: a hold nobody can "
                "attribute is a hold nobody can lift")
        held = sorted(compartments)
        if not on:
            return self._lift_document_hold(
                document_id, actor_id=actor_id, reason=reason, clearance=clearance,
                held=held, approval_request_id=approval_request_id, approver=approver)
        with self._c.transaction():
            return self._document_hold_locked(
                document_id, actor_id=actor_id, reason=reason,
                clearance=clearance, held=held)

    def _document_chain_locked(self, document_id: UUID, *, clearance: str,
                               held: list[str]) -> tuple:
        """Every version of a document locked, and the caller's labels checked against the named document, its
        source and every version (`set_document_legal_hold`): RetentionNotFound for a document they may not
        see, RetentionConflict for a version above them. Returns (source_id, external_id, prior_on,
        prior_reason, prior_placed_by) of the named document."""
        # The versions this caller could write, locked: the compartments are the reader's, and a version outside
        # them is left unlocked because the count below refuses the whole write over it. Nothing is returned from
        # here; the label checks below decide what the caller is told.
        self._c.execute(
            """SELECT v.id FROM collect.document v
                WHERE v.compartments <@ %(held)s::text[]
                  AND (v.id = %(id)s
                       OR EXISTS (SELECT 1 FROM collect.document d
                                   WHERE d.id = %(id)s
                                     AND d.external_id IS NOT NULL
                                     AND d.compartments <@ %(held)s::text[]
                                     AND v.source_id = d.source_id
                                     AND v.external_id = d.external_id))
                ORDER BY v.id FOR UPDATE""", {"id": document_id, "held": held})
        row = self._c.execute(
            """SELECT d.id, d.source_id, d.external_id, d.legal_hold,
                      d.legal_hold_reason, d.legal_hold_by
                 FROM collect.document d
                 JOIN collect.source s ON s.id = d.source_id
                WHERE d.id = %s AND d.purged_at IS NULL
                  AND d.classification <= %s::core.tlp
                  AND s.classification <= %s::core.tlp
                  AND d.compartments <@ %s::text[]
                  AND s.compartments <@ %s::text[]""",
            (document_id, clearance, clearance, held, held)).fetchone()
        if row is None:
            raise RetentionNotFound(
                "no such document, or it is above your clearance")
        _id, source_id, external_id, prior_on, prior_reason, prior_by = row
        counts = self._c.execute(
            """SELECT count(*),
                      count(*) FILTER (WHERE v.classification <= %s::core.tlp
                                         AND v.compartments <@ %s::text[])
                 FROM collect.document v
                WHERE v.purged_at IS NULL
                  AND ((%s::text IS NULL AND v.id = %s)
                       OR (%s::text IS NOT NULL AND v.source_id = %s
                           AND v.external_id = %s))""",
            (clearance, held, external_id, document_id, external_id,
             source_id, external_id)).fetchone()
        if counts[0] != counts[1]:
            raise RetentionConflict(
                "An earlier version of this document is above your clearance, "
                "so somebody cleared for it places or lifts the hold.")
        return source_id, external_id, prior_on, prior_reason, prior_by

    def _document_hold_locked(self, document_id: UUID, *, actor_id: UUID,
                              reason: str, clearance: str,
                              held: list[str]) -> dict:
        """A document's hold placed on every live version within the caller's labels (all of them, once
        `_document_chain_locked` has refused a version above the caller)."""
        source_id, external_id, prior_on, prior_reason, prior_by = (
            self._document_chain_locked(document_id, clearance=clearance, held=held))
        written = self._c.execute(
            """UPDATE collect.document v
                  SET legal_hold = true, legal_hold_reason = %s, legal_hold_by = %s
                WHERE ((%s::text IS NULL AND v.id = %s)
                       OR (%s::text IS NOT NULL AND v.source_id = %s
                           AND v.external_id = %s))
                  AND v.purged_at IS NULL
                  AND v.classification <= %s::core.tlp
                  AND v.compartments <@ %s::text[]""",
            (reason, actor_id, external_id, document_id, external_id, source_id,
             external_id, clearance, held)).rowcount
        self._audit_document(actor_id, "LEGAL_HOLD_APPLIED", document_id, {
            "document_id": str(document_id), "versions": written, "reason": reason,
            "prior_reason": prior_reason,
            "prior_placed_by": str(prior_by) if prior_by else None,
            "prior_on": bool(prior_on)})
        return {"document_id": str(document_id), "legal_hold": True,
                "legal_hold_reason": reason, "versions": written}

    def _held_versions(self, document_id: UUID, source_id: UUID,
                       external_id: str | None) -> dict[str, int]:
        """{version id: hold epoch} of the live versions of a document under a hold of their own, read under
        the chain's locks: what a lift releases, and what its approval is bound to."""
        return {str(r[0]): int(r[1]) for r in self._c.execute(
            """SELECT v.id, v.legal_hold_epoch FROM collect.document v
                WHERE ((%s::text IS NULL AND v.id = %s)
                       OR (%s::text IS NOT NULL AND v.source_id = %s
                           AND v.external_id = %s))
                  AND v.purged_at IS NULL AND v.legal_hold
                ORDER BY v.id""",
            (external_id, document_id, external_id, source_id, external_id)).fetchall()}

    def _lift_document_hold(self, document_id: UUID, *, actor_id: UUID, reason: str,
                            clearance: str, held: list[str],
                            approval_request_id: UUID | None,
                            approver: LiftApprover | None) -> dict:
        """The lift of a document's hold, in one transaction, as an exhibit's is (`_lift_exhibit_hold`): every
        version locked and the lifter's labels checked as for placing, the approval checked and locked for the
        versions held as they stand (their ids and epochs), the colleague who approved it judged against every
        version and the source as they are now, then the approval consumed, the hold written off every held
        version and the lift audited with who asked and who approved. A refusal rolls the transaction back,
        leaves the approval unspent and is recorded afterwards as LEGAL_HOLD_LIFT_REFUSED (DENIED, stage
        `spend`). The database refuses the write without the approval as well (migration
        document_hold_lift_two_people)."""
        from noctornal_api.approvals import (
            LIFT_DOCUMENT,
            ApprovalError,
            ApprovalService,
            lift_document_payload,
        )

        try:
            with self._c.transaction():
                source_id, external_id, _on, prior_reason, prior_by = (
                    self._document_chain_locked(document_id, clearance=clearance,
                                                held=held))
                versions = self._held_versions(document_id, source_id, external_id)
                if not versions:
                    raise RetentionConflict(_NOT_HELD_DOCUMENT)
                if approval_request_id is None:
                    raise _LiftRefused("no_approval")
                payload = lift_document_payload(document_id, versions)
                signed = self._lock_approval(
                    approval_request_id, actor_id=actor_id, operation=LIFT_DOCUMENT,
                    case_id=None, payload=payload)
                refusal = _approver_refusal(
                    signed, approver,
                    approver is not None
                    and self.document_chain_within(document_id, approver.document_ceiling))
                if refusal:
                    raise _LiftRefused(refusal)
                ApprovalService(self._c).consume(
                    approval_request_id, actor_id=actor_id,
                    operation="legal_hold.lift_document", case_id=None,
                    payload=payload)
                written = self._c.execute(
                    """UPDATE collect.document
                          SET legal_hold = false, legal_hold_reason = NULL,
                              legal_hold_by = %s
                        WHERE id = ANY(%s::uuid[])""",
                    (actor_id, sorted(versions))).rowcount
                self._audit_document(actor_id, "LEGAL_HOLD_LIFTED", document_id, {
                    "document_id": str(document_id), "versions": written,
                    "reason": reason, "prior_reason": prior_reason,
                    "prior_placed_by": str(prior_by) if prior_by else None,
                    "prior_on": True, **signed.detail()})
        except _LiftRefused as refused:
            self._lift_refused(None, actor_id, reason, refused.refusal,
                               object_type="document", object_id=document_id,
                               approval_request_id=approval_request_id)
            if refused.refusal == "no_approval":
                raise RetentionError(LIFT_TAKES_TWO) from None
            raise RetentionConflict(_SECOND_PERSON_GONE) from None
        except ApprovalError as exc:
            self._lift_refused(None, actor_id, reason, "approval_unusable",
                               object_type="document", object_id=document_id,
                               approval_request_id=approval_request_id)
            raise RetentionConflict(str(exc)) from exc
        return {"document_id": str(document_id), "legal_hold": False,
                "legal_hold_reason": None, "versions": written}

    def document_lift_request(self, document_id: UUID, *, clearance: str,
                              compartments: frozenset[str] = frozenset()) -> dict:
        """What a request for a document lift's second signature is raised against (decision 229): its
        payload (the document and every held version's epoch) and the labels of every version and the source,
        which the signers' notice is labelled at. Only somebody who could lift the hold may ask, so the
        requester's labels are checked as the hold's own route checks them: RetentionNotFound for a document
        they may not see, RetentionConflict for a version above them or for nothing held."""
        from noctornal_api.approvals import lift_document_payload

        held = sorted(compartments)
        with self._c.transaction():
            source_id, external_id, *_prior = self._document_chain_locked(
                document_id, clearance=clearance, held=held)
            versions = self._held_versions(document_id, source_id, external_id)
        if not versions:
            raise RetentionConflict(_NOT_HELD_DOCUMENT)
        classification, labels = self.document_chain_labels(document_id)
        return {"payload": lift_document_payload(document_id, versions),
                "classification": classification, "compartments": labels}

    def document_held_versions(self, document_id) -> dict[str, int]:
        """{version id: hold epoch} of every live version of a document under a hold of its own, read
        without locking: what a request to lift its hold as it stands would be bound to."""
        row = self._c.execute(
            "SELECT source_id, external_id FROM collect.document WHERE id = %s",
            (document_id,)).fetchone()
        return {} if row is None else self._held_versions(document_id, row[0], row[1])

    def document_chain_labels(self, document_id: UUID) -> tuple[str | None, list[str]]:
        """The highest classification, and every compartment, of a document's live versions and its source
        (`document_chain_sql`)."""
        row = self._c.execute(
            f"""WITH m AS ({document_chain_sql('%(d)s')})
                SELECT (SELECT max(m.classification)::text FROM m),
                       ARRAY(SELECT DISTINCT x FROM m, unnest(m.compartments) AS x
                              ORDER BY x)""", {"d": document_id}).fetchone()
        return row[0], list(row[1] or [])

    def document_chain_within(self, document_id: UUID, ceiling: tuple | None) -> bool:
        """Whether a (clearance, compartments) ceiling admits every live version of a document and its
        source (`document_chain_sql`). No ceiling, an unreadable one or a document that is not there admits
        nothing: it fails closed."""
        if ceiling is None:
            return False
        clearance, held = _ceiling_parts(ceiling)
        row = self._c.execute(
            f"""SELECT count(*),
                       count(*) FILTER (WHERE m.classification > %(l)s::core.tlp
                                           OR NOT m.compartments <@ %(h)s::text[])
                  FROM ({document_chain_sql('%(d)s')}) m""",
            {"d": document_id, "l": clearance, "h": held}).fetchone()
        return row[0] > 0 and row[1] == 0

    def _audit_document(self, actor_id: UUID, action: str, document_id: UUID,
                        detail: dict) -> None:
        """A document hold's audit row: no case, the document as its object."""
        self._c.execute(
            """INSERT INTO audit.event
                   (actor_id, actor_kind, action, object_type, object_id, detail)
               VALUES (%s, 'USER', %s, 'document', %s, %s)""",
            (actor_id, action, document_id, Json(detail)))

    def _tombstone(self, *, case_id: UUID | None, object_type: str,
                   ids: list[UUID], authority: str, actor_id: UUID,
                   rule: str | None, storage_outcome: str,
                   approval_request_id: UUID | None = None) -> UUID:
        row = self._c.execute(
            """INSERT INTO core.purge_tombstone
                   (case_id, object_type, object_count, rule, authority,
                    approval_request_id, purged_by, storage_outcome, detail)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
               RETURNING id""",
            (case_id, object_type, len(ids), rule, authority.strip(),
             approval_request_id, actor_id, storage_outcome,
             # Counts and shape only. A tombstone that quoted what it
             # destroyed would be a copy of it.
             Json({"object_count": len(ids)}))).fetchone()
        self._audit(case_id, actor_id, "PURGE_EXECUTED", {
            "object_type": object_type, "count": len(ids), "rule": rule,
            "authority": authority.strip(), "storage_outcome": storage_outcome,
        })
        return row[0]

    def tombstones(self, case_id: UUID | None = None,
                   limit: int = 100) -> list[dict]:
        """The record of destruction. Readable long after the data is not."""
        if case_id is None:
            rows = self._c.execute(
                """SELECT id, case_id, object_type, object_count, rule,
                          authority, purged_by, purged_at, storage_outcome
                     FROM core.purge_tombstone
                    ORDER BY purged_at DESC LIMIT %s""", (limit,)).fetchall()
        else:
            rows = self._c.execute(
                """SELECT id, case_id, object_type, object_count, rule,
                          authority, purged_by, purged_at, storage_outcome
                     FROM core.purge_tombstone WHERE case_id = %s
                    ORDER BY purged_at DESC LIMIT %s""",
                (case_id, limit)).fetchall()
        return [{"id": str(r[0]),
                 "case_id": str(r[1]) if r[1] else None,
                 "object_type": r[2], "object_count": r[3], "rule": r[4],
                 "authority": r[5], "purged_by": str(r[6]),
                 "purged_at": r[7].isoformat(), "storage_outcome": r[8]}
                for r in rows]

    def set_legal_hold(self, evidence_id: UUID, *, actor_id: UUID,
                       on: bool, reason: str | None,
                       approval_request_id: UUID | None = None,
                       approver: LiftApprover | None = None) -> None:
        """A hold overrides all deletion, everywhere. Lifting one is as consequential as applying one, since it
        is what makes a later purge lawful, so both need a reason, as a document hold does, and the audit keeps
        the reason it replaces. Placing is one person's act, above the placer's own labels too (decision 144).

        Lifting takes two people (decision 229): the requester, whom the route gates on the exhibit's labels,
        spends a `legal_hold.lift_exhibit` approval raised against the hold as it stands, and `approver`, the
        colleague who approved it, must still be active, still hold retention.manage and still be cleared for
        the exhibit (`_lift_exhibit_hold`).

        The row is locked first, so a hold sent while a purge holds the row waits for it, and a destroyed
        exhibit is refused rather than reported held."""
        reason = (reason or "").strip()
        if len(reason) < 5:
            raise RetentionError(
                "a legal hold has to say what it rests on, placed or lifted: "
                "a hold nobody can attribute is a hold nobody can lift, and "
                "a lift nobody can attribute makes a purge nobody can defend")
        if not on:
            self._lift_exhibit_hold(evidence_id, actor_id=actor_id, reason=reason,
                                    approval_request_id=approval_request_id,
                                    approver=approver)
            return
        with self._c.transaction():
            prior = self._c.execute(
                """SELECT case_id, legal_hold, legal_hold_reason
                     FROM core.evidence WHERE id = %s FOR UPDATE""",
                (evidence_id,)).fetchone()
            cur = self._c.execute(
                "UPDATE core.evidence SET legal_hold = true, legal_hold_reason = %s "
                "WHERE id = %s AND purged_at IS NULL",
                (reason, evidence_id))
            # A hold that changed no row is refused, never audited as applied. Under row-level security a blind
            # UPDATE on a row the connection cannot see changes nothing and reports nothing; this check keeps
            # "held" from being said of an exhibit that is not, or that a purge has destroyed.
            if cur.rowcount != 1:
                raise RetentionError(
                    "no such exhibit, or it has been destroyed, so no legal "
                    "hold was placed or lifted")
            # `object_id` names the exhibit: `/audit/events` does not return `detail`, so an officer reading the
            # log could not otherwise tell which exhibit was held.
            self._audit(prior[0], actor_id, "LEGAL_HOLD_APPLIED",
                        {"evidence_id": str(evidence_id), "reason": reason,
                         "prior_on": bool(prior[1]),
                         "prior_reason": prior[2]},
                        object_type="evidence", object_id=evidence_id)

    def _lift_exhibit_hold(self, evidence_id: UUID, *, actor_id: UUID, reason: str,
                           approval_request_id: UUID | None,
                           approver: LiftApprover | None) -> None:
        """The lift of an exhibit's hold, in one transaction: the row locked FOR UPDATE, the approval checked
        and locked for the hold as it stands (its epoch), the approver judged against the exhibit's labels as
        they are now, then the approval consumed, the row written and the lift audited with who asked and who
        approved. Nothing calls out of the database in between, so the spend is the transaction's first audited
        write and a refused consume is recorded on a connection of its own (approvals.py, the out-of-band rule).

        A refusal rolls the transaction back, so the approval stays unspent, and is recorded afterwards as
        LEGAL_HOLD_LIFT_REFUSED (DENIED, stage `spend`), so the record of the attempt survives the rollback.
        The database refuses the write without the approval as well (migration exhibit_hold_lift_two_people)."""
        from noctornal_api.approvals import (
            LIFT_EXHIBIT,
            ApprovalError,
            ApprovalService,
            lift_exhibit_payload,
        )

        case_id = None
        try:
            with self._c.transaction():
                prior = self._c.execute(
                    """SELECT case_id, legal_hold, legal_hold_reason, legal_hold_epoch,
                              classification, compartments
                         FROM core.evidence
                        WHERE id = %s AND purged_at IS NULL FOR UPDATE""",
                    (evidence_id,)).fetchone()
                if prior is None:
                    raise RetentionError(
                        "no such exhibit, or it has been destroyed, so no legal "
                        "hold was placed or lifted")
                case_id = prior[0]
                if not prior[1]:
                    raise RetentionConflict(_NOT_HELD_EXHIBIT)
                if approval_request_id is None:
                    raise _LiftRefused("no_approval")
                payload = lift_exhibit_payload(evidence_id, prior[3])
                signed = self._lock_approval(
                    approval_request_id, actor_id=actor_id, operation=LIFT_EXHIBIT,
                    case_id=case_id, payload=payload)
                refusal = _approver_refusal(
                    signed, approver,
                    approver is not None
                    and _ceiling_dominates(approver.ceiling, prior[4], prior[5]))
                if refusal:
                    raise _LiftRefused(refusal)
                ApprovalService(self._c).consume(
                    approval_request_id, actor_id=actor_id,
                    operation="legal_hold.lift_exhibit", case_id=case_id,
                    payload=payload)
                cur = self._c.execute(
                    "UPDATE core.evidence SET legal_hold = false, legal_hold_reason = NULL "
                    "WHERE id = %s AND purged_at IS NULL", (evidence_id,))
                if cur.rowcount != 1:
                    raise RetentionError(
                        "no such exhibit, or it has been destroyed, so no legal "
                        "hold was placed or lifted")
                self._audit(case_id, actor_id, "LEGAL_HOLD_LIFTED",
                            {"evidence_id": str(evidence_id), "reason": reason,
                             "prior_on": True, "prior_reason": prior[2],
                             **signed.detail()},
                            object_type="evidence", object_id=evidence_id)
        except _LiftRefused as refused:
            self._lift_refused(case_id, actor_id, reason, refused.refusal,
                               object_type="evidence", object_id=evidence_id,
                               approval_request_id=approval_request_id)
            if refused.refusal == "no_approval":
                raise RetentionError(LIFT_TAKES_TWO) from None
            raise RetentionConflict(_SECOND_PERSON_GONE) from None
        except ApprovalError as exc:
            self._lift_refused(case_id, actor_id, reason, "approval_unusable",
                               object_type="evidence", object_id=evidence_id,
                               approval_request_id=approval_request_id)
            raise RetentionConflict(str(exc)) from exc

    def _lift_refused(self, case_id: UUID | None, actor_id: UUID, reason: str,
                      refusal: str, *, object_type: str, object_id: UUID,
                      approval_request_id: UUID | None, stage: str = "spend") -> None:
        """LEGAL_HOLD_LIFT_REFUSED (DENIED), written after the lift's transaction has rolled back, so it
        survives: an attempt to release a hold is what an officer looks for. `refusal` says why, `stage`
        whether the lift was refused when it was asked for (`request`) or when it was spent (`spend`), and
        nothing in it names what lies above anybody."""
        detail = {f"{object_type}_id": str(object_id), "scope": object_type,
                  "reason": reason, "refusal": refusal, "stage": stage}
        if approval_request_id is not None:
            detail["approval_request_id"] = str(approval_request_id)
        self._audit(case_id, actor_id, "LEGAL_HOLD_LIFT_REFUSED", detail,
                    outcome="DENIED", object_type=object_type, object_id=object_id)

    def set_case_legal_hold(self, case_id: UUID, *, actor_id: UUID,
                            on: bool, reason: str | None,
                            lifter_ceiling: tuple | None = None,
                            document_ceiling: tuple | None = None,
                            approval_request_id: UUID | None = None,
                            approver: LiftApprover | None = None) -> dict:
        """Hold, or release, everything a case governs: its exhibits (those lodged later too), the ingest
        records attached to it, its lookups, answers and batches, its samples, and the collected documents it
        cites. Every leg of the purge already reads `core.case.legal_hold`.

        A reason is required both ways, the audit keeps the one replaced, and the row is locked first, so a hold
        sent while a purge of the case runs waits for the exhibit the purge is destroying at that moment (each is
        claimed in a transaction of its own, holding the case row FOR SHARE) and every exhibit after that is read
        as held and kept. The exhibit already being destroyed is destroyed: a hold cannot reach back into a
        delete in flight.

        PLACING a hold is open to whoever holds `retention.manage` on the case: preservation never waits for a
        clearance. LIFTING one is what makes everything under it destroyable, so `lifter_ceiling`, the lifter's
        (clearance, compartments) on this case, must cover everything the case holds; with none given, or with
        anything above it, the hold stays and nothing is changed. Otherwise a lead cleared below an exhibit could
        release a court hold on it through the case. The refusal says the same thing whatever lies above the
        lifter, and names nothing of it.

        The collected documents the case cites are held only through the case, and carry labels of their own, so
        they count too. `document_ceiling` is the lifter's ceiling OUTSIDE this case (no case-scoped break-glass
        grant): a collected document is read under the account's own clearance, never the case's, so a grant
        scoped to this case must not let somebody release a document they cannot open. Left out it is the case
        ceiling, which can only be the wider of the two.

        Lifting takes two people as well (decision 229): the lifter spends a `legal_hold.lift_case` approval
        raised against the hold as it stands, and `approver`, the colleague who approved it, must still sign and
        still be cleared for everything the case holds (`_lift_case_hold`)."""
        reason = (reason or "").strip()
        if len(reason) < 5:
            raise RetentionError(
                "a legal hold has to say what it rests on, placed or lifted: "
                "a hold nobody can attribute is a hold nobody can lift")
        if not on:
            return self._lift_case_hold(
                case_id, actor_id=actor_id, reason=reason,
                lifter_ceiling=lifter_ceiling, document_ceiling=document_ceiling,
                approval_request_id=approval_request_id, approver=approver)
        waited: dict[str, int] = {}
        with self._c.transaction():
            # What the case has had destroyed, counted before the wait and again once the lock is ours: the
            # difference is what a purge destroyed while this hold stood behind it.
            before = self._destroyed_so_far(case_id, lifter_ceiling)
            prior = self._c.execute(
                """SELECT legal_hold, legal_hold_reason FROM core."case"
                    WHERE id = %s FOR UPDATE""", (case_id,)).fetchone()
            if prior is None:
                raise RetentionNotFound("no such case")
            after = self._destroyed_so_far(case_id, lifter_ceiling)
            waited = {kind: after[kind] - before[kind] for kind in after
                      if after[kind] > before[kind]}
            self._c.execute(
                """UPDATE core."case" SET legal_hold = true, legal_hold_reason = %s
                    WHERE id = %s""", (reason, case_id))
            detail = {"case_id": str(case_id), "scope": "case",
                      "reason": reason, "prior_on": bool(prior[0]),
                      "prior_reason": prior[1]}
            if waited:
                detail["destroyed_while_waiting"] = waited
            self._audit(case_id, actor_id, "LEGAL_HOLD_APPLIED",
                        detail, object_type="case", object_id=case_id)
        out = {"case_id": str(case_id), "legal_hold": True,
               "legal_hold_reason": reason}
        if waited:
            out["destroyed_while_waiting"] = {**waited,
                                              "total": sum(waited.values())}
            out["notice"] = _waited_sentence(waited)
        return out

    def _lift_case_hold(self, case_id: UUID, *, actor_id: UUID, reason: str,
                        lifter_ceiling: tuple | None, document_ceiling: tuple | None,
                        approval_request_id: UUID | None,
                        approver: LiftApprover | None) -> dict:
        """The lift of a case's hold, in one transaction, as an exhibit's is (`_lift_exhibit_hold`): the case
        row locked FOR UPDATE, the lifter's cover of everything the case holds, the approval checked and locked
        for the hold as it stands, the colleague who approved it judged against the same material as it is now
        (material lodged since they approved counts), then the approval consumed, the hold written off and the
        lift audited with who asked and who approved. A refusal rolls the transaction back, leaves the approval
        unspent and is recorded afterwards as LEGAL_HOLD_LIFT_REFUSED (DENIED, stage `spend`). The database
        refuses the write without the approval as well (migration case_hold_lift_two_people)."""
        from noctornal_api.approvals import (
            LIFT_CASE,
            ApprovalError,
            ApprovalService,
            lift_case_payload,
        )

        try:
            with self._c.transaction():
                prior = self._c.execute(
                    """SELECT legal_hold, legal_hold_reason, legal_hold_epoch
                         FROM core."case" WHERE id = %s FOR UPDATE""",
                    (case_id,)).fetchone()
                if prior is None:
                    raise RetentionNotFound("no such case")
                if not prior[0]:
                    raise RetentionConflict(_NOT_HELD_CASE)
                if not self._ceiling_covers_case(case_id, lifter_ceiling,
                                                 document_ceiling):
                    raise _LiftRefused("lifter_below_material")
                if approval_request_id is None:
                    raise _LiftRefused("no_approval")
                payload = lift_case_payload(prior[2])
                signed = self._lock_approval(
                    approval_request_id, actor_id=actor_id, operation=LIFT_CASE,
                    case_id=case_id, payload=payload)
                refusal = _approver_refusal(
                    signed, approver,
                    approver is not None and self._ceiling_covers_case(
                        case_id, approver.ceiling, approver.document_ceiling))
                if refusal:
                    raise _LiftRefused(refusal)
                ApprovalService(self._c).consume(
                    approval_request_id, actor_id=actor_id,
                    operation="legal_hold.lift_case", case_id=case_id,
                    payload=payload)
                self._c.execute(
                    """UPDATE core."case" SET legal_hold = false, legal_hold_reason = NULL
                        WHERE id = %s""", (case_id,))
                self._audit(case_id, actor_id, "LEGAL_HOLD_LIFTED",
                            {"case_id": str(case_id), "scope": "case",
                             "reason": reason, "prior_on": True,
                             "prior_reason": prior[1], **signed.detail()},
                            object_type="case", object_id=case_id)
        except _LiftRefused as refused:
            self._lift_refused(case_id, actor_id, reason, refused.refusal,
                               object_type="case", object_id=case_id,
                               approval_request_id=approval_request_id)
            if refused.refusal == "lifter_below_material":
                raise RetentionError(self._lift_refusal(case_id)) from None
            if refused.refusal == "no_approval":
                raise RetentionError(LIFT_TAKES_TWO) from None
            raise RetentionConflict(_SECOND_PERSON_GONE) from None
        except ApprovalError as exc:
            self._lift_refused(case_id, actor_id, reason, "approval_unusable",
                               object_type="case", object_id=case_id,
                               approval_request_id=approval_request_id)
            raise RetentionConflict(str(exc)) from exc
        return {"case_id": str(case_id), "legal_hold": False,
                "legal_hold_reason": None}

    def case_lift_request(self, case_id: UUID, *, actor_id: UUID, justification: str,
                          lifter_ceiling: tuple | None,
                          document_ceiling: tuple | None = None) -> dict:
        """What a request for a case lift's second signature is raised against (decision 229): the hold as it
        stands (`epoch`) and the labels of everything it governs (`classification`, `compartments`), which the
        signers' notice is labelled at. Only somebody who could lift the hold may ask, so a lifter below the
        material is refused here as the lift would refuse them, in `_lift_refusal`'s words, and the attempt is
        recorded (LEGAL_HOLD_LIFT_REFUSED, DENIED, stage `request`). Read on this service's connection, a
        system connection: what lies above the lifter is exactly what has to be seen."""
        row = self._c.execute(
            'SELECT legal_hold, legal_hold_epoch FROM core."case" WHERE id = %s',
            (case_id,)).fetchone()
        if row is None:
            raise RetentionNotFound("no such case")
        if not row[0]:
            raise RetentionConflict(_NOT_HELD_CASE)
        if not self._ceiling_covers_case(case_id, lifter_ceiling, document_ceiling):
            self._lift_refused(case_id, actor_id, justification.strip(),
                               "lifter_below_material", object_type="case",
                               object_id=case_id, approval_request_id=None,
                               stage="request")
            raise RetentionError(self._lift_refusal(case_id))
        classification, compartments = self.case_material_labels(case_id)
        return {"epoch": int(row[1]), "classification": classification,
                "compartments": compartments}

    def _destroyed_so_far(self, case_id: UUID, ceiling: tuple | None
                          ) -> dict[str, int]:
        """How many objects of each kind a case governs have been destroyed
        so far, over the ones within `ceiling` (the caller's own labels; all
        of them when none is given): an answer to a caller is made of what
        that caller may know of, and says nothing of the rest. A sample counts
        once it has left the working store (REJECTED), which is where a
        purge takes it. Batches carry no labels."""
        if ceiling is None:
            clearance, held, every = "RED", [], True
        else:
            (clearance, held), every = _ceiling_parts(ceiling), False

        def labelled(alias: str, *, compartments: bool = True) -> str:
            within = f"{alias}.classification <= %(l)s::core.tlp"
            if compartments:
                within += f" AND {alias}.compartments <@ %(h)s::text[]"
            return f"(%(all)s OR ({within}))"

        row = self._c.execute(
            f"""SELECT
                  (SELECT count(*) FROM core.evidence e
                    WHERE e.case_id = %(c)s AND e.purged_at IS NOT NULL
                      AND {labelled('e')}),
                  (SELECT count(*) FROM ingest.record r
                    WHERE r.case_id = %(c)s AND r.purged_at IS NOT NULL
                      AND {labelled('r')}),
                  (SELECT count(*) FROM ingest.lookup k
                    WHERE k.case_id = %(c)s AND k.purged_at IS NOT NULL
                      AND {labelled('k', compartments=False)}),
                  (SELECT count(*) FROM ingest.lookup_result k
                    WHERE k.case_id = %(c)s AND k.purged_at IS NOT NULL
                      AND {labelled('k', compartments=False)}),
                  (SELECT count(*) FROM ingest.lookup_batch b
                    WHERE b.case_id = %(c)s AND b.purged_at IS NOT NULL),
                  (SELECT count(*) FROM lab.sample s
                    WHERE s.case_id = %(c)s AND s.state = 'REJECTED'
                      AND {labelled('s')})""",
            {"c": case_id, "l": clearance, "h": held, "all": every}).fetchone()
        return dict(zip(WAITED_KINDS, row, strict=True))

    def _lift_refusal(self, case_id: UUID) -> str:
        """What a refused lift says. Under NONE (0030) it says nothing about why: "cleared for everything the
        case holds" tells a lead that something above them exists, which that case has chosen not to say. Under
        PRESENCE and COUNT it says the lead is not cleared for everything the case holds. A mode that cannot be
        read is NONE."""
        row = self._c.execute(
            "SELECT withheld_disclosure FROM iam.case_facts(%s)",
            (case_id,)).fetchone()
        if row is None or row[0] == "NONE":
            return ("the hold was not lifted and stays in force. Nothing was "
                    "changed. If it should be lifted, ask the person who "
                    "placed it or the case's owner.")
        return ("a case-level hold is lifted only by somebody cleared for "
                "everything the case holds, and you are not. The hold "
                "stays; ask a colleague cleared for the whole case. "
                "Nothing was changed.")

    def _ceiling_covers_case(self, case_id: UUID, ceiling: tuple | None,
                             document_ceiling: tuple | None = None) -> bool:
        """Whether a (clearance, compartments) ceiling covers every live exhibit, ingest record, sample, lookup
        and lookup answer the case holds, and `document_ceiling` (the ceiling when none is given) every live
        collected document it cites. Read on the connection this service runs on, which is a system connection:
        the point is to see what is above the lifter. No ceiling is False (fail closed).

        Documents count, or a lead cleared below a RED document could lift the case hold alone and the
        deployment-wide document sweep could then destroy it. A document counts when the case cites it through
        any registered citation (`_citations_sql`, the one list the hold predicate reads) or cites another
        version of it: a citation of any version holds them all (`_versions_sql`). Cited and not above the
        ceiling, or already purged, is not counted. The items are `case_material_sql`'s."""
        if ceiling is None:
            return False
        clearance, held = _ceiling_parts(ceiling)
        doc_clearance, doc_held = (
            (clearance, held) if document_ceiling is None
            else _ceiling_parts(document_ceiling))
        above = self._c.execute(
            f"""SELECT count(*) FROM ({case_material_sql('%(c)s')}) m
                 WHERE CASE WHEN m.outside
                            THEN m.classification > %(dl)s::core.tlp
                                 OR NOT m.compartments <@ %(dh)s::text[]
                            ELSE m.classification > %(l)s::core.tlp
                                 OR NOT m.compartments <@ %(h)s::text[] END""",
            {"c": case_id, "l": clearance, "h": held,
             "dl": doc_clearance, "dh": doc_held}).fetchone()[0]
        return above == 0

    def ceiling_covers(self, case_id: UUID, ceiling: tuple | None,
                       document_ceiling: tuple | None = None) -> bool:
        """`_ceiling_covers_case` for a reader of a case's lift request (decision 229): whether the request
        is theirs to read and sign. The answer is yes or no and never what lies above them."""
        return self._ceiling_covers_case(case_id, ceiling, document_ceiling)

    def case_material_labels(self, case_id: UUID) -> tuple[str | None, list[str]]:
        """The highest classification, and every compartment, of what a case's hold governs
        (`case_material_sql`): the labels a request for its lift is notified at, so no signer below any
        of it is sent the justification. None for a case that governs nothing."""
        row = self._c.execute(
            f"""WITH m AS ({case_material_sql('%(c)s')})
                SELECT (SELECT max(m.classification)::text FROM m),
                       ARRAY(SELECT DISTINCT x FROM m, unnest(m.compartments) AS x
                              ORDER BY x)""", {"c": case_id}).fetchone()
        return row[0], list(row[1] or [])

    def _audit(self, case_id: UUID | None, actor_id: UUID, action: str,
               detail: dict, *, outcome: str = "SUCCESS",
               object_type: str = "retention",
               object_id: UUID | None = None) -> None:
        self._c.execute(
            """INSERT INTO audit.event
                   (actor_id, actor_kind, action, object_type, object_id,
                    case_id, outcome, detail)
               VALUES (%s, 'USER', %s, %s, %s, %s, %s, %s)""",
            (actor_id, action, object_type, object_id, case_id, outcome,
             Json(detail)))
