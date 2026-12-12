"""The retention value types: a rule, a due item and a purge result."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from uuid import UUID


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
