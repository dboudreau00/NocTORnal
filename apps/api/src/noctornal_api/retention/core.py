"""Retention vocabulary: the storage outcomes, the refusal classifier, the waited-wording and the error types."""
from __future__ import annotations

import logging
from dataclasses import dataclass

from noctornal_api.evidence import is_retention_refusal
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


class RetentionNotFound(RetentionError):
    """The document does not exist, is purged, or sits above the caller's
    labels, indistinguishably: a 404."""


class RetentionConflict(RetentionError):
    """The request is valid and cannot be done by this caller: a 409."""
