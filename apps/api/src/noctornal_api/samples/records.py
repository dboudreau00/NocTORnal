"""The sample row: its field list, the columns that read it and the conversion to `Sample`."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from uuid import UUID

from noctornal_api.samples.constants import (
    REJECTED,
)


@dataclass(frozen=True)
class PreservedObject:
    """Where a rejected sample's ciphertext now lives, as the store reported it after the write."""

    bucket: str
    key: str
    version_id: str | None
    size: int


@dataclass(frozen=True)
class Sample:
    id: UUID
    case_id: UUID | None
    sha256: str
    sha1: str | None
    md5: str | None
    original_filename: str | None
    byte_size: int
    state: str
    reject_reason: str | None
    file_type: str | None
    entropy: float | None
    triage_gaps: list
    submitted_by: UUID
    submitted_at: datetime
    source_note: str | None
    assigned_to: UUID | None
    classification: str
    compartments: frozenset[str]
    #: Where a rejected sample's ciphertext went, if it was preserved (0063).
    preserved_bucket: str | None = None
    preserved_key: str | None = None
    preserved_at: datetime | None = None
    #: The sample's OWN hold. The case's is composed in where a decision
    #: turns on it (`reject`), not carried here.
    legal_hold: bool = False
    #: True once the data key has been zeroed (a destroy). Read as a
    #: boolean in SQL so the sealed key itself never enters this object.
    key_destroyed: bool = False
    #: Written by static triage, None until it has run (the row's `triage_gaps` says why each is absent).
    #: `tlsh` is the canonical form without the T1 prefix (ontology `tlsh_norm`).
    imphash: str | None = None
    rich_header_hash: str | None = None
    ssdeep: str | None = None
    tlsh: str | None = None
    #: NOT_SCREENED, NO_MATCH or MATCH, and when; and when a matched sample's bytes were found in neither
    #: store.
    screening_outcome: str = "NOT_SCREENED"
    screened_at: datetime | None = None
    screening_bytes_absent_at: datetime | None = None
    #: The archive sample this one was cut from, and its path inside it (migration 0158). Both or neither.
    parent_sample_id: UUID | None = None
    archive_path: str | None = None

    @property
    def bytes_disposition(self) -> str:
        """Where the bytes are, in one word the console can show.

        `in_sample_store` for a live sample; for a rejected one, `preserved`, `destroyed`, or `kept` (the
        rejection was recorded without disposing of anything, which is what a hold or a missing object
        leaves). A screening match whose bytes have not yet moved is `awaiting_preservation`, and one whose
        bytes were found in neither store `not_found`."""
        if self.preserved_key:
            return "preserved"
        if self.state != REJECTED:
            return "in_sample_store"
        if self.screening_outcome == "MATCH" and not self.key_destroyed:
            return ("not_found" if self.screening_bytes_absent_at
                    else "awaiting_preservation")
        return "destroyed" if self.key_destroyed else "kept"


#: The row shape, by name: (column, `Sample` field) pairs in select order. A new column is one entry here
#: and one `Sample` field with a default; the queries below are derived from this tuple, so no field
#: needs renumbering.
SAMPLE_FIELDS: tuple[tuple[str, str], ...] = (
    ("id", "id"), ("case_id", "case_id"), ("sha256", "sha256"),
    ("sha1", "sha1"), ("md5", "md5"),
    ("original_filename", "original_filename"), ("byte_size", "byte_size"),
    ("state", "state"), ("reject_reason", "reject_reason"),
    ("file_type", "file_type"), ("entropy", "entropy"),
    ("triage_gaps", "triage_gaps"), ("submitted_by", "submitted_by"),
    ("submitted_at", "submitted_at"), ("source_note", "source_note"),
    ("assigned_to", "assigned_to"), ("classification", "classification"),
    ("compartments", "compartments"),
    ("preserved_bucket", "preserved_bucket"),
    ("preserved_key", "preserved_key"), ("preserved_at", "preserved_at"),
    ("legal_hold", "legal_hold"),
    # What static triage computed. The columns are 0031's.
    ("imphash", "imphash"), ("rich_header_hash", "rich_header_hash"),
    ("ssdeep", "ssdeep"), ("tlsh", "tlsh"),
    # Migration 0102. screening_list_seq is read by screening.py's SQL alone and is not on Sample.
    ("screening_outcome", "screening_outcome"),
    ("screened_at", "screened_at"),
    ("screening_bytes_absent_at", "screening_bytes_absent_at"),
    # Archive expansion (migration 0158).
    ("parent_sample_id", "parent_sample_id"),
    ("archive_path", "archive_path"),
)

#: The field names in select order, with `key_destroyed` last: it is not a
#: column but a boolean computed from one (below).
_NAMES: tuple[str, ...] = tuple(f for _c, f in SAMPLE_FIELDS) + ("key_destroyed",)

_COLUMNS = ", ".join(c for c, _f in SAMPLE_FIELDS)

#: The same list, table-qualified, for the reads that JOIN `core."case"` to
#: compose its labels. Derived from the one tuple rather than restated, so
#: the two cannot fall out of step: the same discipline
#: `notifications._N_COLUMNS` uses for the same reason.
_SAMPLE_COLUMNS = ", ".join("s." + c for c, _f in SAMPLE_FIELDS)

#: Whether the data key has been destroyed, read as a boolean (0063). The console says "destroyed" or
#: "kept" for a rejected sample, and selecting the sealed key to decide that would carry key material
#: through every queue read. A generated column since 0180, which the request role may read and the key
#: it may not.
_RETURNING = _COLUMNS + ", data_key_destroyed"

_SELECT = _SAMPLE_COLUMNS + ", s.data_key_destroyed"


def _hex(value) -> str | None:
    return bytes(value).hex() if value else None


#: How a raw value becomes a `Sample` field, by name. Anything not named
#: here is taken as the database returned it.
_CONVERT = {
    "sha256": lambda v: bytes(v).hex(),
    "sha1": _hex,
    "md5": _hex,
    "entropy": lambda v: float(v) if v is not None else None,
    "triage_gaps": lambda v: v or [],
    "compartments": lambda v: frozenset(v or []),
    "legal_hold": bool,
    "key_destroyed": bool,
}


def _record(r, names: tuple[str, ...] = _NAMES) -> Sample:
    """A row fetched with `_RETURNING` or `_SELECT`, decoded by NAME.

    `names` exists for the test that reorders SAMPLE_FIELDS and checks a
    row fetched in that order still decodes to the same `Sample`."""
    values = dict(zip(names, r, strict=True))
    for name, convert in _CONVERT.items():
        if name in values:
            values[name] = convert(values[name])
    return Sample(**values)
