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

from noctornal_api.retention.core import (  # noqa: F401
    DEFAULT_CATEGORY,
    MAX_OUT_OF_SCHEDULE,
    RetentionConflict,
    RetentionError,
    RetentionNotFound,
    STORAGE_DELETED,
    STORAGE_FAILED,
    STORAGE_LOCKED,
    STORAGE_NA,
    WAITED_KINDS,
    _StorageOutcome,
    _WAITED_NOUNS,
    _is_retention_refusal,
    _no_longer_due_warning,
    _waited_sentence,
    log,
)
from noctornal_api.retention.lifts import (  # noqa: F401
    LIFT_TAKES_TWO,
    LiftApprover,
    _LiftRefused,
    _NOT_HELD_CASE,
    _NOT_HELD_DOCUMENT,
    _NOT_HELD_EXHIBIT,
    _PURGE_SECOND_PERSON_GONE,
    _SECOND_PERSON_GONE,
    _Signed,
    _approver_refusal,
    _ceiling_dominates,
)
from noctornal_api.retention.models import (  # noqa: F401
    DueItem,
    PurgeResult,
    Rule,
    UNRULED_RETAIN_DAYS,
)
from noctornal_api.retention.sql import (  # noqa: F401
    DOCUMENT_CITATIONS,
    DOCUMENT_PURGE_SCRUBS,
    DOCUMENT_REFERENCES_NOT_CASE_MATERIAL,
    DOCUMENT_RUN_AND_SOURCE_CITATIONS,
    RUN_AND_SOURCE_REFERENCES_NOT_CITATIONS,
    _DOCUMENT_HELD_SQL,
    _HOLD_REASON_CASE,
    _HOLD_REASON_DOCUMENT,
    _HOLD_REASON_PIN,
    _NO_DOCUMENT_RAW_STORE,
    _SCRUB_EXEMPT,
    _ceiling_parts,
    _citations_sql,
    _held_sql,
    _versions_sql,
    case_material_sql,
    document_chain_sql,
)
from noctornal_api.retention.rules import (  # noqa: F401
    RulesMixin,
)
from noctornal_api.retention.due import (  # noqa: F401
    DueMixin,
)
from noctornal_api.retention.purge import (  # noqa: F401
    PurgeMixin,
)
from noctornal_api.retention.destruction import (  # noqa: F401
    DestructionMixin,
)
from noctornal_api.retention.holds import (  # noqa: F401
    HoldsMixin,
)
from noctornal_api.retention.document_holds import (  # noqa: F401
    DocumentHoldsMixin,
)
from noctornal_api.retention.reporting import (  # noqa: F401
    ReportingMixin,
)
from noctornal_api.retention.service import (  # noqa: F401
    RetentionService,
)
