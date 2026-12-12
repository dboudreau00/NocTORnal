"""Malware sample handling (docs/11, invariant 10).

A deployment of this needs counsel's review before use. A store of attacker-supplied binaries will
eventually receive material whose possession alone is an offence, and the handling rules differ between
the two jurisdictions targeted (US and Canada, decision 13). The module refuses to accept anything until
an operator has declared in the environment that a prohibited-content policy exists and names a designated
person (`policy_declared()`). That is a statement by the operator, not a check by the software.

## Invariant 10: samples never render, never execute

The binary is only ever an encrypted archive download from a separate origin. The check is configuration,
never a request header (`origin_split()`):

- `NOCTORNAL_SAMPLE_ORIGIN`: the origin sample bytes are served from.
- `NOCTORNAL_BASE_URL`: the application origin (`transports.base_url()`).
- `NOCTORNAL_PUBLIC_ORIGIN`: the origin this process is served at. It defaults to the application origin,
  so a process that says nothing is the application and refuses.

`download()` serves bytes only on a process configured as the sample origin, and only when that is a real
second origin. Elsewhere it refuses and names the origin to fetch from. Serving hostile bytes from the
case file's origin would let a crafted filename, an SVG preview or a PDF renderer bug run with the
analyst's session on the case data (docs/11). The Host header is client-supplied, so it is never compared.
The UI CSP names the sample origin and the sample process answers the console's cross-origin request.

What crosses to that origin is a ticket, not a session (0061). The cookie pair is `__Host-` prefixed and
`SameSite=strict`, so none of it reaches the sample origin. `issue_download_ticket` mints, on the
application origin under the cookie session (the `x-csrf-token` double-submit applies), a ticket good for
one sample and one redemption within `DOWNLOAD_TICKET_TTL_SECONDS`. Redemption re-reads the holder's
account (active, still holding `sample.download`) and live clearance before a byte moves, so a revocation
inside the window bites. The session behind the mint is not re-derived there. The Bearer path still works.

When `NOCTORNAL_SAMPLE_ORIGIN` is unset the control is off: every download refuses on every process, and
no document may claim the invariant holds for such a deployment.

Further rules the code holds:

- The object key is the SHA-256, never the filename. Original filenames are attacker-controlled and are
  themselves a payload vector; the original is kept in a column for the record and never used as a path.
- Nothing is stored as an executable. Every sample is encrypted at rest under a per-sample key, which
  also stops the operator's own EDR quarantining the evidence.
- Quarantine is the landing state. Nothing reaches the RE queue before triage has run.

## A rejected sample is preserved, not destroyed

`reject()` moves the ciphertext into a separate object-locked store under a legal hold and keeps the data
key, unless `NOCTORNAL_REJECTED_SAMPLE_DISPOSITION` says `destroy`. Getting a preserved sample out takes
two people: a Security Officer's time-boxed authorisation naming one case owner, and that case owner,
through the same encrypted archive and sample origin a download uses. `PreservationStorage` has no method
that deletes or lifts a hold. See `reject`, `retrieve_preserved` and docs/11.

## The archive password

The convention is a ZIP with the password `infected`. It prevents accidental double-click execution and
stops mail gateways and EDR silently eating the sample in transit. It provides no confidentiality: the
password is public and ZipCrypto is broken. Confidentiality comes from access control, transport and
audit, so `archive()` says so in the archive comment itself.

## Static triage

Submission computes the hashes, the file type and the entropy, and queues the rest: imphash and the Rich
header (pefile), ssdeep and TLSH (in-tree ports in `fuzzyhash`), and YARA with the operator's activated
rule sets (`yara_rules`). Those run afterwards, in bounded child processes, through `lab_triage`, never
inside the upload request. What a run could not establish is a gap on the row with a status and a reason,
because a NULL imphash that reads as "no imports" is worse than an absent one that says why. A run writes
machine findings (origin `machine`), never the graph: a selector reaches a case only when an analyst
proposes it.

## What is not built

- Archive expansion is capped: `lab_archive` expands an archive after its static triage under the depth,
  count, size and ratio caps docs/11 asks for, and each stored member is a sample of its own.
- No sandbox of its own (docs/11 says integrate). A request is recorded (RECORD_ONLY) or, where an
  operator configured a self-hosted CAPEv2, sent by the sandbox worker after sign-off (`sandbox.py`);
  nothing in a request path sends anything.
- No perceptual matching. Screening (`screening.py`) compares exact hashes against the lists this
  deployment imported under a recorded authority: a re-encoded copy does not match, and an archive member
  is compared only once expansion has stored it as a sample (`derived_gaps` says which were not).

## Seams the Lab features share

Static triage, screening and the sandbox read and record through the same seams, each fixed once (docs/00
decision 70). A later feature fills a seam by adding lines or owning a named placeholder body; it never
changes a seam's signature.

- The row shape is `SAMPLE_FIELDS`, by name: a new column is one entry and one `Sample` field with a default.
- Every Lab read goes through `lab_gate()`; what the Lab shows nobody is one line in `LAB_EXCLUSIONS`.
- `_verified_plaintext` is the one path that decrypts for use, verifies and records a tamper alarm that
  survives the raise; `_adopt_held_copy` keeps its own comparison (a mismatch means "not this sample's
  copy", not a tamper).
- Custody names a person (USER) or nobody (SYSTEM, the product acting on nobody's request); a download,
  share, detonation request or assignment always names a person.
- `record_machine_analysis`, `MACHINE_PRODUCERS`, `PROPOSAL_ORIGINS` and `_propose_entry` are how a machine
  records a finding and how an analyst proposes one of its selectors.
- `DERIVED_GAP_STEPS` and `derived_gaps` compute the gaps that are not stored.



The package, by what each submodule holds (every public and private name is re-exported here, so
`from noctornal_api.samples import X` is the one import path):

- `constants`, `errors`, `policy`: the states, permissions and numbers; one refusal class per cause;
  and whether sample handling is allowed at all.
- `origins`, `tickets`, `archive`: invariant 10's origin split, the one-shot download ticket, and the
  encrypted archive a download serves.
- `lab_gate`, `triage`, `records`: the Lab's one label gate, static triage, and the sample row.
- `storage`, `preservation`: the working store and the preservation store, each behind the object-store
  seam.
- `service` with `service_submit`, `service_reject`, `service_screening`, `service_lab`,
  `service_download`, `service_retrieval` and `service_reads`: `SampleService`, composed from one mixin
  per concern.

A name is looked up in the submodule that uses it, so a test patches it there
(`monkeypatch.setattr(collection.watch_rules, "re", ...)`), not on the package.
"""
from __future__ import annotations

from noctornal_api.samples.archive import (  # noqa: F401
    _ZC_KEYS,
    _ZC_TABLE,
    _zc_crc32,
    _ZipCrypto,
    archive,
)
from noctornal_api.samples.constants import (  # noqa: F401
    _HOLD_REFUSES_DESTROY,
    _NODE_FOR_SELECTOR,
    _PURPOSE_PERMISSION,
    ARCHIVE_PASSWORD,
    ASSIGNED,
    AUTHORISE_PERMISSION,
    DESTROY,
    DISPOSITION_ENV,
    DISPOSITIONS,
    DOWNLOAD_PERMISSION,
    DOWNLOAD_TICKET_TTL_SECONDS,
    IN_ANALYSIS,
    MACHINE_PRODUCERS,
    MAX_AUTHORISATION_DAYS,
    MAX_SAMPLE_BYTES,
    PRESERVE,
    PROPOSAL_ORIGINS,
    QUARANTINED,
    QUEUE_STATES,
    REJECT_LOCK_TIMEOUT,
    REJECTED,
    REPORTED,
    RETRIEVE_PERMISSION,
    STORE_PRESERVATION,
    STORE_WORKING,
    SUBMITTED,
    TICKET_DOWNLOAD,
    TICKET_RETRIEVAL,
    TRIAGED,
    VIEW_DEDUPE_SECONDS,
    WORKING_SET,
    log,
)
from noctornal_api.samples.errors import (  # noqa: F401
    AuthorisationRequired,
    HeldKeyUnavailable,
    NothingToPreserve,
    PolicyNotDeclared,
    PreservationUnconfirmed,
    PreservationUnverified,
    ProhibitedContentMatch,
    SampleCaseReadOnly,
    SampleError,
    SampleIntegrityError,
    _db_error_in,
    _put_may_have_landed,
    _row_busy,
    _StoreFailed,
)
from noctornal_api.samples.lab_gate import (  # noqa: F401
    LAB_EXCLUSIONS,
    LABEL_GATE_SQL,
    LABEL_PREDICATE_SQL,
    _may_see,
    _require_clearance,
    gate_params,
    lab_exclusions_sql,
    lab_gate,
)
from noctornal_api.samples.origins import (  # noqa: F401
    _DEFAULT_APP_ORIGIN,
    _NOTED_UNUSABLE,
    _SAMPLE_ORIGIN_UNUSABLE,
    _USERINFO,
    OriginSplit,
    _mint_split,
    _note_unusable_origin,
    app_origin,
    download_cors_headers,
    masked_origin,
    normalise_origin,
    origin_split,
    public_origin,
    sample_origin,
)
from noctornal_api.samples.policy import (  # noqa: F401
    disposition_setting,
    policy_declared,
    rejected_sample_disposition,
)
from noctornal_api.samples.preservation import (  # noqa: F401
    _XOR_CHUNK,
    PreservationStorage,
    _xor_stream,
    held_ciphertext_differs,
)
from noctornal_api.samples.records import (  # noqa: F401
    _COLUMNS,
    _CONVERT,
    _NAMES,
    _RETURNING,
    _SAMPLE_COLUMNS,
    _SELECT,
    SAMPLE_FIELDS,
    PreservedObject,
    Sample,
    _hex,
    _record,
)
from noctornal_api.samples.service import (  # noqa: F401
    SampleService,
)
from noctornal_api.samples.storage import (  # noqa: F401
    SampleStorage,
    _missing,
    _store_settings,
)
from noctornal_api.samples.tickets import (  # noqa: F401
    _TICKET_REFUSED,
    _UNKNOWN_TICKET,
    _UNKNOWN_TICKET_LOG_SECONDS,
    DownloadTicket,
    Redemption,
    _SampledWarning,
    _unknown_tickets,
    new_download_ticket,
)
from noctornal_api.samples.triage import (  # noqa: F401
    _MAGIC,
    ARCHIVE_FILE_TYPES,
    DERIVED_GAP_STEPS,
    GAP_STATUSES,
    PENDING_REASON,
    STATIC_STEPS,
    Triage,
    _archive_members_gap,
    file_type_of,
    shannon_entropy,
    triage,
)
from noctornal_api.security import envelope  # noqa: F401

__all__ = [
    "ARCHIVE_PASSWORD", "ASSIGNED", "AUTHORISE_PERMISSION",
    "AuthorisationRequired", "DESTROY", "DISPOSITION_ENV", "DISPOSITIONS",
    "DOWNLOAD_PERMISSION", "DOWNLOAD_TICKET_TTL_SECONDS",
    "PRESERVE", "PreservationStorage", "PreservedObject", "QUEUE_STATES",
    "RETRIEVE_PERMISSION", "Redemption", "TICKET_DOWNLOAD",
    "TICKET_RETRIEVAL", "WORKING_SET", "disposition_setting",
    "rejected_sample_disposition",
    "IN_ANALYSIS", "MAX_SAMPLE_BYTES",
    "QUARANTINED", "REJECTED", "REPORTED", "SUBMITTED", "TRIAGED",
    "DownloadTicket", "OriginSplit", "PolicyNotDeclared", "Sample",
    "SampleError", "SampleService", "Triage", "app_origin", "archive",
    "download_cors_headers", "file_type_of", "new_download_ticket",
    "normalise_origin",
    "origin_split", "policy_declared", "public_origin", "sample_origin",
    "SampleStorage", "shannon_entropy", "triage",
]
