"""The sample states, the dispositions, the permissions and the numbers the Lab holds to (docs/11)."""
from __future__ import annotations

import logging

from noctornal_api.config import SAMPLE_CAP_ENV, declared_cap

log = logging.getLogger("noctornal.samples")

SUBMITTED = "SUBMITTED"

QUARANTINED = "QUARANTINED"

TRIAGED = "TRIAGED"

ASSIGNED = "ASSIGNED"

IN_ANALYSIS = "IN_ANALYSIS"

REPORTED = "REPORTED"

REJECTED = "REJECTED"

#: What the queue can be filtered by, in queue order. SUBMITTED is in the enum but never landed in (a
#: submission lands in QUARANTINED), so it is not offered.
QUEUE_STATES = (QUARANTINED, TRIAGED, ASSIGNED, IN_ANALYSIS, REPORTED,
                REJECTED)

#: What the queue shows when no state is asked for: work still waiting.
WORKING_SET = (QUARANTINED, TRIAGED, ASSIGNED)

#: What `reject()` does with the bytes. `preserve` (the default) moves the ciphertext into the
#: preservation store under a legal hold and keeps the data key; `destroy` deletes it. Anything else
#: refuses, naming this variable, so a typo cannot silently pick a disposition nobody chose.
DISPOSITION_ENV = "NOCTORNAL_REJECTED_SAMPLE_DISPOSITION"

PRESERVE = "preserve"

DESTROY = "destroy"

DISPOSITIONS = (PRESERVE, DESTROY)

#: The two verbs around a preserved sample (migration 0063). The
#: authoriser and the retriever hold different roles on purpose, and the
#: table refuses an authorisation whose two people are one person.
AUTHORISE_PERMISSION = "sample.preserved.authorise"

RETRIEVE_PERMISSION = "sample.preserved.retrieve"

#: What a download ticket may be spent on (0063). The redemption re-reads
#: the permission that belongs to the purpose, and the route reads the
#: store that belongs to it, so one purpose can never be spent as the
#: other.
TICKET_DOWNLOAD = "download"

TICKET_RETRIEVAL = "preserved_retrieval"

#: How long an authorisation to retrieve a preserved sample may last. The
#: table's CHECK holds the same bound, so the number here is the
#: friendlier refusal and not the control.
MAX_AUTHORISATION_DAYS = 30

#: The entity a selector extracted by a lab analysis is proposed as (docs/11). Anything not named here is
#: proposed as a SELECTOR, the shape the capture extractor uses.
_NODE_FOR_SELECTOR = {
    "DOMAIN": "INFRA", "IPV4": "INFRA", "IPV6": "INFRA", "URL": "INFRA",
    "ONION": "INFRA", "ASN": "INFRA",
    "BTC_ADDR": "WALLET", "ETH_ADDR": "WALLET", "XMR_ADDR": "WALLET",
    "TRON_ADDR": "WALLET",
}

#: How long a preserving rejection waits for the sample's row lock. The lock is taken before anything is
#: copied, so a second rejection waits, then sees REJECTED, rather than leaving a held version no row
#: names and this product can never delete. A module constant so a test can shorten it.
REJECT_LOCK_TIMEOUT = "5s"


#: Why a `destroy` rejection of a held sample is refused. Said twice, once
#: before any lock and once under it (a hold placed in between counts).
_HOLD_REFUSES_DESTROY = (
    "this sample is under a legal hold, and a hold is "
    "unqualified: it overrides all deletion, everywhere. "
    "This deployment destroys rejected samples "
    f"({DISPOSITION_ENV}=destroy), so rejecting it would destroy "
    "material somebody has been ordered to preserve. If a "
    "prohibited-content policy also requires destruction, that "
    "conflict is a decision for counsel and the designated "
    "person, not for this endpoint. Lift the hold deliberately, "
    "or record the rejection without disposing of the bytes "
    "(purge_bytes=False).")

#: One VIEWED_META row per person per sample within this window. The
#: console reopens a sample after every action it takes, and a ledger
#: with a "viewed" row between every real event is one nobody reads.
VIEW_DEDUPE_SECONDS = 300

#: The industry convention (MalwareBazaar, VirusShare, malware-traffic).
#: It is a safety interlock, not a secret.
ARCHIVE_PASSWORD = b"infected"

#: Declared by NOCTORNAL_MAX_SAMPLE_BYTES, 256 MiB when unset (same reader as the evidence cap,
#: `config.declared_cap`). A larger sample is a disk image or a mistake. The sample bucket is not
#: object-locked (docs/11), so this cap is about memory and the queue, and a production boot does not
#: insist on the declaration.
MAX_SAMPLE_BYTES = declared_cap(SAMPLE_CAP_ENV)

#: How long a download ticket is good for (0061). It spans two back-to-back requests of one browser (mint
#: on the application origin, redeem on the sample origin), not a session. Sixty seconds leaves ample
#: headroom for a slow link and still makes a ticket copied from a proxy log inert. Tickets are single-use.
DOWNLOAD_TICKET_TTL_SECONDS = 60

#: The verb gating a sample's bytes, in one place: `routers/samples.py` gates the download and the mint
#: on it, and redemption re-reads it on the sample origin (`_still_authorised`). Two spellings could
#: ungate one door while the other kept refusing.
DOWNLOAD_PERMISSION = "sample.download"

#: Which permission a ticket's redemption re-reads, by the ticket's
#: purpose (0063). Keyed on the column's CHECK vocabulary, so a purpose
#: this build does not know raises a KeyError rather than falling back to
#: either permission.
_PURPOSE_PERMISSION = {
    TICKET_DOWNLOAD: DOWNLOAD_PERMISSION,
    TICKET_RETRIEVAL: RETRIEVE_PERMISSION,
}


#: Who a machine analysis row says produced it, by kind.
MACHINE_PRODUCERS: dict[str, str] = {
    "STATIC": "NocTORnal static triage",
    "YARA": "YARA scan",
    "SANDBOX": "CAPEv2 sandbox",
    "ARCHIVE": "NocTORnal archive expansion",
}

#: Where a proposal made from an analysis says it came from, by the row's (origin, machine kind).
PROPOSAL_ORIGINS: dict[tuple[str, str | None], str] = {
    ("analyst", None): "lab/analysis",
    ("machine", "STATIC"): "lab/static-triage",
    ("machine", "SANDBOX"): "lab/sandbox",
}

#: The two stores a sample's bytes are read from.
STORE_WORKING = "working"

STORE_PRESERVATION = "preservation"
