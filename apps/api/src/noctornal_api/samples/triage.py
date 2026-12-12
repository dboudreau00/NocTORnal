"""Static triage: file type by structure, entropy, the step list and the gaps that are not stored."""
from __future__ import annotations

import hashlib
import math
from dataclasses import dataclass, field

from noctornal_api.wording import agree, count_of

# ---------------------------------------------------------------------------
# Static triage -- pure, no I/O, no execution
# ---------------------------------------------------------------------------

#: Magic bytes, longest first so a prefix cannot shadow a longer match.
#: Typed by STRUCTURE, never by extension: the extension is part of the
#: attacker's message, and `invoice.pdf.exe` is the oldest trick there is.
_MAGIC: list[tuple[bytes, str]] = [
    (b"\x7fELF", "ELF"),
    (b"MZ", "PE/MZ"),
    (b"\xca\xfe\xba\xbe", "Mach-O universal"),
    (b"\xcf\xfa\xed\xfe", "Mach-O 64"),
    (b"\xce\xfa\xed\xfe", "Mach-O 32"),
    (b"PK\x03\x04", "ZIP or OOXML"),
    (b"Rar!\x1a\x07", "RAR"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip"),
    (b"\x1f\x8b", "gzip"),
    (b"BZh", "bzip2"),
    (b"\xfd7zXZ\x00", "xz"),
    (b"%PDF-", "PDF"),
    (b"\xd0\xcf\x11\xe0", "OLE compound (legacy Office)"),
    (b"#!", "script with shebang"),
]


@dataclass(frozen=True)
class Triage:
    """What static triage established, and what it could not.

    A NULL imphash reads as "this sample has no imports"; a recorded gap reads as "nobody looked". An
    absence with no reason is indistinguishable from a finding.
    """

    sha256: bytes
    sha1: bytes
    md5: bytes
    byte_size: int
    file_type: str
    entropy: float
    gaps: list[dict] = field(default_factory=list)


def shannon_entropy(data: bytes) -> float:
    """Bits per byte. Above ~7.2 means packed, encrypted or compressed --
    which is a triage signal, not a verdict."""
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    size = len(data)
    return -sum((c / size) * math.log2(c / size) for c in counts if c)


def file_type_of(data: bytes) -> str:
    for magic, label in _MAGIC:
        if data.startswith(magic):
            return label
    # A tar's magic sits at offset 257, not at the start; a plain tar is typed so expansion can see it.
    if len(data) > 262 and data[257:262] == b"ustar":
        return "tar"
    return "unknown"


#: What a stored or derived gap says about its check. `pending`: static triage will run it;
#: `not_applicable`: it does not apply to this sample (not a PE, no Rich header); `skipped`: a limit kept
#: it from running; `failed`: it ran and did not finish; `unavailable`: this deployment cannot run it.
GAP_STATUSES = ("pending", "not_applicable", "skipped", "failed",
                "unavailable")

#: The checks the static-triage runner settles, in the order they are
#: listed on a new sample.
STATIC_STEPS = ("imphash", "rich_header_hash", "ssdeep", "tlsh", "yara")

PENDING_REASON = "static triage has not run yet; it runs after submission"

#: Gaps computed when a sample is read rather than stored: a stored copy would go stale the moment the
#: deployment's answer changed. The steps are prohibited-content screening's.
DERIVED_GAP_STEPS = ("prohibited_content_screening",
                     # Exact hashes only, and containers only.
                     "prohibited_content_perceptual",
                     "prohibited_content_archive_members")


def _archive_members_gap(gaps: list[dict], triage_gaps,
                         unscreened: int | None | bool) -> list[dict]:
    """The derived "archive members were not compared" gap of one archive.

    Takes its stored gaps and what its finished expansion recorded: `False` when no expansion finished
    (pending, failed, refused, or never run), None when a finished one does not say, else how many entries
    were refused with bytes behind them. Dropped only when the expansion finished and left nothing
    uncompared; reworded to a count when it left some; kept as it is otherwise."""
    pending = any(isinstance(g, dict) and g.get("step") == "archive_expansion"
                  for g in triage_gaps or [])
    if pending or unscreened is False or unscreened is None:
        return gaps
    kept = [g for g in gaps
            if g.get("step") != "prohibited_content_archive_members"]
    if unscreened == 0:
        return kept
    return kept + [{
        "step": "prohibited_content_archive_members",
        "status": "unavailable",
        "reason": (f"{count_of(unscreened, 'entry', 'entries')} of this "
                   f"archive could not be stored as samples and "
                   f"{agree(unscreened, 'was', 'were')} not compared; the "
                   f"members that were stored were each compared on their "
                   f"own")}]


#: The file types that are archives: expanded, or refused by name, after static triage. Read by `triage`
#: and by screening's derived gap.
ARCHIVE_FILE_TYPES = frozenset({"ZIP or OOXML", "RAR", "7-Zip", "gzip",
                                "bzip2", "xz", "tar"})


def triage(data: bytes) -> Triage:
    """Static only: nothing here executes, parses a container, or expands an archive.

    The fuzzy hashes and YARA are pending: they run afterwards in bounded child processes
    (`lab_triage`), never inside the upload request. Archive expansion is likewise deferred to
    `lab_archive`, which applies docs/11's depth and ratio caps; an uncapped expander is a zip bomb.
    Prohibited-content screening is a derived gap (`derived_gaps`), not a stored one.
    """
    gaps = [{"step": step, "status": "pending", "reason": PENDING_REASON}
            for step in STATIC_STEPS]
    # Pending for every archive kind the Lab types: expanded, or refused by name, after static triage
    # (`lab_archive`; unsupported kinds are refused there, in words).
    file_type = file_type_of(data)
    if file_type in ARCHIVE_FILE_TYPES:
        gaps.append({"step": "archive_expansion", "status": "pending",
                     "reason": "archive expansion runs after static triage, "
                               "in a bounded child process"})
    else:
        gaps.append({"step": "archive_expansion", "status": "not_applicable",
                     "reason": "not an archive of a kind this build expands"})
    return Triage(
        sha256=hashlib.sha256(data).digest(),
        sha1=hashlib.sha1(data, usedforsecurity=False).digest(),
        md5=hashlib.md5(data, usedforsecurity=False).digest(),
        byte_size=len(data),
        file_type=file_type,
        entropy=round(shannon_entropy(data), 4),
        gaps=gaps,
    )
