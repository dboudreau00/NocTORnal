"""The Lab's one label gate: what the Lab shows nobody, the SQL that applies it and the clearance checks."""
from __future__ import annotations

from noctornal_api.samples.errors import (
    SampleError,
)
from noctornal_api.security.access import AccessResolutionError, tlp_from_name

#: SQL predicates over a sample alias `{s}` that every Lab read applies as well as the caller's labels:
#: what the Lab shows nobody, whoever asks. Screening is one line here, which keeps a matched sample out
#: of the queue, card, download and ticket, preserved retrieval and ticket, similarity, retrohunt and the
#: static-triage claim, while the Security Officer's content-free list (`exclusions=False`) still shows
#: it. A flag on each reader would leak wherever a reader forgot it.
LAB_EXCLUSIONS: tuple[str, ...] = (
    # A sample that matched a prohibited-content hash list is gone from the Lab for everyone ("no analyst
    # viewing", docs/11); only the officer's two readers opt out.
    "{s}.screening_outcome <> 'MATCH'",
)


def lab_exclusions_sql(s: str = "s") -> str:
    """The exclusions alone, for the system readers that have no caller
    and so no labels: the static-triage enqueue and claim."""
    return " AND ".join(f"({e.format(s=s)})" for e in LAB_EXCLUSIONS) or "TRUE"


def lab_gate(*, s: str = "s", c: str = "c", exclusions: bool = True) -> str:
    """The Lab's label predicate, composed as `deps.effective_labels` composes a node's.

    It is the stricter of the sample's classification and its case's, and the union of their
    compartments, against the caller's clearance and held compartments. The query LEFT JOINs the case's
    facts as {c} (`LATERAL iam.case_facts({s}.case_id)`: row-level security hides core."case" from Lab
    analysts, who hold no assignment) and passes `gate_params(...)`. Rendered at call time so
    `LAB_EXCLUSIONS` is read when the query is built."""
    gate = (f"greatest({s}.classification, "
            f"coalesce({c}.classification, {s}.classification)) "
            f"<= %(gate_clearance)s::core.tlp "
            f"AND ({s}.compartments || coalesce({c}.compartments, '{{}}')) "
            f"<@ %(gate_compartments)s::text[]")
    if exclusions and LAB_EXCLUSIONS:
        gate += " AND " + lab_exclusions_sql(s)
    return gate


def gate_params(clearance: str | None, compartments) -> dict:
    """The named parameters `lab_gate` takes. A None clearance is refused
    with queue()'s sentence: a gate that defaulted would fail open."""
    if clearance is None:
        raise SampleError(
            "queue() needs the caller's clearance. It used to default to "
            "RED, so a caller that forgot became maximally privileged in "
            "silence, which is exactly how download() came to have no "
            "label check at all.")
    return {"gate_clearance": clearance,
            "gate_compartments": sorted(compartments or ())}


#: The default-alias renderings, under fixed names. Computed at import
#: from the literal tuple above; code in this module calls `lab_gate()`
#: so a test can change the tuple.
LABEL_GATE_SQL = lab_gate()

LABEL_PREDICATE_SQL = lab_gate(exclusions=False)


def _require_clearance(clearance: str | None) -> None:
    """Refuse a caller who did not say what they are cleared for.

    One message for the two doors into a sample's bytes -- the download
    and the ticket that authorises one -- because a defaulted clearance
    is how this path came to have no label check at all, and a second
    spelling of the refusal is a second chance to get the default wrong.
    """
    if clearance is None:
        raise SampleError(
            "download() hands over live malware and needs the caller's "
            "clearance. Defaulting would make every caller that forgets "
            "silently maximally privileged, which is how this path came "
            "to have no label check at all.")


def _may_see(classification: str, compartments, clearance: str | None,
             held: frozenset[str]) -> bool:
    """Would this caller have been shown a row with these labels?

    `clearance is None` means the caller did not say, and the answer is no.
    A helper whose unknown case is "yes" is the shape that left `queue()`
    defaulting to RED and `download()` with no check at all.
    """
    if clearance is None:
        return False
    try:
        if tlp_from_name(classification) > tlp_from_name(clearance):
            return False
    except AccessResolutionError:
        return False
    return frozenset(compartments or []) <= held
