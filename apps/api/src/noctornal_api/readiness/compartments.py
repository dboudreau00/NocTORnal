"""Compartment bindings, captured documents and triage claims against their labels."""
from __future__ import annotations

import psycopg

from noctornal_api.readiness.core import Check
from noctornal_api.wording import agree, count_of


def _labels(items: list[str]) -> str:
    return ", ".join(items)


def _compartment_bindings_intact(conn: psycopg.Connection) -> Check:
    """Every bound column this release knows has a readable, enabled binding in the database, and the database
    binds nothing this release does not know (docs/00 decision 71).

    `iam.compartment_in_use` reads the bindings from the catalog and refuses while any cannot be read, and
    `compartment_lifecycle`'s rename and retire move and count the columns it lists. A test holds the two to
    one set; this watches them at runtime, which notices a trigger dropped or disabled by hand in psql.
    `iam.compartment_bindings()` is the registry's own reading."""
    from noctornal_api.compartment_lifecycle import BOUND_COLUMNS
    rows = conn.execute(
        """SELECT schema_name, table_name, column_name, kind, enabled,
                  problem FROM iam.compartment_bindings()""").fetchall()
    broken = [(f"{s}.{t}", p) for s, t, _c, _k, _e, p in rows
              if p is not None]
    formed = {(s, t, c, k) for s, t, c, k, _e, p in rows if p is None}
    disabled = sorted(f"{s}.{t}.{c}" for s, t, c, _k, e, p in rows
                      if p is None and not e)
    known = set(BOUND_COLUMNS)
    missing = sorted(f"{s}.{t}.{c}" for s, t, c, _k in known - formed)
    unknown = sorted(f"{s}.{t}.{c}" for s, t, c, _k in formed - known)
    if not (broken or disabled or missing or unknown):
        n = len(formed)
        return Check("compartment_bindings_intact", True,
                     f"{count_of(n, 'compartment column is', 'compartment columns are')} "
                     f"bound to the registry, as this release expects.")
    said = []
    if missing:
        k = len(missing)
        said.append(
            f"{count_of(k, 'column this release binds has', 'columns this release binds have')} "
            f"no binding in the database ({_labels(missing)}), so an "
            f"unregistered key can be written into "
            f"{agree(k, 'it', 'them')} and a key "
            f"{agree(k, 'it carries', 'they carry')} can be dropped.")
    if unknown:
        j = len(unknown)
        said.append(
            f"{count_of(j, 'column is', 'columns are')} bound in the "
            f"database and unknown to this release ({_labels(unknown)}): "
            f"renaming a key {agree(j, 'it carries', 'they carry')} is "
            f"refused until the release knows {agree(j, 'it', 'them')}.")
    if disabled:
        said.append(
            f"The binding on {_labels(disabled)} "
            f"{agree(len(disabled), 'is', 'are')} disabled, so an "
            f"unregistered key can be written there.")
    for table, problem in broken:
        said.append(
            f"The binding on {table} cannot be read ({problem}), so no "
            f"compartment can be renamed or retired.")
    return Check(
        "compartment_bindings_intact", False, " ".join(said),
        "run alembic upgrade head; if the database is already at head, "
        "recreate each named binding as the migration that added it did, "
        "and rename or retire no compartment until this passes")


def _captured_documents_compartmented(conn: psycopg.Connection) -> Check:
    """Captured documents a compartmented case cites that carry no compartment (migration 0071 could not label
    them, because no lock fits every case that cites them), and captures that carry a compartment an ingest feed
    now uses for victim data. Always passes: nothing here is refused, and the caveat keeps it in view."""
    from noctornal_api.legacy_records import (
        unlabelled_captures_count,
        victim_data_captures_count,
    )
    n = unlabelled_captures_count(conn)
    v = victim_data_captures_count(conn)
    if n:
        evidence = (f"{count_of(n, 'captured document', 'captured documents')} "
                    f"that a compartmented case cites "
                    f"{agree(n, 'carries', 'carry')} no compartment.")
    else:
        evidence = ("Every captured document a compartmented case cites "
                    "carries a compartment.")
    caveats = []
    if n:
        caveats.append(
            f"{agree(n, 'It was', 'They were')} captured before this release "
            f"into cases with no compartment in common, so no lock fits every "
            f"case that cites {agree(n, 'it', 'them')}, and "
            f"{agree(n, 'it is', 'they are')} listed in the collection to "
            f"every reader at {agree(n, 'its', 'their')} TLP. python "
            f"scripts/legacy_records.py --section captures lists "
            f"{agree(n, 'it', 'them')}.")
    if v:
        caveats.append(
            f"{count_of(v, 'captured document carries', 'captured documents carry')} "
            f"a compartment an ingest feed now uses to wall off third-party "
            f"personal data, so {agree(v, 'its', 'their')} text is in the "
            f"collection's free-text index. python scripts/legacy_records.py "
            f"--section victim-captures lists {agree(v, 'it', 'them')}.")
    return Check("captured_documents_compartmented", True, evidence,
                 caveat=" ".join(caveats))


def _triage_claims_within_labels(conn: psycopg.Connection) -> Check:
    """ATTRIBUTE claims accepted from Triage under older rules that the accept would now refuse: readable below
    the label of what they were found in, or attached to an entity in another case. Listed, never moved: a
    claim's own columns are not written again (invariant 5), and no verb raises an existing entity's label."""
    from noctornal_api.legacy_records import claim_counts
    counts = claim_counts(conn)
    n, k = counts["underlabelled"], counts["underlabelled_cases"]
    m, shut = counts["other_case"], counts["closed"]
    if not n and not m:
        return Check("triage_claims_within_labels", True,
                     "No claim accepted from Triage is readable below the "
                     "label of what it was found in.")
    parts = []
    if n:
        parts.append(
            f"{count_of(n, 'claim', 'claims')} accepted from Triage before "
            f"Alpha 6 {agree(n, 'is', 'are')} readable below the label of "
            f"what {agree(n, 'it was', 'they were')} found in, in "
            f"{count_of(k, 'case', 'cases')}")
    if m:
        parts.append(
            f"{count_of(m, 'claim was', 'claims were')} attached to an "
            f"entity in another case")
    evidence = ", and ".join(parts) + ". Nothing moves them automatically."
    if shut:
        evidence += (f" {count_of(shut, 'of them is', 'of them are')} in a "
                     f"closed case, which must be reopened to retract "
                     f"{agree(shut, 'it', 'them')}.")
    return Check(
        "triage_claims_within_labels", False, evidence,
        "run python scripts/legacy_records.py --section underlabelled on the "
        "server and give each case's analysts its rows to retract")


def _triage_claims_dated(conn: psycopg.Connection) -> Check:
    """Claims accepted from Triage that cite a document and carry no observation date. Always passes: a missing
    date shortens First seen and Last seen and harms nothing else. Nothing fills it (invariant 5 is not
    amended; docs/00 open question 11): an analyst gives a claim its date by supersession, the inspector's
    Date this claim."""
    from noctornal_api.legacy_records import undated_count
    n = undated_count(conn)
    if not n:
        return Check("triage_claims_dated", True,
                     "Every claim accepted from Triage that cites a document "
                     "carries its date.")
    return Check(
        "triage_claims_dated", True,
        f"{count_of(n, 'claim', 'claims')} accepted from Triage before "
        f"Alpha 6 {agree(n, 'has', 'have')} no observation date.",
        caveat=(f"First seen and Last seen ignore {agree(n, 'it', 'them')}. "
                f"python scripts/legacy_records.py --section undated lists "
                f"{agree(n, 'it', 'them')} with the date each document "
                f"gives. An analyst gives a claim its date in the inspector "
                f"(Date this claim), which supersedes it with a dated claim "
                f"and leaves the old one on record."))
