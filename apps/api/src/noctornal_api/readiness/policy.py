"""Policy declarations: the rejected-sample disposition, retention rules, the retention sweep, content screening and
conversation minimisation."""
from __future__ import annotations

import os
from datetime import timezone

import psycopg

from noctornal_api.objectstore.settings import bucket_for as store_bucket_for
from noctornal_api.readiness.core import Check
from noctornal_api.wording import count_of


#: A REJECTED sample is preserved unless the deployment declares otherwise (docs/17 F2). The variable, its
#: values and its default are the preservation store's contract (`samples.py`); read here only for the L1
#: evidence.
DISPOSITION_ENV = "NOCTORNAL_REJECTED_SAMPLE_DISPOSITION"


PRESERVE_BUCKET_ENV = "PRESERVE_BUCKET"


PRESERVE_BUCKET_DEFAULT = "noctornal-preserved"


def rejected_sample_disposition() -> tuple[str | None, str]:
    """`(disposition, raw)`: "preserve" or "destroy", or None when the variable holds anything else, which the
    reject path refuses on. Unset or blank is preserve. Read through `samples.disposition_setting()`, the reject
    path's own reading, so the register cannot report a disposition the reject path would not apply. Imported
    inside the function: the sample service is needed only here."""
    from noctornal_api.samples import disposition_setting
    disposition, _problem = disposition_setting()
    return disposition, os.environ.get(DISPOSITION_ENV, "")


def _disposition_evidence() -> str:
    """The sentence the L1 evidence carries about what a rejection does, so a green L1 cannot hide a build that
    destroys rejected samples."""
    disposition, raw = rejected_sample_disposition()
    bucket = store_bucket_for("preserve")
    if disposition == "preserve":
        how = "the default" if not raw.strip() else f"{DISPOSITION_ENV}={raw.strip()}"
        return (f"A rejected sample is PRESERVED into {bucket} under a legal "
                f"hold ({how}), and retrieving it needs a second person's "
                f"authorisation")
    if disposition == "destroy":
        return (f"A rejected sample is DESTROYED ({DISPOSITION_ENV}=destroy): "
                f"its bytes and data key are deleted, except under a legal "
                f"hold, which refuses the destruction. Nothing is preserved")
    return (f"{DISPOSITION_ENV}={raw.strip()!r} is neither preserve nor "
            f"destroy, so every rejection is refused until it is corrected")


def _prohibited_content_policy(conn: psycopg.Connection) -> Check:
    """docs/16 L1. The verdict is `samples.policy_declared`'s, because that
    is the reader that decides whether ingest runs; this only adds the
    designated person and the rejected-sample disposition to the
    evidence. The disposition does not move the verdict: a wrong value
    refuses every rejection loudly rather than doing harm quietly, and
    `preservation_bucket_object_lock` fails on it by name."""
    from noctornal_api.samples import policy_declared

    declared, reference = policy_declared()
    person = os.environ.get("NOCTORNAL_DESIGNATED_PERSON", "").strip()
    disposition = _disposition_evidence()
    if declared:
        return Check(
            "prohibited_content_policy", True,
            f"NOCTORNAL_PROHIBITED_CONTENT_POLICY={reference}; "
            f"NOCTORNAL_DESIGNATED_PERSON={person}. {disposition}. "
            # One clause from the screening reader, so each fact keeps one reader; the verdict does not move on it.
            f"{_screening_clause(conn)} This is a "
            f"declaration the software records, not one it can verify "
            f"(docs/16 L1).")
    policy_set = bool(os.environ.get("NOCTORNAL_PROHIBITED_CONTENT_POLICY", "").strip())
    return Check(
        "prohibited_content_policy", False,
        f"not declared: NOCTORNAL_PROHIBITED_CONTENT_POLICY is "
        f"{'set' if policy_set else 'unset'}, NOCTORNAL_DESIGNATED_PERSON is "
        f"{'set' if person else 'unset'}; sample ingest is refused. "
        f"{disposition}",
        "have counsel write the prohibited-content policy first (docs/11, "
        "docs/16 L1), then set NOCTORNAL_PROHIBITED_CONTENT_POLICY to a "
        "reference an auditor can follow and NOCTORNAL_DESIGNATED_PERSON to "
        "whoever material is escalated to")


def _retention_rules_confirmed(conn: psycopg.Connection) -> Check:
    """docs/16 D3. The seeded periods are placeholders; a rule is confirmed
    when a named human has attached a rationale to it."""
    confirmed, total = conn.execute(
        "SELECT count(confirmed_at), count(*) FROM core.retention_rule"
    ).fetchone()
    evidence = f"{confirmed} of {total} retention rules confirmed"
    if total > 0 and confirmed == total:
        return Check("retention_rules_confirmed", True, evidence)
    if total == 0:
        evidence += " (no rules at all: the seed did not run)"
    # The console first: Records, Retention has a Confirm rule form, which `ui_target` links to. The route stays
    # second, for a scripted deployment.
    return Check(
        "retention_rules_confirmed", False, evidence,
        "confirm each placeholder rule in the console under Records, "
        "Retention (Confirm rule; it needs retention.manage and a sign-in "
        "from the last 15 minutes). The periods are jurisdictional and the "
        "build cannot choose them (docs/16 D3). Over the API: POST "
        "/retention/rules/{category}, and GET /retention/rules lists which "
        "are still placeholders")


# The deployment-wide sweep of collected documents (docs/17). Not blocking and with no CONSEQUENCES entry: a
# late sweep is a duty overdue, not a decision to settle before material arrives, and the sweep is a script an
# operator runs, so there is no console target. The verdict, counts only, is
# `retention_sweep.readiness_verdict`'s.
def _retention_sweep_current(conn: psycopg.Connection) -> Check:
    from noctornal_api import retention_sweep

    ok, evidence, action = retention_sweep.readiness_verdict(conn)
    return Check("retention_sweep_current", ok, evidence, "" if ok else action)


def _screening_active(conn: psycopg.Connection) -> bool:
    return conn.execute(
        "SELECT EXISTS (SELECT 1 FROM lab.screening_list "
        "WHERE retired_at IS NULL)").fetchone()[0]


def _screening_clause(conn: psycopg.Connection) -> str:
    """The policy row's sentence about screening."""
    from noctornal_api import screening
    n = len(screening.state(conn).active_lists)
    if not n:
        return "Screening: no hash list is loaded."
    return f"Screening: {count_of(n, 'hash list is', 'hash lists are')} active."


def _prohibited_content_screening(conn: psycopg.Connection) -> Check:
    """Whether the hash lists held are held under a recorded authority, whether every held sample has been
    screened against the newest, and whether every matched sample's bytes have left the working store.

    No list loaded PASSES with the docs/16 C3 caveat: not holding lists is the lawful default in most
    deployments, so it must not make the register unreachable. The evidence says WHETHER samples wait or are
    behind, never how many: this row is read by every holder of user.manage, and the counts span every
    compartment; the officer's section has the numbers."""
    from noctornal_api import screening
    name = "prohibited_content_screening"
    now = screening.state(conn)
    authority = (f"{screening.AUTHORITY_ENV} is declared ({now.authority})"
                 if now.authority else
                 f"{screening.AUTHORITY_ENV} is not declared")
    if not now.active_lists:
        return Check(
            name, True, f"No prohibited-content hash list is loaded; {authority}.",
            caveat=("No prohibited-content hash list is loaded, so nothing is "
                    "compared (docs/16 C3). Import one only if counsel confirms "
                    "this deployment may hold it."))
    lists = "; ".join(
        f"{x['name']} ({count_of(x['entry_count'], 'entry', 'entries')}, "
        f"{', '.join(x['algorithms'])})" for x in now.active_lists)
    last = (now.last_pass_at.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
            if now.last_pass_at else "never")
    # The worker's budget is stated, so an operator can see how long one pass may hold its loop.
    evidence = (f"Active: {lists}. {authority}. Last screening pass {last}; "
                f"the worker's pass budget {screening.PASS_BUDGET_S} seconds. "
                f"{screening.EXACT_HASH_SENTENCE} "
                f"{screening.ARCHIVE_MEMBERS_SENTENCE} Perceptual matching is "
                f"not built.")
    if now.authority is None:
        return Check(name, False,
                     f"hash lists are held with no recorded authority "
                     f"({screening.AUTHORITY_ENV}). {evidence}",
                     "declare the authority counsel gave, or retire the lists "
                     "with their entries")
    if now.pending_preservation:
        return Check(name, False,
                     f"matched samples still have their bytes in the working "
                     f"store, where nothing releases them; each screening pass "
                     f"retries the move. {evidence}",
                     "check the preservation store (preservation_bucket_"
                     "object_lock) and run scripts/sample_screen.py")
    if now.behind:
        return Check(name, False,
                     f"samples have not been screened against the newest list. "
                     f"{evidence}",
                     "schedule scripts/sample_screen.py (the production "
                     "compose's lab-cron service runs it)")
    caveats = []
    if now.unreviewed_matches:
        caveats.append("Some matches have no review recorded: the Security "
                       "Officer's screening section lists them.")
    if now.bytes_not_found:
        caveats.append("Some matched samples' bytes were found in neither "
                       "store and need the Security Officer's review.")
    return Check(name, True, evidence, caveat=" ".join(caveats))



# ---------------------------------------------------------------------------
# The sandbox. Not blocking: with no sandbox configured a detonation is recorded and nothing is sent.
# ---------------------------------------------------------------------------


_MINIMISABLE_ACTION = (
    "The Security officer's Oversight, Minimisation gaps, names each case. Ask its Lead "
    "investigator to assign a Lead investigator who is cleared for its conversations, who can "
    "then minimise them. Nothing is refused meanwhile.")


def _conversations_minimisable(conn: psycopg.Connection) -> Check:
    """Whether every closed case's conversations can be minimised by somebody assigned to it
    (decision 231).

    Fails while a closed case (CLOSED, ARCHIVED or PURGED) still holds a conversation nobody
    assigned to it is cleared to minimise: the minimisation its closure calls for (docs/16 L4)
    cannot be done by its team. A case not yet closed with one is a caveat on a passing row, since
    its team may still assign somebody. Not blocking, and no console target: nothing is refused
    while it fails, and the cases are on the Security officer's Oversight list, not in
    Administration. The evidence says whether, never how many and never which case: this row is read
    by every holder of user.manage, and the conversations span every compartment."""
    from noctornal_api.cases import CONTENT_READ_ONLY_STATES
    from noctornal_api.comms import CommsService

    name = "conversations_minimisable"
    states = CommsService(conn).minimisation_gap_states()
    if states & CONTENT_READ_ONLY_STATES:
        return Check(
            name, False,
            "At least one closed case still holds conversations that nobody assigned to it is "
            "cleared to minimise, so the minimisation its closure calls for cannot be done by "
            "its team.", _MINIMISABLE_ACTION)
    if states:
        return Check(
            name, True,
            "No closed case holds a conversation that nobody assigned to it can minimise.",
            caveat=("At least one case that is not closed holds conversations that nobody "
                    "assigned to it is cleared to minimise; closed as it is, they would stay "
                    "unminimised. " + _MINIMISABLE_ACTION))
    return Check(name, True,
                 "No case holds a conversation that nobody assigned to it can minimise.")


# ---------------------------------------------------------------------------
# The register
# ---------------------------------------------------------------------------
