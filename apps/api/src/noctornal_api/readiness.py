"""The code-checkable facts from the legal register (docs/16), in one place.

`report(conn)` runs every check and returns `{ready, checks}`. `ready` is the conjunction of the checks and
nothing else, and every check carries evidence (the number, the name, the version, the error): a verdict
without evidence is an opinion an operator cannot act on.

Every probe runs under `_guarded`, so a down service is a failed check (`ok=False`, the exception as evidence,
the check's standing action), never a 500. Where the code already decides something
(`limits.rate_limiting_disabled`, `samples.policy_declared`, `samples.sample_origin`, `envelope._load_kek`), the
check calls that reader rather than keeping its own copy of the rule.

`BLOCKING_CHECKS` name decisions that must be settled before real material arrives, so a caller may refuse on
them: the poll route, and the cron in `scripts/collection_poll.py`, through `blocking_failures(conn)`, which runs
only those checks so a poll never waits on a MinIO round trip. `report()` carries the tier on every check
(`blocking`) and lists the failing ones once (`blocking_failures`).

Whether the referenced policy exists, whether counsel has reviewed the deployment and whether the retention
periods are right are declarations the software records and cannot verify. So `ready=true` means "every check
in this list passes", not "this deployment is lawful" or "docs/16 is satisfied". Some items are checked only as
far as code can, and the passing evidence says so: C8 (Redis reachable, its eviction policy, foreign keys; not a
second server behind the same address), C9 (the sample origin is set, is an origin, differs from the
application's, and which one this process is; not that another process serves it or that the hostnames are a
real split) and C2 (this store refused to delete a locked canary version; not that nothing else can remove an
object).
"""
from __future__ import annotations

import logging
import os
import time
from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

import psycopg

from noctornal_api.config import EVIDENCE_CAP_ENV
from noctornal_api.objectstore.settings import StoreConfigError, StoreSettings
from noctornal_api.objectstore.settings import bucket_for as store_bucket_for
from noctornal_api.objectstore.settings import resolve as resolve_store
from noctornal_api.readyz import migration_heads
from noctornal_api.wording import agree, count_of

log = logging.getLogger("noctornal.readiness")

#: Migration scripts, relative to this file (the repository root is four levels up). Resolved from `__file__`,
#: not the working directory, because the API starts from wherever the operator happens to be.
_REPO_ROOT = Path(__file__).resolve().parents[4]
_MIGRATIONS_DIR = _REPO_ROOT / "db" / "migrations"

#: How long a readiness probe waits on a service that does not answer.
#: Longer than the limiter's own 250ms (this is an operator asking once,
#: not a request path) but short enough that a hung MinIO does not hold
#: the whole report for minutes -- urllib3's default is five.
_PROBE_CONNECT_S = 1.0
_PROBE_READ_S = 5.0

_TOTP_KEK_ENV = "NOCTORNAL_TOTP_KEK"
_PEPPER_ENV = "NOCTORNAL_INGEST_PEPPER"

#: The table whose ownership `_app_db_role_not_owner` reads; any Alembic-created table would answer. The
#: ledgers the answer is about are `audit.event` and `core.evidence_custody`, whose append-only triggers an
#: owner can switch off.
_OWNERSHIP_PROBE_TABLE = "core.node"


@dataclass(frozen=True)
class Check:
    """One line of the register.

    `action` is what an operator does about a failure; it is empty when `ok` is True.

    `blocking` says a caller may refuse on this row. It is stamped from the register in `run_checks`, never by
    the probe, so one list decides what refuses.

    `consequence` (what the product refuses while the check fails) and `ui_target` (where in the console the
    check is settled, as "tab/subtab") are stamped the same way, only on a failed row. `consequence` is empty
    when the check passes; `ui_target` is empty when the check is settled by configuration.

    `caveat` is the probe's, only on a passing row: a standing condition the operator has to see although the
    verdict is right to pass. The console draws it outside the fold of passing rows. A failed row has an action
    instead, so `_register_facts` drops a caveat from it.
    """
    check: str
    ok: bool
    evidence: str
    action: str = ""
    blocking: bool = False
    consequence: str = ""
    ui_target: str = ""
    caveat: str = ""

    def as_dict(self) -> dict:
        return {"check": self.check, "ok": self.ok,
                "evidence": self.evidence, "action": self.action,
                "blocking": self.blocking, "consequence": self.consequence,
                "ui_target": self.ui_target, "caveat": self.caveat}


def _guarded(name: str, action: str, probe: Callable[[], Check]) -> Check:
    """Run one probe; an exception is a failed check with the error as
    evidence, and never propagates. See the module docstring for why."""
    try:
        return probe()
    except Exception as exc:  # noqa: BLE001 - every failure is a verdict here
        log.warning("readiness check %s raised", name, exc_info=True)
        # Type name first so a truncated message still says what happened;
        # truncated because a urllib3 MaxRetryError repeats itself for
        # several hundred characters.
        detail = f"{type(exc).__name__}: {str(exc)[:300]}"
        return Check(name, False, detail, action)


# ---------------------------------------------------------------------------
# The checks
# ---------------------------------------------------------------------------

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


def _active_holders(conn: psycopg.Connection, role: str) -> int:
    return conn.execute(
        """SELECT count(DISTINCT u.id)
             FROM iam.app_user u
             JOIN iam.user_role ur ON ur.user_id = u.id
            WHERE ur.role_key = %s AND u.is_active""",
        (role,),
    ).fetchone()[0]


def _security_officer_present(conn: psycopg.Connection) -> Check:
    """Break-glass refuses to grant when nobody can review it, so a deployment with no active SECURITY_OFFICER
    has no emergency access.

    The evidence names the holders and says when the only one can also invoke break-glass: nobody reviews their
    own, so `invoke()` refuses unless another officer exists (`break_glass.py`). The verdict does not move,
    because a single-operator install holding every role is a documented design choice
    (`iam_admin.create_first_admin`) and failing a BLOCKING check on it would refuse collection on every fresh
    install. It is reported as the row's `caveat`, not in the evidence, because the console folds passing rows
    away.
    """
    rows = conn.execute(
        """SELECT u.email,
                  EXISTS (SELECT 1 FROM iam.user_role r2
                            JOIN iam.role_permission rp
                              ON rp.role_key = r2.role_key
                           WHERE r2.user_id = u.id
                             AND rp.permission_key = 'break_glass.invoke')
             FROM iam.app_user u
             JOIN iam.user_role ur ON ur.user_id = u.id
            WHERE ur.role_key = 'SECURITY_OFFICER' AND u.is_active
            ORDER BY u.email""").fetchall()
    n = len(rows)
    # Agreed, not a bracketed plural: the register prints this as its evidence. The count stays first, because
    # tests and operators read it as the verdict.
    evidence = count_of(n, "active SECURITY_OFFICER account",
                        "active SECURITY_OFFICER accounts")
    if n:
        shown = ", ".join(r[0] for r in rows[:5])
        evidence += f" ({shown}{', and more' if n > 5 else ''})"
    caveat = ""
    if n == 1 and rows[0][1]:
        caveat = (
            f"{rows[0][0]} is the only Security Officer and can also invoke "
            "break-glass. Nobody reviews their own, so break-glass is refused "
            "to them until a second person holds this role. Grant "
            "SECURITY_OFFICER to a second person, ideally one who "
            "administers nothing and leads no case.")
    return Check(
        "security_officer_present", n >= 1, evidence,
        "" if n >= 1 else
        "grant SECURITY_OFFICER to an active account in the console under "
        "Admin, Accounts (Grant role), ideally to someone who is not the "
        "administrator configuring this: nobody reviews their own "
        "break-glass. Break-glass refuses every request while nobody can "
        "review it, and audit.read is held by this role alone. Over the "
        "API: POST /admin/users/{user_id}/roles",
        caveat=caveat)


def _sys_admin_present(conn: psycopg.Connection) -> Check:
    """`user.manage` is held by SYS_ADMIN alone. With none active, accounts
    can only be repaired from the database shell."""
    n = _active_holders(conn, "SYS_ADMIN")
    return Check(
        "sys_admin_present", n >= 1,
        count_of(n, "active SYS_ADMIN account", "active SYS_ADMIN accounts"),
        "" if n >= 1 else
        "grant SYS_ADMIN to an active account (Admin, Accounts); "
        "user.manage is held by SYS_ADMIN alone, so with none the only "
        "repair path is scripts/bootstrap.py on the server")


def _totp_kek_set(conn: psycopg.Connection) -> Check:
    """Calls `envelope._load_kek`, the reader every encrypt and decrypt calls, so this check and the envelope
    cannot disagree about what a usable KEK is. The evidence is the reader's own refusal.

    A KEK with a trailing newline (as a Docker or Kubernetes secret file holds) works in the envelope, so it
    must pass here. Neither `_load_kek`'s messages nor this check quote the value, so the KEK cannot leak into a
    screenshot of the register.
    """
    from noctornal_api.security.envelope import _load_kek

    action = (
        f"set {_TOTP_KEK_ENV} to a base64-encoded 32-byte key in the API's "
        f"environment; without it no TOTP secret can be sealed or opened, so "
        f"nobody can enrol or sign in")
    try:
        key = _load_kek()
    except (RuntimeError, ValueError) as exc:
        # RuntimeError is `_load_kek`'s own refusal (unset, wrong length). ValueError catches the binascii.Error
        # it lets through for a value even the lenient decoder cannot parse (bad padding), so `_guarded` does
        # not label it a crash.
        return Check("totp_kek_set", False, str(exc), action)
    return Check("totp_kek_set", True,
                 f"{_TOTP_KEK_ENV} is set and decodes to {len(key)} bytes")


def _kek_ring_opens_stored_secrets(conn: psycopg.Connection) -> Check:
    """Does the ring open every key id the database actually holds?

    `totp_kek_set` proves the active key decodes; this proves the keys open things: up to `sealed.SAMPLE_ROWS`
    blobs per (table, key id) across the five sealed columns (`security/sealed.SEALED_COLUMNS`), through
    `envelope.can_open`, counted because one row's verdict is not a group's. Without it a KEK changed under a
    live database (rotated, or restored from the wrong backup) leaves the register green while every login
    answers 500.

    Failure evidence names the table, the row count and the key id, and says whether no key of that id is in
    the ring or the key of that id does not open the blob. It never prints key material.

    Not blocking: it is an operability failure (nobody can sign in), the class of `sys_admin_present`, not a
    decision that cannot wait.
    """
    from noctornal_api.security import envelope
    from noctornal_api.security.sealed import inventory

    name = "kek_ring_opens_stored_secrets"
    action = (
        "add the key that sealed those rows to NOCTORNAL_TOTP_KEK_RETIRED as "
        "id=base64 (or restore it as NOCTORNAL_TOTP_KEK), restart, then run "
        "scripts/rewrap_secrets.py --apply to move every row under the active "
        "key; security/envelope.py has the runbook")
    try:
        ids = envelope.key_ids()
    except (RuntimeError, ValueError) as exc:
        return Check(name, False, str(exc), action)
    active, retired = ids[0], ids[1:]
    ring = f"active {active}" + (
        f", retired {', '.join(retired)}" if retired else ", no retired keys")
    groups = inventory(conn)
    if not groups:
        return Check(name, True, f"ring: {ring}; no sealed rows yet")
    bad = [g for g in groups if not g.opens]
    if bad:
        detail = "; ".join(g.describe() for g in bad)
        return Check(name, False, f"ring: {ring}; cannot open: {detail}", action)
    held = ", ".join(g.describe() for g in groups)
    evidence = f"ring: {ring}; every checked row opens ({held})"
    if any(g.key_id != active for g in groups):
        evidence += ("; rows under a retired id remain, so run "
                     "scripts/rewrap_secrets.py --apply before dropping it")
    return Check(name, True, evidence)


def _ingest_pepper_set(conn: psycopg.Connection) -> Check:
    """Calls `ingest._pepper`, the reader every issued ingest key and victim-credential fingerprint goes
    through, so the check cannot disagree with the product (see `_totp_kek_set`).

    Not blocking: an unset pepper stops ingest keys and fingerprint correlation and nothing else, and refusing a
    collection poll over it would gate on an unrelated fault. The value is never quoted, only its length.
    """
    from noctornal_api.ingest import IngestError, _pepper

    action = (
        f"set {_PEPPER_ENV} in the API's environment to a long random string. "
        f"Set it ONCE and keep it: the ingest keys and victim-credential "
        f"fingerprints already stored were HMAC'd with the previous value and "
        f"do not survive a rotation (docs/12)")
    try:
        pepper = _pepper()
    except IngestError as exc:
        return Check("ingest_pepper_set", False, str(exc), action)
    return Check(
        "ingest_pepper_set", True,
        f"{_PEPPER_ENV} is set and is {len(pepper)} bytes; it is deliberately "
        f"a different secret from {_TOTP_KEK_ENV}, so a compromise of one is "
        f"not a compromise of the other")


def _audit_pepper_set(conn: psycopg.Connection) -> Check:
    """Calls `audit_hash.pepper_state`, the verdict the boot refusal takes too, so the check cannot
    disagree with the product (see `_totp_kek_set`).

    Not blocking: an unset pepper costs the audit log its address and sign-in identifier hashes and stops
    nothing else. The value is never quoted, only its length.
    """
    from noctornal_api.security.audit_hash import MIN_PEPPER_CHARS, PEPPER_ENV, pepper_state

    state = pepper_state()
    action = (
        f"set {PEPPER_ENV} in the API's environment to a random string of at least "
        f"{MIN_PEPPER_CHARS} characters that no other secret shares, and restart. Rotating it "
        f"is allowed: new rows stop matching older ones for the same address, and nothing "
        f"stored breaks")
    if not state.ok:
        return Check("audit_pepper_set", False, state.why, action)
    return Check(
        "audit_pepper_set", True,
        f"{PEPPER_ENV} is set and is {state.length} characters, a secret of its own")


def _credentials_not_published(conn: psycopg.Connection) -> Check:
    """Does any credential this process holds carry a value somebody has already published?

    The verdict is `config.published_credentials`, the reader a production boot refuses on. The row exists as
    well because the boot refuses only under `NOCTORNAL_ENV=production` exactly spelt: a deployment that wrote
    `prod` would start on the development password silently.

    It sees this process's environment only. A Postgres or MinIO configured somewhere this process cannot read
    is not covered, and the passing evidence says so.

    Not blocking, and red on every development machine and in CI by design (see `app_db_role_not_owner`).
    Values are never quoted, only variable names and which published value each carries.
    """
    from noctornal_api.config import ENV_VAR, PRODUCTION, is_production, published_credentials

    name = "credentials_not_published"
    found = published_credentials()
    if not found:
        return Check(
            name, True,
            "no credential in this process's environment carries a value this "
            "repository, its CI workflow, its test suites or MinIO publish; a "
            "store configured outside this environment is not visible from here")
    listed = "; ".join(f"{p.variable} ({p.label})" for p in found)
    production = is_production()
    mode = ("this process runs as production, so it should not have started "
            "at all" if production else
            f"{ENV_VAR} is not {PRODUCTION}, so the boot check that refuses "
            f"these did not run; a development stack runs on them by design")
    return Check(
        name, False,
        f"{count_of(len(found), 'credential carries', 'credentials carry')} a "
        f"value anyone who has read the source already holds: {listed}. {mode}",
        "replace each with a value generated for this deployment (python -c "
        "\"import secrets; print(secrets.token_urlsafe(32))\", or for the KEK "
        "the base64 of 32 random bytes), give the limiter's Redis a password, "
        "and restart; under NOCTORNAL_ENV=production the API refuses to start "
        "on any of these")


def _app_db_role_not_owner(conn: psycopg.Connection) -> Check:
    """Can the role this process is connected as switch off the append-only triggers?

    `audit.event` and `core.evidence_custody` are append-only because a BEFORE UPDATE OR DELETE trigger says so,
    and `ALTER TABLE ... DISABLE TRIGGER` is available to the table's owner and any superuser. The guarantee is
    that the server refuses it, which depends on the role the DSN names. The production compose file
    (infra/production/compose.yml) creates `noctornal`, which owns the schema and runs Alembic under
    NOCTORNAL_MIGRATION_DATABASE_URL, and `noctornal_app`, which is not the owner, not a member of it and not a
    superuser, and is what DATABASE_URL names for the API.

    Membership is read as well as ownership (`pg_has_role`): a role that may `SET ROLE noctornal` is the owner
    when it decides to be. `rolsuper` is read because a superuser may disable a trigger on any table.

    Not blocking, and expected to fail on developer machines and in CI, where the suites connect as the owner to
    disable triggers on purpose.
    """
    action = (
        "point DATABASE_URL at the least-privilege role `noctornal_app` and "
        "keep the owner `noctornal` for Alembic alone, in "
        "NOCTORNAL_MIGRATION_DATABASE_URL; infra/production/compose.yml sets "
        "both, and migration 0060 grants the app role the table privileges it "
        "needs without making it an owner, a member of one, or a superuser. "
        "On a development or CI database this check is expected to fail: the "
        "test suites own the tables because they disable the append-only "
        "triggers deliberately")
    row = conn.execute(
        """SELECT current_user,
                  c.relowner::regrole::text,
                  (SELECT r.rolsuper FROM pg_roles r
                    WHERE r.rolname = current_user),
                  pg_has_role(current_user, c.relowner, 'MEMBER')
             FROM pg_class c
            WHERE c.oid = to_regclass(%s)""",
        (_OWNERSHIP_PROBE_TABLE,),
    ).fetchone()
    if row is None:
        # `to_regclass` returns NULL for a table that is not there rather
        # than raising, so this is a missing schema and not a crash --
        # and reporting it as its own answer keeps the operator's action
        # right, which is to migrate rather than to change the DSN.
        who = conn.execute("SELECT current_user").fetchone()[0]
        return Check(
            "app_db_role_not_owner", False,
            f"connected as {who}; {_OWNERSHIP_PROBE_TABLE} does not exist in "
            f"this database, so there is no owner to read and nothing to "
            f"compare the connected role against",
            "run `alembic upgrade head` as the owner role first; this check "
            "reads the owner of a table that exists and cannot answer before "
            "one does")

    who, owner, is_super, is_member = row
    ledgers = ("the append-only ledgers (audit.event, core.evidence_custody) "
               "are enforced by convention rather than by the server")
    if is_super:
        return Check(
            "app_db_role_not_owner", False,
            f"connected as {who}, which is a SUPERUSER: ownership is beside "
            f"the point, because a superuser may ALTER TABLE ... DISABLE "
            f"TRIGGER on {_OWNERSHIP_PROBE_TABLE} and on every other table in "
            f"the cluster, so {ledgers}",
            action)
    if is_member:
        how = (f"and {who} IS that owner" if who == owner else
               f"and {who} is a member of it, so `SET ROLE {owner}` makes it "
               f"the owner on demand")
        return Check(
            "app_db_role_not_owner", False,
            f"connected as {who}, which is not a superuser; "
            f"{_OWNERSHIP_PROBE_TABLE} is owned by {owner}, {how}. ALTER "
            f"TABLE ... DISABLE TRIGGER is available to this connection, so "
            f"{ledgers}",
            action)
    return Check(
        "app_db_role_not_owner", True,
        f"connected as {who}, which is not a superuser; "
        f"{_OWNERSHIP_PROBE_TABLE} is owned by {owner} and {who} is not a "
        f"member of it, so ALTER TABLE ... DISABLE TRIGGER on the append-only "
        f"ledgers is refused by the server rather than merely absent from the "
        f"code")


def _sample_origin_configured(conn: psycopg.Connection) -> Check:
    """docs/16 C9. Reads `samples.origin_split()`, the one verdict `samples.download()` refuses or serves on,
    not the environment variables directly.

    Fails on the three deployment problems the download refuses on (unset, not an origin, equal to the
    application origin) and, when the split is usable, says which of the two origins this process is configured
    as. Unset is reported as the control being OFF: every download refuses, and a passing register must not read
    as "invariant 10 holds". What stays human: that the sample origin is served by a process configured as it,
    and that the two hostnames are a real split and not a CNAME.
    """
    from noctornal_api.samples import masked_origin, origin_split, sample_origin

    split = origin_split()
    action = (
        "set NOCTORNAL_SAMPLE_ORIGIN to a genuinely separate origin (its own "
        "host, cookie scope and CSP, never a path on the app's own host; "
        "docs/16 C9) and, on the process that serves it, set "
        "NOCTORNAL_PUBLIC_ORIGIN to the same value; NOCTORNAL_BASE_URL names "
        "the application origin on both. Until the split is usable, "
        "samples.download() refuses every request, so no analyst can "
        "retrieve a sample at all")
    if split.role == "unconfigured":
        return Check(
            "sample_origin_configured", False,
            "CONTROL OFF: NOCTORNAL_SAMPLE_ORIGIN is not set, so there is no "
            "origin split and samples.download() refuses every request on "
            "every process (invariant 10: sample bytes are only ever served "
            "from a separate origin). Nothing about this deployment satisfies "
            "the invariant",
            action)
    if split.split_problem is not None:
        return Check(
            "sample_origin_configured", False,
            f"NOCTORNAL_SAMPLE_ORIGIN={masked_origin(sample_origin())}: {split.split_problem}",
            action)
    if split.serves_here:
        return Check(
            "sample_origin_configured", True,
            f"NOCTORNAL_SAMPLE_ORIGIN={split.sample}; this process is configured "
            f"as the sample origin (NOCTORNAL_PUBLIC_ORIGIN) and serves sample "
            f"downloads to the console at {split.app} and nothing else. That "
            f"this is a real origin split and not a CNAME onto the app's own "
            f"host is a human confirmation (docs/16 C9), which the runtime "
            f"cannot make")
    return Check(
        "sample_origin_configured", True,
        f"NOCTORNAL_SAMPLE_ORIGIN={split.sample}; this process is configured "
        f"as the application origin ({split.this}) and refuses every "
        f"download, directing the console to {split.sample}. That a process "
        f"configured with NOCTORNAL_PUBLIC_ORIGIN={split.sample} is serving "
        f"there is that process's own readiness to confirm, and that the two "
        f"are a real origin split and not a CNAME onto the app's own host is "
        f"a human confirmation (docs/16 C9), which the runtime cannot make")


def _rate_limiting_enabled(conn: psycopg.Connection) -> Check:
    """Reads the limiter's own off-switch, not a copy of it."""
    from noctornal_api.http.limits import rate_limiting_disabled

    setting = os.environ.get("NOCTORNAL_RATELIMIT", "")
    if rate_limiting_disabled():
        return Check(
            "rate_limiting_enabled", False,
            f"NOCTORNAL_RATELIMIT={setting.strip()!r}: RATE LIMITING IS DISABLED; "
            f"login guessing is braked only by the account lockout and the "
            f"analytics endpoints are an unmetered CPU-bound path",
            "unset NOCTORNAL_RATELIMIT (or set it to anything but an off value) "
            "and restart the API")
    return Check(
        "rate_limiting_enabled", True,
        f"NOCTORNAL_RATELIMIT is {'unset' if not setting.strip() else repr(setting.strip())}; "
        f"the limiter is built at startup")


def _proxy_hops_declared(conn: psycopg.Connection) -> Check:
    """Does this process know how many proxies stand in front of it?

    `limits.client_ip` takes the client's address from the peer unless `NOCTORNAL_TRUSTED_PROXY_HOPS` counts the
    proxies, and then from that far along `X-Forwarded-For`, counted from the right. With no count the peer is
    whatever uvicorn reports, and unless it trusts the proxy (`--forwarded-allow-ips`, which `compose.yml` sets)
    that is the proxy: every client is one subject to the rate limiter and the sign-in audit names the proxy as
    the origin of every login. The count is read by `limits.trusted_proxy_hops`, the reader `client_ip` uses.

    Outside production the row passes and says what it read. In production a count below one fails it. Not
    blocking: it affects who the limiter and the audit think a client is, not material a poll collects. Nor is
    it a boot refusal, because a missing count cannot be told from a deployment that really has no proxy.
    """
    from noctornal_api.config import is_production
    from noctornal_api.http.limits import HOPS_ENV, trusted_proxy_hops

    name = "proxy_hops_declared"
    raw = os.environ.get(HOPS_ENV, "").strip()
    hops = trusted_proxy_hops()
    shown = "unset" if not raw else repr(raw)
    if hops >= 1:
        return Check(
            name, True,
            f"{HOPS_ENV} is {hops}: {count_of(hops, 'proxy stands', 'proxies stand')} "
            f"in front of this process, and the client's address is the entry "
            f"{hops} from the right of X-Forwarded-For")
    if not is_production():
        return Check(
            name, True,
            f"{HOPS_ENV} is {shown}, so the peer's address is the client's. That is "
            f"right with no proxy in front, as in development; in production the "
            f"count is the number of proxies in front of the API")
    return Check(
        name, False,
        f"{HOPS_ENV} is {shown}, which counts as 0: this process takes the address "
        f"its server reports for the peer as the client's, and never reads "
        f"X-Forwarded-For itself. Behind a proxy that is right only if the server "
        f"was told to read the forwarded address (uvicorn's --forwarded-allow-ips, "
        f"which this deployment's compose file sets); where it was not, the peer is "
        f"the proxy, the rate limiter meters every client as one subject, the "
        f"sign-in audit records the proxy as the origin of every login and session "
        f"binding pins every session to one address",
        f"set {HOPS_ENV} to the number of proxies in front of the API (1 behind the "
        f"Caddy this deployment ships) in secrets.env and restart, so the "
        f"application reads the client from X-Forwarded-For itself, counted from "
        f"the right, whatever the server was started with; a count above the real "
        f"one lets a client choose its own address")


def _internal_hops_encrypted(conn: psycopg.Connection) -> Check:
    """Are the hops to Postgres and to the limiter's Redis TLS that checks the server?

    Postgres: this register's own session, from `pg_stat_ssl` for its backend, and the sslmode each DSN
    this process holds asks for (`config.database_hop`, the reader the boot refusal uses), since a session
    that happens to be TLS under `prefer` could be downgraded on the next connection. Redis: the
    limiter's own connection, through `RedisBackend.transport`, which reads the negotiated protocol and
    the server certificate's end from the live socket, and the URL as `config.redis_hop` reads it.

    In production a hop that is not TLS 1.3, or a setting that does not check the server, fails the row,
    naming the hop; a unix socket stays on the host and passes. Outside production it passes and says
    what it read, as `proxy_hops_declared` does: the development stack is plain text on purpose. Not
    blocking: it describes the transport, not material a poll collects. The evidence names protocols,
    ciphers and a date, never a host, a user or a value.
    """
    from noctornal_api.config import database_hop, is_production, redis_hop
    from noctornal_api.db import WORKER_DSN_ENV
    from noctornal_api.ratelimit_redis import RedisBackend

    name = "internal_hops_encrypted"
    production = is_production()
    faults: list[str] = []
    said: list[str] = []

    hops = {variable: database_hop(os.environ[variable])
            for variable in ("DATABASE_URL", WORKER_DSN_ENV) if os.environ.get(variable, "").strip()}
    row = conn.execute("SELECT ssl, version, cipher FROM pg_stat_ssl "
                       "WHERE pid = pg_backend_pid()").fetchone()
    session_tls, session_version, session_cipher = (bool(row[0]), row[1], row[2]) if row else \
        (False, None, None)
    if session_tls:
        said.append(f"this register's database session is {session_version} ({session_cipher})")
    else:
        said.append("this register's database session is not encrypted")
    for variable, hop in hops.items():
        said.append(f"{variable} asks for "
                    + {"verified": "sslmode=verify-full", "socket": "a unix socket",
                       "unverified": "no sslmode=verify-full",
                       "unreadable": "something the driver cannot read"}[hop])
        if hop in ("unverified", "unreadable"):
            faults.append(f"{variable} does not ask for TLS that checks the database")
    all_socket = bool(hops) and all(hop == "socket" for hop in hops.values())
    if not all_socket and not (session_tls and session_version == "TLSv1.3"):
        faults.append("the database session is not TLS 1.3")

    url = os.environ.get("REDIS_URL", "").strip()
    if not url:
        said.append("REDIS_URL is not set, so there is no Redis hop "
                    "(redis_limiter_store reports that)")
    else:
        hop = redis_hop(url)
        backend = RedisBackend(url)
        try:
            seen = backend.transport()
        finally:
            backend.close()
        if hop == "socket":
            said.append("REDIS_URL is a unix socket")
        elif not seen["answered"]:
            said.append("the limiter's Redis did not answer, so its transport could not be read")
            faults.append("the Redis hop could not be read")
        elif seen["read_from"] == "socket":
            if seen["tls"]:
                said.append(f"the limiter's Redis connection is {seen['version']} "
                            f"({seen['cipher']}), its certificate valid until "
                            f"{seen['not_after'] or 'a date the client did not verify'}")
            else:
                said.append("the limiter's Redis connection is not encrypted")
            if not (seen["tls"] and seen["version"] == "TLSv1.3"):
                faults.append("the Redis hop is not TLS 1.3")
        else:
            said.append(f"the limiter's Redis connection keeps no socket this can read, so its "
                        f"transport is taken from the URL's scheme ({'TLS' if hop != 'plaintext' else 'plain text'})")
        if hop == "plaintext" and "the Redis hop is not TLS 1.3" not in faults:
            faults.append("REDIS_URL is not rediss://")
        elif hop == "unverified":
            faults.append("REDIS_URL switches off the check of the server")

    evidence = "; ".join(said)
    if not production:
        return Check(
            name, True,
            f"{evidence}. Outside production this passes whatever it read: the development "
            f"stack's database and Redis are plain text on purpose, and the production compose "
            f"file encrypts both")
    if faults:
        return Check(
            name, False,
            f"{evidence}. So {'; '.join(faults)}, and what crosses that hop (queries and rows, or "
            f"the limiter's password and meters) can be read on the network, or answered by "
            f"something that is not the server",
            "issue the internal certificates with scripts/internal_tls.py, then give every DSN "
            "sslmode=verify-full and REDIS_URL rediss:// naming the CA; for the compose "
            "deployment sudo bash release/install.sh --production-secrets rewrites both "
            "(infra/production/README.md, step 3 and Upgrading)")
    return Check(name, True, evidence)


def _redis_limiter_store(conn: psycopg.Connection) -> Check:
    """Reachable, and not an evictor. An unknown policy is NOT ok: the register lists things confirmed, and
    "the server would not say" confirms nothing. The action tells the operator to confirm it by other means
    (docs/16 C8)."""
    from noctornal_api.http.limits import redacted_url
    from noctornal_api.ratelimit_redis import (
        CONNECT_TIMEOUT_S,
        RedisBackend,
        is_evicting_policy,
    )

    url = os.environ.get("REDIS_URL", "").strip()
    if not url:
        return Check(
            "redis_limiter_store", False,
            "REDIS_URL is not set: rate limiting is per process, so N uvicorn "
            "workers enforce N times the configured rate",
            "set REDIS_URL to a Redis reserved for the limiter, running with "
            "maxmemory-policy=noeviction (docs/16 C8)")
    where = redacted_url(url)
    backend = RedisBackend(url)
    try:
        if not backend.ping():
            return Check(
                "redis_limiter_store", False,
                f"Redis at {where} did not answer PING within {CONNECT_TIMEOUT_S}s; "
                f"every limit with on_backend_failure=DENY is refusing requests",
                "start Redis, or point REDIS_URL at the instance that is running")
        policy = backend.maxmemory_policy()
    finally:
        backend.close()
    if policy is None:
        return Check(
            "redis_limiter_store", False,
            # INFO is asked first because of the limiter's Redis ACL, so UNKNOWN means neither answered, not CONFIG alone.
            f"Redis at {where} answers PING; maxmemory-policy is UNKNOWN because "
            f"neither INFO memory nor CONFIG GET reported it (managed Redis "
            f"usually disables CONFIG)",
            "confirm out of band that the limiter's Redis runs with "
            "maxmemory-policy=noeviction, or point REDIS_URL at one whose INFO "
            "memory reports it (docs/16 C8)")
    if is_evicting_policy(policy):
        # An evicting policy seen here is an operator's own Redis, or a dev stack started from an older file and
        # never recreated, so the action names the command that recreates it.
        return Check(
            "redis_limiter_store", False,
            f"Redis at {where} answers PING; maxmemory-policy={policy}, which "
            f"deletes live rate-limit meters under memory pressure, and a deleted "
            f"meter admits the subject it was refusing with a full burst",
            "run the limiter's Redis with maxmemory-policy=noeviction, or give "
            "it its own instance (docs/16 C8). The bundled "
            "infra/docker-compose.yml runs noeviction; a dev stack started "
            "from an older copy of that file keeps its old policy until "
            "`docker compose -f infra/docker-compose.yml up -d` recreates it")
    return Check(
        "redis_limiter_store", True,
        f"Redis at {where} answers PING; maxmemory-policy="
        f"{policy or '(unset, defaults to noeviction)'}; whether the "
        f"limiter has this instance to itself is redis_limiter_isolated's "
        f"question (docs/16 C8)")


# ---------------------------------------------------------------------------
# The limiter's Redis, to itself
# ---------------------------------------------------------------------------
#
# `noeviction` is half of docs/16 C8; the other half is that nothing else lives in that Redis. A co-tenant's
# keys hold memory, and `maxmemory` is per instance: under noeviction it makes every meter write fail and every
# fail-closed limit refuse everyone, and under an evicting policy its pressure deletes the meters.
#
# The check counts and reads no value: key NAMES in the limiter's own database (SCAN), split by whether they
# sit under the limiter's prefix, and the key COUNT of every other database (INFO keyspace). The evidence holds
# counts and never a key name, because names can carry a user id or an email and the evidence goes into
# screenshots.
#
# It cannot see a tenant that holds no keys at the moment, or a second instance behind the same address; the
# passing evidence says so. A green row means nothing else has left keys here.

#: SCAN page size, and the most keys one probe walks before it stops and says it did not finish. A real
#: deployment holds hundreds; the ceiling reports a Redis that is really a million-key cache as shared quickly.
_CENSUS_PAGE = 1000
_CENSUS_LIMIT = 100_000
_CENSUS_BUDGET_S = 2.0

#: Keys a managed Redis writes into database 0 for its own bookkeeping, matched by exact name, never by
#: pattern. AWS ElastiCache adds `ElastiCacheMasterReplicationTimestamp` to every cluster; it is one small
#: value rewritten in place, not a co-tenant. The evidence counts these separately and never prints a name.
_PROVIDER_BOOKKEEPING = frozenset({b"ElastiCacheMasterReplicationTimestamp"})


def _limiter_prefix() -> bytes:
    """The prefix every key the limiter writes starts with, meters and audit throttles alike
    (`rl:<limit>:<subject>`, `rl:audit:...`).

    Read through `ratelimit_redis.limiter_key_prefix`, the reader the production ACL's key pattern is built
    from, so the census and the ACL mean the same prefix."""
    from noctornal_api.ratelimit_redis import limiter_key_prefix

    return limiter_key_prefix().encode()


@dataclass(frozen=True)
class _Census:
    """What one walk of the limiter's Redis found. Counts only."""
    db: int
    total: int                  # DBSIZE of the limiter's database
    scanned: int                # keys the walk looked at (SCAN may repeat one)
    foreign: int                # distinct keys outside the limiter's prefix
    complete: bool              # the walk reached the end of the keyspace
    others: dict[int, int] | None  # {db: key count}; None when INFO was refused
    provider: int = 0           # distinct _PROVIDER_BOOKKEEPING keys, not foreign


def _text(value) -> str:
    return value.decode("utf-8", "replace") if isinstance(value, bytes) else str(value)


def _limiter_db(client) -> int:
    """The database number the client talks to, as redis-py parsed it out
    of REDIS_URL (the `/N` path or `?db=N`)."""
    kwargs = getattr(getattr(client, "connection_pool", None), "connection_kwargs", {})
    try:
        return int(kwargs.get("db", 0) or 0)
    except (TypeError, ValueError):
        return 0


def _other_databases(client, own: int) -> dict[int, int] | None:
    """`{db: keys}` for every database but `own` that holds a key, from
    INFO keyspace; None when the server will not answer INFO."""
    try:
        info = client.info("keyspace")
    except Exception as exc:  # noqa: BLE001 - an ACL or a renamed command
        log.debug("INFO keyspace was refused: %s: %s", type(exc).__name__, exc)
        return None
    others: dict[int, int] = {}
    for section, stats in (info or {}).items():
        label = _text(section)
        if not label.startswith("db"):
            continue
        try:
            index = int(label[2:])
        except ValueError:
            continue
        if isinstance(stats, dict):
            keys = stats.get("keys", stats.get(b"keys", 0))
        else:  # "keys=3,expires=1,avg_ttl=0", on a client that did not parse it
            keys = dict(p.split("=", 1) for p in _text(stats).split(",")
                        if "=" in p).get("keys", 0)
        if index != own and int(keys):
            others[index] = int(keys)
    return others


def _census(client, prefix: bytes, *, clock=time.monotonic) -> _Census:
    """Walk the limiter's database with SCAN and count, never read.

    SCAN, DBSIZE and INFO are the only commands sent: none returns a value, and a key's name is compared with
    the prefix and dropped (only foreign names are held, as a set, so a key SCAN returns twice is counted once).
    SCAN rather than KEYS, because KEYS blocks the server and this Redis is on the request path. The page,
    ceiling and budget are read at call time, so a test can shrink them.
    """
    page, limit = _CENSUS_PAGE, _CENSUS_LIMIT
    own = _limiter_db(client)
    total = int(client.dbsize())
    deadline = clock() + _CENSUS_BUDGET_S
    foreign: set[bytes] = set()
    provider: set[bytes] = set()
    scanned = 0
    cursor = 0
    complete = False
    while True:
        cursor, keys = client.scan(cursor=cursor, count=page)
        for key in keys:
            name = key if isinstance(key, bytes) else str(key).encode()
            scanned += 1
            if name.startswith(prefix):
                continue
            # Only in database 0, where the service writes it: the same name anywhere else was put there by somebody else.
            if own == 0 and name in _PROVIDER_BOOKKEEPING:
                provider.add(name)
            else:
                foreign.add(name)
        if int(cursor) == 0:
            complete = True
            break
        if scanned >= limit or clock() >= deadline:
            break
    return _Census(own, total, scanned, len(foreign), complete,
                   _other_databases(client, own), len(provider))


# ---------------------------------------------------------------------------
# The limiter's Redis ACL, read over the limiter's own connection
# ---------------------------------------------------------------------------
#
# The census can only report a co-tenant after it has written. The production Redis prevents one: its ACL
# disables `default` and gives the limiter a user that reads and writes under its prefix alone and runs its own
# commands alone (ratelimit_redis.LIMITER_ACL_COMMANDS). This reads that configuration with ACL WHOAMI and ACL
# GETUSER over the connection REDIS_URL opens, and sends no probe a correct ACL would refuse, so every entry in
# the server's ACL LOG is a real attempt to get round it.
#
# Production fails closed on what it reads: the limiter signed in as `default`; `default` enabled, with or
# without a password; the limiter's user holding a key outside its prefix, a channel, a selector, a category or
# a command it does not send; or an ACL it cannot read. A development Redis has none of this by design, so
# outside production the row says what it read and passes on the census. Another user the ACL defines can
# still write here and would show only in the census.

@dataclass(frozen=True)
class _AclUser:
    """One user's rules as ACL GETUSER states them. Never a password."""
    enabled: bool
    nopass: bool
    keys: tuple[str, ...]       # patterns, with `~` and `%R~`-style marks taken off
    channels: tuple[str, ...]
    granted: tuple[str, ...]    # every `+` rule, lowercased: commands and @categories
    selectors: int


@dataclass(frozen=True)
class _AclPosture:
    whoami: str | None
    default: _AclUser | None
    own: _AclUser | None
    unreadable: str | None      # why the ACL could not be read; no value in it


def _patterns(value, mark: str) -> tuple[str, ...]:
    """Key or channel patterns from either shape GETUSER has had: one
    string of `~pat` words (Redis 7) or a list of bare patterns (6.x)."""
    if value is None:
        return ()
    if isinstance(value, (bytes, str)):
        words = _text(value).split()
    else:
        words = [_text(item) for item in value]
    out = []
    for word in words:
        if mark in word and word.split(mark, 1)[0] in ("", "%R", "%W", "%RW"):
            word = word.split(mark, 1)[1]
        out.append(word)
    return tuple(out)


def _acl_user(reply) -> _AclUser | None:
    """Parse a raw ACL GETUSER reply: a RESP3 map or a RESP2 flat list.
    None when the user does not exist."""
    if reply is None:
        return None
    if isinstance(reply, dict):
        fields = {_text(k).lower(): v for k, v in reply.items()}
    elif isinstance(reply, (list, tuple)):
        fields = {_text(reply[i]).lower(): reply[i + 1]
                  for i in range(0, len(reply) - 1, 2)}
    else:
        raise ValueError("ACL GETUSER answered in a shape this check does not read")
    flags = {_text(f).lower() for f in (fields.get("flags") or [])}
    keys = _patterns(fields.get("keys"), "~")
    if "allkeys" in flags:  # Redis 6.x states ~* as a flag
        keys = (*keys, "*")
    channels = _patterns(fields.get("channels"), "&")
    if "allchannels" in flags:
        channels = (*channels, "*")
    words = _text(fields.get("commands") or "").lower().split()
    granted = [w[1:] for w in words if w.startswith("+")]
    if "allcommands" in flags:
        granted.append("@all")
    return _AclUser("on" in flags, "nopass" in flags, keys, channels,
                    tuple(granted), len(fields.get("selectors") or []))


def _acl_posture(client) -> _AclPosture:
    """WHOAMI, then GETUSER for `default` and for the limiter's own user,
    over the limiter's own client and its timeouts. Raw replies, parsed
    here, so the answer does not depend on which redis-py parses ACL
    replies how. Any refusal stops the reading and is recorded by kind,
    without the URL and without a value."""
    try:
        whoami = _text(client.execute_command("ACL", "WHOAMI"))
        default = _acl_user(client.execute_command("ACL", "GETUSER", "default"))
        own = (default if whoami == "default" else
               _acl_user(client.execute_command("ACL", "GETUSER", whoami)))
    except Exception as exc:  # noqa: BLE001 - a refused ACL read is a verdict
        log.debug("the limiter's ACL could not be read: %s", type(exc).__name__)
        return _AclPosture(None, None, None,
                           f"{type(exc).__name__}: {str(exc)[:160]}")
    return _AclPosture(whoami, default, own, None)


def _acl_faults(posture: _AclPosture, prefix: str) -> list[str]:
    """What, in a production limiter's ACL, is not the isolation the
    deployment promises. Empty when it is."""
    from noctornal_api.ratelimit_redis import LIMITER_ACL_COMMANDS

    if posture.unreadable is not None:
        return [f"its ACL could not be read ({posture.unreadable}), so nothing "
                f"shows that the server confines it"]
    faults: list[str] = []
    if posture.whoami == "default":
        faults.append("the limiter signs in as the default user, which no rule "
                      "confines to the limiter's keys or commands")
    default = posture.default
    if default is not None and default.enabled:
        faults.append(
            "the default user is enabled and asks for no password, so every "
            "client that reaches this Redis is signed in as it" if default.nopass
            else "the default user is enabled, so whoever holds its password "
                 "reaches every key the limiter writes")
    own = posture.own
    if own is None and posture.whoami != "default":
        faults.append(f"ACL GETUSER has no rules for its user {posture.whoami}, so "
                      f"nothing shows what that user may do")
    if own is not None and posture.whoami != "default":
        outside = [k for k in own.keys if not k.startswith(prefix)]
        extra = sorted(set(own.granted) - set(LIMITER_ACL_COMMANDS))
        if not own.keys:
            faults.append(f"its user {posture.whoami} may touch no key, so every "
                          f"meter write fails")
        if outside:
            faults.append(f"its user {posture.whoami} may touch "
                          f"{count_of(len(outside), 'key pattern', 'key patterns')} "
                          f"outside {prefix}")
        if extra:
            faults.append(f"its user {posture.whoami} may run "
                          f"{', '.join(extra)}, which the limiter never sends")
        if own.channels:
            faults.append(f"its user {posture.whoami} may use pub/sub channels")
        if own.selectors:
            faults.append(f"its user {posture.whoami} carries "
                          f"{count_of(own.selectors, 'selector', 'selectors')} "
                          f"granting more")
    return faults


def _acl_summary(posture: _AclPosture, prefix: str, faults: list[str]) -> str:
    """One sentence on what was read, for a row that passes: confined, or
    (outside production only) what production would fail it on."""
    from noctornal_api.ratelimit_redis import LIMITER_ACL_COMMANDS

    if faults:
        return ("Outside production the census alone decides this row, and the "
                "limiter's Redis is not confined the way production requires: "
                + "; ".join(faults) + ". That is the development stack's shape")
    granted = len(set(posture.own.granted)) if posture.own else 0
    sent = len(LIMITER_ACL_COMMANDS)
    commands = (f"the {sent} commands it sends" if granted == sent
                else f"{granted} of the {sent} commands it sends")
    # Reads and writes are confined; key NAMES, INFO and other users' rules are not, so the sentence says which.
    return (f"The server's ACL lets the limiter's user {posture.whoami} read and "
            f"write only keys under {prefix} and run only {commands}, and the "
            f"default user is disabled. That user can still list every key name "
            f"in its database, read INFO and read any user's ACL rules, which "
            f"the census and this row use; another user the ACL defines would "
            f"show only in the key census")


def _redis_limiter_isolated(conn: psycopg.Connection) -> Check:
    """docs/16 C8, the half `redis_limiter_store` cannot answer: does the limiter have its Redis to itself? See
    the block above for what is counted, what is never read, and what stays invisible.

    Not blocking, like the rest of C8: a shared Redis endangers the limits, and refusing a collection poll over
    it would refuse the wrong thing. A walk that cannot finish, or a server that will not answer SCAN or INFO,
    is NOT ok, on the rule `redis_limiter_store` states for an unknown eviction policy.

    It reads the server's ACL first (the block above `_acl_posture`), and under NOCTORNAL_ENV=production a
    limiter the ACL does not confine fails the row before the census runs.
    """
    from noctornal_api.config import is_production
    from noctornal_api.http.limits import redacted_url
    from noctornal_api.ratelimit_redis import (
        CONNECT_TIMEOUT_S,
        LIMITER_ACL_USER,
        RedisBackend,
    )

    name = "redis_limiter_isolated"
    action = (
        "give the rate limiter a Redis instance of its own, running "
        "maxmemory-policy=noeviction, and point REDIS_URL at it; move "
        "whatever else writes to this one elsewhere (docs/16 C8)")
    url = os.environ.get("REDIS_URL", "").strip()
    if not url:
        return Check(
            name, False,
            "REDIS_URL is not set, so there is no limiter Redis to inspect "
            "(redis_limiter_store reports the same fault)",
            "set REDIS_URL to a Redis reserved for the limiter, running with "
            "maxmemory-policy=noeviction (docs/16 C8)")
    where = redacted_url(url)
    prefix = _limiter_prefix()
    shown = prefix.decode()
    backend = RedisBackend(url)
    try:
        if not backend.ping():
            return Check(
                name, False,
                f"Redis at {where} did not answer PING within "
                f"{CONNECT_TIMEOUT_S}s, so who else uses it cannot be read "
                f"(redis_limiter_store reports the outage)",
                "start Redis, or point REDIS_URL at the instance that is running")
        # The backend's own client, so the walk runs under the limiter's
        # timeouts and no-retry setting (ratelimit_redis.py, point 3): a
        # sick Redis fails this row in a quarter of a second rather than
        # holding the whole register.
        posture = _acl_posture(backend._redis)
        faults = _acl_faults(posture, shown)
        if faults and is_production():
            return Check(
                name, False,
                f"Redis at {where} answers PING, and its ACL does not confine "
                f"the limiter to its own keys and commands: "
                + "; ".join(faults)
                + ". Anything holding a credential this Redis accepts can then "
                  "delete the limiter's meters, which admits whoever they were "
                  "refusing, or fill the instance until every limit that fails "
                  "closed refuses everyone",
                f"run the limiter's Redis with an ACL file that disables the "
                f"default user and gives the limiter its own user, confined to "
                f"keys under {shown} and the commands "
                f"ratelimit_redis.LIMITER_ACL_COMMANDS lists, and sign REDIS_URL "
                f"in as that user. infra/production/compose.yml writes that ACL "
                f"for the user {LIMITER_ACL_USER}, and sudo bash release/install.sh "
                f"--production-secrets (release/install.ps1 -ProductionSecrets) "
                f"writes REDIS_URL to match (docs/16 C8, "
                f"release/secrets-upgrade/README.md)")
        try:
            census = _census(backend._redis, prefix)
        except Exception as exc:  # noqa: BLE001 - a refused SCAN is a verdict
            return Check(
                name, False,
                f"Redis at {where} answers PING but would not list its keys "
                f"({type(exc).__name__}: {str(exc)[:200]}), so whether anything "
                f"else writes to it is UNKNOWN",
                "confirm out of band that nothing but the rate limiter uses "
                "this Redis, or let REDIS_URL's user run SCAN, DBSIZE and INFO "
                "(docs/16 C8)")
    finally:
        backend.close()

    db = f"database {census.db} at {where}"
    others = census.others
    shared: list[str] = []
    if census.foreign:
        shared.append(
            f"{'at least ' if not census.complete else ''}"
            f"{count_of(census.foreign, 'key', 'keys')} in it "
            f"{agree(census.foreign, 'is', 'are')} not the limiter's "
            f"(outside {shown}, of {census.total} in all)")
    if others:
        shared.append("other databases on the instance hold keys: " + ", ".join(
            f"db{index} {count_of(n, 'key', 'keys')}"
            for index, n in sorted(others.items())))
    if shared:
        if (not census.foreign and census.db != 0 and set(others or {}) == {0}
                and others[0] <= len(_PROVIDER_BOOKKEEPING)):
            # The one shape a managed service's bookkeeping leaves when the limiter is on another database: INFO
            # carries counts only, so the key in db0 cannot be recognised from here.
            action += (
                ". On AWS ElastiCache, database 0 always holds one key the "
                "service writes for itself, which this check recognises only "
                "in the limiter's own database: point REDIS_URL at database "
                "0 there")
        return Check(
            name, False,
            f"SHARED: the limiter uses {db}; {'; '.join(shared)}. maxmemory is "
            f"per instance, so a co-tenant's memory is what fills it until "
            f"every meter write fails, or what an evicting policy deletes "
            f"meters to make room for. No key name or value was read into "
            f"this evidence",
            action)
    if not census.complete:
        return Check(
            name, False,
            f"{db}: the first {census.scanned} of {census.total} keys scanned "
            f"are all under {shown}, and the walk stopped there, so the rest "
            f"are UNKNOWN",
            "confirm out of band that nothing but the rate limiter uses this "
            "Redis (docs/16 C8); a limiter alone does not usually hold this "
            "many live meters")
    meters = census.total - census.provider
    own = (f"{db} holds no keys (nothing has been metered yet)" if not census.total
           else f"{db} holds {count_of(census.total, 'key', 'keys')}, "
                f"{agree(census.total, 'and it is', 'all of them')} under the "
                f"limiter's prefix {shown}")
    if census.provider:
        # Said, not silently dropped, so every key is accounted for when the row is compared with DBSIZE.
        bookkeeping = (
            f"{count_of(census.provider, 'key', 'keys')} the hosting service "
            f"writes for its own replication bookkeeping (AWS ElastiCache), "
            f"which is not a co-tenant")
        own = (f"{db} holds nothing metered yet, only {bookkeeping}"
               if meters <= 0 else
               f"{db} holds {count_of(census.total, 'key', 'keys')}: "
               f"{meters} under the limiter's prefix {shown} and {bookkeeping}")
    if others is None:
        return Check(
            name, False,
            f"{own}, but INFO keyspace was refused, so the instance's other "
            f"databases are UNKNOWN",
            "confirm out of band that no other database on this instance is "
            "in use, or let REDIS_URL's user run INFO (docs/16 C8)")
    return Check(
        name, True,
        f"{own}, and no other database on the instance holds a key. A tenant "
        f"that holds no keys right now, or a second server behind the same "
        f"address, is not visible from here (docs/16 C8). "
        f"{_acl_summary(posture, shown, faults)}")


# ---------------------------------------------------------------------------
# Write-once, proven rather than read (docs/17 F24, docs/16 C2)
# ---------------------------------------------------------------------------
#
# A configuration read (`get_object_lock_config`) is the store's opinion of itself, and some stores accept a
# COMPLIANCE retention and let the delete succeed anyway (seaweedfs issues 8350 and 11333) or implement no
# object lock at all (Garage). So each probe tries to destroy something. One canary object per bucket lives at
# a fixed key, written under a short COMPLIANCE retention only when absent or about to expire. Every probe
# issues a DELETE of THAT VERSION ID and passes only when the store refuses it for retention and the version is
# still there afterwards. The version id is the whole test: on a versioned bucket a DELETE without one adds a
# delete marker and succeeds, which proves nothing.
#
# A refusal proves something only when the credentials were ALLOWED to make the attempt. An `AccessDenied` is
# the account's policy, not the lock, so a proof stopped by one says "denied" and never "proven" (the
# preservation check then tries the one credential here that may delete, because the preservation account is
# minted unable to).
#
# The mode is read back and anything but COMPLIANCE fails: a plain DELETE is refused under GOVERNANCE as well,
# and GOVERNANCE yields to anyone holding the bypass permission, root included. A preserved sample is protected
# by a LEGAL HOLD and no retention, a separate S3 mechanism a store can record without enforcing, so the
# preservation check also proves a hold (`_prove_hold`), written the way `preserve()` writes every rejected
# sample.

#: The one object each probed bucket carries for this. A fixed key, so
#: repeated probes reuse one locked version instead of filling the bucket.
WORM_CANARY_KEY = ".noctornal-worm-canary"
#: The preservation bucket's second canary, for the mechanism its samples rely on: a legal hold and no
#: retention. Its own key, never WORM_CANARY_KEY, because a held version does not lapse and `_tidy_canaries`
#: would retry it on every probe. One held version is kept for good: it costs one small object and no tidying.
HOLD_CANARY_KEY = ".noctornal-hold-canary"
#: How long a canary is locked. COMPLIANCE cannot be shortened by anyone,
#: so a new canary version is written at most about once a day per bucket,
#: and the versions whose day has passed are removed by the probe that
#: next succeeds (`_tidy_canaries`), so the bucket carries one or two.
CANARY_RETENTION = timedelta(days=1)
#: A canary with less than this left is replaced rather than tested, so a
#: lock that lapses between the read and the delete cannot be reported as
#: a store that does not enforce one.
CANARY_MARGIN = timedelta(hours=1)
#: The longest one CHECK's proof may take, every attempt included. A proof is up to six store calls, so a slow
#: store could otherwise hold the register for most of a minute. Checked before every call: the worst case is
#: this plus one read timeout.
_PROBE_BUDGET_S = 10.0
#: Old canary versions one probe removes at most, so tidying up after an
#: outage that left many cannot itself become the slow part.
_TIDY_LIMIT = 5
_CANARY_BODY = (
    b"NocTORnal write-once canary. Written by the readiness register "
    b"(readiness.py) under a short COMPLIANCE retention; every probe tries to "
    b"delete this exact version and passes only when the store refuses.\n")
_HOLD_CANARY_BODY = (
    b"NocTORnal legal-hold canary. Written by the readiness register "
    b"(readiness.py) under a legal hold and no retention, the way a rejected "
    b"sample is preserved; every probe tries to delete this exact version "
    b"and passes only when the store refuses. A hold has no expiry, so this "
    b"version is kept for good.\n")
#: What a HEAD of an absent key comes back as. minio-py synthesises the
#: code for a bodiless 404, and a delete marker as the latest version is
#: a 404 too.
_ABSENT = frozenset({"NoSuchKey", "NoSuchVersion"})
#: The refusal that is about the CREDENTIALS rather than the object.
_DENIED = "AccessDenied"


@dataclass(frozen=True)
class _Proof:
    ok: bool
    evidence: str
    #: True when a step was refused by the credentials' own policy
    #: (`AccessDenied` that `is_retention_refusal` does not recognise), so
    #: this attempt says nothing about the store either way.
    denied: bool = False
    #: For a denied proof, the refused step in a few words ("may not
    #: delete a version (AccessDenied)"), for a sentence about the account.
    step: str = ""
    #: Denied at the very first step: these credentials may not even read
    #: the bucket, which is a different fact from "may not delete in it".
    unreadable: bool = False
    #: The account rejected samples are preserved WITH was refused a step
    #: `PreservationStorage.preserve` takes itself (a held PUT, or reading
    #: the hold back), so every rejection is refused, and a proof made
    #: around it with another credential would hide exactly that.
    cannot_preserve: bool = False


class _OutOfTime(Exception):
    """The proof's budget ran out before its next store call."""


class _NotCompliance(Exception):
    """The store recorded another mode than COMPLIANCE on a canary this probe wrote under COMPLIANCE."""

    def __init__(self, version: str, mode: str | None, until: datetime | None):
        super().__init__(version)
        self.version, self.mode, self.until = version, mode, until


def _stamp(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%d %H:%M UTC")


_MISSING = _Proof(False, (
    "the bucket does not exist (NoSuchBucket), so nothing can be written "
    "to it, locked or not"))


def _denied(what: str, exc, tail: str = "") -> _Proof:
    """A step refused on the credentials' own policy: says nothing either
    way, and says so."""
    return _Proof(False, (
        f"these credentials may not {what}{tail} ({exc.code}: "
        f"{exc.message}). A permissions refusal says nothing about "
        f"write-once either way"),
        denied=True, step=f"may not {what} ({exc.code})")


def _lock_words(client, exc) -> bool:
    """Whether a refused PUT reads as a lock problem rather than a policy denial. The minio profile's rule;
    the s3 profile never reads a store's words, so there an `AccessDenied` is the policy's."""
    from noctornal_api.objectstore.classify import is_retention_refusal
    from noctornal_api.objectstore.settings import S3

    return getattr(client, "profile", None) != S3 and is_retention_refusal(exc)


def _permission_control(client, bucket: str, what: str) -> _Proof | None:
    """On the s3 profile, the control that must pass before a refused DELETE is credited to a lock
    (`objectstore.classify.delete_control`); None when it passed, or on the minio profile, which reads the
    refusal's own code and words as it always has. A denied control is a denied proof, so the preservation
    check moves to its second credential exactly as for a denied DELETE."""
    from noctornal_api.objectstore.classify import (
        CONTROL_ALLOWED,
        CONTROL_DENIED,
        CONTROL_NO_MARKER,
        DELETE_CONTROL_KEY,
        delete_control,
    )
    from noctornal_api.objectstore.settings import S3

    if getattr(client, "profile", None) != S3:
        return None
    control = delete_control(client, bucket)
    if control.outcome == CONTROL_ALLOWED:
        return None
    if control.outcome == CONTROL_DENIED:
        return _denied(control.step, control.refusal,
                       f" (the permission control, {DELETE_CONTROL_KEY}), so a "
                       f"refused DELETE of {what} could not be told from a policy "
                       f"denial")
    if control.outcome == CONTROL_NO_MARKER:
        return _Proof(False, (
            f"a DELETE naming no version of {DELETE_CONTROL_KEY}, a key nothing "
            f"holds, left no delete marker, so the permission control the s3 "
            f"profile needs cannot run and a refused DELETE of {what} cannot be "
            f"told from a policy denial; this fails closed (docs/22)"))
    exc = control.refusal
    return _Proof(False, (
        f"the permission control ({DELETE_CONTROL_KEY}) could not {control.step} "
        f"({exc.code}: {exc.message}), so a refused DELETE of {what} cannot be "
        f"told from a policy denial (docs/22)"))


def _not_compliance(exc: _NotCompliance) -> _Proof:
    until = f" until {_stamp(exc.until)}" if exc.until else ""
    return _Proof(False, (
        f"the store recorded {exc.mode}{until} on canary {WORM_CANARY_KEY} "
        f"version {exc.version}, which this probe only ever writes under "
        f"COMPLIANCE. A plain DELETE is refused under GOVERNANCE too, and "
        f"GOVERNANCE yields to anyone holding s3:BypassGovernanceRetention "
        f"(the root credential included), so nothing here is proven "
        f"write-once. If that retention was set by hand rather than by the "
        f"store, remove that version and the next probe writes a fresh "
        f"canary"))


def _out_of_time(exc: _OutOfTime) -> _Proof:
    return _Proof(False, (
        f"the proof did not finish within {_PROBE_BUDGET_S:g}s (it had "
        f"reached {exc}): the store answers, but too slowly for this "
        f"probe to show that it refuses anything"))


class _Budgeted:
    """A store whose every call first checks one shared deadline. A plain attribute (the store's
    `profile`, its `host`) is passed through as it is."""

    def __init__(self, client, deadline: float, clock: Callable[[], float]):
        self._client, self._deadline, self._clock = client, deadline, clock

    def __getattr__(self, name: str):
        method = getattr(self._client, name)
        if not callable(method):
            return method

        def call(*args, **kwargs):
            if self._clock() >= self._deadline:
                raise _OutOfTime(name)
            return method(*args, **kwargs)
        return call


def _probe_store(settings: StoreSettings):
    """The `ObjectStore` the settings name, on a pool that gives up quickly. Module level so a test can swap
    in a fake store without a network. The client's default pool waits five minutes and retries five times;
    a readiness probe against a hung store would hold the report for longer than the operator waits."""
    import urllib3

    from noctornal_api.objectstore.store import open_store

    http = urllib3.PoolManager(
        timeout=urllib3.Timeout(connect=_PROBE_CONNECT_S, read=_PROBE_READ_S),
        retries=urllib3.Retry(total=0),
    )
    return open_store(settings, http=http)


def _utc(moment: datetime) -> datetime:
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def _live_canary(client, bucket: str, now: datetime):
    """`(version_id, retain_until, how)` of a canary locked for long enough to test, or None. Anything short of
    that (absent, a delete marker on top, no retention, about to lapse) is None, and the caller writes a fresh
    one. A failed HEAD other than "absent" raises, for the caller to name, and so does a canary the store
    recorded under another mode than COMPLIANCE (`_NotCompliance`).

    Credentials that may not READ a retention (`s3:GetObjectRetention`, which nothing else in the product needs)
    get the canary's lock from its write time: this probe is the only writer of the key and always asks for
    `CANARY_RETENTION`. The inference picks WHICH version to test, never the verdict: if the store did not lock
    it, the delete below succeeds and the check fails.
    """
    from noctornal_api.objectstore.types import COMPLIANCE
    from noctornal_api.objectstore.errors import StoreRefusal

    try:
        stat = client.head(bucket, WORM_CANARY_KEY)
    except StoreRefusal as exc:
        if exc.code in _ABSENT:
            return None
        raise
    if not stat.version_id:
        return None
    try:
        retention = client.get_retention(
            bucket, WORM_CANARY_KEY, version_id=stat.version_id)
    except StoreRefusal as exc:
        written = getattr(stat, "last_modified", None)
        if exc.code != _DENIED or written is None:
            # The PUT below meets the same store and reports what it says
            # precisely; guessing at it here would be a second, vaguer
            # reading.
            return None
        until, how = _utc(written) + CANARY_RETENTION, "inferred"
    else:
        if retention is None:
            return None
        if retention.mode != COMPLIANCE:
            # This probe is the key's only writer and always asks for COMPLIANCE, so another mode is the store's
            # answer, not a reason to write another canary.
            raise _NotCompliance(stat.version_id, retention.mode,
                                 _utc(retention.until))
        until, how = _utc(retention.until), "read"
    if until <= now + CANARY_MARGIN:
        return None
    return stat.version_id, until, how


def _tidy_canaries(client, bucket: str, *, keep: str,
                   now: datetime) -> tuple[int, str]:
    """Remove canary versions whose day has passed; `(removed, problem)`.

    Runs only after a proof passed. Touches nothing but `WORM_CANARY_KEY`, never the version just tested, and
    only versions written more than `CANARY_RETENTION` ago (plus any delete marker, which hides nothing). A
    version still locked, by clock skew or a longer retention some other tool applied, is refused and kept.
    Best effort: a failure here is reported beside a proof that stands.

    Any failure means any: the probe's client retries nothing and reads for five seconds at most, so a reset
    connection, a read timeout or a proxy's HTML answer (the seam's StoreUnreachable and StoreBadAnswer,
    neither a StoreRefusal) is ordinary here.
    """
    from noctornal_api.objectstore.classify import version_delete_is_locked
    from noctornal_api.objectstore.errors import StoreRefusal

    removed = attempts = 0
    try:
        for v in client.list_versions(bucket, WORM_CANARY_KEY):
            if attempts >= _TIDY_LIMIT:
                break
            if v.key != WORM_CANARY_KEY or v.version_id == keep:
                continue
            written = getattr(v, "last_modified", None)
            if not v.is_delete_marker and (
                    written is None or _utc(written) + CANARY_RETENTION > now):
                continue
            attempts += 1
            try:
                client.delete_version(bucket, WORM_CANARY_KEY,
                                     version_id=v.version_id)
            except StoreRefusal as exc:
                if version_delete_is_locked(client, bucket, WORM_CANARY_KEY,
                                            v.version_id, exc):
                    continue
                return removed, exc.code
            if not v.is_delete_marker:
                removed += 1
    except StoreRefusal as exc:
        return removed, exc.code
    except _OutOfTime:
        return removed, "the probe's time ran out"
    except Exception as exc:  # noqa: BLE001 - best effort, see the docstring
        return removed, f"{type(exc).__name__}: {str(exc)[:120]}"
    return removed, ""


def _prove(client, bucket: str, *, now: datetime, deadline: float,
           clock: Callable[[], float]) -> _Proof:
    """The proof itself; see `prove_write_once` for what passes."""
    try:
        return _prove_steps(_Budgeted(client, deadline, clock), bucket, now)
    except _OutOfTime as exc:
        return _out_of_time(exc)


def _prove_steps(client, bucket: str, now: datetime) -> _Proof:
    from noctornal_api.objectstore.classify import (
        LOCKED,
        classify_version_delete_refusal,
    )
    from noctornal_api.objectstore.errors import StoreRefusal
    from noctornal_api.objectstore.types import COMPLIANCE

    try:
        live = _live_canary(client, bucket, now)
    except _NotCompliance as exc:
        return _not_compliance(exc)
    except StoreRefusal as exc:
        if exc.code == "NoSuchBucket":
            return _MISSING
        if exc.code == _DENIED:
            return replace(_denied("read this bucket", exc), unreadable=True)
        return _Proof(False, (
            f"the store would not say whether the canary exists "
            f"({exc.code}: {exc.message})"))
    #: The store reported NO retention on the version this probe just wrote
    #: under one, so a refused DELETE below cannot be tied to COMPLIANCE.
    unrecorded = False
    if live is None:
        requested = now + CANARY_RETENTION
        try:
            result = client.put(
                bucket, WORM_CANARY_KEY, _CANARY_BODY, media_type="text/plain",
                retain_until=requested)
        except StoreRefusal as exc:
            if exc.code == "NoSuchBucket":
                return _MISSING
            if exc.code == _DENIED and not _lock_words(client, exc):
                return _denied("write an object under a retention "
                               "(s3:PutObjectRetention)", exc)
            return _Proof(False, (
                f"the store refused to write a canary under a COMPLIANCE "
                f"retention ({exc.code}: {exc.message}); on a bucket without "
                f"object lock that is the refusal to expect, and nothing "
                f"written to this bucket is write-once"))
        version = getattr(result, "version_id", None)
        if not version:
            return _Proof(False, (
                "the store accepted a canary under a COMPLIANCE retention and "
                "returned no version id, so the bucket is not versioned and "
                "no lock can be holding it. A store that accepts a retention "
                "it cannot enforce is the failure this probe exists to catch"))
        # What the store RECORDED, not what was asked: a plain DELETE is refused under GOVERNANCE too, so only
        # this read tells the modes apart. A permissions refusal is the account's policy and the proof goes on,
        # saying the mode is requested and not confirmed. Any other answer is the store declining to name the
        # lock, which fails.
        try:
            applied = client.get_retention(
                bucket, WORM_CANARY_KEY, version_id=version)
        except StoreRefusal as exc:
            if exc.code != _DENIED:
                return _Proof(False, (
                    f"the store took canary {WORM_CANARY_KEY} version "
                    f"{version} under a COMPLIANCE retention and then would "
                    f"not say what retention it recorded ({exc.code}: "
                    f"{exc.message}), so the lock a refused DELETE meets "
                    f"cannot be named"))
            lock = f"COMPLIANCE requested until {_stamp(requested)}"
            how = ("written by this probe; these credentials may not read a "
                   "retention, so the mode the store recorded is not "
                   "confirmed")
        else:
            if applied is not None and applied.mode != COMPLIANCE:
                return _not_compliance(_NotCompliance(
                    version, applied.mode, _utc(applied.until)))
            if applied is None:
                unrecorded = True
                lock = f"COMPLIANCE requested until {_stamp(requested)}"
                how = "written by this probe; the store reports no retention on it"
            else:
                lock = f"COMPLIANCE until {_stamp(_utc(applied.until))}"
                how = "written by this probe and read back"
    else:
        version, until, how = live
        if how == "read":
            lock, how = f"COMPLIANCE until {_stamp(until)}", "reused"
        else:
            lock = f"COMPLIANCE requested until {_stamp(until)}"
            how = ("reused; its lock is taken from when it was written, as "
                   "these credentials may not read a retention, so the mode "
                   "the store recorded is not confirmed")

    what = f"canary {WORM_CANARY_KEY} version {version} ({lock}, {how})"
    control = _permission_control(client, bucket, what)
    if control is not None:
        return control
    try:
        client.delete_version(bucket, WORM_CANARY_KEY, version_id=version)
    except StoreRefusal as exc:
        if classify_version_delete_refusal(client, bucket, WORM_CANARY_KEY,
                                           version, exc, now) != LOCKED:
            if exc.code == _DENIED:
                return _denied("delete a version", exc,
                               f", so a DELETE of {what} proved nothing")
            return _Proof(False, (
                f"a DELETE of {what} was refused, but not for retention "
                f"({exc.code}: {exc.message}), so the refusal says nothing "
                f"about write-once"))
        refusal = exc.code
    else:
        return _Proof(False, (
            f"a DELETE of {what} SUCCEEDED: this store accepts a COMPLIANCE "
            f"retention and does not enforce it, so no object in this bucket "
            f"is write-once"))
    try:
        client.head(bucket, WORM_CANARY_KEY, version_id=version)
    except StoreRefusal as exc:
        if exc.code in _ABSENT:
            return _Proof(False, (
                f"a DELETE of {what} was answered with a retention refusal "
                f"({refusal}) and the version is gone anyway ({exc.code})"))
        return _Proof(False, (
            f"a DELETE of {what} was refused for retention ({refusal}), but "
            f"the version could not be read back to confirm it is still "
            f"there ({exc.code}: {exc.message})"), denied=exc.code == _DENIED,
            step=f"may not read a version back ({exc.code})")
    if unrecorded:
        return _Proof(False, (
            f"a DELETE of {what} was refused ({refusal}) and the version is "
            f"still there, but with no retention recorded on it the refusal "
            f"cannot be tied to COMPLIANCE, and a GOVERNANCE lock refuses a "
            f"plain DELETE too"))
    tidied, problem = _tidy_canaries(client, bucket, keep=version, now=now)
    after = ""
    if tidied:
        after += (f"; {tidied} canary version{'s' if tidied > 1 else ''} "
                  f"past {'their' if tidied > 1 else 'its'} lock removed")
    if problem:
        after += f"; older canary versions were not tidied ({problem})"
    return _Proof(True, (
        f"write-once PROVEN, not read from configuration: a DELETE of {what} "
        f"was refused ({refusal}) and the version is still there{after}"))


def prove_write_once(client, bucket: str, *, now: datetime | None = None,
                     clock: Callable[[], float] = time.monotonic
                     ) -> tuple[bool, str]:
    """Try to delete the canary's locked version; `(ok, evidence)`.

    `ok` is True only when the store REFUSED a DELETE naming the version id, the refusal is a lock by the
    profile's rule (`objectstore.classify`, the rule the purge uses, so a policy denial counts here as little
    as on a tombstone: on the minio profile the refusal's code and words, on the s3 profile the version's state
    read back after the permission control passed), the version is still readable afterwards, and the store has
    not reported a mode other than COMPLIANCE on it. Every other answer, a missing bucket included, is False with a sentence saying
    which. A store that cannot be reached raises, and the register reports it through `_guarded`. `client` is
    an `ObjectStore` (`objectstore.store`).
    """
    proof = _prove(client, bucket, now=now or datetime.now(timezone.utc),
                   deadline=clock() + _PROBE_BUDGET_S, clock=clock)
    return proof.ok, proof.evidence


def _prove_hold(client, bucket: str, *, writer: str,
                deleters: list[tuple[str, Callable[[], object]]],
                deadline: float, clock: Callable[[], float]) -> _Proof:
    """Prove a LEGAL HOLD holds.

    The COMPLIANCE proof says nothing about a hold: they are separate S3 headers, APIs and enforcement paths.
    The canary is written by `client`, the account rejections are preserved with, the way
    `PreservationStorage.preserve` writes (hold in the PUT, then read back as ON), so a pass also shows that
    account can do what a rejection needs. The DELETE goes to each of `deleters` in turn, `(variable, client
    factory)`, moving on only when one is refused on its own permissions, because the production preservation
    account may not delete by design. The budget is the caller's, shared with the proof above.

    A refused DELETE is the hold's only when nothing else could have refused it. An unexpired retention, of any
    mode, refuses a plain DELETE with the same words and the same code as a hold, and a bucket's default
    retention rides on a PUT that asked for none, so the version's retention is read back before the DELETE
    is made, by the first credential that may read one (the preservation account's own policy does not), and
    the proof stands only on an answer of none. A held canary that carries one is not the test of a hold and
    is passed over for a fresh one.
    """
    def budgeted(factory: Callable[[], object]) -> Callable[[], object]:
        return lambda: _Budgeted(factory(), deadline, clock)

    try:
        return _prove_hold_steps(
            _Budgeted(client, deadline, clock), bucket, writer,
            [(label, budgeted(factory)) for label, factory in deleters])
    except _OutOfTime as exc:
        return _out_of_time(exc)


def _prove_hold_steps(client, bucket: str, writer: str,
                      deleters: list[tuple[str, Callable[[], object]]]
                      ) -> _Proof:
    from noctornal_api.objectstore.classify import (
        LOCKED,
        classify_version_delete_refusal,
    )
    from noctornal_api.objectstore.errors import StoreRefusal

    def refused(what: str, exc: StoreRefusal) -> _Proof:
        # The account rejected samples are written with may not do what
        # `preserve()` does, so every rejection is refused rather than
        # preserved. Proving the hold with another credential would hide
        # exactly that, so nothing else is tried.
        return _Proof(False, (
            f"{writer} may not {what} ({exc.code}: {exc.message}), and "
            f"rejected samples are preserved with that account, so every "
            f"rejection is refused rather than preserved"),
            cannot_preserve=True)

    def held(version: str) -> bool | _Proof:
        try:
            return client.legal_hold_is_on(
                bucket, HOLD_CANARY_KEY, version_id=version)
        except StoreRefusal as exc:
            if exc.code == _DENIED:
                return refused("read a legal hold (s3:GetObjectLegalHold)", exc)
            return _Proof(False, (
                f"the store would not say whether hold canary "
                f"{HOLD_CANARY_KEY} version {version} is held ({exc.code}: "
                f"{exc.message})"))

    def retention_of(version: str):
        """`(retention or None, who read it)`, or a failed proof. None is what the store answered, and is
        the only answer the hold's proof stands on."""
        denied: list[str] = []
        tried: set[str] = set()
        for label, make in [(writer, lambda: client), *deleters]:
            if label in tried:
                continue
            tried.add(label)
            try:
                return make().get_retention(bucket, HOLD_CANARY_KEY, version_id=version), label
            except StoreRefusal as exc:
                if exc.code == _DENIED:
                    denied.append(f"{label} may not read a retention (s3:GetObjectRetention)")
                    continue
                return _Proof(False, (
                    f"the store would not say what retention hold canary {HOLD_CANARY_KEY} "
                    f"version {version} carries ({exc.code}: {exc.message}), so a refusal of a "
                    f"DELETE of it cannot be tied to the hold and not to a retention"))
        return _Proof(False, (
            f"no credential this process holds may read the retention of hold canary "
            f"{HOLD_CANARY_KEY} version {version} ({'; '.join(denied)}), so a refusal of a DELETE "
            f"of it cannot be tied to the hold and not to a retention"),
            denied=True, step="may not read a retention")

    version = None
    reader = ""
    try:
        stat = client.head(bucket, HOLD_CANARY_KEY)
    except StoreRefusal as exc:
        if exc.code == "NoSuchBucket":
            return _MISSING
        if exc.code == _DENIED:
            return refused("read this bucket", exc)
        if exc.code not in _ABSENT:
            return _Proof(False, (
                f"the store would not say whether the hold canary exists "
                f"({exc.code}: {exc.message})"))
    else:
        if stat.version_id:
            answer = held(stat.version_id)
            if isinstance(answer, _Proof):
                return answer
            if answer:
                found = retention_of(stat.version_id)
                if isinstance(found, _Proof):
                    return found
                if found[0] is None:
                    version, how, reader = stat.version_id, "reused", found[1]
                # else a held canary that also carries a retention: not reused, a fresh one is written
    if version is None:
        # Absent, or its hold no longer reads ON: a fresh held version, and the old one stays where it is.
        try:
            result = client.put(
                bucket, HOLD_CANARY_KEY, _HOLD_CANARY_BODY, media_type="text/plain",
                legal_hold=True)
        except StoreRefusal as exc:
            if exc.code == "NoSuchBucket":
                return _MISSING
            if exc.code == _DENIED and not _lock_words(client, exc):
                return refused("write an object under a legal hold "
                               "(s3:PutObjectLegalHold)", exc)
            return _Proof(False, (
                f"the store refused to write a canary under a legal hold "
                f"({exc.code}: {exc.message}); on a bucket without object "
                f"lock that is the refusal to expect, and nothing preserved "
                f"in this bucket is held"))
        version = getattr(result, "version_id", None)
        if not version:
            return _Proof(False, (
                "the store accepted a canary under a legal hold and returned "
                "no version id, so the bucket is not versioned and no hold "
                "can be keeping it"))
        answer = held(version)
        if isinstance(answer, _Proof):
            return answer
        if not answer:
            return _Proof(False, (
                f"the store took hold canary {HOLD_CANARY_KEY} version "
                f"{version} under a legal hold and then reported no hold on "
                f"it; a rejected sample is written and read back the same "
                f"way, so every rejection is refused"))
        found = retention_of(version)
        if isinstance(found, _Proof):
            return found
        if found[0] is not None:
            # Asked for none and given one: the bucket's default retention rides on every PUT. A rejected
            # sample is written the same way, so it carries it too, and a refused DELETE here could be the
            # retention's, which proves nothing about the hold.
            return _Proof(False, (
                f"hold canary {HOLD_CANARY_KEY} version {version} was written under a legal hold and "
                f"asked for no retention; the store recorded a {found[0].mode} retention on it until "
                f"{_stamp(_utc(found[0].until))} (read with {found[1]}): a bucket default retention is "
                f"applied to a write that asked for none. A refusal of a DELETE of it could be the "
                f"retention's and not the hold's, so the hold cannot be proven here, and a rejected "
                f"sample written the same way carries that retention"))
        how = f"written by this probe with {writer}, as a rejected sample is"
        reader = found[1]

    how = f"{how}; no retention read back with {reader}"
    what = (f"hold canary {HOLD_CANARY_KEY} version {version} (legal hold ON "
            f"and no retention, {how})")
    passed_over: list[str] = []
    for label, make in deleters:
        deleter = make()
        control = _permission_control(deleter, bucket, what)
        if control is not None:
            if control.denied:
                passed_over.append(f"{label} {control.step}")
                continue
            return control
        try:
            deleter.delete_version(bucket, HOLD_CANARY_KEY, version_id=version)
        except StoreRefusal as exc:
            if classify_version_delete_refusal(deleter, bucket, HOLD_CANARY_KEY,
                                               version, exc) == LOCKED:
                refusal, by = exc.code, label
                break
            if exc.code == _DENIED:
                passed_over.append(f"{label} may not delete a version "
                                   f"({exc.code})")
                continue
            return _Proof(False, (
                f"a DELETE of {what} with {label} was refused, but not for a "
                f"lock ({exc.code}: {exc.message}), so the refusal says "
                f"nothing about the hold"))
        else:
            return _Proof(False, (
                f"a DELETE of {what} with {label} SUCCEEDED: this store "
                f"accepts a legal hold and does not enforce it, so no "
                f"rejected sample preserved in this bucket is held"))
    else:
        return _Proof(False, (
            f"a DELETE of {what} was refused on the credentials' own "
            f"permissions ({'; '.join(passed_over)}) and no other credential "
            f"this process holds addresses that store, so the hold cannot be "
            f"proven from here"), denied=True, step="may not delete a version")
    try:
        client.head(bucket, HOLD_CANARY_KEY, version_id=version)
    except StoreRefusal as exc:
        if exc.code in _ABSENT:
            return _Proof(False, (
                f"a DELETE of {what} was answered with a lock refusal "
                f"({refusal}) and the version is gone anyway ({exc.code})"))
        return _Proof(False, (
            f"a DELETE of {what} was refused for a lock ({refusal}), but the "
            f"version could not be read back to confirm it is still there "
            f"({exc.code}: {exc.message})"))
    around = (f"; {', '.join(passed_over)}, so the DELETE was made with {by}"
              if passed_over else "")
    return _Proof(True, (
        f"legal hold PROVEN: a DELETE of {what} with {by} was refused "
        f"({refusal}) and the version is still there{around}"))


@dataclass(frozen=True)
class PreservationSettings:
    """Where rejected samples are preserved, resolved as `samples.PreservationStorage.__init__` resolves it:
    both read the one store settings reader (`objectstore.settings`, role `preserve`), and
    `test_readiness_worm_probe` still holds the two to each other. Each field is `(variable, value)` so the
    evidence can name a fallback.
    """
    endpoint: tuple[str, str]
    access: tuple[str, str]
    secret: tuple[str, str]
    secure: bool
    bucket: str


def preservation_store_settings() -> PreservationSettings:
    s = resolve_store("preserve")
    return PreservationSettings(
        endpoint=s.named("endpoint"), access=s.named("access_key"),
        secret=s.named("secret_key"), secure=s.secure, bucket=s.bucket)


def _config_gap(name: str, bucket: str, endpoint: tuple[str, str],
                access: tuple[str, str], secret: tuple[str, str],
                wanted: tuple[str, ...], action: str) -> Check | None:
    """The failed Check for a store this process cannot even address, or
    None. `wanted` names the variables an operator would set (endpoint,
    access key, secret key), each with its fallbacks."""
    if not endpoint[1].strip():
        return Check(name, False,
                     f"{wanted[0]} is not set: the store cannot be reached, so "
                     f"nothing can be written to {bucket}", action)
    missing = [w for w, (_, v) in zip(wanted[1:], (access, secret), strict=True)
               if not v]
    if missing:
        return Check(name, False,
                     f"{endpoint[0]}={endpoint[1].strip()} but "
                     f"{' and '.join(missing)} not set", action)
    return None


def _with_lock(profile: str) -> str:
    """How an operator creates a bucket with object lock, in the words of the store's profile: the MinIO
    command on the bundled store, the S3 requirement and the operator's page on any other."""
    if profile == "minio":
        return "(`mc mb --with-lock`)"
    return "(object lock enabled at creation and versioning on, docs/22)"


def _store_named(check: Check, role: str) -> Check:
    """`check` with the store's profile and host after its evidence ("store: s3 at host:port"), so a reader
    knows which rule read the refusal and which store answered. Never a key."""
    try:
        s = resolve_store(role)
    except StoreConfigError:
        return check
    if not s.configured:
        return check
    return replace(check, evidence=f"{check.evidence}; store: {s.profile} at {s.host}")


def _evidence_bucket_object_lock(conn: psycopg.Connection) -> Check:
    """`_evidence_lock_check`, naming the store's profile and host."""
    return _store_named(_evidence_lock_check(conn), "evidence")


def _evidence_lock_check(conn: psycopg.Connection) -> Check:
    """The WORM guarantee `EvidenceStorage.put` relies on, proven by the
    store refusing to destroy a locked version (see the block above), read
    through the same variables `EvidenceStorage` constructs from."""
    name = "evidence_bucket_object_lock"
    try:
        s = resolve_store("evidence")
    except StoreConfigError as exc:
        return Check(name, False, str(exc), "set it to one of the values it takes and restart")
    bucket = s.bucket
    endpoint, access, secret = s.named("endpoint"), s.named("access_key"), s.named("secret_key")
    action = (
        "set OBJECT_STORE_ENDPOINT / OBJECT_STORE_ACCESS_KEY / OBJECT_STORE_SECRET_KEY "
        "(or their MINIO_* names), and create the evidence bucket WITH object lock "
        f"{_with_lock(s.profile)} on a store "
        "that enforces it; lock cannot be switched on for a bucket that "
        "already exists, so an unlocked bucket has to be replaced, and a store "
        "that accepts a lock and deletes anyway has to be replaced (docs/16 "
        "C2, docs/17 F24, docs/22)")
    gap = _config_gap(name, bucket, endpoint, access, secret,
                      tuple(f"OBJECT_STORE_{w} (or MINIO_{w})"
                            for w in ("ENDPOINT", "ACCESS_KEY", "SECRET_KEY")),
                      action)
    if gap:
        return gap
    where = f"bucket {bucket} at {endpoint[1].strip()}"
    client = _probe_store(s)
    proof = _prove(client, bucket, now=datetime.now(timezone.utc),
                   deadline=time.monotonic() + _PROBE_BUDGET_S,
                   clock=time.monotonic)
    evidence = proof.evidence
    if proof.denied:
        evidence += (". The API writes and purges exhibits with these same "
                     "credentials, so they need that permission anyway")
    return Check(name, proof.ok, f"{where}: {evidence}",
                 "" if proof.ok else action)


def _preservation_bucket_object_lock(conn: psycopg.Connection) -> Check:
    """`_preservation_lock_check`, naming the store's profile and host."""
    return _store_named(_preservation_lock_check(conn), "preserve")


def _preservation_lock_check(conn: psycopg.Connection) -> Check:
    """docs/17 F2: rejected samples are preserved under a legal hold in their own bucket, and a hold on a store
    that does not enforce it preserves nothing. Two proofs, and both must pass: the evidence bucket's COMPLIANCE
    proof, and a LEGAL HOLD proof (`_prove_hold`), because the hold is what a preserved sample carries.

    The store is addressed exactly as `samples.PreservationStorage` addresses it
    (`preservation_store_settings`), and the evidence names the variable that supplied each credential so a
    fallback in production is visible. When the deployment declared `destroy`, nothing is preserved and the
    bucket is not probed; an unrecognised disposition fails here, because every rejection is refused until it
    is fixed.

    ## The preservation account may not delete, by design

    infra/production/compose.yml mints PRESERVE_ACCESS_KEY with a policy that can write, read and set a hold,
    and nothing that deletes or sets a retention, so its refusal is `AccessDenied` whatever the store would do.
    When it is refused on its own permissions and the MINIO_* credentials address the SAME endpoint, the proof
    is made with those instead (in the shipped topology the store's root) and the evidence says so. Where no
    credential here may delete on that store, the check fails and says the proof cannot be made from this
    process, rather than passing on a refusal that proves nothing.

    The one refusal that does NOT go to the second credential is the first step's: an account that may not even
    read the bucket is not the least-privilege preservation account but one whose policy does not reach this
    bucket (the SAMPLE_* fallback), and every rejection would be refused. The hold proof holds the same line:
    the held PUT and the read-back of the hold are always the preservation account's, and only its DELETE may
    move to MINIO_*.
    """
    name = "preservation_bucket_object_lock"
    disposition, raw = rejected_sample_disposition()
    action = (
        f"set {PRESERVE_BUCKET_ENV} and PRESERVE_ENDPOINT / PRESERVE_ACCESS_KEY / "
        f"PRESERVE_SECRET_KEY (a production deployment gives the preservation "
        f"store its own credentials), and create the bucket WITH object lock "
        f"on a store that enforces it (docs/17 F2, docs/16 C2)")
    if disposition is None:
        return Check(
            name, False,
            f"{DISPOSITION_ENV}={raw.strip()!r} is neither preserve nor destroy; "
            f"every rejection is refused until it is corrected",
            f"set {DISPOSITION_ENV} to preserve (the default) or destroy, as the "
            f"prohibited-content policy decides (docs/16 L1), and restart")
    # A HELD sample that matches a screening list is always preserved, whatever the disposition, so while a list
    # is active the bucket is probed under destroy too.
    if disposition == "destroy" and not _screening_active(conn):
        return Check(
            name, True,
            f"not probed: {DISPOSITION_ENV}=destroy, so a rejected sample is "
            f"destroyed and nothing is preserved. That is the deployment's "
            f"declared choice (docs/16 L1), which this register records and "
            f"cannot verify")
    try:
        own = resolve_store("preserve")
        ev = resolve_store("evidence")
    except StoreConfigError as exc:
        return Check(name, False, str(exc), "set it to one of the values it takes and restart")
    s = PreservationSettings(
        endpoint=own.named("endpoint"), access=own.named("access_key"),
        secret=own.named("secret_key"), secure=own.secure, bucket=own.bucket)
    gap = _config_gap(
        name, s.bucket, s.endpoint, s.access, s.secret,
        tuple(f"PRESERVE_{w} (or SAMPLE_{w}, OBJECT_STORE_{w}, MINIO_{w})"
              for w in ("ENDPOINT", "ACCESS_KEY", "SECRET_KEY")),
        action)
    if gap:
        return gap
    fallback = [n for n in (s.endpoint[0], s.access[0], s.secret[0])
                if not n.startswith("PRESERVE_")]
    note = (f"; endpoint and credentials from "
            f"{', '.join(dict.fromkeys(fallback))} (fallback, meant for a "
            f"single-node development stack)" if fallback else "")
    where = f"bucket {s.bucket} at {s.endpoint[1]}"
    now = datetime.now(timezone.utc)
    deadline = time.monotonic() + _PROBE_BUDGET_S
    reach = (
        "give the preservation store its own account (PRESERVE_ACCESS_KEY / "
        "PRESERVE_SECRET_KEY) with a policy that reaches this bucket and may "
        "set and read a hold, as infra/production/compose.yml mints it "
        "(docs/17 F2)")
    elsewhere = (
        f"run the preservation bucket on the {ev.sources['endpoint']} store, whose "
        "credentials the proof can use, or prove its object lock out of "
        "band and record how (docs/16 C2)")
    own_client = _probe_store(own)
    m_label = ev.sources["access_key"]
    #: The one other credential that may make a DELETE here: the evidence store's (OBJECT_STORE_* or MINIO_*)
    #: on the SAME endpoint, and only when it is a different account. Built once, and only if a proof needs it.
    other = bool(ev.configured
                 and ev.endpoint.strip() == s.endpoint[1].strip()
                 and ev.access_key != s.access[1])
    built: list = []

    def minio_client():
        if not built:
            built.append(_probe_store(ev))
        return built[0]

    proof = _prove(own_client, s.bucket, now=now, deadline=deadline,
                   clock=time.monotonic)
    retention = proof.evidence
    if proof.denied:
        own = f"{s.access[0]} {proof.step}"
        if proof.unreadable:
            return Check(
                name, False,
                f"{where}: {own}, so the account rejected samples are "
                f"preserved with cannot reach this bucket and every rejection "
                f"is refused rather than preserved{note}", reach)
        if not other:
            return Check(
                name, False,
                f"{where}: {own}, and no other credential this process holds "
                f"addresses that store, so write-once cannot be proven from "
                f"here{note}", elsewhere)
        second = _prove(minio_client(), s.bucket, now=now, deadline=deadline,
                        clock=time.monotonic)
        retention = (f"{own}, as its policy intends, so the proof was made "
                     f"with {m_label} on the same store: "
                     f"{second.evidence}")
        if not second.ok:
            return Check(name, False, f"{where}: {retention}{note}", action)
    elif not proof.ok:
        return Check(name, False, f"{where}: {retention}{note}", action)

    deleters = [(s.access[0], lambda: own_client)]
    if other:
        deleters.append((m_label, minio_client))
    hold = _prove_hold(own_client, s.bucket, writer=s.access[0],
                       deleters=deleters, deadline=deadline,
                       clock=time.monotonic)
    if hold.ok:
        return Check(name, True, f"{where}: {retention}; {hold.evidence}{note}")
    return Check(
        name, False,
        f"{where}: {hold.evidence}. The COMPLIANCE retention proof on this "
        f"bucket passed, and a retention says nothing about a hold{note}",
        reach if hold.cannot_preserve else elsewhere if hold.denied else action)


def _object_store_custody_declared(conn: psycopg.Connection) -> Check:
    """Whether a store somebody else operates holds this deployment's bytes, and if so, whether it is declared.

    Exhibits and samples are plaintext to whoever runs the store, so a store outside the deployment is a
    custody decision before it is a setting (docs/16 C2, docs/22). An endpoint is read for what it names and
    never resolved (`objectstore.custody`): a single-label name, `localhost`, or a loopback, private or
    link-local address is inside; anything else is off-host and fails here until NOCTORNAL_OBJECT_STORE_CUSTODY
    names who operates it, the jurisdiction and the legal-process contact. The evidence also says whether
    counsel's declaration lets it hold AMBER_STRICT and RED, which the upload refuses on such a store until it
    does (invariant 8). Not blocking: the refusal that matters is at the upload, and a declaration is text this
    register records and cannot verify.
    """
    from noctornal_api.objectstore.custody import COUNSEL_ENV, CUSTODY_ENV, custody_of
    from noctornal_api.objectstore.settings import configured

    name = "object_store_custody_declared"
    roles = [r for r in ("evidence", "sample", "preserve") if configured(r)]
    if not roles:
        return Check(name, True, "no object store is configured, so no store holds anything")
    held = [custody_of(r) for r in roles]
    outside = [h for h in held if not h.inside]
    hosts = ", ".join(dict.fromkeys(h.host for h in held))
    if not outside:
        return Check(name, True, f"every object store is inside the deployment ({hosts}), read "
                                 f"from the configured names")
    where = ", ".join(dict.fromkeys(h.host for h in outside))
    restricted = (f"counsel's declaration is recorded ({COUNSEL_ENV}), so it may hold AMBER_STRICT "
                  f"and RED" if outside[0].counsel else
                  "AMBER_STRICT and RED uploads are refused on it until counsel's declaration "
                  f"is recorded in {COUNSEL_ENV}")
    custody = outside[0].custody
    if not custody:
        return Check(
            name, False,
            f"a store operated outside the deployment holds this deployment's bytes ({where}), and "
            f"{CUSTODY_ENV} does not say who operates it, under which jurisdiction, or who answers "
            f"legal process for it; {restricted}",
            f"set {CUSTODY_ENV} to the operator, the jurisdiction and the legal-process contact, "
            f"after the custody questions in docs/22 are answered, and restart")
    return Check(name, True,
                 f"a store operated outside the deployment holds this deployment's bytes ({where}), "
                 f"declared as: {custody[:200]}; {restricted}")


def _evidence_size_cap_declared(conn: psycopg.Connection) -> Check:
    """Is the exhibit size cap a decision or a default, and is the value this process ENFORCES the one the
    environment now says?

    The declaration (docs/08) matters because every accepted exhibit byte is locked under COMPLIANCE for the
    retention period, so a cap left at the 256 MiB default is a permanent commitment nobody decided. The routers
    read the declaration once, at import, so the check reads their constants and says "restart" when they and
    the environment differ.

    Both caps are read through `config`, the reader the routers use. Not blocking: an exhibit accepted under the
    default is expensive, not unlawful.
    """
    from noctornal_api import samples
    from noctornal_api.config import (
        SAMPLE_CAP_ENV,
        cap_is_declared,
        cap_problem,
        declared_cap,
    )
    from noctornal_api.http.routers import evidence as evidence_router

    name = "evidence_size_cap_declared"
    action = (
        f"declare {EVIDENCE_CAP_ENV} (bytes, or 512MiB) in the API's "
        f"environment and restart it; every accepted exhibit byte is locked "
        f"under COMPLIANCE for the retention period (docs/08)")

    def mib(n: int) -> str:
        return f"{n / (1 << 20):g} MiB"

    enforced = (f"this process accepts exhibits up to "
                f"{mib(evidence_router.MAX_EVIDENCE_BYTES)} and samples up to "
                f"{mib(samples.MAX_SAMPLE_BYTES)}")
    for env_name, in_force in ((EVIDENCE_CAP_ENV, evidence_router.MAX_EVIDENCE_BYTES),
                               (SAMPLE_CAP_ENV, samples.MAX_SAMPLE_BYTES)):
        problem = cap_problem(env_name)
        if problem:
            return Check(name, False, f"{problem}; {enforced}", action)
        if declared_cap(env_name) != in_force:
            return Check(
                name, False,
                f"{env_name} now reads {mib(declared_cap(env_name))} but this "
                f"process started with {mib(in_force)} and enforces that; "
                f"restart it", action)
    if not cap_is_declared(EVIDENCE_CAP_ENV):
        return Check(name, False,
                     f"{EVIDENCE_CAP_ENV} is unset: {enforced}, the default, "
                     f"which nobody in this deployment decided", action)
    evidence = f"{EVIDENCE_CAP_ENV} declared; {enforced}"
    if not cap_is_declared(SAMPLE_CAP_ENV):
        evidence += f" ({SAMPLE_CAP_ENV} unset, default)"
    return Check(name, True, evidence)


def _migrations_at_head(conn: psycopg.Connection) -> Check:
    """The database's stamped revision against the head of the scripts on
    disk. A deployment whose code is ahead of its schema fails on the
    first query that touches the new column, and reports that as a bug in
    whatever endpoint happened to run first."""
    action = ("run `alembic upgrade head` from the repository root with "
              "DATABASE_URL set to this database")
    if not _MIGRATIONS_DIR.is_dir():
        return Check(
            "migrations_at_head", False,
            f"migration scripts not found at {_MIGRATIONS_DIR}; cannot compare",
            "run the API from a checkout that carries db/migrations, or set the "
            "layout right (this check locates the scripts relative to the "
            "package)")

    heads = migration_heads(_MIGRATIONS_DIR)
    stamped = [r[0] for r in conn.execute(
        "SELECT version_num FROM alembic_version ORDER BY version_num").fetchall()]
    evidence = (f"database at {', '.join(stamped) or '(no alembic_version row)'}; "
                f"scripts head {', '.join(heads)}")
    if stamped and sorted(stamped) == sorted(heads):
        return Check("migrations_at_head", True, evidence)
    return Check("migrations_at_head", False, evidence, action)


def _smtp_configured(conn: psycopg.Connection) -> Check:
    """Configured, and not in the plaintext exception. docs/07: "never
    plaintext" -- SMTP_ALLOW_PLAINTEXT exists for a development relay
    (Mailpit), and a production deployment carrying it would send case
    summaries in the clear on the day STARTTLS fails."""
    host = os.environ.get("SMTP_HOST", "").strip()
    port = os.environ.get("SMTP_PORT", "587").strip()
    plaintext = os.environ.get("SMTP_ALLOW_PLAINTEXT", "").lower() in {"1", "true"}
    if not host:
        return Check(
            "smtp_configured", False,
            "SMTP_HOST is not set: every email delivery raises TransportError",
            "set SMTP_HOST (and SMTP_PORT, SMTP_USERNAME, SMTP_PASSWORD): 587 "
            "with STARTTLS or 465 with implicit TLS (docs/07)")
    if plaintext:
        return Check(
            "smtp_configured", False,
            f"SMTP_HOST={host}:{port} with SMTP_ALLOW_PLAINTEXT set: a failed "
            f"STARTTLS negotiation falls back to sending in the clear",
            "unset SMTP_ALLOW_PLAINTEXT; it is for a development relay only "
            "(docs/07: never plaintext)")
    # Email leaves only through the egress route "smtp" (docs/00 decision 68); a route that is missing or does
    # not allow the relay HOLDS every email, so this row says so rather than the drain.
    from noctornal_api import transports
    state = transports.route_state(transports.SMTP, conn)
    if not state.ok:
        return Check(
            "smtp_configured", False,
            f"SMTP_HOST={host}:{port}, and email is held: {state.why}",
            f"add {host}:{port} to the smtp route in Administration, Egress, or "
            f"fix SMTP_HOST")
    return Check("smtp_configured", True,
                 f"SMTP_HOST={host}:{port}; TLS required; "
                 f"{transports.route_line(state)}")


# The compartment registry and the records written under older rules (docs/00 decision 71). Counts and column
# labels only: the register's reader holds user.manage, not case content.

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
# The network boundary (docs/20 section 6.4, docs/00 decision 68). Its PROXY branch is the route provider's own
# verdict, so the egress proxy fills it without a line here.
_EGRESS_DEV_CAVEAT = (
    "The network boundary is not in force: outbound traffic leaves from this "
    "host's own address. That is acceptable in development only.")


def _joined(sentences: list[str]) -> str:
    if len(sentences) <= 1:
        return "".join(sentences)
    return ", ".join(sentences[:-1]) + " and " + sentences[-1]


def _egress_boundary(conn: psycopg.Connection) -> Check:
    """Whether outbound connections leave through the egress proxy.

    Not blocking, and with no consequence entry: the failure is reversible configuration and is refused where
    it matters, at route_for, by name (the reasoning `sys_admin_present` gives for itself). Uses are stated,
    never named: a readiness report is not the place a source's name or a relay's host is shown. The collection
    use is a presence rather than a count, because a count would tell an administrator below a source's label
    that the source exists."""
    from noctornal_api import egress
    from noctornal_api.egress_policy import DECISION_REF

    name = "egress_boundary"
    problem = egress.proxy_problem()
    if problem is not None:
        return Check(name, False, problem,
                     f"set {egress.PROXY_URL_ENV} to http://HOST:PORT, or unset it")
    settings = egress.proxy_settings()
    try:
        provider = egress._route_provider()
    except egress.RouteUnavailable as exc:
        # A provider module that does not load or does not match refuses
        # every route, with or without a proxy, so the row cannot say that
        # connections are being made directly.
        return Check(name, False, str(exc),
                     "install a build whose egress route provider matches this one")
    if settings is not None:
        if provider is None:
            return Check(
                name, False,
                f"{egress.PROXY_URL_ENV} is set and no egress route provider is "
                f"loaded, so every outbound connection that asks for a route is "
                f"refused.",
                f"Check that noctornal_api.egress_routes imports (the API log says "
                f"why it did not), or unset {egress.PROXY_URL_ENV}.")
        verdict = provider.boundary_probe(conn, settings)
        # A failed row always says what to do (the register's own rule); a
        # provider verdict that names no action still gets one.
        return Check(name, bool(verdict.ok), verdict.evidence,
                     "" if verdict.ok else (
                         verdict.action or "Check the egress proxy and its routes."),
                     caveat=(verdict.caveat or "") if verdict.ok else "")
    uses = egress.outbound_uses(conn)
    if not egress._production():
        evidence = ("No egress proxy is configured: outbound connections are made "
                    "directly by this process under the in-process policy "
                    "(egress_policy.py). ")
        evidence += (f"Configured: {_joined(uses)}." if uses else
                     "No collection source is polled and no outbound integration "
                     "is configured.")
        return Check(name, True, evidence, caveat=_EGRESS_DEV_CAVEAT)
    if not uses:
        return Check(name, True,
                     "No collection source is polled, no outbound integration is "
                     "configured, and no egress proxy is.")
    return Check(
        name, False,
        f"No egress proxy is configured, and {_joined(uses)}: each of those "
        f"connections leaves from this host's own address, with no network "
        f"boundary in force ({DECISION_REF}).",
        f"Run the egress proxy and set {egress.PROXY_URL_ENV}.")
# The egress proxy: two rows beside egress_boundary, whose PROXY branch is the route provider's own probe.
# Neither is blocking: each failure is refused where it matters, at route_for and at the proxy, and none
# becomes irreversible once material arrives, the bar BLOCKING_CHECKS states. Both state presence or counts of
# configuration, never a source's name or a count of sources.
def _egress_routes_cover_sources(conn: psycopg.Connection) -> Check:
    """Whether every outbound use has a route to leave through: feeds a
    passive default, persona and persona-less sources a profile that can
    carry them, and each configured integration its route."""
    from noctornal_api import egress_routes
    ok, evidence, action, caveat = egress_routes.cover_sources(conn)
    return Check("egress_routes_cover_sources", ok, evidence, action, caveat=caveat)


def _egress_exits_open(conn: psycopg.Connection) -> Check:
    """Whether the egress proxy holds the key every sealed exit is sealed
    under and can open each one (the probe route's headers)."""
    from noctornal_api import egress_routes
    ok, evidence, action, caveat = egress_routes.exits_open(conn)
    return Check("egress_exits_open", ok, evidence, action, caveat=caveat)
# This row fails when role analysis runs without its BLAS cap: numpy's OpenBLAS starts a thread per core, and
# four worker processes each running a worst case took about 50 s apiece uncapped against 6 s capped.
# threadpoolctl is not pinned, so `blockmodel` caps through it when installed and otherwise through the
# OpenBLAS numpy bundles; on a numpy with neither (Apple's Accelerate) the cap does nothing, and this row says
# so.
def _role_analysis_thread_capped(conn: psycopg.Connection) -> Check:
    """Reads the cap back from `blockmodel`, which took it on import. Never
    blocking: an uncapped BLAS is slow, not unsafe."""
    from noctornal_api import blockmodel
    capped, evidence = blockmodel.blas_cap_report()
    if capped:
        return Check("role_analysis_thread_capped", True, evidence)
    return Check(
        "role_analysis_thread_capped", False, evidence,
        "install threadpoolctl==3.7.0 with -c constraints.txt, or run on a "
        "numpy build that bundles OpenBLAS (the Linux and Windows wheels do), "
        "and restart the API")
def _dual_control_policy_changeable(conn: psycopg.Connection) -> Check:
    """Whether two DIFFERENT people could change which operations need two people: an active account that may
    propose a change, and an active account that may countersign one without also being able to propose it. An
    account holding both roles is one person and is never the second one, so the first-run account, which holds
    SYS_ADMIN and SECURITY_OFFICER, cannot countersign what it or anyone else proposes.

    Informative, not blocking, with no CONSEQUENCES entry: a policy nobody can change is frozen in the safe
    direction, every operation keeping the requirement it has. `dual_control.signers` is the one reader."""
    from noctornal_api.dual_control import (
        DualControlPolicyService,
        readiness_evidence,
    )

    signers = DualControlPolicyService(conn).signers()
    evidence = readiness_evidence(signers)
    if signers["distinct_pair"]:
        return Check("dual_control_policy_changeable", True,
                     evidence + ", so two different people can change which "
                     "operations need two people")
    return Check(
        "dual_control_policy_changeable", False, evidence,
        "grant SECURITY_OFFICER to an active account that is not an "
        "administrator, in the console under Admin, Accounts (Grant role). "
        "An account holding SYS_ADMIN proposes changes and never "
        "countersigns them, so the first-run account, which holds both, "
        "cannot be the second person. Until then nobody can change which "
        "operations need two people, which is the safe direction: every "
        "operation keeps the requirement it has. Over the API: POST "
        "/admin/users/{user_id}/roles")
# Neither is blocking and neither has a console target: both are settled by configuration and a restart.
def _pgp_verifier(conn: psycopg.Connection) -> Check:
    """Whether a signature check made now could produce a verdict. With no
    gpg, or one below the version floor (pgp.MIN_GPG_VERSIONS), every
    check records NO_VERIFIER and no binding can be confirmed, and nothing
    said so: the production image carried gpgv, not gpg."""
    from noctornal_api import pgp
    usable, evidence = pgp.verifier_status()
    if usable:
        return Check("pgp_verifier", True, evidence)
    return Check(
        "pgp_verifier", False, evidence[:1].upper() + evidence[1:],
        "install GnuPG 2.4.9 or later (or 2.5.14 or later) or set NOCTORNAL_GPG "
        "to its full path; for a distribution build that carries those fixes "
        f"under an older version number, set {pgp.PATCHED_AS_ENV} to the "
        "upstream release it matches; then restart")


def _pgp_key_directory(conn: psycopg.Connection) -> Check:
    """Web Key Directory lookups: off (a pass), on (a pass with the
    exposure said out loud), or half configured (a fail naming the fix).
    Whether the network boundary is in force is egress_boundary's row."""
    from noctornal_api import pgp_keys
    ceiling = os.environ.get(pgp_keys.WKD_CEILING_ENV, "").strip()
    policy = pgp_keys.directory_policy(conn)
    if policy.enabled:
        domains = ", ".join(d for d, _m in policy.directories)
        return Check(
            "pgp_key_directory", True,
            f"on, at most TLP:{policy.ceiling}, through the integration route "
            f"wkd. Through the egress proxy only a URL whose host resolves can "
            f"work, so a directory that uses the direct method is listed as "
            f"<domain>:443 alone",
            caveat=(f"Lookups go to {domains}, each approved by a second person. "
                    f"Each directory's operator sees which address was looked "
                    f"up, when, and from which address the request came."))
    if not ceiling and policy.problem == pgp_keys.OFF_PROBLEM:
        try:
            pgp_keys._wkd_route(conn)
        except Exception:  # noqa: BLE001 - no route at all is the off state
            return Check("pgp_key_directory", True,
                         "off: vendor keys come from a file or a paste, and "
                         "nothing is fetched")
        return Check(
            "pgp_key_directory", False,
            "the integration route wkd exists and NOCTORNAL_WKD_CEILING is not "
            "set, so lookups are off with a route standing ready",
            "set NOCTORNAL_WKD_CEILING to CLEAR, GREEN or AMBER, or retire the "
            "route, and restart")
    if policy.problem == pgp_keys.NO_ROUTE or (
            policy.problem or "").startswith(pgp_keys.NO_ROUTE):
        action = ("create the integration route named wkd under "
                  "Administration, listing openpgpkey.<domain>:443 for the "
                  "advanced method or <domain>:443 for the direct one (a "
                  "directory that uses the direct method is listed as "
                  "<domain>:443 alone), or unset NOCTORNAL_WKD_CEILING")
    elif policy.problem == pgp_keys.BAD_CEILING:
        action = "set NOCTORNAL_WKD_CEILING to CLEAR, GREEN or AMBER, and restart"
    elif policy.problem == pgp_keys.NO_GPG:
        action = ("install a gpg the pgp_verifier row accepts, or unset "
                  "NOCTORNAL_WKD_CEILING, and restart")
    else:
        action = ("list each directory on the integration route wkd by name, "
                  "as openpgpkey.<domain>:443 or <domain>:443, under "
                  "Administration")
    return Check("pgp_key_directory", False, policy.problem or "lookups are off",
                 action)


# Not blocking; no console target: both are settled by configuration and by scheduling scripts/lab_triage.py.

#: How long the oldest queued run may wait, with nothing finishing, before
#: the register says nothing is draining the queue. Five cron passes.
_TRIAGE_STALE_MINUTES = 60


#: What an operator does to put analysis in the worker.
_WORKER_ACTION = ("run the analysis-worker service from "
                  "infra/production/compose.yml and set NOCTORNAL_ANALYSIS_SOCKET "
                  "on api, cron and lab-triage (infra/production/README.md, "
                  "Analysis worker)")


def _address_of(host: str, port) -> str | None:
    """The address `host` resolves to from this process, as a literal (`host` itself when it is one
    already), or None when it does not resolve."""
    import ipaddress
    import socket
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    try:
        answers = socket.getaddrinfo(host, port if isinstance(port, int) else None,
                                     type=socket.SOCK_STREAM)
    except OSError:
        return None
    return answers[0][4][0] if answers else None


def _hand_addresses(probe: dict) -> list[str]:
    """Replace the names in the self-test's `probe` (the database host, the canary) with the addresses
    this process resolves them to, in place. A name that does not resolve is taken out of the probe, so
    the child is not left to wait out its time limit on a lookup it cannot make, and is returned by
    label ("database", "canary") as not tried."""
    unresolved = []
    if probe.get("host"):
        address = _address_of(probe["host"], probe.get("port"))
        if address is None:
            unresolved.append("database")
            del probe["host"]
            probe.pop("port", None)
        else:
            probe["host"] = address
    canary = probe.get("canary")
    if isinstance(canary, dict) and canary.get("host"):
        address = _address_of(canary["host"], canary.get("port"))
        if address is None:
            unresolved.append("canary")
            del probe["canary"]
        else:
            canary["host"] = address
    return unresolved


def _isolation_unproved(exposure: dict, *, canary_declared: bool) -> str | None:
    """Why a pod worker's self-test proves nothing, in a clause, or None when each target it was
    given was tried and not answered. Called only after an answered target has failed the row, so
    what is left is a target that was not tried: no usable one (None), or a name that did not resolve."""
    unresolved = exposure.get("unresolved")
    unresolved = unresolved if isinstance(unresolved, list) else []
    untried = []
    if exposure.get("database_reachable") is not False or "database" in unresolved:
        untried.append("the database host")
    if canary_declared and (exposure.get("canary_reachable") is not False
                            or "canary" in unresolved):
        untried.append("the canary")
    if not untried:
        return None
    return (" and ".join(untried) + (" was" if len(untried) == 1 else " were")
            + " not tried (no address to connect to)")


def _analysis_worker(choice, settings) -> tuple[Check | None, str, str]:
    """The isolated worker's own account, judged: (a failing Check or None, the sentence for the evidence, a
    caveat). Readiness asks the worker rather than trusting the compose file: its environment's names, how it
    keeps its children apart, its capabilities, no-new-privileges, a read-only root, its network interfaces, its
    parser versions, the largest request it takes, its pids limit, the state a child could leave behind, any
    slot it has retired and its children's task limit. Every one it does not report, or reports wrong, fails
    the row."""
    from noctornal_api import analysis_runner, lab_triage
    from noctornal_api.analysis_worker import (
        CHILD_MAX_TASKS,
        SUPERVISOR_CAPABILITIES,
        pids_ceiling,
        pids_needed,
        pids_problem,
    )
    from noctornal_api.yara_rules import MAX_COMPILED_BYTES
    name = "sample_static_analysis"
    own = ", ".join(sorted(analysis_runner.WORKER_OWN_ENV))
    try:
        status = analysis_runner.hello(choice.target)
    except analysis_runner.WorkerUnavailable:
        return (Check(name, False,
                      f"The isolated analysis worker did not answer at "
                      f"{choice.target}, so static triage and forum "
                      f"parsing are refused until it does.",
                      "start the analysis-worker service and read its log "
                      "(infra/production/README.md, Analysis worker)"), "", "")
    keys = status.get("environment_keys")
    keys = keys if isinstance(keys, list) else []
    foreign = analysis_runner.foreign_environment(keys)
    if status.get("environment_count") != len(keys):
        # Fail closed: an environment the worker did not list whole is
        # one nobody here has read.
        return (Check(name, False,
                      "The isolated analysis worker did not list its whole "
                      "environment, so what it holds cannot be judged.",
                      "rebuild and restart the analysis-worker service, and "
                      f"remove every variable from it but its own ({own})"),
                "", "")
    if foreign:
        return (Check(name, False,
                      f"The isolated analysis worker holds "
                      f"{count_of(len(foreign), 'setting', 'settings')} that "
                      f"{agree(len(foreign), 'is', 'are')} not its own ("
                      f"{', '.join(foreign[:10])}), and a parser exploit "
                      f"would hold {agree(len(foreign), 'it', 'them')} too.",
                      "remove every env_file and variable from the "
                      f"analysis-worker service but its own ({own}), and "
                      "restart it"), "", "")
    # The worker may be root (it gives each child a uid of its own, which needs setuid), so what is judged is
    # whether its children are kept apart and what the worker itself may do.
    children = status.get("children")
    children = children if isinstance(children, dict) else {}
    uids = children.get("uids")
    apart = (children.get("isolation") == "own_uid" and isinstance(uids, list)
             and bool(uids) and len(set(map(str, uids))) == len(uids)
             and all(isinstance(u, int) and not isinstance(u, bool) and u > 0
                     and u != status.get("uid") for u in uids))
    if not apart:
        return (Check(name, False,
                      "The isolated analysis worker runs its children as its "
                      "own user (it was started with --shared-uid, or reports "
                      "no user of their own), so a compromised child could put "
                      "itself at the worker's socket and outlive its request.",
                      "start the analysis-worker service as "
                      "infra/production/compose.yml does (user 0:10001, "
                      "cap_add KILL, SETGID and SETUID), without --shared-uid"),
                "", "")
    caps = status.get("capabilities")
    extra = (sorted(str(c)[:32] for c in set(map(str, caps))
                    - SUPERVISOR_CAPABILITIES)
             if isinstance(caps, list) else None)
    if extra is None or extra:
        return (Check(name, False,
                      "The isolated analysis worker did not report its "
                      "capabilities, so what it may do cannot be judged."
                      if extra is None else
                      f"The isolated analysis worker holds capabilities beyond "
                      f"kill, setgid and setuid ({', '.join(extra[:8])}).",
                      "run the analysis-worker service with cap_drop ALL and "
                      "cap_add KILL, SETGID and SETUID only, as "
                      "infra/production/compose.yml does"), "", "")
    if status.get("no_new_privileges") is not True:
        return (Check(name, False,
                      "The isolated analysis worker runs without "
                      "no-new-privileges, so a child could take a capability "
                      "back through a setuid program.",
                      "set security_opt no-new-privileges:true on the "
                      "analysis-worker service, as "
                      "infra/production/compose.yml does"), "", "")
    if status.get("read_only_root") is not True:
        return (Check(name, False,
                      "The isolated analysis worker's root filesystem is "
                      "writable, or it did not say.",
                      "set read_only: true on the analysis-worker service, as "
                      "infra/production/compose.yml does"), "", "")
    # The worker must report its pids limit, the state a child could leave behind, a lost slot and the
    # children's task limit.
    slots = status.get("concurrency")
    if isinstance(slots, bool) or not isinstance(slots, int) or slots < 1:
        return (Check(name, False,
                      "The isolated analysis worker did not report how many "
                      "requests it runs at once, so its pids limit cannot be "
                      "judged.",
                      "rebuild and restart the analysis-worker service from "
                      "the same image as the API (up -d --build)"), "", "")
    declared = status.get("pids_max_source") == "declared"
    pids = pids_problem(status.get("pids_max"), slots, "declared" if declared else None)
    if pids:
        return (Check(name, False, pids,
                      f"set pids_limit on the analysis-worker service to a "
                      f"number from {pids_needed(slots)} to "
                      f"{pids_ceiling(slots)}, as infra/production/compose.yml "
                      f"does, and restart it" if not declared else
                      f"set podPidsLimit on the nodes that run the analysis-worker pod "
                      f"and declare the same number, from {pids_needed(slots)} to "
                      f"{pids_ceiling(slots)}, in NOCTORNAL_ANALYSIS_PIDS_LIMIT"), "", "")
    left = status.get("state_left_open")
    if not isinstance(left, list):
        return (Check(name, False,
                      "The isolated analysis worker did not report whether a "
                      "child can leave state behind that outlives its request.",
                      "rebuild and restart the analysis-worker service from "
                      "the same image as the API (up -d --build)"), "", "")
    if left:
        shown = ", ".join(sorted(str(n)[:40] for n in left)[:8])
        return (Check(name, False,
                      f"The isolated analysis worker lets a child leave state "
                      f"behind that outlives its request ({shown}), which a "
                      f"later child could read and which counts against the "
                      f"worker's memory.",
                      "run the analysis-worker service with ipc none, the "
                      "sysctls and the /tmp that only root can write, as "
                      "infra/production/compose.yml does, and restart it"),
                "", "")
    retired = status.get("slots_retired")
    if isinstance(retired, bool) or not isinstance(retired, int):
        return (Check(name, False,
                      "The isolated analysis worker did not report how many "
                      "of its slots it has retired.",
                      "rebuild and restart the analysis-worker service from "
                      "the same image as the API (up -d --build)"), "", "")
    if retired != 0:
        return (Check(name, False,
                      f"The isolated analysis worker has retired {retired} of "
                      f"its {slots} slots, because a child's user could not be "
                      f"emptied, and is running at reduced capacity.",
                      "restart the analysis-worker service and read its log "
                      "for the user it could not empty"), "", "")
    if status.get("versions") != lab_triage._parent_versions():
        return (Check(name, False,
                      "The isolated analysis worker runs different parser "
                      "versions from this process, so every answer it gives "
                      "would be refused.",
                      "rebuild and restart the analysis-worker service from "
                      "the same image as the API (up -d --build)"), "", "")
    cap = status.get("max_request_bytes")
    need = settings.max_bytes + MAX_COMPILED_BYTES
    if isinstance(cap, bool) or not isinstance(cap, int) or cap < need:
        return (Check(name, False,
                      f"The isolated analysis worker takes requests of at most "
                      f"{(cap if isinstance(cap, int) else 0) >> 20} MiB, and "
                      f"a YARA scan of a sample at the analysis maximum needs "
                      f"{need >> 20} MiB, so the largest samples would be "
                      f"refused.",
                      "raise NOCTORNAL_ANALYSIS_WORKER_MAX_BYTES on the "
                      "analysis-worker service, and its memory limit with it"),
                "", "")
    interfaces = status.get("network_interfaces")
    if not isinstance(interfaces, list):
        return (Check(name, False,
                      "The isolated analysis worker did not report its network "
                      "interfaces, so whether it can reach anything cannot be "
                      "judged.",
                      "rebuild and restart the analysis-worker service with "
                      "network_mode none, as infra/production/compose.yml "
                      "does"), "", "")
    others = sorted(str(i)[:32] for i in interfaces if i != "lo")
    if status.get("transport") == "tcp_tls":
        # A worker reached over TCP is a pod, and a pod has one interface and a route: its isolation is
        # the cluster's NetworkPolicy, which an interface list cannot show, so the list is held to "no
        # more than one" and the self-test (a connection to the database and to the canary, which must
        # not be answered) is the proof.
        if len(others) > 1:
            return (Check(name, False,
                          f"The isolated analysis worker has {len(others)} network interfaces "
                          f"besides loopback ({', '.join(others[:5])}), and a pod's worker has "
                          f"one, so a parser exploit in it could reach more than the cluster's "
                          f"policy was written for.",
                          "run the analysis-worker as a pod of its own with a single "
                          "network interface, and no sidecar that adds one (infra/production/"
                          "README.md, Analysis worker)"), "", "")
        network = (f"{count_of(len(others), 'network interface', 'network interfaces')} "
                   f"besides loopback"
                   + (f" ({', '.join(others)})" if others else "")
                   + ", whose isolation the self-test proves and the interface list does not")
    elif others:
        return (Check(name, False,
                      f"The isolated analysis worker has a network interface "
                      f"besides loopback ({', '.join(others[:5])}), so a parser "
                      f"exploit in it could reach whatever that network "
                      f"reaches.",
                      "run the analysis-worker service with network_mode none, "
                      "as infra/production/compose.yml does, and restart it"),
                "", "")
    else:
        network = "no network interface but loopback"
    tasks = children.get("max_tasks")
    if (isinstance(tasks, bool) or not isinstance(tasks, int)
            or not 1 <= tasks <= CHILD_MAX_TASKS):
        # A limit above CHILD_MAX_TASKS fails, however large the worker says it is.
        return (Check(name, False,
                      f"The isolated analysis worker did not report a task "
                      f"limit for its children of at most {CHILD_MAX_TASKS}, "
                      f"so what one child could start is not bounded.",
                      "rebuild and restart the analysis-worker service from "
                      "the same image as the API (up -d --build)"), "", "")
    caveat = ""
    if declared:
        # A pod's limit is on the pod's cgroup, which no container can read: what was told is passed, and
        # what nothing here can check is said.
        caveat = ("The pids limit is declared in NOCTORNAL_ANALYSIS_PIDS_LIMIT, not read: a container in a "
                  "pod cannot read the pod's limit, so nothing here shows that the cluster applies it. "
                  "Set podPidsLimit on the nodes that run the worker.")
    words = (f"Analysis runs in the isolated worker at {choice.target}: "
             f"{count_of(len(keys), 'environment variable', 'environment variables')}, "
             f"none a secret and none a setting but its own; each child a user "
             f"of its own with at most {tasks} processes and threads; "
             f"{network}; a pids limit of "
             f"{status.get('pids_max')} for {slots} slots"
             f"{', declared and not read' if declared else ''}; no state a child "
             f"can leave behind.")
    return None, words, caveat


#: What the two YARA caveats add for a container deployment: its image carries yara-x unless it was built
#: without it on purpose, or before the image carried it by default.
_YARA_REBUILD = ("A production image built before 2026-11-15, or with "
                 "NOCTORNAL_EXTRAS set empty, has none: rebuild it with "
                 "up -d --build.")


def _sample_static_analysis(conn: psycopg.Connection) -> Check:
    """Whether static triage and forum parsing can run here, where, under which limits, and whether anything is
    draining the triage queue.

    Where: in the isolated analysis worker when NOCTORNAL_ANALYSIS_SOCKET names one, which must answer, hold no
    setting but its own, give each child a user of its own, hold no capability but kill, setgid and setuid, run
    with no-new-privileges and a read-only root, have no network interface but loopback, run this process's
    parser versions, take a request as large as the analysis maximum, run under a pids limit that holds its
    slots and bounds the container, leave no state a child could create behind it, have retired no slot, and
    have a child that must not reach the database host; otherwise in local child processes. A worker reached
    over mutual TLS (NOCTORNAL_ANALYSIS_ADDR, a pod) is held to every rule but the interface one, which becomes
    "at most one interface beside loopback": a pod has an interface and a route whatever its NetworkPolicy
    says, so its isolation is proved by the child's connection to the database host and to the canary
    (NOCTORNAL_EGRESS_CANARY, when set), neither of which may be answered, and both of which must have been
    tried: the child is handed the addresses this process resolves the two names to (a worker with no
    egress has no DNS, so a name it cannot look up proves nothing), and a target that was not tried fails
    the row. Production with
    neither setting refuses every analysis and fails here; production that chose the local child
    (NOCTORNAL_ANALYSIS_LOCAL=1) fails too, because the residual docs/17 F42 names is then the deployment's.
    Development's local child passes with a caveat for what it can still reach (lab_static's docstring).

    Also fails on a settings problem, on a child that will not start or whose selftest fails, and when the
    oldest queued run has waited an hour with no run finishing in that hour ("nothing is running static
    triage"); a large backfill that is draining does not fail it. Passes with a caveat for platforms that cannot
    bound memory, and when YARA is not installed; fails when yara-x is installed and the child's selftest could
    not compile and scan a one-rule test with it under the child's limits."""
    from urllib.parse import urlsplit

    from noctornal_api import analysis_runner, fuzzyhash, lab_static, lab_triage
    from noctornal_api.yara_rules import engine_version
    name = "sample_static_analysis"
    settings, problem = lab_triage.analysis_settings()
    if problem:
        return Check(name, False, problem,
                     "correct the setting it names and restart")
    from noctornal_api.samples import origin_split
    if origin_split().serves_here:
        # The sample origin serves downloads and parses nothing, and is given no worker socket (compose.yml): a
        # red row about a runner it never uses would teach an operator to read past this one.
        return Check(name, True,
                     "This process is the sample origin, which analyses "
                     "nothing; the application's register says where "
                     "analysis runs.")
    choice = analysis_runner.runner_choice()
    if choice.mode == "refused":
        if choice.reason == analysis_runner.NOT_CONFIGURED:
            return Check(
                name, False,
                "No isolated analysis worker is configured "
                "(NOCTORNAL_ANALYSIS_SOCKET and NOCTORNAL_ANALYSIS_ADDR are not set) in this production "
                "deployment, so static triage and forum parsing are refused: "
                "nothing hostile is parsed, and the triage queue waits.",
                _WORKER_ACTION + "; NOCTORNAL_ANALYSIS_LOCAL=1 would parse in "
                "this container instead, beside its secrets (docs/17 F42)")
        return Check(name, False, f"{choice.reason}.",
                     "correct the setting it names and restart")
    where, worker_caveat = "", ""
    if choice.mode == "isolated":
        failed, where, worker_caveat = _analysis_worker(choice, settings)
        if failed is not None:
            return failed
    dsn = urlsplit(os.environ.get("DATABASE_URL", "").replace("+psycopg", ""))
    try:
        probe = {"host": dsn.hostname, "port": dsn.port or 5432} \
            if dsn.hostname else {}
    except ValueError:
        probe = {}
    # The canary, where one is declared (a pod's NetworkPolicy must not let the worker reach it): the same
    # connection the egress boundary tries from this process, tried from inside the worker.
    from noctornal_api import egress_policy
    canary = analysis_runner.hostport(os.environ.get(egress_policy.CANARY_ENV, ""))
    if canary is not None:
        probe["canary"] = {"host": canary[0], "port": canary[1]}
    unresolved_here: list[str] = []
    if choice.address is not None:
        # A pod's worker has no egress at all, DNS included, so a name given to its child could never
        # resolve and "cannot reach" would be true whatever the policy did to the address. This process
        # has DNS: the child is handed what the names resolve to. A name that does not resolve here is
        # not handed on (the child's own lookup would only wait out its time limit) and is recorded as
        # not tried.
        unresolved_here = _hand_addresses(probe)
    try:
        out = lab_triage.selftest(settings, probe=probe)
    except RuntimeError as exc:
        if choice.mode == "isolated":
            return Check(name, False,
                         f"the analysis child in the isolated worker failed its "
                         f"selftest: {exc}",
                         "read the analysis-worker service's log")
        return Check(name, False, f"the analysis child failed its selftest: {exc}",
                     "check that this server's Python can run "
                     "python -m noctornal_api.lab_static, and its log")
    exposure = dict(out.get("exposure") or {})
    exposure["unresolved"] = [*(exposure.get("unresolved") or []), *unresolved_here]
    if choice.mode == "isolated":
        isolate = ("apply a NetworkPolicy to the analysis-worker pod that allows it no egress "
                   "at all, on a CNI that enforces it (infra/production/README.md, Analysis "
                   "worker)" if choice.address is not None else
                   "run the analysis-worker service with network_mode none, as "
                   "infra/production/compose.yml does")
        if exposure.get("database_reachable"):
            return Check(name, False,
                         f"{where} Its analysis child can open a connection to "
                         f"the database host, so the worker is not isolated.",
                         isolate)
        if exposure.get("canary_reachable"):
            return Check(name, False,
                         f"{where} Its analysis child can open a connection to "
                         f"the egress canary ({egress_policy.CANARY_ENV}), which "
                         f"the cluster's policy must not allow, so the worker is "
                         f"not isolated.", isolate)
        if choice.address is not None:
            unproved = _isolation_unproved(exposure, canary_declared=canary is not None)
            if unproved:
                return Check(name, False,
                             f"{where} The worker's isolation from the network is proved by its analysis "
                             f"child failing to connect, and {unproved}, so it is not proved.",
                             "give the database host" + (f" and {egress_policy.CANARY_ENV}"
                                                         if canary is not None else "")
                             + " as a name that resolves from this process, or as an address, "
                             "then check the NetworkPolicy of the analysis-worker pod "
                             "(infra/production/README.md, Analysis worker)")
        where += (" Its analysis child cannot reach the database host"
                  + (" or the canary." if exposure.get("canary_reachable") is False else "."))
    else:
        where = ("Analysis runs in local child processes on this host"
                 + (" by explicit choice (NOCTORNAL_ANALYSIS_LOCAL=1)."
                    if choice.explicit_local else "."))
    caps = out.get("capabilities") or {}
    kind = caps.get("limits")
    if kind not in lab_static.LIMITS_WORDS:
        kind = lab_static.limits_kind()
    leaked = [k for k in out.get("environment_keys") or []
              if k.startswith(("NOCTORNAL_", "DATABASE", "MINIO_", "SAMPLE_",
                               "PRESERVE_", "OBJECT_STORE_", "REDIS", "SMTP_"))]
    if leaked:
        return Check(name, False,
                     f"the analysis child was started with "
                     f"{count_of(len(leaked), 'secret setting', 'secret settings')} "
                     f"in its environment",
                     "report this: the child's environment must hold no "
                     "credential")
    # Any finished run proves a drainer ran: only lab_triage ends a run, SKIPPED and FAILED as much as DONE.
    depth, oldest, last_done = conn.execute(
        """SELECT count(*) FILTER (WHERE status = 'QUEUED'),
                  min(queued_at) FILTER (WHERE status = 'QUEUED'),
                  max(finished_at)
             FROM lab.static_run""").fetchone()
    def fmt(t) -> str:
        return (t.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
                if t else "never")
    yara = engine_version()
    evidence = (
        f"{where} "
        f"pefile {caps.get('pefile') or 'not installed'}; {fuzzyhash.TLSH_IMPLEMENTATION}; "
        f"{fuzzyhash.SSDEEP_IMPLEMENTATION}; yara-x {yara or 'not installed'}. "
        f"Limits: {lab_static.LIMITS_WORDS[kind]}. Analysis maximum "
        f"{settings.max_bytes // (1 << 20)} MiB, fuzzy hashing up to "
        f"{settings.fuzzy_max_bytes // (1 << 20)} MiB, "
        f"{settings.timeout_s} seconds per step. Queue: "
        f"{count_of(depth, 'run', 'runs')} waiting"
        + (f", the oldest since {fmt(oldest)}" if oldest else "")
        + f"; last finished run {fmt(last_done)}.")
    engine = out.get("yara")
    if yara is not None and isinstance(engine, dict) and engine.get("ok") is False:
        # Installed and unable to run is worse than absent: every YARA step would fail, and each sample would
        # be recorded unscanned for a reason this row would not otherwise state.
        error = engine.get("error_class")
        shown = (f" ({error})" if isinstance(error, str) and error.isidentifier()
                 and len(error) <= 64 else "")
        return Check(name, False,
                     f"{evidence} yara-x is installed, and the analysis child could "
                     f"not compile a one-rule test and scan with it{shown}, so no "
                     f"sample would be scanned with a rule.",
                     "the child's limits stop the engine: check "
                     f"{lab_triage.MEMORY_ENV} and "
                     + ("the analysis-worker service's pids and memory limits "
                        "against infra/production/README.md (Analysis worker), "
                        "and read its log" if choice.mode == "isolated"
                        else "this host's limits, and read the child's log"))
    now = datetime.now(timezone.utc)
    stale = timedelta(minutes=_TRIAGE_STALE_MINUTES)
    schedule = ("nothing is running static triage; schedule "
                "scripts/lab_triage.py (docs/11)")
    stale_queue = bool(depth and oldest and now - oldest > stale and (
        last_done is None or now - last_done > stale))
    explicit_local = choice.mode == "local" and choice.production
    if stale_queue and not explicit_local:
        return Check(name, False, evidence, schedule)
    caveats = [worker_caveat] if worker_caveat else []
    reach = []
    # In the worker, /proc/1/environ is the worker's own, which holds nothing (it refuses to start otherwise),
    # so only a local child's read of it is an exposure.
    if exposure.get("proc_environ_readable") and choice.mode == "local":
        reach.append("read the environment of processes running as this "
                     "user, which holds this deployment's secrets")
    if exposure.get("database_reachable"):
        reach.append("open a connection to the database host")
    if reach:
        # Worded so the sentence agrees whether one exposure applies or both.
        caveats.append(
            "The analysis child can " + " and ".join(reach) + ", so a "
            "parser exploit in a hostile sample could do the same. Run the "
            "analysis-worker service and set NOCTORNAL_ANALYSIS_SOCKET to "
            "close this (docs/17 F42).")
    if kind != "rlimit":
        caveats.append(f"On this platform the child is bounded by "
                       f"{lab_static.LIMITS_WORDS[kind]}.")
    if yara is None:
        caveats.append("YARA is not installed, so static triage scans with no "
                       "rules: install noctornal-api[yara]. " + _YARA_REBUILD)
    if explicit_local:
        # Chosen out loud, and still not isolated: the row stays red so a green register never hides it. A stale
        # queue is said in the same action rather than hiding this one.
        return Check(name, False, " ".join([evidence] + caveats),
                     _WORKER_ACTION + ", then unset NOCTORNAL_ANALYSIS_LOCAL "
                     "(docs/17 F42)" + (f"; and {schedule}" if stale_queue else ""))
    return Check(name, True, evidence, caveat=" ".join(caveats))


def _yara_rules_active(conn: psycopg.Connection) -> Check:
    """Whether every active YARA rule set has a build this host can load. Counts only: readiness has no caller,
    so it names no set and no person."""
    from noctornal_api.yara_rules import RulesetService, build_key
    name = "yara_rules_active"
    active = conn.execute(
        """SELECT a.version_id FROM lab.yara_activation a
            WHERE a.deactivated_at IS NULL""").fetchall()
    waiting = conn.execute(
        """SELECT count(*) FROM lab.yara_ruleset_version v
            WHERE NOT EXISTS (SELECT 1 FROM lab.yara_activation a
                               WHERE a.version_id = v.id
                                 AND a.deactivated_at IS NULL)
              AND NOT EXISTS (SELECT 1 FROM lab.yara_ruleset_version n
                               WHERE n.ruleset_id = v.ruleset_id
                                 AND n.version > v.version)""").fetchone()[0]
    key = build_key()
    if key is None:
        return Check(name, True,
                     f"{count_of(len(active), 'rule set is', 'rule sets are')} "
                     f"active; {count_of(waiting, 'version awaits', 'versions await')} "
                     f"activation.",
                     caveat="The YARA engine (yara-x) is not installed, so no "
                            "rule set scans anything: install "
                            "noctornal-api[yara]. " + _YARA_REBUILD)
    svc = RulesetService(conn)
    built = stuck = 0
    for (version_id,) in active:
        found = svc.build_status(version_id, key)
        if found.get("status") in ("COMPILED", "PARTIAL"):
            built += 1
            continue
        job = conn.execute(
            """SELECT status, attempts, updated_at FROM lab.yara_compile_job
                WHERE version_id = %s AND engine = %s AND platform = %s
                  AND fingerprint = %s""",
            (version_id, key.engine, key.platform, key.fingerprint)).fetchone()
        if (found.get("status") == "FAILED" or job is None
                or job[0] == "FAILED" or job[1] >= 1
                or datetime.now(timezone.utc) - job[2] > timedelta(minutes=15)):
            stuck += 1
    evidence = (f"{count_of(len(active), 'rule set is', 'rule sets are')} "
                f"active; {built} with a verified build for {key.engine} on "
                f"{key.platform}; "
                f"{count_of(waiting, 'version awaits', 'versions await')} "
                f"activation.")
    if stuck:
        return Check(name, False, evidence,
                     f"{count_of(stuck, 'active rule set has', 'active rule sets have')} "
                     f"no build this host can load after a full pass: deactivate "
                     f"{agree(stuck, 'it', 'them')} or upload a version that "
                     f"compiles, and check that scripts/lab_triage.py runs")
    if not active:
        return Check(name, True, evidence,
                     caveat="No YARA rule set is active, so static triage "
                            "scans with none.")
    return Check(name, True, evidence)
# The collection foundation (docs/00 decision 69). Two informative rows, not blocking and with no CONSEQUENCES
# entry: what each failure stops is said in its evidence and action, and the poll enforces every refusal.
# Counts, never names: a readiness report is not the place a source's name is shown.
_COLLECTION_IDLE = "No forum or Telegram source is active, so nothing is read from one."

#: cause -> (one, many) for the configured row's evidence.
_CAUSE_WORDS = {
    "kind": ("is read by a parser that does not read its kind",
             "are read by a parser that does not read their kind"),
    "binding": ("has a binding its parser does not take",
                "have a binding their parser does not take"),
    "inactive": ("is deactivated", "are deactivated"),
    "above_ceiling": ("is labelled above the ceiling declared for its kind",
                      "are labelled above the ceiling declared for their kind"),
    "no_egress": ("has no egress profile", "have no egress profile"),
    "persona": ("is read by a persona that does not fit",
                "are read by a persona that does not fit"),
    "adapter": ("is refused by its parser", "are refused by their parser"),
}


def _authority_sources(conn: psycopg.Connection):
    """(active sources read by an adapter that requires authority, the
    registry): the sources the two rows are about."""
    from noctornal_api.collection import (
        _SOURCE_COLUMNS,
        _attr,
        _row_to_source,
        default_adapters,
    )

    adapters = default_adapters()
    rows = conn.execute(
        f"SELECT {_SOURCE_COLUMNS} FROM collect.source s WHERE s.is_active"
    ).fetchall()
    sources = [s for s in (_row_to_source(r) for r in rows)
               if (a := adapters.get(s.parser_key)) is not None
               and _attr(a, "requires_authority")]
    return sources, adapters


def _collection_sources_configured(conn: psycopg.Connection) -> Check:
    """Whether every active forum and Telegram source could be read: a
    declared ceiling it sits within, an exit or a persona that fits, and a
    parser that does not refuse it. Passes with a caveat when a parser that
    keeps raw markup is active and there is nowhere to keep it."""
    from collections import Counter

    from noctornal_api.collection import CollectionService, _attr
    from noctornal_api.rawstore import (
        collect_raw_bucket,
        document_raw_bucket_exists,
    )
    from noctornal_api.wording import agree, count_of

    name = "collection_sources_configured"
    sources, adapters = _authority_sources(conn)
    if not sources:
        return Check(name, True, _COLLECTION_IDLE)
    svc = CollectionService(conn, adapters)
    causes: Counter = Counter()
    unset: Counter = Counter()
    for source in sources:
        found = svc.refusal_cause(source, adapters[source.parser_key])
        if found is None:
            continue
        causes[found[0]] += 1
        if found[0] == CollectionService.CAUSE_NO_CEILING:
            var = _ceiling_var(source.kind)
            if var:
                unset[var] += 1
    total = len(sources)
    head = (f"{count_of(total, 'active forum and Telegram source', 'active forum and Telegram sources')}")
    refused = sum(causes.values())
    if refused:
        parts = []
        if causes.get(CollectionService.CAUSE_NO_CEILING):
            n = causes[CollectionService.CAUSE_NO_CEILING]
            variables = ", ".join(sorted(v for v in unset if v))
            parts.append(f"{n} {agree(n, 'has', 'have')} no ceiling declared"
                         + (f" ({variables})" if variables else ""))
        for cause, (one, many) in _CAUSE_WORDS.items():
            n = causes.get(cause, 0)
            if n:
                parts.append(f"{n} {one if n == 1 else many}")
        return Check(
            name, False,
            f"{head}; {refused} {agree(refused, 'is', 'are')} refused before "
            f"any request: {_joined(parts)}.",
            "declare the ceiling for each kind and restart, bind an egress "
            "profile or a persona to each source under Feeds, Sources, or "
            "deactivate it")
    caveat = ""
    if any(_attr(adapters[s.parser_key], "keeps_raw") for s in sources):
        try:
            exists = document_raw_bucket_exists()
        except Exception:  # noqa: BLE001 - a store that does not answer is the caveat
            exists = False
        if exists is None:
            caveat = ("No object storage is configured for collected pages: "
                      "raw markup is not kept, so collected pages cannot be "
                      "re-parsed.")
        elif not exists:
            caveat = (f"The bucket {collect_raw_bucket()} does not exist or does "
                      f"not answer: raw markup is not kept, so collected pages "
                      f"cannot be re-parsed.")
    return Check(name, True,
                 f"{head}; {agree(total, 'it', 'each')} could be read once "
                 f"its authority is confirmed.", caveat=caveat)


def _ceiling_var(kind: str) -> str:
    from noctornal_api.collection_authority import SOURCE_CEILING_ENV
    return SOURCE_CEILING_ENV.get(kind, "")


def _collection_authority_current(conn: psycopg.Connection) -> Check:
    """Whether every active forum and Telegram source is covered by a
    confirmed authority, and whether any authority ends soon."""
    from noctornal_api.collection_authority import CollectionAuthorityService
    from noctornal_api.wording import agree, count_of

    name = "collection_authority_current"
    sources, adapters = _authority_sources(conn)
    if not sources:
        return Check(name, True, _COLLECTION_IDLE)
    service = CollectionAuthorityService(conn, adapters)
    uncovered = len(service.uncovered_map(sources))
    if uncovered:
        return Check(
            name, False,
            f"{count_of(uncovered, 'active forum and Telegram source', 'active forum and Telegram sources')} "
            f"{agree(uncovered, 'has', 'have')} no confirmed authority, so the "
            f"collector leaves {agree(uncovered, 'it', 'them')} alone.",
            "a collection manager records the authority for each source under "
            "Feeds, Sources, and a security officer confirms it under Oversight")
    expiring = service.expiring_count()
    caveat = (f"{count_of(expiring, 'authority expires', 'authorities expire')} "
              f"within 14 days." if expiring else "")
    total = len(sources)
    return Check(name, True,
                 f"{count_of(total, 'active forum and Telegram source', 'active forum and Telegram sources')}; "
                 f"{agree(total, 'it is', 'each is')} covered by a confirmed "
                 f"authority.", caveat=caveat)


# The forum adapters. Not blocking, no CONSEQUENCES entry: the poll enforces every refusal the row describes.
# Fails while NOCTORNAL_FORUM_ALLOW_DIRECT is set (a forum read with no proxy leaves from this host) or while
# forum sources are active and the parser is not installed; passes with a caveat while no retention rule covers
# FORUM_POST or FORUM_MEMBER. Counts, never names.
def _forum_collection(conn: psycopg.Connection) -> Check:
    from noctornal_api import forum_adapters

    ok, evidence, action, caveat = forum_adapters.readiness(conn)
    return Check("forum_collection", ok, evidence, action, caveat=caveat)


# ---------------------------------------------------------------------------
# The similarity indexes. Not blocking. Neither row carries a count or a proportion: the register is read by
# user.manage holders, who need not read collected documents, and a deployment-wide count of what is indexed
# is a volume disclosure.
# ---------------------------------------------------------------------------

def _utc_words(moment) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _embedding_wording_current(conn: psycopg.Connection) -> Check:
    """Whether similar wording is built and still reproduces itself: an
    active index whose built-in model this build carries, whose stored
    canary equals a fresh local embedding of the canary text (compared in
    SQL after the vector(768) cast, at distance zero), and no item that
    has been failing for over an hour."""
    from noctornal_api import embedders as E
    from noctornal_api.embeddings import FAILED_STALE, EmbeddingService

    name = "embedding_wording_current"
    cfg = E.configured()
    if cfg.wording_setting == "off":
        return Check(name, True, f"{E.WORDING_ENV} is off.", caveat=(
            "Similar wording is off by configuration, so reposts, light edits and "
            "transliterations of a passage cannot be found."))
    service = EmbeddingService(conn, embedders=cfg, blocking_failures=lambda _c: [])
    active = service.active(E.ROLE_WORDING)
    building = service.building(E.ROLE_WORDING)
    if active is None and building is None and service.ever_registered(E.ROLE_WORDING):
        # Only the first index registers itself; one an administrator retired stays retired.
        return Check(name, False, "The similar wording index was retired and no new "
                     "one has been started.",
                     "rebuild it under Administration, Embeddings")
    if active is None:
        return Check(name, False, "No similar wording index exists yet.",
                     "run scripts/embed_pass.py, or start the embed-pass service")
    embedder = E.builtin(active.model)
    if embedder is None:
        return Check(
            name, False,
            f"The similar wording index was built with {active.model}, which this "
            f"build no longer carries, so it serves no query and receives nothing.",
            "run scripts/embed_pass.py: it builds the index again with this build's "
            "model in a free slot (Administration, Embeddings frees one)")
    canary = embedder.embed_one(E.CANARY_TEXT).vector
    same = conn.execute(
        "SELECT (canary <-> %s::vector(768)) = 0 FROM core.embedding_space WHERE id = %s",
        (E.vector_literal(canary), active.id)).fetchone()[0]
    if not same:
        return Check(
            name, False,
            "The built-in embedder no longer reproduces its own canary: a code change "
            "altered vectors without a new version.",
            "install a build whose built-in model is versioned, or rebuild the "
            "similar wording index under Administration, Embeddings")
    stale = any(conn.execute(
        f"SELECT EXISTS (SELECT 1 FROM {table} WHERE slot = %s AND status = 'FAILED' "
        f"AND first_failed_at < now() - interval '{FAILED_STALE}')",
        (active.slot,)).fetchone()[0]
        for table in ("collect.document_embedding", "core.evidence_embedding",
                      "core.assertion_embedding"))
    if stale:
        return Check(name, False,
                     "Some items have failed to embed for over an hour.",
                     "read the embed-pass log")
    evidence = (f"Model {active.model} in slot {active.slot}, active since "
                f"{_utc_words(active.activated_at)}.")
    caveat = ""
    if building is not None:
        caveat = ("A rebuild of the similar wording index is in progress; queries use "
                  "the current index until it completes.")
    elif active.model != E.BUILTIN_CURRENT and service._free_slot() is None:
        caveat = ("This build carries a newer built-in model and no slot is free to "
                  "rebuild the index with it: retire an index under Administration, "
                  "Embeddings.")
    return Check(name, True, evidence, caveat=caveat)


def _embedding_meaning_endpoint(conn: psycopg.Connection) -> Check:
    """Whether similar meaning can reach its model endpoint lawfully:
    settings without problems, a route that reaches it, AUTHORITY for an
    endpoint outside this host, the model unchanged. The canary is read
    from the pass's last result and sent again only when that result is
    over an hour old (a send on every render would be a network call
    triggered by opening a page), and never while a blocking
    check fails or without AUTHORITY outside this host."""
    from noctornal_api import embedders as E
    from noctornal_api.egress import _production
    from noctornal_api.embeddings import (
        CANARY_FRESH_SECONDS,
        EmbeddingService,
        EmbedRefused,
        reason_text,
    )

    name = "embedding_meaning_endpoint"
    cfg = E.configured()
    if not cfg.meaning_url_set:
        return Check(name, True, (
            "No model endpoint is configured, so no case text is sent anywhere to be "
            "embedded. Similar meaning is off."))
    settings = cfg.meaning_settings
    if settings is None:
        problems = [p for p in cfg.problems if E.MEANING_PREFIX in p]
        return Check(name, False, " ".join(problems),
                     "correct the settings named above and restart")
    service = EmbeddingService(conn, embedders=cfg)
    try:
        endpoint = service.open(settings, context_kind="check")
    except EmbedRefused as exc:
        if exc.code in ("unrouted", "route_refused"):
            return Check(name, False, f"No egress route reaches the model endpoint: {exc}",
                         f"create the integration route embeddings under "
                         f"Administration, Egress, and allow {settings.endpoint} on it")
        return Check(name, False, "The model endpoint cannot be reached: "
                     + reason_text(exc.code) + ".",
                     "check the model server's address in NOCTORNAL_EMBED_MEANING_URL")
    locality = endpoint.locality
    evidence = (f"Endpoint {settings.endpoint}, {locality.words}; destination "
                f"{endpoint.destination.value}; ceiling TLP:{settings.ceiling}; "
                f"authority {settings.authority or 'not declared'}; message authority "
                f"{settings.message_authority or 'not declared'}.")
    if not locality.on_this_host and not settings.authority:
        return Check(
            name, False,
            evidence + " The endpoint is outside this host and no written authority to "
            "send case text there is declared, so nothing is sent, not even the public "
            "canary.",
            "record the decision (docs/16) and set NOCTORNAL_EMBED_MEANING_AUTHORITY to "
            "its reference, or use a model server on this host")
    caveats = []
    if not locality.on_this_host and settings.scheme == "http":
        if locality.kind == "internet":
            return Check(name, False, evidence + " It is reached over plain http "
                         "across the internet.",
                         "use an https:// address for the model endpoint")
        caveats.append("The model endpoint is reached over plain http, which anyone "
                       "on that network can read.")
    if settings.local_host and _production():
        caveats.append("NOCTORNAL_EMBED_MEANING_LOCAL_HOST has no effect in production: "
                       "a model endpoint there is always outside this host.")
    blocked = service._blocking_failures(conn)
    if blocked:
        caveats.append("Sends are paused while blocking readiness checks fail.")
    active = service.active(E.ROLE_MEANING)
    if active is None:
        if (service.building(E.ROLE_MEANING) is None
                and service.ever_registered(E.ROLE_MEANING)):
            caveats.append("The similar meaning index was retired, and nothing is sent "
                           "until an administrator rebuilds it (Administration, "
                           "Embeddings).")
        else:
            caveats.append("No similar meaning index exists yet: the next embedding "
                           "pass builds it.")
        return Check(name, True, evidence, caveat=" ".join(caveats))
    fresh = (active.canary_checked_at is not None
             and (datetime.now(timezone.utc) - active.canary_checked_at).total_seconds()
             < CANARY_FRESH_SECONDS)
    if not fresh and not blocked:
        try:
            service._check_canaries(settings, [active], timeout_s=5,
                                     context_kind="check")
        except EmbedRefused:
            pass
        active = service.space(active.id)
    if active.model_mismatch_at is not None:
        return Check(name, False, evidence + " The model behind the endpoint has changed "
                     "since the index was built.",
                     "rebuild the similar meaning index under Administration, Embeddings")
    if active.canary_ok is False:
        return Check(name, False, evidence + " The last canary sent to the model "
                     "endpoint failed: " + reason_text(active.canary_problem) + ".",
                     "check the model server and its route; the embed-pass log names "
                     "the failure")
    if active.canary_checked_at is not None:
        evidence += f" Canary last checked {_utc_words(active.canary_checked_at)}."
    return Check(name, True, evidence, caveat=" ".join(caveats))


# Outbound integrations. Not blocking: each refuses at the point of use, and a blocking row would stop
# collection polls for a feature nobody turned on.
#: How long a due email or webhook may wait before the outbox row says no drain is reaching it.
OUTBOX_OVERDUE_AFTER = timedelta(minutes=30)


def _notify_outbox_draining(conn: psycopg.Connection) -> Check:
    """Is anything draining the outbox? Over the email and webhook channels that can send: Jira's backlog is
    jira_destination's business, and a held channel (no route) is smtp_configured's and the Integrations
    card's, so a Jira outage or a missing route is never reported as "no drain is running"."""
    from noctornal_api import transports
    from noctornal_api.wording import count_of

    sendable, held = [], []
    for channel in (transports.SMTP, transports.WEBHOOK):
        state = transports.route_state(channel, conn)
        (sendable if state.ok else held).append((channel, state))
    notes = [f"{'Email' if c == transports.SMTP else 'Webhook'} held: {s.why}"
             for c, s in held if not (c == transports.WEBHOOK
                                      and transports.webhook_url() is None)]
    channels = [c for c, _ in sendable]
    row = conn.execute(
        """SELECT count(*), min(deliver_after) FROM notify.delivery
            WHERE state = 'PENDING' AND deliver_after <= now() - %s
              AND channel = ANY(%s)""",
        (OUTBOX_OVERDUE_AFTER, channels)).fetchone()
    overdue, oldest = int(row[0]), row[1]
    if overdue:
        return Check(
            "notify_outbox_draining", False,
            f"{count_of(overdue, 'delivery', 'deliveries')} overdue, the oldest due "
            f"at {oldest:%Y-%m-%d %H:%M} UTC: no drain has run since, or it stops "
            f"before sending.",
            "Start the cron service (infra/production/compose.yml, service cron), "
            "or run python scripts/notify_drain.py every five minutes; Drain now in "
            "Administration, Integrations runs one pass.")
    due = conn.execute(
        """SELECT min(deliver_after) FROM notify.delivery
            WHERE state = 'PENDING' AND deliver_after <= now() AND channel = ANY(%s)""",
        (channels,)).fetchone()[0]
    evidence = "Nothing has waited more than 30 minutes past its due time."
    if due is not None:
        evidence += f" The oldest due row has waited since {due:%Y-%m-%d %H:%M} UTC."
    if notes:
        evidence += " " + " ".join(notes)
    return Check("notify_outbox_draining", True, evidence)


def _jira_destination(conn: psycopg.Connection) -> Check:
    """The Jira destination's own verdict: its route, its credential, its health and its backlog."""
    from noctornal_api import jira

    ok, evidence, action, caveat = jira.readiness_verdict(conn)
    return Check("jira_destination", ok, evidence, "" if ok else action,
                 caveat=caveat if ok else "")


def _outbound_lookup_providers(conn: psycopg.Connection) -> Check:
    """The host switch and every enabled provider's key, route and adapter."""
    from noctornal_api import providers

    ok, evidence, action, caveat = providers.readiness_verdict(conn)
    return Check("outbound_lookup_providers", ok, evidence, "" if ok else action,
                 caveat=caveat if ok else "")


# Telegram collection. Not blocking and with no CONSEQUENCES entry: every refusal is enforced where it matters,
# by the poll and the acts. The library, the enrolled sessions and the machine locks only; the ceiling and the
# proxy are other rows'.
def _telegram_collection(conn: psycopg.Connection) -> Check:
    from noctornal_api import telegram_service

    ok, evidence, action = telegram_service.readiness_verdict(conn)
    return Check("telegram_collection", ok, evidence, "" if ok else action)


# The deployment-wide sweep of collected documents (docs/17). Not blocking and with no CONSEQUENCES entry: a
# late sweep is a duty overdue, not a decision to settle before material arrives, and the sweep is a script an
# operator runs, so there is no console target. The verdict, counts only, is
# `retention_sweep.readiness_verdict`'s.
def _retention_sweep_current(conn: psycopg.Connection) -> Check:
    from noctornal_api import retention_sweep

    ok, evidence, action = retention_sweep.readiness_verdict(conn)
    return Check("retention_sweep_current", ok, evidence, "" if ok else action)


def _collector_split(conn: psycopg.Connection) -> Check:
    """A collector process: the API holds no persona key, a collector drains the persona act queue, and every
    persona credential is under the persona ring. Not blocking: the acts and polls a missing collector stops are
    refused by name where they are asked for."""
    from noctornal_api import persona_acts

    ok, evidence, action = persona_acts.readiness_verdict(conn)
    return Check("collector_split", ok, evidence, "" if ok else action)


_MAIL_STAMP_ACTION = (
    "set NOCTORNAL_MAIL_STAMP_KEY (and its _ID and _RETIRED) to what "
    "infra/production/secrets.env.example describes, and restart the API")


def _mail_stamp_key(conn: psycopg.Connection) -> Check:
    """The mail stamp key ring (docs/19 section 2.1), read by the reader `parse_eml` calls. Not blocking: with
    no key, no Authentication-Results header is believed, which fails closed, so it passes with a caveat. A
    ring that is set and unreadable fails, with the reader's sentence, which names a variable and a position
    and never a key."""
    from noctornal_api import mail_stamp
    from noctornal_api.deception import trusted_mta_suffixes

    name = "mail_stamp_key"
    try:
        keys = mail_stamp.ring(os.environ)
    except mail_stamp.StampKeyError as exc:
        return Check(name, False, f"the key ring cannot be read: {exc}", _MAIL_STAMP_ACTION)
    if not keys:
        return Check(name, True, "no mail stamp key is set", caveat=(
            "No mail stamp key is set, so the SPF, DKIM and DMARC results on uploaded mail "
            "are read as the sender's claim and no domain is proposed from them."))
    active = next(iter(keys))
    evidence = (f"active key id {active}, "
                f"{count_of(len(keys) - 1, 'retired key', 'retired keys')}")
    if not trusted_mta_suffixes():
        return Check(name, True, evidence, caveat=(
            "No trusted MTA host is declared (NOCTORNAL_TRUSTED_MTA_HOSTS), so no verdict "
            "can be attributed to this deployment's own mail server."))
    return Check(name, True, evidence)


# ---------------------------------------------------------------------------
# Prohibited-content screening. Not blocking: holding hash lists may itself be unlawful, so no list loaded
# must pass.
# ---------------------------------------------------------------------------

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

#: How long a QUEUED detonation may wait before the register says nothing
#: is sending (the worker runs every few minutes).
_SANDBOX_STALE_MINUTES = 60


def _sandbox_integration(conn: psycopg.Connection) -> Check:
    """Whether the configured CAPEv2 can be reached through its egress
    route, takes the token, and refuses every read made without it (its
    API and its web interface), and whether the worker is sending."""
    from uuid import uuid4

    from noctornal_api import sandbox
    from noctornal_api.pinned_http import OutboundError
    from noctornal_api.sandbox_capev2 import CapeV2Client
    name = "sandbox_integration"
    settings, problem = sandbox.sandbox_settings()
    if settings is None and problem is None:
        return Check(name, True,
                     f"no sandbox is configured ({sandbox.PROVIDER_ENV} is "
                     f"unset): a detonation request is recorded and nothing is "
                     f"sent anywhere")
    if settings is None:
        return Check(name, False, problem,
                     "correct the setting it names and restart")
    routes = ", ".join(f"{r} ({c.lower()})" for r, c in settings.routes)
    evidence = (f"{settings.provider} {settings.name} at {settings.host}; exposure "
                f"{settings.exposure}, declared by the operator (docs/16 D5); "
                f"ceiling TLP:{settings.ceiling}; network routes {routes}; the "
                f"worker's pass budget {settings.pass_budget_s} seconds")
    client = CapeV2Client(settings, conn=conn)
    rule_words = (f"{settings.target_host}"
                  + (f" in {settings.network}" if settings.network else ""))
    try:
        route = client.route(f"check:{uuid4()}")
        reachable = route.permits(settings.host, settings.port)
    except OutboundError as exc:
        return Check(name, False, f"{evidence}. No route: {exc}",
                     f"create the integration route sandbox under "
                     f"Administration, Egress, with an allowlist entry for "
                     f"{rule_words}")
    if not reachable:
        uncovered = getattr(route, "uncovered_network", None)
        why = uncovered(settings.host, settings.port) if uncovered else None
        return Check(name, False, f"{evidence}. The sandbox route does not name "
                     f"{settings.target_host}" + (f": {why}" if why else ""),
                     f"add an allowlist entry for {rule_words} to the sandbox "
                     f"route under Administration, Egress")
    probe = client.probe(context=f"check:{uuid4()}")
    evidence += f"; answered in {probe.latency_ms} ms"
    if probe.error:
        return Check(name, False, f"{evidence}. Unreachable: {probe.error}",
                     "check that the sandbox is running and reachable through "
                     "the egress route")
    if not probe.token_accepted:
        return Check(name, False, f"{evidence}. The token was refused",
                     f"set {sandbox.TOKEN_ENV} to a token the sandbox accepts")
    if probe.open_without_token:
        return Check(name, False,
                     f"{evidence}. It answers without a token at "
                     f"{', '.join(probe.open_paths)}, so anyone who can reach it "
                     f"can read every report and fetch every sample sent there",
                     "set token_auth_enabled = yes in CAPE's api.conf and "
                     "enabled = yes under [web_auth] in its web.conf, or do not "
                     "serve the web interface on the allowlisted host and port")
    stale, orphan, sent = conn.execute(
        """SELECT count(*) FILTER (WHERE status = 'QUEUED'
                                     AND requested_at < now() - %s),
                  count(*) FILTER (WHERE status IN ('AWAITING_SIGNOFF',
                                                    'QUEUED', 'SUBMITTED')
                                     AND target_key IS DISTINCT FROM %s),
                  count(*) FILTER (WHERE submitted_at IS NOT NULL)
             FROM lab.detonation WHERE mode = 'SUBMIT'""",
        (timedelta(minutes=_SANDBOX_STALE_MINUTES), settings.name)).fetchone()
    if stale:
        return Check(name, False,
                     f"{evidence}. Detonations have waited over an hour to be "
                     f"sent", "schedule scripts/sandbox_dispatch.py (the "
                     "production compose's lab-cron service runs it)")
    if orphan:
        return Check(name, False,
                     f"{evidence}. Requests in flight name a sandbox that is no "
                     f"longer configured",
                     "restore the sandbox's name, or cancel those requests")
    caveats = []
    if any(c == sandbox.LIVE for _r, c in settings.routes) or any(
            c == sandbox.LIVE for _m, c in settings.machines):
        caveats.append("A live network route or machine is offered: a sample "
                       "sent on it can reach its operators, and each such send "
                       "needs a second person's sign-off.")
    if settings.exposure != "NONE":
        caveats.append(f"The target's exposure is {settings.exposure}: every "
                       f"send needs a sign-off and a sample screened against "
                       f"every active hash list.")
    holders = conn.execute(
        """SELECT count(DISTINCT ur.user_id) FROM iam.role_permission rp
             JOIN iam.user_role ur ON ur.role_key = rp.role_key
             JOIN iam.app_user u ON u.id = ur.user_id
            WHERE rp.permission_key = 'sample.detonate' AND u.is_active""").fetchone()[0]
    if not holders:
        caveats.append("No active account holds sample.detonate, so nobody can "
                       "ask for a send.")
    if not sent:
        caveats.append("Nothing has been sent to it yet.")
    return Check(name, True, evidence + ".", caveat=" ".join(caveats))


# ---------------------------------------------------------------------------
# Row-level security. Not blocking, no console target, and EXPECTED to fail on every developer machine and in
# the main CI suite for app_db_role_not_owner's reason: they connect as the owner, which row security never
# filters.
# ---------------------------------------------------------------------------

_RLS_ACTION = (
    "point DATABASE_URL at `noctornal_app` and NOCTORNAL_WORKER_DATABASE_URL at "
    "`noctornal_worker` (infra/production/compose.yml), keep the sample origin "
    "without the worker DSN, and if either role was created after its migration "
    "ran, run `python scripts/runtime_roles.py ensure --production` as a "
    "superuser; then `alembic upgrade head` as the owner")


def _row_level_security_enforced(conn: psycopg.Connection) -> Check:
    """Is row-level security actually the second line here?

    Four facts, all required: every table the registry puts under policy
    (`rls_registry.POLICY`) has row security enabled and at least one
    policy, and there are at least `POLICY_FLOOR` of them, so a database
    with no policies at all is not vacuously "enforced"; THIS connection is
    subject to it (the request role, not the owner, not a BYPASSRLS role);
    the IAM plane is read-only to this connection's role (0109), without
    which a forged session row would rebind it; and a system connection
    opens, is exempt, and is neither a superuser nor the owner, because the
    work that must see every row has to have somewhere to run.
    """
    from noctornal_api import rls_registry
    from noctornal_api.db import (
        _EXEMPT_SQL,
        SystemContextUnavailable,
        SystemPurpose,
        connect_system,
        is_exempt,
    )

    name = "row_level_security_enforced"
    wanted = sorted(rls_registry.POLICY)
    rows = conn.execute(
        """SELECT n.nspname || '.' || c.relname, c.relrowsecurity,
                  (SELECT count(*) FROM pg_policy p WHERE p.polrelid = c.oid)
             FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname || '.' || c.relname = ANY(%s)""",
        (wanted,)).fetchall()
    enforced = {r[0] for r in rows if r[1] and r[2] > 0}
    missing = [t for t in wanted if t not in enforced]
    who = conn.execute("SELECT current_user").fetchone()[0]
    problems: list[str] = []
    if missing or len(enforced) < rls_registry.POLICY_FLOOR:
        problems.append(
            f"{count_of(len(missing), 'table', 'tables')} the registry puts under "
            f"policy {'has' if len(missing) == 1 else 'have'} no row security: "
            f"{', '.join(missing)}")
    if is_exempt(conn):
        problems.append(
            f"connected as {who}, which row-level security does not filter "
            f"(the owner, a superuser or a BYPASSRLS role)")
    iam_writable = conn.execute(
        "SELECT has_table_privilege(current_user, 'iam.session', 'INSERT')"
    ).fetchone()[0]
    if iam_writable:
        problems.append(
            f"{who} may write the IAM plane, so an injected statement could "
            f"forge the session that binds it (0109)")
    try:
        system = connect_system(SystemPurpose.READINESS)
    except (SystemContextUnavailable, psycopg.Error) as exc:
        problems.append(f"no system connection: {exc}")
    else:
        try:
            _exempt, superuser, owner = system.execute(_EXEMPT_SQL).fetchone()
            system_role = system.execute("SELECT current_user").fetchone()[0]
        finally:
            system.close()
        if superuser or owner:
            problems.append(
                f"system connections use {system_role}, which is "
                f"{'a superuser' if superuser else 'the schema owner'}, not a "
                f"role that owns nothing")
    if problems:
        return Check(name, False, "; ".join(problems) + ".", _RLS_ACTION)
    return Check(
        name, True,
        f"connected as {who}, which row-level security filters; "
        f"{count_of(len(enforced), 'table carries', 'tables carry')} policies; "
        f"the IAM plane is read-only to {who}; system connections use "
        f"{system_role}, which owns nothing.")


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

#: (name, probe, action-on-crash). The action here is what the operator is
#: told when the probe itself blew up, which is usually "the service is
#: down or misconfigured" rather than the check's own failure mode.
_CHECKS: tuple[tuple[str, Callable[[psycopg.Connection], Check], str], ...] = (
    ("prohibited_content_policy", _prohibited_content_policy,
     "set NOCTORNAL_PROHIBITED_CONTENT_POLICY and NOCTORNAL_DESIGNATED_PERSON "
     "(docs/16 L1)"),
    ("sample_origin_configured", _sample_origin_configured,
     "set NOCTORNAL_SAMPLE_ORIGIN to a separate origin, and "
     "NOCTORNAL_PUBLIC_ORIGIN on the process that serves it (docs/16 C9)"),
    ("retention_rules_confirmed", _retention_rules_confirmed,
     "the retention table could not be read; run alembic upgrade head and "
     "then confirm each rule at POST /retention/rules/{category}"),
    # Beside its sibling: the rules say when a document expires, this says whether anything destroyed the ones
    # that did.
    ("retention_sweep_current", _retention_sweep_current,
     "the collected documents could not be read; run alembic upgrade head"),
    ("security_officer_present", _security_officer_present,
     "the role table could not be read; once it can, grant SECURITY_OFFICER "
     "to an active account so break-glass has a reviewer"),
    ("sys_admin_present", _sys_admin_present,
     "the role table could not be read; once it can, grant SYS_ADMIN to an "
     "active account"),
    ("totp_kek_set", _totp_kek_set,
     f"set {_TOTP_KEK_ENV} to a base64-encoded 32-byte key"),
    ("kek_ring_opens_stored_secrets", _kek_ring_opens_stored_secrets,
     "the sealed tables could not be read; once they can, every key id they "
     "hold must be in the ring (NOCTORNAL_TOTP_KEK / _RETIRED)"),
    ("ingest_pepper_set", _ingest_pepper_set,
     f"set {_PEPPER_ENV} to a long random string, once, and keep it"),
    # Not blocking, no console target: the pepper is settled in secrets.env.
    ("audit_pepper_set", _audit_pepper_set,
     "set NOCTORNAL_AUDIT_PEPPER to a random string of at least 16 characters of its own"),
    ("credentials_not_published", _credentials_not_published,
     "replace every credential that carries a published value with one "
     "generated for this deployment, and restart"),
    ("rate_limiting_enabled", _rate_limiting_enabled,
     "unset NOCTORNAL_RATELIMIT and restart the API"),
    # Not blocking, no console target: the count is settled in secrets.env.
    ("proxy_hops_declared", _proxy_hops_declared,
     "set NOCTORNAL_TRUSTED_PROXY_HOPS to the number of proxies in front of the "
     "API and restart"),
    ("redis_limiter_store", _redis_limiter_store,
     "fix REDIS_URL or start the Redis it names; run it with "
     "maxmemory-policy=noeviction (docs/16 C8)"),
    ("redis_limiter_isolated", _redis_limiter_isolated,
     "fix REDIS_URL or start the Redis it names; the limiter needs an "
     "instance of its own (docs/16 C8)"),
    # Not blocking, no console target: the transport is settled by the certificates and secrets.env.
    ("internal_hops_encrypted", _internal_hops_encrypted,
     "the database or Redis could not be asked how it is reached; issue the "
     "internal certificates with scripts/internal_tls.py (infra/production/README.md, "
     "step 3)"),
    ("evidence_bucket_object_lock", _evidence_bucket_object_lock,
     "fix OBJECT_STORE_ENDPOINT / OBJECT_STORE_ACCESS_KEY / OBJECT_STORE_SECRET_KEY "
     "(or their MINIO_* names) or start the object store; the evidence bucket "
     "must be created with object lock"),
    ("preservation_bucket_object_lock", _preservation_bucket_object_lock,
     "fix PRESERVE_ENDPOINT / PRESERVE_ACCESS_KEY / PRESERVE_SECRET_KEY (or "
     "their SAMPLE_* / OBJECT_STORE_* / MINIO_* fallbacks) or start the object store; the "
     "preservation bucket must be created with object lock"),
    # Not blocking: the upload refuses AMBER_STRICT and RED on an undeclared off-host store (docs/22).
    ("object_store_custody_declared", _object_store_custody_declared,
     "declare who operates the object store in NOCTORNAL_OBJECT_STORE_CUSTODY (docs/22, "
     "docs/16 C2) and restart"),
    ("evidence_size_cap_declared", _evidence_size_cap_declared,
     f"declare {EVIDENCE_CAP_ENV} (bytes, or 512MiB) and restart the API; "
     "every accepted exhibit byte is locked under COMPLIANCE for the "
     "retention period (docs/08)"),
    ("migrations_at_head", _migrations_at_head,
     "run `alembic upgrade head` from the repository root with DATABASE_URL "
     "set to this database"),
    ("app_db_role_not_owner", _app_db_role_not_owner,
     "the catalogue could not be read; the connected role should be "
     "`noctornal_app` (DATABASE_URL), never the schema owner `noctornal`"),
    # Beside its sibling rather than last: the two rows answer "what can this connection do to the data". Not
    # blocking, no console target.
    ("row_level_security_enforced", _row_level_security_enforced,
     "the catalogue could not be read; run alembic upgrade head as the owner"),
    ("smtp_configured", _smtp_configured,
     "set SMTP_HOST to a relay that speaks TLS (docs/07)"),
    # The compartment registry. Not blocking, no console target.
    ("compartment_bindings_intact", _compartment_bindings_intact,
     "the catalogue could not be read; run alembic upgrade head"),
    ("captured_documents_compartmented", _captured_documents_compartmented,
     "the collection tables could not be read; run alembic upgrade head"),
    ("triage_claims_within_labels", _triage_claims_within_labels,
     "the claim tables could not be read; run alembic upgrade head"),
    ("triage_claims_dated", _triage_claims_dated,
     "the claim tables could not be read; run alembic upgrade head"),
    # The network boundary (docs/00 decision 68). Not blocking.
    ("egress_boundary", _egress_boundary,
     "the collection tables could not be read; run alembic upgrade head"),
    ("role_analysis_thread_capped", _role_analysis_thread_capped,
     "numpy or the role analysis module could not be loaded; reinstall with "
     "-c constraints.txt and restart the API"),
    ("dual_control_policy_changeable", _dual_control_policy_changeable,
     "the role table could not be read; once it can, grant SECURITY_OFFICER "
     "to an active account that is not an administrator"),
    ("sample_static_analysis", _sample_static_analysis,
     "the static triage tables could not be read; run alembic upgrade head"),
    ("yara_rules_active", _yara_rules_active,
     "the YARA rule set tables could not be read; run alembic upgrade head"),
    # The collection foundation (docs/00 decision 69). Not blocking.
    ("collection_sources_configured", _collection_sources_configured,
     "the collection tables could not be read; run alembic upgrade head"),
    ("collection_authority_current", _collection_authority_current,
     "the collection tables could not be read; run alembic upgrade head"),
    ("egress_routes_cover_sources", _egress_routes_cover_sources,
     "the egress tables could not be read; run alembic upgrade head"),
    ("egress_exits_open", _egress_exits_open,
     "the egress tables could not be read; run alembic upgrade head"),
    ("pgp_verifier", _pgp_verifier,
     "the gpg binary could not be run; install GnuPG 2.4.9 or later, or set "
     "NOCTORNAL_GPG to its full path, and restart"),
    ("pgp_key_directory", _pgp_key_directory,
     "the key lookup settings could not be read; check NOCTORNAL_WKD_CEILING "
     "and the integration route wkd"),
    # Decision 231. Not blocking, no console target.
    ("conversations_minimisable", _conversations_minimisable,
     "the comms tables could not be read; run alembic upgrade head"),
    ("embedding_wording_current", _embedding_wording_current,
     "the similarity tables could not be read; run alembic upgrade head"),
    ("embedding_meaning_endpoint", _embedding_meaning_endpoint,
     "the similarity tables could not be read, or the model endpoint check "
     "failed; run alembic upgrade head and read the API log"),
    ("notify_outbox_draining", _notify_outbox_draining,
     "the delivery table could not be read; run alembic upgrade head"),
    ("jira_destination", _jira_destination,
     "the Jira tables could not be read; run alembic upgrade head"),
    ("outbound_lookup_providers", _outbound_lookup_providers,
     "the provider table could not be read; run alembic upgrade head"),
    ("prohibited_content_screening", _prohibited_content_screening,
     "the screening tables could not be read; run alembic upgrade head"),
    ("sandbox_integration", _sandbox_integration,
     "the detonation table could not be read; run alembic upgrade head"),
    ("forum_collection", _forum_collection,
     "the forum sources could not be read; run alembic upgrade head"),
    ("telegram_collection", _telegram_collection,
     "the collection tables could not be read; run alembic upgrade head"),
    ("collector_split", _collector_split,
     "the persona act queue could not be read; run alembic upgrade head"),
    ("mail_stamp_key", _mail_stamp_key, _MAIL_STAMP_ACTION),
)

#: The names, in the order the report lists them. Public so the router
#: test can read the service's list and the wire's list and insist they
#: are the same list.
CHECK_NAMES: tuple[str, ...] = tuple(name for name, _, _ in _CHECKS)

#: The checks an operator must settle before real material enters this system. "Blocking" means a caller may
#: REFUSE on the check: it names a decision that has to be settled before real material arrives and cannot
#: sensibly be taken once it has. Held in register order so `blocking_failures` and `report` name them in the
#: order the pane lists them.
#:
#: prohibited_content_policy (docs/16 L1): without a declared policy and a named person, the first piece of
#:   prohibited material has nobody it goes to and no written rule for what happens to it. That is a
#:   criminal-liability question about material already in the building.
#: sample_origin_configured (docs/16 C9): the control is OFF, every sample download refuses, and invariant 10
#:   is unmet. Unlike the others it is reversible; it blocks because an origin split decided in a hurry with
#:   material waiting is done the cheap way, a second name for the application's own origin, which serves
#:   hostile bytes from the console's origin. Refusing the poll settles it while it is free to settle.
#: retention_rules_confirmed (docs/16 D3): the seeded periods are placeholders. Collecting under them holds
#:   personal data to a number nobody chose, and the purge that follows is equally arbitrary; destroying early
#:   is as irreversible as keeping too long.
#: security_officer_present: break-glass refuses to grant while nobody can review it, and `audit.read` is held
#:   by this role alone. With no active officer there is no emergency access and nobody who can read the
#:   trail, so a covert collection would run unreviewable.
#:
#: sys_admin_present is deliberately not here. It is an operability failure, not a decision taken too late:
#: `scripts/bootstrap.py` closes it afterwards, and granting the role is the same act on day ninety as on day
#: one. A refusal would also land on somebody who cannot act on it: `user.manage` is held by SYS_ADMIN alone
#: and gates this register, so with no SYS_ADMIN nobody could read the evidence the refusal points to. (The
#: register's reader always holds user.manage, but the caller a blocking check refuses is the collector on the
#: poll route, who holds `collection.run` and need not.)
BLOCKING_CHECKS: tuple[str, ...] = (
    "prohibited_content_policy",
    "sample_origin_configured",
    "retention_rules_confirmed",
    "security_officer_present",
)


#: What the product refuses while a BLOCKING check fails, beyond the collection poll that every one of them
#: refuses. The admin banner builds its headline from these. Each is the refusal the check's own reader makes:
#: `samples.policy_declared` gates ingest, `samples.origin_split` gates every download, and break-glass
#: refuses to grant with no reviewer.
CONSEQUENCES: dict[str, str] = {
    "prohibited_content_policy": "Sample ingest is refused.",
    "sample_origin_configured": "Every sample download is refused.",
    "security_officer_present":
        "Break-glass is refused, and nobody can read the audit trail.",
}

#: Where in the console a check is settled, as "tab/subtab". A check absent from this map is settled by the
#: API's configuration and a restart. Named by the console's own `data-tab` and `data-subtab` values, never by
#: the labels, which the console owns.
UI_TARGETS: dict[str, str] = {
    "retention_rules_confirmed": "governance/retention",
    "security_officer_present": "admin/accounts",
    "sys_admin_present": "admin/accounts",
    "dual_control_policy_changeable": "admin/accounts",
    # The collection foundation (docs/00 decision 69).
    "collection_sources_configured": "feeds/sources",
    "collection_authority_current": "feeds/sources",
    "egress_boundary": "admin/egress",
    "egress_routes_cover_sources": "admin/egress",
    "egress_exits_open": "admin/egress",
    "embedding_wording_current": "admin/embeddings",
    "embedding_meaning_endpoint": "admin/embeddings",
    "notify_outbox_draining": "admin/integrations",
    "jira_destination": "admin/integrations",
    "outbound_lookup_providers": "admin/providers",
    "forum_collection": "feeds/sources",
    "telegram_collection": "feeds/sources",
    "collector_split": "feeds/sources",
}


def _register_facts(name: str, check: Check) -> Check:
    """The register's facts about a row: its tier always, and what it refuses and where it is settled while it
    fails. Also for a probe that crashed, which never got to say anything about itself.

    A passing row with a caveat gets its `ui_target` too: the lone officer's caveat says to grant the role to a
    second person, and the console can take the operator to where that is done. A caveat on a failed row is
    dropped: its action already says what to do, and a row that said two different things about itself would
    leave the operator to choose."""
    failing = not check.ok
    caveat = "" if failing else check.caveat
    return replace(check, blocking=name in BLOCKING_CHECKS,
                   consequence=CONSEQUENCES.get(name, "") if failing else "",
                   ui_target=UI_TARGETS.get(name, "") if failing or caveat else "",
                   caveat=caveat)


#: The probes whose question is about the REQUEST connection itself: which role it is and whether row security
#: filters it. Every other probe counts or reads across the deployment and runs on a system connection: taken
#: as the request role under row-level security, a count would describe only what the administrator reading the
#: register may read, and a row would report health for everything they may not.
_REQUEST_CONNECTION_CHECKS = frozenset({"app_db_role_not_owner",
                                        "row_level_security_enforced"})


class _NoSystemConnection:
    """Stands in for the system connection a probe needed and could not
    have: its first query raises, so `_guarded` turns that probe into a
    failed row naming why. Never a quiet fallback to the request
    connection, whose counts would read low."""

    def __init__(self, exc: BaseException):
        self._why = f"{type(exc).__name__}: {str(exc)[:300]}"

    def execute(self, *_args, **_kwargs):
        from noctornal_api.db import SystemContextUnavailable
        raise SystemContextUnavailable(
            f"this check counts across the deployment and needs a system "
            f"connection, which could not be opened ({self._why})")

    def __getattr__(self, _name):
        return self.execute


@contextmanager
def _probe_connections(conn: psycopg.Connection
                       ) -> Iterator[Callable[[str], psycopg.Connection]]:
    """(check name -> the connection its probe runs on). In development
    and the test suite the request connection is the exempt owner and the
    system connection IS it, so nothing changes there."""
    from noctornal_api.db import (
        SystemContextUnavailable,
        SystemPurpose,
        system_connection,
    )
    with ExitStack() as stack:
        try:
            sconn = stack.enter_context(
                system_connection(SystemPurpose.READINESS, reuse=conn))
        except (SystemContextUnavailable, psycopg.Error) as exc:
            sconn = _NoSystemConnection(exc)
        yield lambda name: conn if name in _REQUEST_CONNECTION_CHECKS else sconn


def run_checks(conn: psycopg.Connection) -> list[Check]:
    """Every check, in register order, each one guarded. `conn` is the caller's autocommit connection, so a
    check whose query fails does not leave an aborted transaction for the next check.

    The tier is stamped here rather than inside each probe, so `BLOCKING_CHECKS` is the one place that decides
    what refuses, including for a check that crashed, where `_guarded` built the Check and the probe never ran.
    """
    # `blocking=name in BLOCKING_CHECKS` is spelled inside `_register_facts`.
    with _probe_connections(conn) as on:
        return [_register_facts(name, _guarded(
                    name, action, lambda probe=probe, name=name: probe(on(name))))
                for name, probe, action in _CHECKS]


def check(name: str, conn: psycopg.Connection) -> Check:
    """ONE registered probe, guarded and stamped exactly as the register stamps it, so a page that shows one row
    (Administration, Integrations) and the register cannot disagree. KeyError for a name the register does not
    hold."""
    for registered, probe, action in _CHECKS:
        if registered == name:
            with _probe_connections(conn) as on:
                return _register_facts(
                    name, _guarded(name, action, lambda probe=probe: probe(on(name))))
    raise KeyError(name)


def blocking_failures(conn: psycopg.Connection) -> list[str]:
    """The blocking checks failing right now, in register order.

    Public so a caller can refuse without rendering the register: it wants the verdicts, not the evidence, and
    is standing on a request path or in a cron pass. Callers: `POST /collection/sources/{id}/run` and
    `scripts/collection_poll.py`, which calls this ONCE per pass, before it asks what is due.

    Runs ONLY the blocking probes. The others include a Redis PING, two object-store probes that each try a
    delete (the WORM proofs, which may also write a canary) and an Alembic script scan, and making every
    collection poll wait on the object store would turn a readiness refusal into a latency bug. Each probe is
    still `_guarded`, so one that raises is a name in this list rather than a 500 in the caller.
    """
    return [name for name, check in _blocking_rows(conn) if not check.ok]


def _blocking_rows(conn: psycopg.Connection) -> list[tuple[str, Check]]:
    """The blocking probes alone, each guarded and stamped, in register
    order: the one run both `blocking_failures` and `blocking_state` read."""
    return [(name, _register_facts(
                name, _guarded(name, action, lambda probe=probe: probe(conn))))
            for name, probe, action in _CHECKS if name in BLOCKING_CHECKS]


def blocking_state(conn: psycopg.Connection) -> dict:
    """`{failures, caveats}` from ONE run of the blocking probes, for the console's badges
    (`GET /admin/access`). `failures` is exactly `blocking_failures`; `caveats` names the blocking checks that
    pass with a caveat, so the Readiness section can be marked while its passing rows say something the
    operator has not read. One run cannot disagree with itself; two calls could."""
    rows = _blocking_rows(conn)
    return {"failures": [name for name, check in rows if not check.ok],
            "caveats": [name for name, check in rows if check.caveat]}


def report(conn: psycopg.Connection) -> dict:
    """`{ready, checks, blocking_failures}`. `ready` is the conjunction of `ok` and nothing else: an operator
    reading ready=true must be able to trust that no row below it says otherwise.

    `blocking_failures` is derived from THESE checks, not from a second run of the blocking probes: two runs a
    few milliseconds apart can disagree (somebody confirms the last retention rule between them), and a summary
    naming a check the rows below show as passing would mislead the operator.
    """
    checks = run_checks(conn)
    # `checked_at` lets a reader tell a report taken before a fix or an API restart from a fresh one. UTC, as
    # every time the console shows is.
    return {"ready": all(c.ok for c in checks),
            "checks": [c.as_dict() for c in checks],
            "blocking_failures": [c.check for c in checks
                                  if c.blocking and not c.ok],
            "checked_at": datetime.now(timezone.utc).isoformat()}
