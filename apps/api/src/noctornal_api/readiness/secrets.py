"""Key material and credentials: the TOTP key, the KEK ring, the peppers, published credentials, PGP, the mail stamp."""
from __future__ import annotations

import os

import psycopg

from noctornal_api.readiness.core import Check
from noctornal_api.wording import count_of


_TOTP_KEK_ENV = "NOCTORNAL_TOTP_KEK"


_PEPPER_ENV = "NOCTORNAL_INGEST_PEPPER"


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
