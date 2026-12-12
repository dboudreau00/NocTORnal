"""The register: the ordered rows, the blocking tier, the stamped facts and the report."""
from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import replace
from datetime import datetime, timezone

import psycopg

from noctornal_api.config import EVIDENCE_CAP_ENV
from noctornal_api.readiness.accounts import (
    _dual_control_policy_changeable,
    _role_analysis_thread_capped,
    _security_officer_present,
    _sys_admin_present,
)
from noctornal_api.readiness.analysis import (
    _sample_static_analysis,
    _sandbox_integration,
    _yara_rules_active,
)
from noctornal_api.readiness.collection import (
    _collection_authority_current,
    _collection_sources_configured,
    _collector_split,
    _forum_collection,
    _telegram_collection,
)
from noctornal_api.readiness.compartments import (
    _captured_documents_compartmented,
    _compartment_bindings_intact,
    _triage_claims_dated,
    _triage_claims_within_labels,
)
from noctornal_api.readiness.core import Check, _guarded
from noctornal_api.readiness.database import (
    _app_db_role_not_owner,
    _migrations_at_head,
    _row_level_security_enforced,
)
from noctornal_api.readiness.egress import (
    _egress_boundary,
    _egress_exits_open,
    _egress_routes_cover_sources,
)
from noctornal_api.readiness.embeddings import (
    _embedding_meaning_endpoint,
    _embedding_wording_current,
)
from noctornal_api.readiness.integrations import (
    _jira_destination,
    _notify_outbox_draining,
    _outbound_lookup_providers,
    _smtp_configured,
)
from noctornal_api.readiness.limiter import (
    _rate_limiting_enabled,
    _redis_limiter_isolated,
    _redis_limiter_store,
)
from noctornal_api.readiness.object_store import (
    _evidence_bucket_object_lock,
    _evidence_size_cap_declared,
    _object_store_custody_declared,
    _preservation_bucket_object_lock,
)
from noctornal_api.readiness.policy import (
    _conversations_minimisable,
    _prohibited_content_policy,
    _prohibited_content_screening,
    _retention_rules_confirmed,
    _retention_sweep_current,
)
from noctornal_api.readiness.secrets import (
    _MAIL_STAMP_ACTION,
    _PEPPER_ENV,
    _TOTP_KEK_ENV,
    _audit_pepper_set,
    _credentials_not_published,
    _ingest_pepper_set,
    _kek_ring_opens_stored_secrets,
    _mail_stamp_key,
    _pgp_key_directory,
    _pgp_verifier,
    _totp_kek_set,
)
from noctornal_api.readiness.transport import (
    _internal_hops_encrypted,
    _proxy_hops_declared,
    _sample_origin_configured,
)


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
