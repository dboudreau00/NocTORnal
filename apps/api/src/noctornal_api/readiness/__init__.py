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

from noctornal_api.readiness.core import (  # noqa: F401
    Check,
    _PROBE_CONNECT_S,
    _PROBE_READ_S,
    _guarded,
    _joined,
    _utc_words,
    log,
)
from noctornal_api.readiness.database import (  # noqa: F401
    _MIGRATIONS_DIR,
    _OWNERSHIP_PROBE_TABLE,
    _REPO_ROOT,
    _RLS_ACTION,
    _app_db_role_not_owner,
    _migrations_at_head,
    _row_level_security_enforced,
)
from noctornal_api.readiness.secrets import (  # noqa: F401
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
from noctornal_api.readiness.policy import (  # noqa: F401
    DISPOSITION_ENV,
    PRESERVE_BUCKET_DEFAULT,
    PRESERVE_BUCKET_ENV,
    _MINIMISABLE_ACTION,
    _conversations_minimisable,
    _disposition_evidence,
    _prohibited_content_policy,
    _prohibited_content_screening,
    _retention_rules_confirmed,
    _retention_sweep_current,
    _screening_active,
    _screening_clause,
    rejected_sample_disposition,
)
from noctornal_api.readiness.accounts import (  # noqa: F401
    _active_holders,
    _dual_control_policy_changeable,
    _role_analysis_thread_capped,
    _security_officer_present,
    _sys_admin_present,
)
from noctornal_api.readiness.transport import (  # noqa: F401
    _internal_hops_encrypted,
    _proxy_hops_declared,
    _sample_origin_configured,
)
from noctornal_api.readiness.limiter import (  # noqa: F401
    _AclPosture,
    _AclUser,
    _CENSUS_BUDGET_S,
    _CENSUS_LIMIT,
    _CENSUS_PAGE,
    _Census,
    _PROVIDER_BOOKKEEPING,
    _acl_faults,
    _acl_posture,
    _acl_summary,
    _acl_user,
    _census,
    _limiter_db,
    _limiter_prefix,
    _other_databases,
    _patterns,
    _rate_limiting_enabled,
    _redis_limiter_isolated,
    _redis_limiter_store,
    _text,
)
from noctornal_api.readiness.worm import (  # noqa: F401
    CANARY_MARGIN,
    CANARY_RETENTION,
    HOLD_CANARY_KEY,
    WORM_CANARY_KEY,
    _ABSENT,
    _Budgeted,
    _CANARY_BODY,
    _DENIED,
    _HOLD_CANARY_BODY,
    _MISSING,
    _NotCompliance,
    _OutOfTime,
    _PROBE_BUDGET_S,
    _Proof,
    _TIDY_LIMIT,
    _denied,
    _live_canary,
    _lock_words,
    _not_compliance,
    _out_of_time,
    _permission_control,
    _probe_store,
    _prove,
    _prove_hold,
    _prove_hold_steps,
    _prove_steps,
    _stamp,
    _tidy_canaries,
    _utc,
    prove_write_once,
)
from noctornal_api.readiness.object_store import (  # noqa: F401
    PreservationSettings,
    _config_gap,
    _evidence_bucket_object_lock,
    _evidence_lock_check,
    _evidence_size_cap_declared,
    _object_store_custody_declared,
    _preservation_bucket_object_lock,
    _preservation_lock_check,
    _store_named,
    _with_lock,
    preservation_store_settings,
)
from noctornal_api.readiness.integrations import (  # noqa: F401
    OUTBOX_OVERDUE_AFTER,
    _jira_destination,
    _notify_outbox_draining,
    _outbound_lookup_providers,
    _smtp_configured,
)
from noctornal_api.readiness.compartments import (  # noqa: F401
    _captured_documents_compartmented,
    _compartment_bindings_intact,
    _labels,
    _triage_claims_dated,
    _triage_claims_within_labels,
)
from noctornal_api.readiness.egress import (  # noqa: F401
    _EGRESS_DEV_CAVEAT,
    _egress_boundary,
    _egress_exits_open,
    _egress_routes_cover_sources,
)
from noctornal_api.readiness.analysis import (  # noqa: F401
    _SANDBOX_STALE_MINUTES,
    _TRIAGE_STALE_MINUTES,
    _WORKER_ACTION,
    _YARA_REBUILD,
    _address_of,
    _analysis_worker,
    _hand_addresses,
    _isolation_unproved,
    _sample_static_analysis,
    _sandbox_integration,
    _yara_rules_active,
)
from noctornal_api.readiness.collection import (  # noqa: F401
    _CAUSE_WORDS,
    _COLLECTION_IDLE,
    _authority_sources,
    _ceiling_var,
    _collection_authority_current,
    _collection_sources_configured,
    _collector_split,
    _forum_collection,
    _telegram_collection,
)
from noctornal_api.readiness.embeddings import (  # noqa: F401
    _embedding_meaning_endpoint,
    _embedding_wording_current,
)
from noctornal_api.readiness.register import (  # noqa: F401
    BLOCKING_CHECKS,
    CHECK_NAMES,
    CONSEQUENCES,
    UI_TARGETS,
    _CHECKS,
    _NoSystemConnection,
    _REQUEST_CONNECTION_CHECKS,
    _blocking_rows,
    _probe_connections,
    _register_facts,
    blocking_failures,
    blocking_state,
    check,
    report,
    run_checks,
)
