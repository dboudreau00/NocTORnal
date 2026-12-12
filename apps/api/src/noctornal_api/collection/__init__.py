"""Collection: the adapter interface, the scheduler, the persona vault and watch matching (docs/04).

Invariant 7: credentials never leave the vault. `collection_account.secret_*` is decrypted only
inside the collection worker, never in the API process, never serialised to a response, never
logged. So `PersonaVault.use()` is a context manager that hands a secret to a callback and drops it,
and there is no `get_secret()`: a function that returns a plaintext credential gets called from a
request handler, and then the secret is in a traceback, a log line and an error response. `redact()`
is applied to every adapter error before it is stored, because a persona's password lands in an HTTP
error body more often than anybody expects. The vault seals and opens with NOCTORNAL_PERSONA_KEK
alone (security/persona_envelope.py), never the TOTP ring; in production only the collector
(scripts/collector.py) holds that key, and the API queues persona acts (persona_acts.py) with no key
that could open a credential.

Politeness is operational security: `next_due_at` jitters the interval and `RateLimiter` spaces
requests per source, because a collector that polls exactly every 300 seconds can be picked out of
an access log in an afternoon. One persona has one egress profile, checked by
`check_egress_separation()` (a temporal condition, so not a database constraint).

Not in this module:

- Live adapters other than RSS. The contract and every gate they pass through are here (docs/00
  decision 69): the frozen `Adapter` and `RunContext`, per-item savepoints, the persona gate and
  lease, and the two-person collection authority with a declared classification ceiling
  (collection_authority.py). The XenForo, MyBB and Telegram adapters are in forum_adapters.py and
  telegram.py, registered by `default_adapters()`. Whether a unit may read a forum at all is docs/16
  L3's question; this code records who said it may.
- A scheduler process. `due_sources()` only reports and `run_once()` only acts, because a collector
  that runs itself on a timer nobody watches is how a persona gets burnt at 3am (docs/00 decisions
  30 and 46). `scripts/collection_poll.py` is a cron entry: one pass, one connection, an exit code.
- The egress proxy. Watch targets are user-supplied URLs, the SSRF surface docs/09 names, and
  `fetch()` closes it at the connect: each hop's name is resolved once and the socket opens to an
  address that was checked, so DNS rebinding has nothing to rebind. Persona and passive traffic take
  a route from `egress.route_for`; with a proxy, the proxy is the only resolver and exit and
  enforces the same policy (docs/00 decision 68, docs/17).



The package, by what each submodule holds (every public and private name is re-exported here, so
`from noctornal_api.collection import X` is the one import path):

- `errors`: the refusals, one class per cause.
- `http_core`, `routing`: the two wrappers over the one outbound client, and which egress route a
  source or persona reads through.
- `persona`, `vault`, `gate`: a persona's states and row shape, the vault, and the six-step gate
  every persona act passes.
- `contract`, `adapters`, `feed`, `run_warnings`: the adapter contract, the RSS adapter and the one
  registry, feed parsing, and what a run records without failing.
- `schedule`, `source_rows`, `watch_rules`, `service_support`: scheduling arithmetic, reading a
  source row, the rules a watch is held to, and the service's constants.
- `service` with `service_schedule`, `service_poll`, `service_persist`, `service_watches`,
  `service_sources` and `service_documents`: `CollectionService`, composed from one mixin per concern.

A name is looked up in the submodule that uses it, so a test patches it there
(`monkeypatch.setattr(collection.watch_rules, "re", ...)`), not on the package.
"""
from __future__ import annotations

from noctornal_api.collection.adapters import (  # noqa: F401
    COLLECT_ONLY_CATEGORIES,
    RssAdapter,
    default_adapters,
    document_categories,
)
from noctornal_api.collection.contract import (  # noqa: F401
    _MISSING,
    _NAMESPACED_ID,
    MAX_CURSOR_BYTES,
    MAX_ITEM_RAW_BYTES,
    MAX_NOTES,
    MAX_REQUEST_LOG,
    Adapter,
    FetchResult,
    Item,
    SourceRow,
    _attr,
)
from noctornal_api.collection.errors import (  # noqa: F401
    BudgetSpent,
    CollectionBusy,
    CollectionConflict,
    CollectionNotFound,
    CursorTooLarge,
    EgressUnavailable,
    LoginWall,
    PersonaResting,
    PersonaSuspended,
    PersonaUnavailable,
    RateLimited,
    SourceBlocked,
    SourceRefused,
    WorkAbandoned,
)
from noctornal_api.collection.feed import (  # noqa: F401
    _FEED_CODECS,
    _FEED_DECLARATION_REFUSAL,
    _MAX_PROLOG_ITEMS,
    _PROLOG_SPACE,
    _XML_DECLARED_ENCODING,
    MAX_FEED_ITEMS,
    _feed_text,
    _refuse_prolog_declarations,
    parse_rss,
    read_feed,
)
from noctornal_api.collection.gate import (  # noqa: F401
    _PERSONA_LOCK,
    PersonaContext,
    PersonaGate,
    _platform_wait_answer,
    attended_answer,
    persona_locked,
    persona_session,
    record_outcome,
)
from noctornal_api.collection.http_core import (  # noqa: F401
    _legacy_route,
    _live_is_blocked,
    _resolve_and_check,
    fetch,
    fetch_response,
)
from noctornal_api.collection.persona import (  # noqa: F401
    _ACTIVE_WINDOW,
    _HEADER_TEXT,
    _TERMINAL,
    BURNED,
    COOLDOWN,
    HEALTHY,
    HIDDEN_PERSONA,
    HOLD_ABANDONED,
    HOLD_RATE_LIMITED,
    LOCKED,
    MACHINE_HOLD_REASONS,
    MACHINE_LOCK_CODES,
    PERSONA_PLATFORMS,
    PERSONA_USABLE_SQL,
    PERSONA_VISIBLE_SQL,
    Lease,
    Persona,
    _persona_hold_sentence,
    _persona_ref,
    _secret_leaves,
    _utc,
    active_window,
    header_text_problem,
    persona_exit_refusal,
    window_opening,
)
from noctornal_api.collection.routing import (  # noqa: F401
    _checked_profile,
    _route_for_persona,
    _route_for_source,
    _route_secret,
)
from noctornal_api.collection.run_warnings import (  # noqa: F401
    _PARTIAL_ORDER,
    BUDGET_SPENT,
    EGRESS_DIRECT,
    EGRESS_DIRECT_NOTE,
    ITEM_SKIPPED,
    PARSER_DRIFT,
    RAW_NOT_KEPT,
    RETENTION_UNCLOCKED,
    TIME_WITHOUT_ZONE,
    WARNING_KINDS,
    WATCH_PATTERN,
    RunWarning,
)
from noctornal_api.collection.schedule import (  # noqa: F401
    _POLL_LOCK,
    RateLimiter,
    RunResult,
    _poll_lock_key,
    next_due_at,
)
from noctornal_api.collection.service import (  # noqa: F401
    CollectionService,
)
from noctornal_api.collection.service_schedule import (  # noqa: F401
    _feed_floor_refusal,
)
from noctornal_api.collection.service_support import (  # noqa: F401
    _DEFAULT_STORE,
    _MATCH_LABEL,
    _TYPED_ITEM_ID,
    CONFIRMER_SENTENCE,
    EGRESS_NONE_SENTENCE,
    EGRESS_RETIRED_SENTENCE,
    INTERRUPTED_RUN_SENTENCE,
    MIN_SUPPRESS_REASON_LENGTH,
    SOURCE_KINDS,
    SUSPENDED_SOURCE_SENTENCE,
    TRIAGE_STATES,
    _address_problem,
    _capped,
    _clean_text,
    _item_label,
    _ItemInvalid,
    _str,
)
from noctornal_api.collection.source_rows import (  # noqa: F401
    _SOURCE_COLUMNS,
    _SOURCE_VISIBLE,
    _SOURCE_VISIBLE_HELD,
    _SOURCE_WIDTH,
    _held,
    _row_to_source,
    _source_row,
)
from noctornal_api.collection.vault import (  # noqa: F401
    PersonaVault,
)
from noctornal_api.collection.watch_rules import (  # noqa: F401
    _WATCH_CAST_OF,
    _WATCH_CHAT_REF,
    _WATCH_COLUMN_OF,
    _WATCH_COLUMNS,
    _WATCH_EDITABLE,
    _WATCH_TERM_FIELDS,
    WATCH_MAX_PER_CASE,
    WATCH_MAX_REF_CHARS,
    WATCH_MAX_SUPPRESS_S,
    WATCH_MAX_TERM_CHARS,
    WATCH_MAX_TERMS,
    WATCH_TARGET_KINDS,
    WATCH_TELEGRAM_CHAT,
    _check_watch_terms,
    _clean_watch_name,
    _clean_watch_priority,
    _clean_watch_terms,
    _clean_watch_window,
    _pattern_problem,
    _watch_dict,
    _watch_line,
    _watch_shape,
    _watch_terms,
    _watch_texts,
)

# Aliases for what lives in egress_policy.py and pinned_http.py (docs/20 section 5), kept as the
# same objects: the suites patch `collection._is_blocked` and read `_Deadline`, `_Hop`, `_dial` and
# `_cut` through this package, and PersonaVault.use shares the one `_LIVE_SECRETS` ContextVar
# through `secret_in_scope`.
from noctornal_api.egress_policy import (  # noqa: F401
    BLOCKED_NETWORKS as _BLOCKED_NETWORKS,
)
from noctornal_api.egress_policy import (  # noqa: F401
    METADATA_HOSTS as _METADATA_HOSTS,
)
from noctornal_api.egress_policy import (  # noqa: F401
    is_blocked as _is_blocked,
)
from noctornal_api.pinned_http import (  # noqa: F401
    _LIVE_SECRETS,
    _SECRET_PATTERNS,
    COLLECTOR_USER_AGENT,
    LOOKUP_MAX_SECONDS,
    LOOKUP_USER_AGENT,
    MAX_FETCH_SECONDS,
    MAX_REDIRECTS,
    MAX_RESPONSE_BYTES,
    MIN_REDACTABLE_LENGTH,
    REDIRECT_CODES,
    CollectionError,
    DeadlineExceeded,
    DestinationRefused,
    Fetched,
    HttpStatusError,
    RedirectRefused,
    RequestUncertain,
    RouteUnavailable,
    Unreachable,
    UnresolvableHost,
    _cut,
    _dial,
    _PinnedConnection,
    _refuse_unverifying,
    _secret_forms,
    redact,
    secret_in_scope,
)
from noctornal_api.pinned_http import REDIRECT_CODES as _REDIRECT_CODES  # noqa: F401
from noctornal_api.pinned_http import Deadline as _Deadline  # noqa: F401
from noctornal_api.pinned_http import Hop as _Hop  # noqa: F401


def __getattr__(name: str):
    """`collection.DOCUMENT_CATEGORIES`, computed on first read (PEP 562),
    so the name the contract gives exists without the import above
    running at module load."""
    if name == "DOCUMENT_CATEGORIES":
        return document_categories()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

