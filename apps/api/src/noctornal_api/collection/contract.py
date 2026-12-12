"""The adapter contract (docs/04): the frozen `Item`, `FetchResult` and `SourceRow` an adapter
returns and receives, and the `Adapter` base every source kind implements."""
from __future__ import annotations

import hashlib
import re
import types
from dataclasses import dataclass, field
from datetime import datetime
from uuid import UUID

import psycopg

from noctornal_api.collection.run_warnings import (
    RunWarning,
)
from noctornal_api.egress_policy import (
    EgressRoute,
)
from noctornal_api.pinned_http import (
    MAX_FETCH_SECONDS,
    MAX_RESPONSE_BYTES,
)

#: A resume cursor, serialised, is at most this (collection_run's CHECK).
MAX_CURSOR_BYTES = 16384

#: An item's own markup fragment is at most this.
MAX_ITEM_RAW_BYTES = 1024 * 1024

#: A request log keeps this many entries; the rest are counted in a note.
MAX_REQUEST_LOG = 100

#: A run keeps at most this many notes (collection_run's CHECK).
MAX_NOTES = 20

#: Namespaced external ids for every authority adapter ('post:123',
#: 'member:u:9', 'c:55/1024'), so a member id can never become version 2
#: of a post with the same number.
_NAMESPACED_ID = re.compile(r"^[a-z][a-z0-9_]{0,15}:\S+$")


@dataclass
class Item:
    """One thing a collector found. Deliberately flat and small: an adapter that has to construct a
    graph element is an adapter that can write the graph, and invariant 3 says it cannot.

    The identity fields a forum or a chat needs are `author_uid` (the platform's durable account id,
    typed), `parent_ref` (what this replies to), `category` (None is the adapter's default), `meta`
    (adapter data handed to commit hooks and to identity watches, never hashed or stored by the
    framework) and `raw_html` (the item's own fragment, never the page, with navigation and form
    tokens removed). The digest is unchanged, so a meta-only change is never a new version.
    """

    external_id: str
    url: str | None = None
    title: str | None = None
    body: str = ""
    author_handle: str | None = None
    posted_at: datetime | None = None
    thread_ref: str | None = None
    raw: dict = field(default_factory=dict)
    author_uid: str | None = None
    parent_ref: str | None = None
    category: str | None = None
    meta: dict = field(default_factory=dict)
    raw_html: bytes | None = field(default=None, repr=False)

    @property
    def content_sha256(self) -> bytes:
        return hashlib.sha256(
            f"{self.external_id}\x1f{self.title or ''}\x1f{self.body}".encode()
        ).digest()


@dataclass
class FetchResult:
    """What an adapter returns. `cursor` {} means UNCHANGED (the input
    cursor carries forward). An adapter may subclass this to carry data to
    its own commit(); run_once never reads extra fields."""

    items: list[Item] = field(default_factory=list)
    etag: str | None = None
    last_modified: str | None = None
    http_status: int | None = None
    cursor: dict = field(default_factory=dict)
    warnings: list[RunWarning] = field(default_factory=list)
    deleted_external_ids: list[str] = field(default_factory=list)
    secret_update: str | None = field(default=None, repr=False)
    requests: list[dict] = field(default_factory=list)


@dataclass(frozen=True)
class SourceRow:
    """One source as run_once and the adapters see it, read by the one
    function `_source_row` under the caller's ceiling."""

    id: UUID
    kind: str
    name: str
    base_url: str | None
    parser_key: str | None
    classification: str
    default_reliability: str
    max_rps: float
    is_active: bool
    collection_account_id: UUID | None
    egress_profile_id: UUID | None
    parser_config: dict
    blocked_reason: str | None
    cursor_reset_at: datetime | None
    #: The need-to-know lock the source and every document it collects are read under (0163).
    compartments: frozenset[str] = frozenset()


class Adapter:
    """What a collector must implement.

    `fetch` returns items, never graph elements: an adapter that could construct a node would be an
    extractor writing the graph, and invariant 3 says extractors propose.

    An item does not reach the graph. `CollectionService.run_once` stores each item as a
    `collect.document` (versioned, deduplicated on content hash) and, when a watch matches, a
    `collect.watch_hit`; it never calls `ProposalStore` and no extractor runs over the document
    afterwards. The only path from a source into `collect.proposal` is a manual capture through
    `CaptureService`. Feeding the collector into the proposal queue is deliberately not done,
    because it would put a machine's suggestions into an analyst's triage at the collector's rate
    rather than the analyst's (the "landfill" docs/09 warns about). An adapter cannot write
    `core.node` or `core.edge`, because it never holds anything that could.

    The frozen contract (docs/00 decision 69) is the class attributes, with the defaults RSS keeps.
    `source_kinds` empty means any kind, which only RSS may use; `requires_authority` is True for
    every forum and Telegram adapter; `persona_platform` None means persona-less only; `run_seconds`
    is the whole poll's wall clock, shared by every request in it. Every hook has the base behaviour
    shown and run_once reads each through `_attr`, so a duck-typed adapter that defines only `fetch`
    still polls.
    """

    key: str = "abstract"
    version: str = "0"
    source_kinds: frozenset[str] = frozenset()
    requires_authority: bool = False
    persona_platform: str | None = None
    persona_http: bool = False
    retention_clock: bool = False
    default_category: str = "FORUM_POST"
    keeps_raw: bool = False
    run_seconds: float = MAX_FETCH_SECONDS
    max_pages: int = 1
    max_page_bytes: int = MAX_RESPONSE_BYTES
    max_run_bytes: int = MAX_RESPONSE_BYTES
    min_interval_s: int = 60
    max_rps_cap: float = 1.0
    persona_min_gap_s: float = 0.0
    abandon_cooldown_s: float = 600.0

    def refusal(self, conn: psycopg.Connection, source: SourceRow) -> str | None:
        """An adapter-specific reason not to read this source (a missing
        library, an invalid parser_config). No network, no lock, no
        write."""
        return None

    def validate_source(self, base_url: str | None,
                        parser_config: dict) -> list[str]:
        """Sentences refusing a source at creation."""
        return []

    def validate_config(self, parser_config: dict) -> list[str]:
        """Sentences refusing a parser_config."""
        return []

    def validate_persona(self, fingerprint: dict) -> list[str]:
        """Sentences refusing a persona's recorded identity at creation."""
        return []

    def authority_need(self, source: SourceRow) -> str:
        """The scope run_once asks the authority for."""
        return "PUBLIC_READ"

    def plan(self, conn: psycopg.Connection, source: SourceRow, persona):
        """Runs before any network; may raise SourceBlocked."""
        return None

    def fetch(self, *, base_url: str, cursor: dict | None = None,
              etag: str | None = None, secret: str | None = None,
              context=None, route: EgressRoute | None = None) -> FetchResult:
        """`secret` is always None and stays for RSS only: a persona
        adapter reads context.persona.lease.value, which is registered for
        redaction. `route` is the route run_once resolved for this poll;
        an authority adapter reads the same object as context.route."""
        raise NotImplementedError

    def commit(self, conn: psycopg.Connection, *, source_id: UUID,
               run_id: UUID, persona_id: UUID | None,
               stored: dict[str, UUID], existing: dict[str, UUID],
               fetched: FetchResult) -> None:
        """Per-run side effects, inside the persist transaction. `stored`
        maps external_id to each document this run inserted; `existing`
        to the latest version the content-hash dedupe matched."""
        return None

    def commit_item(self, conn: psycopg.Connection, *, source_id: UUID,
                    run_id: UUID, persona_id: UUID | None, item: Item,
                    document_id: UUID, inserted: bool) -> None:
        """Per-item side effects, INSIDE the item's savepoint right after
        its document row: a side-table row the database refuses rolls back
        with its document and becomes ITEM_SKIPPED."""
        return None

    def settle(self, conn: psycopg.Connection, *, source_id: UUID,
               persona_id: UUID | None, run_id: UUID, status: str,
               error: str | None) -> None:
        """Called once for every outcome that wrote a run row, after the
        run is final and the source rescheduled, in its own transaction, so
        an adjustment to next_due_at wins. Its exception never changes the
        run."""
        return None


_MISSING = object()


def _attr(adapter, name: str):
    """A contract attribute of `adapter`, or the base value. A callable
    hook the adapter lacks is the BASE implementation bound to the adapter,
    so a duck-typed stub's missing commit, settle, plan or refusal runs the
    no-op with the right self instead of a TypeError inside the persist
    transaction."""
    value = getattr(adapter, name, _MISSING)
    if value is not _MISSING:
        return value
    base = getattr(Adapter, name)
    if callable(base):
        return types.MethodType(base, adapter)
    return base
