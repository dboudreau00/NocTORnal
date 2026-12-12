"""`CollectionService`: the scheduler's reporting half, one poll, and the read path (docs/04)."""
from __future__ import annotations

import time
from uuid import UUID

import psycopg
from psycopg.types.json import Json

from noctornal_api.collection.adapters import (
    default_adapters,
)
from noctornal_api.collection.contract import (
    Adapter,
)
from noctornal_api.collection.schedule import (
    RateLimiter,
)
from noctornal_api.collection.service_documents import (
    ServiceDocuments,
)
from noctornal_api.collection.service_persist import (
    ServicePersist,
)
from noctornal_api.collection.service_poll import (
    ServicePoll,
)
from noctornal_api.collection.service_schedule import (
    ServiceSchedule,
)
from noctornal_api.collection.service_sources import (
    ServiceSources,
)
from noctornal_api.collection.service_support import (
    _DEFAULT_STORE,
)
from noctornal_api.collection.service_watches import (
    ServiceWatches,
)


class CollectionService(ServiceSchedule, ServicePoll, ServicePersist, ServiceWatches, ServiceSources, ServiceDocuments):
    """The scheduler's reporting half, one poll, and the read path.

    `run_once` stores what it fetched as `collect.document` and `collect.watch_hit` rows and records
    the poll on `collect.collection_run`, on the source (health, failure count, next due time) and
    on `collect.watch.last_hit_at`, plus the raw markup an adapter keeps in its own bucket and
    whatever an adapter's commit hooks write in the same persist transaction. No proposal, no
    extraction, no graph element.

    `clearance` tells the two kinds of caller apart. The listing methods take `clearance=None` for
    the worker/scheduler, which has no user and must see every source or it silently polls nothing,
    and a TLP name for an HTTP caller, whose ceiling hides any source labelled above it.

    `fetcher` replaces `collection.fetch_response` inside RunContext (tests inject one; production
    passes none) and `raw_store` the raw markup store (default: MinIO when configured, else none).
    """

    def __init__(self, conn: psycopg.Connection,
                 adapters: dict[str, Adapter] | None = None,
                 limiter: RateLimiter | None = None, *,
                 fetcher=None, raw_store=_DEFAULT_STORE, sleep=time.sleep):
        self._c = conn
        self._adapters = adapters or default_adapters()
        self._limiter = limiter or RateLimiter(conn, sleep=sleep)
        self._fetcher = fetcher
        self._raw_store = raw_store
        self._sleep = sleep

    @property
    def adapters(self) -> dict[str, Adapter]:
        return self._adapters

    @property
    def raw_store(self):
        """The raw markup store, built on first use: most callers of this
        class never touch it, and a MinIO client per request is waste."""
        if self._raw_store is _DEFAULT_STORE:
            from noctornal_api.rawstore import default_document_raw_store
            self._raw_store = default_document_raw_store()
        return self._raw_store

    def _audit(self, actor_id: UUID | None, action: str, object_type: str,
               object_id: UUID, detail: dict, *,
               case_id: UUID | None = None) -> None:
        """actor_kind SYSTEM with a NULL actor when no person is behind the write, as evidence.py
        records it."""
        self._c.execute(
            """INSERT INTO audit.event
                   (actor_id, actor_kind, action, object_type, object_id,
                    case_id, detail)
               VALUES (%s, %s, %s, %s, %s, %s, %s)""",
            (actor_id, "USER" if actor_id else "SYSTEM", action, object_type,
             object_id, case_id, Json(detail)))
