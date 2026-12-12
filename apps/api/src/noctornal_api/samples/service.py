"""`SampleService`: the one door every sample operation goes through (docs/11)."""
from __future__ import annotations

from uuid import UUID

import psycopg
from psycopg.types.json import Json

from noctornal_api.samples.service_download import (
    ServiceDownload,
)
from noctornal_api.samples.service_lab import (
    ServiceLab,
)
from noctornal_api.samples.service_reads import (
    ServiceReads,
)
from noctornal_api.samples.service_reject import (
    ServiceReject,
)
from noctornal_api.samples.service_retrieval import (
    ServiceRetrieval,
)
from noctornal_api.samples.service_screening import (
    ServiceScreening,
)
from noctornal_api.samples.service_submit import (
    ServiceSubmit,
)


class SampleService(ServiceSubmit, ServiceReject, ServiceScreening, ServiceLab, ServiceDownload, ServiceRetrieval, ServiceReads):
    """Storage is injected so the tests exercise the state machine, the
    encryption and the custody ledger without MinIO -- and so the
    quarantine path is provable without a bucket full of live malware."""

    def __init__(self, conn: psycopg.Connection, storage=None,
                 preservation=None):
        self._c = conn
        self._storage = storage
        #: The preservation store. Injected like `storage`, and None unless the caller is about to
        #: preserve or retrieve: building one needs credentials a queue read has no use for.
        self._preservation = preservation

    # -- internals ---------------------------------------------------------

    def _access(self, sample_id: UUID, actor_id: UUID | None, action: str,
                detail: dict, archive_format: str | None = None) -> None:
        """A custody row. No actor means the product acted on nobody's
        request (SYSTEM); the table's CHECKs allow that only for SCANNED,
        VIEWED_META, REJECTED and ANALYSED."""
        self._c.execute(
            """INSERT INTO lab.sample_access
                   (sample_id, actor_id, actor_kind, action, archive_format,
                    detail)
               VALUES (%s, %s, %s, %s, %s, %s)""",
            (sample_id, actor_id, "USER" if actor_id else "SYSTEM", action,
             archive_format, Json(detail)))

    def _audit(self, action: str, *, sample_id: UUID, detail: dict,
               actor_id: UUID | None = None, outcome: str = "SUCCESS",
               session_id: UUID | None = None,
               ip_hash: bytes | None = None) -> None:
        """The hash-chained audit log, for the ticket events.

        Distinct from `_access`: `lab.sample_access` is the custody ledger and a CHECK constraint closes its
        `action` set to the seven things that can happen to a sample, of which minting a ticket is not one.
        A ticket is an authorisation; the custody row is written when bytes are served, and names the ticket
        that authorised them.

        `actor_kind` follows `deps.audit_auth_event`: a refusal with no identifiable holder is SYSTEM, not
        a USER row with a null actor.
        """
        self._c.execute(
            """INSERT INTO audit.event
                   (actor_id, actor_kind, action, object_type, object_id,
                    outcome, detail, ip_hash, session_id)
               VALUES (%s, %s, %s, 'sample', %s, %s, %s, %s, %s)""",
            (actor_id, "USER" if actor_id else "SYSTEM", action, sample_id,
             outcome, Json(detail), ip_hash, session_id))
