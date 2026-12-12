"""`RetentionService`, assembled from the per-family mixins."""
from __future__ import annotations

import psycopg

from noctornal_api.retention.destruction import DestructionMixin
from noctornal_api.retention.document_holds import DocumentHoldsMixin
from noctornal_api.retention.due import DueMixin
from noctornal_api.retention.holds import HoldsMixin
from noctornal_api.retention.purge import PurgeMixin
from noctornal_api.retention.reporting import ReportingMixin
from noctornal_api.retention.rules import RulesMixin


class RetentionService(RulesMixin, DueMixin, PurgeMixin, DestructionMixin, HoldsMixin,
                       DocumentHoldsMixin, ReportingMixin):
    def __init__(self, conn: psycopg.Connection, storage=None,
                 document_raw=None, sample_stores=None):
        self._c = conn
        self._storage = storage
        # The store collected raw markup is deleted from when its
        # document is purged. None refuses a purge whose documents carry
        # markup, rather than recording a destruction that did not happen.
        self._document_raw = document_raw
        # A zero-argument callable returning (sample store, preservation store or None), called only when a purge
        # has samples to dispose of, so a case without any needs no sample credentials. None leaves due samples
        # due, and says so.
        self._sample_stores = sample_stores
