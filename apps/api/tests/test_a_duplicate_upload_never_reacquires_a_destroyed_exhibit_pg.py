"""A duplicate upload answers `deduplicated` only for an exhibit that is still live when its custody row is
written, so bytes lodged while their exhibit is being destroyed are stored again and never discarded against a
destroyed exhibit.

`EvidenceService.ingest` finds an existing exhibit of the same bytes (`_existing_for`) and then records the
re-acquisition on it (`_reacquired`). Those are two steps, and a purge can destroy the exhibit between them. Before
this, the re-acquisition was recorded on the destroyed exhibit and the upload answered `deduplicated` with the
submitted bytes thrown away. Now the exhibit's row is locked FOR KEY SHARE and read again first, before any custody
or audit row: a purge in flight holds the row FOR UPDATE, so the lock waits for it and then reads the exhibit as
destroyed, and a purge that has not claimed it yet waits for the re-acquisition. An exhibit found destroyed is not
reused, nothing is written on it, and the bytes are lodged as a new exhibit, as they are when the purge came first
(`test_bytes_whose_exhibit_was_destroyed_are_stored_again`).

Accounts `g44t-*`; the object store is `evidence_retention_support.VersionedStore`, so nothing is written to the dev
bucket.
"""
from __future__ import annotations

import threading

import evidence_retention_support as g
import rls_support as s

pytestmark = g.GATED

conn = g.conn

AUTHORITY = "retention schedule 2026-12, re-acquisition test"


def _custody_count(c, evidence_id) -> int:
    return c.execute("SELECT count(*) FROM core.evidence_custody WHERE evidence_id = %s",
                     (evidence_id,)).fetchone()[0]


def _reacquired_audits(c, evidence_id) -> int:
    return len(g.audit_rows(c, "EVIDENCE_REACQUIRED", object_id=evidence_id))


def _lodge_with_a_purge_after_the_lookup(conn, store, case_id, boss, data, purge):
    """Lodge `data` again, with `purge` run after the existing exhibit was found and before the re-acquisition
    is recorded."""
    svc = g.service(conn, store)
    real = svc._existing_for

    def existing_for(*a, **kw):
        found = real(*a, **kw)
        purge()
        return found

    svc._existing_for = existing_for
    return svc.ingest(case_id=case_id, title="again", media_type="text/plain", data=data,
                      acquired_by=boss, acquisition_method="MANUAL_UPLOAD",
                      classification="AMBER")


def _assert_lodged_again(conn, store, first_id, first_key, again, data, custody_before,
                         audits_before):
    assert again.deduplicated is False, (
        "the upload was answered as a re-acquisition of an exhibit that had been destroyed")
    assert again.evidence_id != first_id
    new_key = g.evidence_row(conn, again.evidence_id)[0]
    assert new_key != first_key and store.get(new_key) == data, "the uploaded bytes were not stored"
    assert not g.evidence_row(conn, again.evidence_id)[3]
    assert _custody_count(conn, first_id) == custody_before, (
        "a re-acquisition was recorded on the destroyed exhibit")
    assert _reacquired_audits(conn, first_id) == audits_before


def test_an_exhibit_destroyed_after_the_lookup_is_not_reused(conn):
    from noctornal_api.retention import RetentionService

    store = g.VersionedStore()
    boss = g.user(conn, "RED")
    case_id = g.case(conn, boss)
    first, data = g.lodge(conn, store, case_id, boss)
    first_key = g.evidence_row(conn, first.evidence_id)[0]
    g.age_case(conn, case_id, g.expired())

    def purge():
        out = RetentionService(conn, store).purge_due(
            actor_id=boss, authority=AUTHORITY, case_id=case_id)
        assert out.evidence_purged == 1

    # The custody count after the destruction: the purge writes its DESTROYED row.
    def purge_and_count():
        purge()
        counted["custody"] = _custody_count(conn, first.evidence_id)
        counted["audits"] = _reacquired_audits(conn, first.evidence_id)

    counted: dict = {}
    again = _lodge_with_a_purge_after_the_lookup(conn, store, case_id, boss, data,
                                                 purge_and_count)

    assert g.evidence_row(conn, first.evidence_id)[3], "the first exhibit was destroyed"
    _assert_lodged_again(conn, store, first.evidence_id, first_key, again, data,
                         counted["custody"], counted["audits"])


def test_a_purge_in_flight_is_waited_for_and_then_read(conn):
    """The purge has the exhibit's row FOR UPDATE and is deleting its object when the upload records the
    re-acquisition: the custody row waits for the purge to commit, the row is then read as destroyed, and the
    bytes are lodged as a new exhibit."""
    from noctornal_api.retention import RetentionService

    store = g.VersionedStore()
    boss = g.user(conn, "RED")
    case_id = g.case(conn, boss)
    first, data = g.lodge(conn, store, case_id, boss)
    first_key = g.evidence_row(conn, first.evidence_id)[0]
    g.age_case(conn, case_id, g.expired())
    custody_before = _custody_count(conn, first.evidence_id)
    started, release = threading.Event(), threading.Event()
    outcome: dict = {}

    def stop_in_the_delete(key):
        if key == first_key:
            started.set()
            assert release.wait(30)

    store.on_delete = stop_in_the_delete

    def sweep():
        c = s.owner_conn()
        try:
            outcome["result"] = RetentionService(c, store).purge_due(
                actor_id=boss, authority=AUTHORITY, case_id=case_id)
        except Exception as exc:  # noqa: BLE001 - reported to the test
            outcome["error"] = exc
        finally:
            c.close()

    sweeper = threading.Thread(target=sweep)

    def start_the_purge():
        sweeper.start()
        assert started.wait(30), "the purge never reached the store"
        # Released while the upload waits on the exhibit's row.
        threading.Timer(0.8, release.set).start()

    try:
        again = _lodge_with_a_purge_after_the_lookup(conn, store, case_id, boss, data,
                                                     start_the_purge)
    finally:
        release.set()
        sweeper.join(60)
    assert "error" not in outcome, outcome.get("error")
    assert outcome["result"].evidence_purged == 1
    assert g.evidence_row(conn, first.evidence_id)[3]
    # The purge's own DESTROYED row is the one row added to the destroyed exhibit.
    _assert_lodged_again(conn, store, first.evidence_id, first_key, again, data,
                         custody_before + 1, 0)


def test_a_live_exhibit_is_still_reused(conn):
    store = g.VersionedStore()
    boss = g.user(conn, "RED")
    case_id = g.case(conn, boss)
    first, data = g.lodge(conn, store, case_id, boss)
    before = _custody_count(conn, first.evidence_id)
    again, _ = g.lodge(conn, store, case_id, boss, data=data)
    assert again.deduplicated is True and again.evidence_id == first.evidence_id
    assert _custody_count(conn, first.evidence_id) == before + 1
    assert _reacquired_audits(conn, first.evidence_id) == 1
