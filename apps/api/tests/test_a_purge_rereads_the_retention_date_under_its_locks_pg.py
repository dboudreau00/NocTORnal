"""A scheduled purge reads the case's retention date again under the locks that guard each destruction, as it
reads the holds, so a date extended between the sweep and the destruction keeps what it now governs.

The purge selects what is due (`due()`), then claims and destroys it. A case edit that extends the retention date
commits on the case row, which the purge holds FOR SHARE while it destroys, so a date already moved is seen under
the lock and one moved later waits for the destruction in flight. Before this, the purge reread the holds under
those locks and not the date, so an extension committed after the sweep was ignored: the exhibits were deleted
from the store (their old object locks can have lapsed before the edit lengthens them) and the case's ingest
records, lookups, answers and samples were emptied.

The interleaving is made the way `test_retention_holds_locks_and_clocks_pg.py` makes a hold placed after the
sweep: `due()` answers, then the date moves before the purge acts on its answer.

Accounts `g44t-*` and `rdate-*`. No test writes to the real object store.
"""
from __future__ import annotations

from uuid import uuid4

import pytest

import evidence_retention_support as g

pytestmark = g.GATED

conn = g.conn

AUTHORITY = "retention schedule 2026-12, date reread test"


def _service(c, store=None, **kw):
    from noctornal_api.retention import RetentionService
    return RetentionService(c, store, **kw)


def _extended_after_the_sweep(monkeypatch, svc, extend) -> None:
    """`svc.due` answers as it would, and the case's date is extended before the purge uses the answer."""
    real = svc.due

    def due(**kw):
        items = real(**kw)
        extend()
        return items

    monkeypatch.setattr(svc, "due", due)


def _purged(c, evidence_id) -> bool:
    return g.evidence_row(c, evidence_id)[3]


def test_an_exhibit_whose_case_date_was_extended_after_the_sweep_is_kept(conn, monkeypatch):
    store = g.VersionedStore()
    boss = g.user(conn, "RED")
    case_id = g.case(conn, boss)
    one, _ = g.lodge(conn, store, case_id, boss, title="first")
    two, _ = g.lodge(conn, store, case_id, boss, title="second")
    g.age_case(conn, case_id, g.expired())
    svc = _service(conn, store)
    assert {i.object_id for i in svc.due(case_id=case_id)
            if i.object_type == "evidence"} == {one.evidence_id, two.evidence_id}

    _extended_after_the_sweep(monkeypatch, svc,
                              lambda: g.age_case(conn, case_id, g.soon(60)))
    result = svc.purge_due(actor_id=boss, authority=AUTHORITY, case_id=case_id)

    assert store.deleted == [], "an exhibit was deleted from the store after its date was extended"
    assert not _purged(conn, one.evidence_id) and not _purged(conn, two.evidence_id)
    assert result.evidence_purged == 0
    assert any("no longer due" in w for w in result.warnings), result.warnings
    assert [t for t in svc.tombstones(case_id) if t["object_type"] == "evidence"] == []


def test_an_extension_entered_during_the_sweep_keeps_the_exhibits_it_has_not_reached(conn):
    """The date is reread for each exhibit under its own locks. A case edit entered while the first exhibit is
    being deleted waits for that exhibit (its case row is held FOR SHARE) and then commits, and every exhibit
    the sweep has not reached reads the new date and is kept, as it would read a case hold."""
    import threading
    import time

    import rls_support as s

    store = g.VersionedStore()
    boss = g.user(conn, "RED")
    case_id = g.case(conn, boss)
    exhibits = [g.lodge(conn, store, case_id, boss, title=f"e{i}")[0].evidence_id
                for i in range(3)]
    g.age_case(conn, case_id, g.expired())
    first, *later = sorted(exhibits)
    key_first = g.evidence_row(conn, first)[0]
    started, release = threading.Event(), threading.Event()
    outcome: dict = {}

    def stop_in_the_first_delete(key):
        if key == key_first:
            started.set()
            assert release.wait(30)

    store.on_delete = stop_in_the_first_delete

    def sweep():
        c = s.owner_conn()
        try:
            outcome["result"] = _service(c, store).purge_due(
                actor_id=boss, authority=AUTHORITY, case_id=case_id)
        except Exception as exc:  # noqa: BLE001 - reported to the test
            outcome["error"] = exc
        finally:
            c.close()

    def extend():
        c = s.owner_conn()
        try:
            g.age_case(c, case_id, g.soon(60))
        except Exception as exc:  # noqa: BLE001 - reported to the test
            outcome["extend_error"] = exc
        finally:
            c.close()

    sweeper = threading.Thread(target=sweep)
    extender = threading.Thread(target=extend)
    sweeper.start()
    try:
        assert started.wait(30), "the sweep never reached the store"
        extender.start()
        time.sleep(0.8)
        assert extender.is_alive(), "the edit did not wait for the exhibit in flight"
    finally:
        release.set()
        sweeper.join(60)
        extender.join(60)
    assert "error" not in outcome, outcome.get("error")
    assert "extend_error" not in outcome, outcome.get("extend_error")

    result = outcome["result"]
    assert store.deleted == [key_first]
    assert _purged(conn, first), "the exhibit in flight was destroyed"
    for exhibit in later:
        assert not _purged(conn, exhibit), "an exhibit was destroyed after its date was extended"
    assert result.evidence_purged == 1
    assert any("no longer due" in w for w in result.warnings), result.warnings


# --- what the case clock governs besides its exhibits ----------------------------------------

@pytest.fixture
def lab(monkeypatch):
    from noctornal_api.samples import DISPOSITION_ENV

    class Memory:
        def __init__(self):
            self.objects: dict[str, bytes] = {}

        def put(self, key, data):
            self.objects[key] = data

        def get(self, key):
            return self.objects[key]

        def delete(self, key):
            self.objects.pop(key, None)

    monkeypatch.setenv("NOCTORNAL_PROHIBITED_CONTENT_POLICY", "POL-2026-014")
    monkeypatch.setenv("NOCTORNAL_DESIGNATED_PERSON", "the.dp@example.test")
    monkeypatch.setenv(DISPOSITION_ENV, "destroy")
    return Memory()


def test_a_record_and_a_sample_whose_case_date_was_extended_are_kept(conn, monkeypatch, lab):
    from noctornal_api.cases import CaseService
    from noctornal_api.samples import SampleService

    boss = g.user(conn, "RED")
    case_id = g.case(conn, boss)
    CaseService(conn).transition_status(case_id, "ACTIVE", actor_id=boss)
    record_id, _ = g.record_in_case(conn, boss, case_id)
    sample = SampleService(conn, lab).submit(
        b"MZ-date-reread-not-malware-" + uuid4().bytes, submitted_by=boss,
        original_filename="x.bin", case_id=case_id)
    g.age_case(conn, case_id, g.expired())
    svc = _service(conn, g.VersionedStore(), sample_stores=lambda: (lab, None))
    due = {(i.object_type, i.object_id) for i in svc.due(case_id=case_id)}
    assert {("ingest_record", record_id), ("sample", sample.id)} <= due

    _extended_after_the_sweep(monkeypatch, svc,
                              lambda: g.age_case(conn, case_id, g.soon(60)))
    result = svc.purge_due(actor_id=boss, authority=AUTHORITY, case_id=case_id)

    assert (result.records_purged, result.samples_purged) == (0, 0)
    assert conn.execute("SELECT purged_at FROM ingest.record WHERE id = %s",
                        (record_id,)).fetchone()[0] is None, (
        "an ingest record was emptied after its case's date was extended")
    assert conn.execute("SELECT state FROM lab.sample WHERE id = %s",
                        (sample.id,)).fetchone()[0] != "REJECTED", (
        "a sample was disposed of after its case's date was extended")
    assert lab.objects, "the sample's bytes were destroyed"
    assert any("no longer due" in w for w in result.warnings), result.warnings


LOOKUP_PREFIX = "rdate-"
DOMAIN = {"kind": "VALUE", "selector_type": "DOMAIN", "value": "example.org"}


@pytest.fixture
def lookup_conn(monkeypatch):
    from noctornal_api.db import connect
    from outbound_support import teardown
    monkeypatch.setenv("NOCTORNAL_OUTBOUND_LOOKUPS", "on")
    c = connect()
    yield c
    teardown(c, LOOKUP_PREFIX)
    c.close()


def test_a_lookup_and_its_answer_whose_case_date_was_extended_are_kept(lookup_conn, monkeypatch):
    from noctornal_api.retention import RetentionService
    from outbound_support import MISP_GREEN_BODY, FakeFetcher, fetched, lookup_world

    c = lookup_conn
    w = lookup_world(c, LOOKUP_PREFIX, level="NONE", adapter="misp_rest",
                     fetcher=FakeFetcher(fetched(200, MISP_GREEN_BODY)))
    got = w.service(c).request(w.case_id, DOMAIN, provider_id=w.provider.id,
                               operation="attribute_search", user_id=w.analyst,
                               confirm_exposure="NONE")
    c.execute('''UPDATE core."case" SET retention_until = '2024-01-01',
                                   review_due = '2023-12-31', created_at = '2023-12-01'
                 WHERE id = %s''', (w.case_id,))
    svc = RetentionService(c)
    kinds = {i.object_type for i in svc.due(case_id=w.case_id)}
    assert {"lookup", "lookup_result"} <= kinds

    def extend():
        c.execute('''UPDATE core."case" SET retention_until = current_date + 60,
                                       review_due = current_date + 59
                     WHERE id = %s''', (w.case_id,))

    _extended_after_the_sweep(monkeypatch, svc, extend)
    result = svc.purge_due(actor_id=w.owner, authority=AUTHORITY, case_id=w.case_id)

    assert (result.lookups_purged, result.lookup_results_purged) == (0, 0)
    assert c.execute("SELECT query_value, purged_at FROM ingest.lookup WHERE id = %s",
                     (got["lookup_id"],)).fetchone() == ("example.org", None), (
        "a lookup was emptied after its case's date was extended")
    assert c.execute("SELECT count(*) FROM ingest.lookup_result WHERE lookup_id = %s "
                     "AND purged_at IS NOT NULL", (got["lookup_id"],)).fetchone()[0] == 0
    assert any("no longer due" in w for w in result.warnings), result.warnings


def test_the_purge_answer_says_what_it_skipped_to_those_who_may_know_of_it(conn, monkeypatch):
    """What the purge passed over, an exhibit another purge had destroyed and one whose date was extended,
    is said in the route's answer to a caller cleared for those exhibits, and not to one below them."""
    from types import SimpleNamespace

    import rls_support as s
    from noctornal_api.http.routers.governance import _answer_over, _purge_response, _visible_ids

    store = g.VersionedStore()
    boss = g.user(conn, "RED", roles=("CASE_OWNER",))
    below = g.user(conn, "AMBER", roles=("CASE_OWNER",))
    case_id = g.case(conn, boss)
    s.assign(conn, case_id, boss, "CASE_OWNER")
    s.assign(conn, case_id, below, "CASE_OWNER")
    gone, _ = g.lodge(conn, store, case_id, boss, classification="RED", title="gone")
    later, _ = g.lodge(conn, store, case_id, boss, classification="RED", title="later")
    g.age_case(conn, case_id, g.expired())
    svc = _service(conn, store)
    swept = svc.due(case_id=case_id)
    store.delete_all_versions(g.evidence_row(conn, gone.evidence_id)[0])
    conn.execute("UPDATE core.evidence SET purged_at = now() WHERE id = %s", (gone.evidence_id,))
    g.age_case(conn, case_id, g.soon(60))
    monkeypatch.setattr(svc, "due", lambda **_kw: swept)
    result = svc.purge_due(actor_id=boss, authority=AUTHORITY, case_id=case_id)
    assert result.evidence_purged == 0

    def answer(who) -> list[str]:
        out = _purge_response(result, dry_run=False)
        caller = SimpleNamespace(user_id=who)
        _answer_over(out, result, _visible_ids(conn, caller, case_id, result))
        return out["warnings"]

    cleared = answer(boss)
    assert any("no longer due" in w for w in cleared), cleared
    assert any("already destroyed by another purge" in w for w in cleared), cleared
    hidden = answer(below)
    assert not any("no longer due" in w or "already destroyed" in w for w in hidden), hidden


def test_a_preserving_disposal_holds_the_case_while_the_sample_is_moved(conn, monkeypatch, lab):
    """The preserve disposition reads the case's date and holds under the sample's row lock, with the case
    row held FOR SHARE as the destroy disposition holds it, so a case edit entered while the ciphertext is
    copied waits for the move and a purge's date check cannot be overtaken by it."""
    import psycopg

    import rls_support as s
    from noctornal_api.cases import CaseService
    from noctornal_api.samples import DISPOSITION_ENV, PRESERVE, SampleService
    from screening_fixtures import MemoryPreservation

    monkeypatch.setenv(DISPOSITION_ENV, PRESERVE)
    boss = g.user(conn, "RED")
    case_id = g.case(conn, boss)
    CaseService(conn).transition_status(case_id, "ACTIVE", actor_id=boss)
    sample = SampleService(conn, lab).submit(
        b"MZ-preserve-lock-not-malware-" + uuid4().bytes, submitted_by=boss,
        original_filename="x.bin", case_id=case_id)
    g.age_case(conn, case_id, g.expired())
    seen: dict = {}

    class Watched(MemoryPreservation):
        def preserve(self, key, data):
            other = s.owner_conn()
            try:
                other.execute("SET lock_timeout = '500ms'")
                try:
                    g.age_case(other, case_id, g.soon(60))
                    seen["edit"] = "committed"
                except psycopg.errors.LockNotAvailable:
                    seen["edit"] = "waited"
            finally:
                other.close()
            return super().preserve(key, data)

    preservation = Watched()
    svc = _service(conn, g.VersionedStore(), sample_stores=lambda: (lab, preservation))
    result = svc.purge_due(actor_id=boss, authority=AUTHORITY, case_id=case_id)

    assert seen["edit"] == "waited", "a case edit committed while the sample was being moved"
    assert result.samples_purged == 1 and preservation.objects
    assert conn.execute("SELECT state FROM lab.sample WHERE id = %s",
                        (sample.id,)).fetchone()[0] == "REJECTED"
