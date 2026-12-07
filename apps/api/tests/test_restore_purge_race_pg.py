"""A restore and a purge of the same exhibit, on two connections, in both orders (decision 240).

A restore puts a COMPLIANCE-locked object into the store and then records it; a purge deletes every version
and then marks the row `purged_at`. Neither is one statement, so without a lock they can interleave into the
one outcome that cannot be repaired: the database says the exhibit was destroyed and the store holds a new
copy that nobody can delete until its lock ends. Both take the exhibit's object lock before they touch the
store, and the restore rereads the row under it.

The barriers are the locks themselves and threading events at a store call: one side is held inside a store
call while the other is started, and the test reads `pg_stat_activity` to see that the second one waits.
Accounts `g44t-*`; the stores are `FakeS3`, so nothing reaches a bucket.
"""
from __future__ import annotations

import threading
import time

import pytest

import evidence_retention_support as g
import rls_support as s
from restore_support import World

pytestmark = g.GATED

conn = g.conn

AUTHORITY = "restore purge race 2026-12"
BUCKET = "evidence-b"


class _Run(threading.Thread):
    """One side of the race, with its own connection, its result and its error."""

    def __init__(self, work):
        super().__init__(daemon=True)
        self.work, self.result, self.error = work, None, None
        self.finished = threading.Event()

    def run(self):
        try:
            self.result = self.work()
        except Exception as exc:  # noqa: BLE001 - handed to the test
            self.error = exc
        finally:
            self.finished.set()


@pytest.fixture
def world(conn, tmp_path):
    (tmp_path / "mirror").mkdir()
    boss = g.user(conn, "AMBER")
    case_id = g.case(conn, boss)
    w = World(conn, boss, case_id, tmp_path / "mirror")
    yield w
    # These tests commit across two connections, so their RESTORED custody row outlives them, and an
    # alembic downgrade test later in the suite refuses to undo 0198 while any exhibit has one. The
    # ledger refuses a delete, so the cleanup passes its triggers for its own statements.
    c = s.owner_conn()
    try:
        with c.transaction():
            c.execute("ALTER TABLE core.evidence_custody DISABLE TRIGGER USER")
            c.execute("""DELETE FROM core.evidence_custody
                          WHERE action = 'RESTORED'
                            AND evidence_id IN (SELECT id FROM core.evidence WHERE case_id = %s)""",
                      (case_id,))
            c.execute("ALTER TABLE core.evidence_custody ENABLE TRIGGER USER")
    finally:
        c.close()


def _exhibit_due_with_something_to_destroy(world):
    """An exhibit whose case is due, and an unlocked object of other bytes under its key in the store being
    restored into: the purge has something to delete, and the restore (which finds nothing at the version
    the exhibit names) must put its own."""
    ex = world.lodge()
    world.fresh.put(BUCKET, ex.key, b"an object the purge may destroy")
    g.age_case(world.conn, world.case_id, g.expired())
    return ex


def _restore(world, run_holder):
    def work():
        from noctornal_api.db import SystemPurpose, connect_system
        from noctornal_api.restore import Restore
        c = connect_system(SystemPurpose.SCRIPT)
        try:
            return Restore(c, apply=True, actor_id=world.boss, authority=AUTHORITY,
                           evidence=world.fresh_storage, evidence_mirror=world.mirror,
                           cases=[world.case_id], where={"via": "test"}).run()
        finally:
            c.close()
    run = _Run(work)
    run_holder.append(run)
    return run


def _purge(world):
    c = s.owner_conn()

    def work():
        from noctornal_api.retention import RetentionService
        try:
            return RetentionService(c, world.fresh_storage).purge_due(
                actor_id=world.boss, authority=AUTHORITY, case_id=world.case_id)
        finally:
            c.close()
    run = _Run(work)
    run.pid = c.info.backend_pid
    return run


def _waits_on_a_lock(pid: int, run: _Run) -> bool:
    """Whether the backend `pid` is blocked on a lock before `run` ends, polled until it is or it ends."""
    deadline = time.monotonic() + 30
    watcher = s.owner_conn()
    try:
        while time.monotonic() < deadline and not run.finished.is_set():
            row = watcher.execute("SELECT wait_event_type FROM pg_stat_activity WHERE pid = %s",
                                  (pid,)).fetchone()
            if row is not None and row[0] == "Lock":
                return True
            run.finished.wait(0.01)
    finally:
        watcher.close()
    return False


def _purged(world, evidence_id) -> bool:
    return g.evidence_row(world.conn, evidence_id)[3]


def test_a_purge_that_completes_between_the_restores_read_and_its_write_leaves_nothing_in_the_store(world):
    ex = _exhibit_due_with_something_to_destroy(world)
    probed, purged = threading.Event(), threading.Event()
    real_get, holder = world.fresh.get, []

    def get(bucket, key, *, version_id=None):
        # The restore's first look at the store comes after it has read the row and before it writes.
        if threading.current_thread() is holder[0] and not probed.is_set():
            probed.set()
            assert purged.wait(30)
        return real_get(bucket, key, version_id=version_id)
    world.fresh.get = get
    restore = _restore(world, holder)
    restore.start()
    try:
        assert probed.wait(30), "the restore never reached the store"
        from noctornal_api.retention import RetentionService
        result = RetentionService(world.conn, world.fresh_storage).purge_due(
            actor_id=world.boss, authority=AUTHORITY, case_id=world.case_id)
        assert result.evidence_purged == 1 and _purged(world, ex.id)
    finally:
        purged.set()
        restore.join(60)
    assert restore.error is None, restore.error
    [outcome] = restore.result.outcomes
    assert outcome.code == "PURGED", outcome.as_dict()
    assert _purged(world, ex.id)
    assert world.versions() == [], "the store holds a copy of an exhibit the database records destroyed"
    assert world.restored_rows(ex.id) == []


def test_a_purge_started_while_the_restore_writes_waits_and_then_finds_the_restored_copy_locked(world):
    ex = _exhibit_due_with_something_to_destroy(world)
    writing, release = threading.Event(), threading.Event()
    real_put, holder = world.fresh.put, []

    def put(*args, **kwargs):
        if threading.current_thread() is holder[0] and not writing.is_set():
            writing.set()
            assert release.wait(30)
        return real_put(*args, **kwargs)
    world.fresh.put = put
    restore = _restore(world, holder)
    purge = _purge(world)
    restore.start()
    try:
        assert writing.wait(30), "the restore never reached its write"
        purge.start()
        assert _waits_on_a_lock(purge.pid, purge), \
            "the purge ran while the restore was writing: nothing made it wait for the exhibit"
    finally:
        release.set()
        restore.join(60)
        purge.join(60)
    assert restore.error is None and purge.error is None, (restore.error, purge.error)
    [outcome] = restore.result.outcomes
    assert outcome.code == "RESTORED", outcome.as_dict()
    # The restored copy is under a COMPLIANCE lock, so the purge could not destroy the exhibit and says so.
    assert purge.result.storage_locked == 1 and purge.result.storage_deleted == 0
    assert not _purged(world, ex.id)
    assert len(world.versions()) == 1 and len(world.restored_rows(ex.id)) == 1
