"""A member a newly imported list names binds its archive, and the archive's other members, at once.

With the import's own pass skipped (another pass held the lock), the member's own download is refused
already, because the member's hashes are screened just in time. The archive that carries it, and the
sibling cut from the same archive, answered a download as if clean until a pass reached the member:
nothing screened the tree's other members on the bytes paths. The whole tree binds, as the isolation
cascade it will later get binds it (docs/11, Screening).

Email prefix `arbn-`. Env-gated on DATABASE_URL.
"""
from __future__ import annotations

from patch_helpers import patch_names
import os

import pytest

from lab_static_fixtures import MemoryStore, drain, make_user
from screening_fixtures import (
    MemoryPreservation,
    assert_scrubbed,
    declare,
    import_list,
    listed,
    scrub,
    service,
)
from test_lab_archive_pg import member_bytes, zip_of

DATABASE_URL = os.environ.get("DATABASE_URL", "")
pytestmark = pytest.mark.skipif(not DATABASE_URL, reason="DATABASE_URL not set")

PREFIX = "arbn-"
APP, SAMPLES = "https://app.arbn.example", "https://samples.arbn.example"
LOCK = "SELECT pg_try_advisory_lock(hashtextextended('noctornal.sample_screen', 0))"


@pytest.fixture
def conn(monkeypatch):
    declare(monkeypatch)
    monkeypatch.setenv("NOCTORNAL_BASE_URL", APP)
    monkeypatch.setenv("NOCTORNAL_SAMPLE_ORIGIN", SAMPLES)
    monkeypatch.delenv("NOCTORNAL_PUBLIC_ORIGIN", raising=False)
    monkeypatch.delenv("NOCTORNAL_REJECTED_SAMPLE_DISPOSITION", raising=False)
    from noctornal_api.db import connect
    c = connect()
    yield c
    scrub(c, PREFIX)
    assert_scrubbed(c, PREFIX)
    c.close()


@pytest.fixture
def store(monkeypatch):
    import noctornal_api.samples as samples
    memory = MemoryStore()
    patch_names(monkeypatch, samples, "SampleStorage", lambda: memory)
    held = MemoryPreservation()
    patch_names(monkeypatch, samples, "PreservationStorage", lambda: held)
    return memory


@pytest.fixture
def running_pass():
    """A second session holding the screening lock, as a pass already running would."""
    from noctornal_api.db import connect
    other = connect()
    assert other.execute(LOCK).fetchone()[0], "a pass is already running here"
    yield other
    other.execute("SELECT pg_advisory_unlock(hashtextextended('noctornal.sample_screen', 0))")
    other.close()


def _tree(conn, store):
    submitter = make_user(conn, PREFIX, roles=("ANALYST",))
    b_bytes = member_bytes("b")
    parent = service(conn, store).submit(
        zip_of([("a.exe", member_bytes("a")), ("b.exe", b_bytes)]),
        submitted_by=submitter, original_filename="bundle.zip", classification="GREEN")
    run = conn.execute("SELECT id FROM lab.static_run WHERE sample_id = %s AND status = 'QUEUED'",
                       (parent.id,)).fetchone()
    assert run, "nothing queued for the archive"
    assert drain(conn, store, run_id=run[0]) == ["DONE"]
    rows = {r[0]: r[1] for r in conn.execute(
        "SELECT archive_path, id FROM lab.sample WHERE parent_sample_id = %s", (parent.id,))}
    assert set(rows) == {"a.exe", "b.exe"}, "the archive did not expand, so this proves nothing"
    return parent, rows, b_bytes


def _ticket(conn, sample_id, lab):
    from noctornal_api.samples import SampleService
    return SampleService(conn).issue_download_ticket(
        sample_id, actor_id=lab, clearance="AMBER", compartments=frozenset(), request_origin=APP)


def test_a_member_a_new_list_names_binds_its_archive_and_sibling_at_once(conn, store, running_pass):
    from noctornal_api.samples import SampleError
    lab = make_user(conn, PREFIX, roles=("MALWARE_ANALYST",), clearance="AMBER")
    officer = make_user(conn, PREFIX, roles=("SECURITY_OFFICER",))
    parent, rows, b_bytes = _tree(conn, store)
    out = import_list(conn, officer, listed(b_bytes), samples=service(conn, store))
    assert "skipped" in out["rescan"], "the in-request pass ran, so this proves nothing"
    assert conn.execute("SELECT screening_outcome FROM lab.sample WHERE id = %s",
                        (rows["b.exe"],)).fetchone()[0] != "MATCH", "the pass reached it"

    for name, sid in (("the listed member", rows["b.exe"]), ("its archive", parent.id),
                      ("its sibling", rows["a.exe"])):
        with pytest.raises(SampleError, match="no such sample"):
            _ticket(conn, sid, lab)
            pytest.fail(f"a download ticket was minted for {name}")


def test_an_archive_a_pass_cleared_is_not_sent_on_while_its_member_is_unscreened(
        conn, store, running_pass):
    from noctornal_api import screening
    officer = make_user(conn, PREFIX, roles=("SECURITY_OFFICER",))
    parent, rows, b_bytes = _tree(conn, store)
    out = import_list(conn, officer, listed(b_bytes), samples=service(conn, store))
    assert "skipped" in out["rescan"], "the in-request pass ran, so this proves nothing"
    newest = conn.execute("SELECT max(seq) FROM lab.screening_list "
                          "WHERE retired_at IS NULL").fetchone()[0]
    # A pass that reached the archive first, and not yet the member.
    conn.execute("UPDATE lab.sample SET screening_outcome = 'NO_MATCH', screening_list_seq = %s, screened_at = now() "
                 "WHERE id = %s", (newest, parent.id))
    assert screening.sample_may_leave(conn, parent.id) == (False, "match")
