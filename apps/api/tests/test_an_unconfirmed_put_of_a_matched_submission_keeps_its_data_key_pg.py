"""A matched submission whose working-store PUT got no answer keeps its sealed data key.

A PUT that timed out or lost its connection can have stored the ciphertext. The row that owns it was
rolled back with the key, and the fallback row recorded an empty key, so an object that may be there
could never be opened: the preservation sweep takes only rows that hold a key. Where the request can
have reached the store the row now keeps its key and waits for the sweep, which finds the object or
records "bytes not found" for an officer's review. Where nothing can have been sent, or the store
answered with a refusal, nothing is stored and the row keeps its empty key as before.

Email prefix `unc-`. Env-gated on DATABASE_URL.
"""
from __future__ import annotations

import os

import pytest

from lab_static_fixtures import MemoryStore, make_user
from screening_fixtures import (
    MemoryPreservation,
    assert_scrubbed,
    declare,
    import_list,
    listed,
    payload,
    scrub,
    service,
)

DATABASE_URL = os.environ.get("DATABASE_URL", "")
pytestmark = pytest.mark.skipif(not DATABASE_URL, reason="DATABASE_URL not set")

PREFIX = "unc-"


@pytest.fixture(autouse=True)
def authorities(monkeypatch):
    declare(monkeypatch)
    monkeypatch.delenv("NOCTORNAL_REJECTED_SAMPLE_DISPOSITION", raising=False)


@pytest.fixture
def conn():
    from noctornal_api.db import connect
    c = connect()
    yield c
    scrub(c, PREFIX)
    assert_scrubbed(c, PREFIX)
    c.close()


class LostAnswerStore(MemoryStore):
    """Takes the bytes, then fails as a read timeout does: the store has them and the caller was told
    nothing."""

    def put(self, key, data):
        from noctornal_api.objectstore.errors import StoreUnreachable
        super().put(key, data)
        raise StoreUnreachable("read timed out", never_reached=False, operation="put")


class NeverSentStore(MemoryStore):
    def put(self, key, data):
        from noctornal_api.objectstore.errors import StoreUnreachable
        raise StoreUnreachable("connection refused", never_reached=True, operation="put")


class RefusingStore(MemoryStore):
    def put(self, key, data):
        from noctornal_api.objectstore.errors import refusal
        raise refusal("AccessDenied", "denied", status=403, operation="put")


def _submit_matching(conn, store, held, tag):
    from noctornal_api.samples import ProhibitedContentMatch
    officer = make_user(conn, PREFIX, roles=("SECURITY_OFFICER",))
    who = make_user(conn, PREFIX, roles=("ANALYST",))
    blob = payload(tag)
    import_list(conn, officer, listed(blob))
    with pytest.raises(ProhibitedContentMatch):
        service(conn, store, held).submit(blob, submitted_by=who)
    return conn.execute(
        """SELECT id, octet_length(data_key_ciphertext), preserved_key
             FROM lab.sample WHERE sha256 = %s""",
        (__import__("hashlib").sha256(blob).digest(),)).fetchone()


def test_a_lost_answer_leaves_the_object_openable_and_it_is_preserved(conn):
    held = MemoryPreservation()
    sample_id, key_len, preserved_key = _submit_matching(conn, LostAnswerStore(), held, "lost")
    assert key_len > 0, "the only key to an object that may be stored was discarded"
    assert preserved_key is not None
    assert len(held.objects) == 1


def test_a_lost_answer_for_an_object_that_never_landed_waits_for_a_review(conn):
    class LandedNowhere(MemoryStore):
        def put(self, key, data):
            from noctornal_api.objectstore.errors import StoreUnreachable
            raise StoreUnreachable("read timed out", never_reached=False, operation="put")

    held = MemoryPreservation()
    sample_id, key_len, preserved_key = _submit_matching(conn, LandedNowhere(), held, "nowhere")
    assert key_len > 0 and preserved_key is None
    # The sweep never trusts one look: the absence is a custody row, then a review item.
    assert service(conn, LandedNowhere(), held).preserve_screened(sample_id) in (
        "pending", "bytes_not_found")


@pytest.mark.parametrize("store_class", [NeverSentStore, RefusingStore])
def test_a_put_that_stored_nothing_keeps_the_empty_key(conn, store_class):
    held = MemoryPreservation()
    sample_id, key_len, preserved_key = _submit_matching(conn, store_class(), held, "none")
    assert key_len == 0 and preserved_key is None
    disposition = conn.execute(
        "SELECT disposition FROM lab.screening_result WHERE sample_id = %s",
        (sample_id,)).fetchone()[0]
    assert disposition == "STORE_FAILED"
