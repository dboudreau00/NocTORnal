"""A Matrix localpart that differs only by case names another account, and a PGP check never confirms one
with the other.

`comms._normalise_mxid` folds the server name and keeps the localpart as it was seen, because historical
homeservers did not lowercase localparts: `@Alice:example.org` and `@alice:example.org` can be two people.
A signature by a key whose contact block lists `@alice:example.org`, over text naming only that account,
says nothing about whoever holds `@Alice:example.org`, so it must not confirm that binding: not through the
service's checks (the value offered, the signed text, the block's SELF line) and not through the schema's
triggers for a writer that skips the service. Other platforms keep their case-blind comparison.

Rows are deleted at teardown (pgp_support.teardown).
"""
from __future__ import annotations

import os
from uuid import UUID

import psycopg
import pytest

DATABASE_URL = os.environ.get("DATABASE_URL", "")
pytestmark = pytest.mark.skipif(not DATABASE_URL,
                                reason="DATABASE_URL not set; gated")

from pgp_support import Svc, block, case, fix, teardown, user  # noqa: E402

LIKE = "pgpmx-%@noctornal.test"
MX_FPR = fix("mxid_fingerprint.txt").strip()
MX_PUB = fix("mxid_pub.asc")
# Signed: "My only Matrix account is @alice:example.org and nothing else."
SIGNED_LOWER = fix("signed_with_lower_mxid.asc")
LOWER_BLOCK = f"PGP: {MX_FPR}\nMatrix: @alice:example.org\n"


@pytest.fixture
def conn():
    from noctornal_api.db import connect
    c = connect()
    yield c
    teardown(c, LIKE)
    c.close()


def _binding(conn, case_id, uid, observed: str) -> UUID:
    from noctornal_api.comms import CommsService
    return UUID(str(CommsService(conn).bind(
        case_id=case_id, platform_key="MATRIX", observed=observed,
        created_by=uid, classification="AMBER")["id"]))


def _state(conn, binding):
    return conn.execute("SELECT verification FROM comms.channel_binding "
                        "WHERE id = %s", (binding,)).fetchone()[0]


def _check(conn, case_id, uid, binding, cited, **kw):
    return Svc(conn).verify_and_record(
        case_id=case_id, created_by=uid, signed_message=SIGNED_LOWER,
        public_key=MX_PUB, claimed_fingerprint=MX_FPR,
        channel_binding_id=binding, contact_block_id=cited, **kw)


def test_the_lowercase_account_confirms_its_own_binding(conn):
    """The control: the same key, block and text confirm the account they name."""
    uid = user(conn, "pgpmx")
    case_id = case(conn, uid)
    binding = _binding(conn, case_id, uid, "@alice:Example.ORG")
    cited = block(conn, case_id, uid, LOWER_BLOCK)["id"]
    out = _check(conn, case_id, uid, binding, cited)
    assert out["outcome"] == "VERIFIED", out["detail"]
    assert out["attribution"] == "SAME_BLOCK"
    assert _state(conn, binding) == "CONFIRMED"


def test_a_signature_naming_the_lowercase_account_does_not_confirm_the_capitalised_one(conn):
    uid = user(conn, "pgpmx")
    case_id = case(conn, uid)
    binding = _binding(conn, case_id, uid, "@Alice:example.org")
    cited = block(conn, case_id, uid, LOWER_BLOCK)["id"]
    # Offered as the lowercase account: another identifier than the binding's.
    with pytest.raises(Exception, match="cannot confirm another"):
        _check(conn, case_id, uid, binding, cited,
               confirms_value="@alice:example.org")
    # Offered as the binding's own value: the signed text does not name it.
    out = _check(conn, case_id, uid, binding, cited)
    assert out["outcome"] != "VERIFIED", out
    assert out["binding_upgraded"] is False
    assert _state(conn, binding) == "CLAIMED"


def test_the_block_line_ties_only_the_account_it_lists(conn):
    """SAME_BLOCK reads the block's SELF line case-sensitively in the localpart."""
    from noctornal_api.pgp import PgpService
    uid = user(conn, "pgpmx")
    case_id = case(conn, uid)
    upper = _binding(conn, case_id, uid, "@Alice:example.org")
    cited = block(conn, case_id, uid, LOWER_BLOCK)
    row = conn.execute(
        "SELECT identity_node_id, platform_key, durable_value FROM comms.channel_binding "
        "WHERE id = %s", (upper,)).fetchone()
    attribution, missing = PgpService(conn)._attribution(
        binding={"identity_node_id": row[0], "platform_key": row[1],
                 "durable_value": row[2]},
        block={"id": cited["id"], "publisher_identity_node_id": None},
        claimed=MX_FPR, primary=None)
    assert attribution is None and missing


def _verified(conn, case_id, uid, binding, cited, confirms):
    cols = {"case_id": case_id, "channel_binding_id": binding,
            "contact_block_id": cited, "attribution": "SAME_BLOCK",
            "claimed_fingerprint": MX_FPR, "signing_fingerprint": MX_FPR,
            "confirms_value": confirms, "signed_payload_sha256": b"\x00" * 32,
            "value_in_payload": True, "outcome": "VERIFIED", "verifier": "GPG",
            "status_output": "x", "created_by": uid}
    conn.execute(
        f"INSERT INTO comms.pgp_verification ({', '.join(cols)}) "
        f"VALUES ({', '.join(['%s'] * len(cols))})", tuple(cols.values()))


def test_the_schema_refuses_the_same_conflation_from_a_writer_that_skips_the_service(conn):
    uid = user(conn, "pgpmx")
    case_id = case(conn, uid)
    upper = _binding(conn, case_id, uid, "@Alice:example.org")
    lower_block = block(conn, case_id, uid, LOWER_BLOCK)["id"]
    upper_block = block(conn, case_id, uid,
                        f"PGP: {MX_FPR}\nMatrix: @Alice:example.org\n")["id"]
    with pytest.raises(psycopg.errors.RaiseException, match="own identifier"):
        _verified(conn, case_id, uid, upper, upper_block, "@alice:example.org")
    with pytest.raises(psycopg.errors.RaiseException, match="SAME_BLOCK needs"):
        _verified(conn, case_id, uid, upper, lower_block, "@Alice:example.org")
    # The server name is DNS and still folds: this row is accepted.
    _verified(conn, case_id, uid, upper, upper_block, "@Alice:EXAMPLE.org")


def test_the_signed_text_names_a_matrix_account_case_sensitively_in_its_localpart():
    from noctornal_api.pgp import _payload_contains
    text = "My only Matrix account is @alice:Example.org and nothing else."
    assert _payload_contains(text, "@alice:example.org")[0]
    assert not _payload_contains(text, "@Alice:example.org")[0]
    # Other identifiers keep the case-blind match (a Tox ID printed in capitals).
    assert _payload_contains("TOX " + "AB" * 32, "ab" * 32)[0]
