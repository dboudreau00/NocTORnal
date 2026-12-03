"""The request role cannot move case material to another case.

The row policies of case material accept a write when the case is one the caller holds, before and after,
so a person on two cases could point a row at the other. A compartment the first case carries is held by
the case and not by the row, so the row then read as plain to every reader of the second case, with its
assertions and its provenance left behind. No route moves a row: a merge repoints ties inside one case, and
the one request-role write of a case, attaching a record from quarantine, gives a row with no case its first.
A trigger refuses a change from one case to another, or to none, for any caller row security does not
exempt; the schema owner and the system role keep it.

A tie is held already, by the endpoint check, which asks both ends to lie in the tie's case. Ten more tables
freeze `case_id` in guards of their own. The last test asks the catalog, so a table the request role can
move that carries neither is named here or fails.

Gated on DATABASE_URL and NOCTORNAL_APP_DB_ROLE (rls_support.GATED).
"""
from __future__ import annotations

from uuid import uuid4

import pytest

import rls_support as s

PREFIX = "casefix-"
KEY = "CASEFIXX"

#: Tables the request role can move a row on that something else already holds, and what holds it.
HELD_ELSEWHERE = {
    "core.edge": "the endpoint check (both ends in the tie's case)",
    "core.approval_request": "guard_approval_request (what is asked is fixed)",
    "core.assertion_embedding": "assertion_embedding_case (the case is copied from the claim)",
    "core.evidence_embedding": "evidence_embedding_case (the case is copied from the exhibit)",
    "comms.pgp_key": "guard_pgp_key (what gpg read is fixed)",
    "comms.pgp_key_acquisition": "guard_pgp_key_acquisition (record and labels fixed)",
    "comms.pgp_key_lookup": "guard_pgp_key_lookup (what was asked is fixed)",
    "ingest.lookup": "lookup_is_a_record (what was asked is fixed)",
    "ingest.lookup_batch": "guard_lookup_batch (the plan is fixed)",
    "ingest.lookup_result": "guard_lookup_result (kept as it came back)",
    "ingest.record": "record_request_guard (attached once, from quarantine)",
    "notify.jira_link": "guard_jira_link (names one work item on one case)",
}

#: How each row is filed in a case, by the owner. `{case}`, `{user}` and `{node}` are the case, the person
#: and a second entity of that case.
ROWS = {
    "core.selector": ("INSERT INTO core.selector (case_id, selector_type, raw_value, norm_value) "
                      "VALUES (%(case)s, 'EMAIL', 'moved@example.org', 'moved@example.org') RETURNING id"),
    "core.assumption": ("INSERT INTO core.assumption (case_id, statement, made_by) "
                        "VALUES (%(case)s, 'moved', %(user)s) RETURNING id"),
    "core.hypothesis": ("INSERT INTO core.hypothesis (case_id, statement, created_by) "
                        "VALUES (%(case)s, 'moved', %(user)s) RETURNING id"),
    "core.node_set": ("INSERT INTO core.node_set (case_id, name, created_by) "
                      "VALUES (%(case)s, 'moved', %(user)s) RETURNING id"),
    "core.tag": ("INSERT INTO core.tag (case_id, namespace, name) "
                 "VALUES (%(case)s, 'moved', 'moved') RETURNING id"),
    "analytics.projection": ("INSERT INTO analytics.projection (case_id, name, edge_types, created_by) "
                             "VALUES (%(case)s, 'moved', '{}', %(user)s) RETURNING id"),
    "comms.conversation": ("INSERT INTO comms.conversation (case_id, platform_key, provenance_class) "
                           "VALUES (%(case)s, 'XMPP', 'OPEN_GROUP') RETURNING id"),
    "comms.device_fingerprint": ("INSERT INTO comms.device_fingerprint (case_id, platform_key, fingerprint) "
                                 "VALUES (%(case)s, 'XMPP', 'moved') RETURNING id"),
    "comms.channel_binding": ("INSERT INTO comms.channel_binding (case_id, platform_key, observed_value, "
                              "created_by) VALUES (%(case)s, 'XMPP', 'moved@example.org', %(user)s) "
                              "RETURNING id"),
    "comms.contact_block": ("INSERT INTO comms.contact_block (case_id, source_ref, raw_text, raw_sha256, "
                            "block_fingerprint, parser_version, created_by) "
                            "VALUES (%(case)s, 'moved', 'moved', decode('00', 'hex'), 'moved', 'v1', %(user)s) "
                            "RETURNING id"),
    "notify.notification": ("INSERT INTO notify.notification (case_id, recipient_id, kind, subject, summary, "
                            "body, classification, compartments) "
                            "VALUES (%(case)s, %(user)s, 'moved', 'moved', 'moved', 'moved', 'AMBER', '{}') "
                            "RETURNING id"),
    "notify.case_route_block": ("INSERT INTO notify.case_route_block (case_id, channel, reason, blocked_by) "
                                "VALUES (%(case)s, 'JIRA', 'moved ' || gen_random_uuid(), %(user)s) RETURNING reason"),
}

#: The column that names a row, where the table has no `id`.
KEYED_BY = {"notify.case_route_block": "reason"}

#: Cleared before the cases go, in an order the keys allow.
DELETE_FIRST = ("notify.notification", "comms.contact_block", "comms.channel_binding", "core.selector", "core.assumption", "core.tag", "analytics.projection",
                "comms.device_fingerprint", "comms.conversation", "notify.case_route_block")


@pytest.fixture
def owner(monkeypatch):
    from noctornal_api.db import ASSUME_ROLE_ENV
    monkeypatch.setenv(ASSUME_ROLE_ENV, "1")
    conn = s.owner_conn()
    yield conn
    cases = ("(SELECT id FROM core.\"case\" WHERE owner_user_id IN "
             "(SELECT id FROM iam.app_user WHERE email LIKE %s))")
    pattern = (PREFIX + "%@noctornal.test",)
    conn.execute(f"DELETE FROM core.node_merge WHERE case_id IN {cases}", pattern)
    for table in DELETE_FIRST:
        conn.execute(f"DELETE FROM {table} WHERE case_id IN {cases}", pattern)
    s.cleanup(conn, PREFIX)
    conn.execute("DELETE FROM iam.compartment WHERE key = %s", (KEY,))
    conn.close()


def _world(owner):
    """A person read into a compartment, on a case that carries it and on one that does not, and a
    request-role connection bound to them."""
    s.register(owner, KEY)
    uid = s.user(owner, clearance="AMBER", compartments=(KEY,), prefix=PREFIX)
    held = s.case(owner, uid, classification="AMBER", compartments=(KEY,))
    plain = s.case(owner, uid, classification="AMBER")
    _session_id, raw = s.session(owner, uid)
    return uid, held, plain, s.app_conn(raw)


def _file(owner, table, uid, case_id):
    if table == "core.node":
        return s.node(owner, case_id, uid, f"moved {uuid4().hex[:6]}")
    if table == "core.node_merge":
        a = s.node(owner, case_id, uid, "merged away")
        b = s.node(owner, case_id, uid, "merged into")
        return owner.execute(
            "INSERT INTO core.node_merge (case_id, source_node_id, target_node_id, reason, merged_at, "
            "merged_by) VALUES (%s, %s, %s, 'moved', now(), %s) RETURNING id",
            (case_id, a, b, uid)).fetchone()[0]
    return owner.execute(ROWS[table], {"case": case_id, "user": uid}).fetchone()[0]


def _case_of(conn, table, row_id):
    key = KEYED_BY.get(table, "id")
    return conn.execute(f"SELECT case_id FROM {table} WHERE {key} = %s", (row_id,)).fetchone()[0]


FILED = ["core.node", "core.node_merge", *ROWS]


@s.GATED
@pytest.mark.parametrize("table", FILED)
def test_a_request_cannot_move_a_row_to_another_case(owner, table):
    import psycopg

    uid, held, plain, app = _world(owner)
    try:
        row_id = _file(owner, table, uid, held)
        with pytest.raises(psycopg.Error, match="may not change case"):
            app.execute(f"UPDATE {table} SET case_id = %s WHERE {KEYED_BY.get(table, 'id')} = %s",
                        (plain, row_id))
        app.rollback()
        assert _case_of(owner, table, row_id) == held
    finally:
        app.close()


@s.GATED
def test_a_tie_stays_held_by_the_endpoint_check(owner):
    import psycopg

    uid, held, plain, app = _world(owner)
    try:
        a, b = s.node(owner, held, uid, "end a"), s.node(owner, held, uid, "end b")
        tie = s.edge(owner, held, uid, a, b)
        with pytest.raises(psycopg.Error, match="spans cases"):
            app.execute("UPDATE core.edge SET case_id = %s WHERE id = %s", (plain, tie))
        app.rollback()
        assert _case_of(owner, "core.edge", tie) == held
    finally:
        app.close()


@s.GATED
def test_a_request_can_still_write_a_row_in_place_and_file_a_caseless_one(owner):
    uid, held, _plain, app = _world(owner)
    try:
        node = s.node(owner, held, uid, "in place")
        app.execute("UPDATE core.node SET label = 'renamed', case_id = case_id WHERE id = %s", (node,))
        app.commit()
        assert owner.execute("SELECT label FROM core.node WHERE id = %s", (node,)).fetchone()[0] == "renamed"
        # A tag with no case is given its first, which is what attaching from quarantine is for records.
        tag = owner.execute("INSERT INTO core.tag (namespace, name) VALUES ('moved', 'caseless') "
                            "RETURNING id").fetchone()[0]
        try:
            app.execute("UPDATE core.tag SET case_id = %s WHERE id = %s", (held, tag))
            app.commit()
            assert _case_of(owner, "core.tag", tag) == held
        finally:
            owner.execute("DELETE FROM core.tag WHERE id = %s", (tag,))
    finally:
        app.close()


@s.GATED
@pytest.mark.parametrize("table", ["core.node", "core.selector", "core.hypothesis"])
def test_the_owner_can_still_move_a_row(owner, table):
    uid, held, plain, app = _world(owner)
    app.close()
    row_id = _file(owner, table, uid, held)
    owner.execute(f"UPDATE {table} SET case_id = %s WHERE id = %s", (plain, row_id))
    assert _case_of(owner, table, row_id) == plain


@s.GATED
def test_the_system_role_can_still_move_a_row(owner):
    uid, held, plain, app = _world(owner)
    app.close()
    row_id = _file(owner, "core.selector", uid, held)
    owner.execute(f"SET ROLE {s.WORKER_ROLE}")
    try:
        owner.execute("UPDATE core.selector SET case_id = %s WHERE id = %s", (plain, row_id))
    finally:
        owner.execute("RESET ROLE")
    assert _case_of(owner, "core.selector", row_id) == plain


@s.GATED
def test_every_table_the_request_role_can_move_is_guarded_or_named(owner):
    """A table added later that the request role can write `case_id` on fails here until it carries the
    `case_kept` guard or is named in HELD_ELSEWHERE with the rule that holds it."""
    rows = owner.execute(
        """SELECT c.table_schema || '.' || c.table_name,
                  EXISTS (SELECT 1 FROM pg_trigger t
                           WHERE t.tgrelid = (quote_ident(c.table_schema) || '.' ||
                                              quote_ident(c.table_name))::regclass
                             AND NOT t.tgisinternal AND t.tgname = 'case_kept')
             FROM information_schema.columns c
             JOIN pg_class k ON k.relname = c.table_name
             JOIN pg_namespace n ON n.oid = k.relnamespace AND n.nspname = c.table_schema
            WHERE c.column_name = 'case_id' AND k.relkind IN ('r', 'p')
              AND has_column_privilege(%s, quote_ident(c.table_schema) || '.' ||
                                       quote_ident(c.table_name), c.column_name, 'UPDATE')""",
        (s.APP_ROLE,)).fetchall()
    assert rows, "the request role was expected to hold some case writes"
    unguarded = sorted(t for t, guarded in rows if not guarded and t not in HELD_ELSEWHERE)
    assert unguarded == []
    stale = sorted(t for t, guarded in rows if guarded and t in HELD_ELSEWHERE)
    assert stale == [], "named as held elsewhere, and guarded too"
