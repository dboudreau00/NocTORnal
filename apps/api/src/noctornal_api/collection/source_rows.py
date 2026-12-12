"""Reading a source row: the visibility predicates, the column list and the row shape (0163)."""
from __future__ import annotations

from uuid import UUID

import psycopg

from noctornal_api.collection.contract import (
    SourceRow,
)
from noctornal_api.collection.errors import (
    CollectionNotFound,
)

#: Every reader of a source that a caller may see: the ceiling on the source's own label and its
#: compartments (0163). `_SOURCE_VISIBLE` takes the clearance alone and fails closed on a
#: compartmented source (a reader that does not say which compartments it holds sees none of them);
#: `_SOURCE_VISIBLE_HELD` takes `held` as well, the reader's own compartments, and is the one to
#: use. A NULL clearance is the worker's and sees every source.
_SOURCE_VISIBLE = ("(%(clearance)s::core.tlp IS NULL "
                   "OR (s.classification <= %(clearance)s::core.tlp "
                   "AND cardinality(s.compartments) = 0))")

_SOURCE_VISIBLE_HELD = ("(%(clearance)s::core.tlp IS NULL "
                        "OR (s.classification <= %(clearance)s::core.tlp "
                        "AND s.compartments <@ %(held)s::text[]))")

_SOURCE_COLUMNS = (
    "s.id, s.kind::text, s.name, s.base_url, s.parser_key, "
    "s.classification::text, s.default_reliability::text, s.max_rps, "
    "s.is_active, s.collection_account_id, s.egress_profile_id, "
    "s.parser_config, s.blocked_reason, s.cursor_reset_at, s.compartments")

#: How many columns `_SOURCE_COLUMNS` selects: a query that selects more
#: after it indexes the rest from here.
_SOURCE_WIDTH = 15


def _held(compartments) -> list[str]:
    """The `held` parameter of `_SOURCE_VISIBLE_HELD`: a reader's own
    compartments, or none for a reader that gave none (fail closed)."""
    return sorted(compartments) if compartments else []


def _row_to_source(row) -> SourceRow:
    return SourceRow(
        id=row[0], kind=row[1], name=row[2], base_url=row[3],
        parser_key=row[4], classification=row[5],
        default_reliability=row[6], max_rps=float(row[7] or 1),
        is_active=bool(row[8]), collection_account_id=row[9],
        egress_profile_id=row[10], parser_config=dict(row[11] or {}),
        blocked_reason=row[12], cursor_reset_at=row[13],
        compartments=frozenset(row[14] or []))


def _source_row(conn: psycopg.Connection, source_id: UUID,
                clearance: str | None, compartments=None) -> SourceRow:
    """The source, or CollectionNotFound when it does not exist OR sits
    above the caller's ceiling or outside their compartments,
    indistinguishably."""
    row = conn.execute(
        f"SELECT {_SOURCE_COLUMNS} FROM collect.source s "
        f"WHERE s.id = %(id)s AND {_SOURCE_VISIBLE_HELD}",
        {"id": source_id, "clearance": clearance,
         "held": _held(compartments)}).fetchone()
    if row is None:
        raise CollectionNotFound(
            "no such source, or it is above your clearance")
    return _row_to_source(row)
