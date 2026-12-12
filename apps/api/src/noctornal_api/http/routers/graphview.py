"""Graph view endpoints: projections, ego networks, paths, metrics and saved layouts.

Everything is derived from a Projection so the parameters that produced a number travel with it:
a metric without its projection is meaningless (docs/03).
"""
from __future__ import annotations

import logging
import math
from datetime import datetime
from uuid import UUID, uuid4

import psycopg
from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field

from noctornal_api.http.deps import CurrentUser, get_conn, require, user_ceiling
from noctornal_api.http.errors import Problem, safe_detail
from noctornal_api.projections import (
    PRESETS,
    GraphService,
    PathSearchLimit,
    Projection,
    ProjectionError,
)

from noctornal_api.http.body_ceiling import raise_body_ceiling
from noctornal_api.http.limits import rate_limit
from noctornal_api.http.paging import page_limit

router = APIRouter(prefix="/cases/{case_id}/graph", tags=["graph-view"])
log = logging.getLogger("noctornal.graphview")


def _svc(conn: psycopg.Connection, user: CurrentUser, case_id: UUID) -> GraphService:
    # The projection is of one case, so the ceiling is asked for that case and a break-glass grant
    # scoped to it raises what is drawn.
    clearance, compartments = user_ceiling(conn, user.user_id, case_id=case_id)
    return GraphService(conn, clearance=clearance.name, compartments=compartments)


def _projection(case_id: UUID, preset: str, include_inferred: bool,
                min_confidence: str, as_of: datetime | None) -> Projection:
    if preset not in PRESETS:
        raise Problem(400, "Invalid request",
                      f"unknown preset {preset!r}; one of "
                      f"{', '.join(sorted(PRESETS))}")
    return Projection(case_id=case_id, preset=preset,
                      include_inferred=include_inferred,
                      min_confidence=min_confidence, as_of=as_of)


@router.get("/presets", response_model=dict)
def presets(
    case_id: UUID,
    _: CurrentUser = Depends(require("case.read")),
) -> dict:
    """The four projection presets, with the reason each exists: leadership differs between them,
    and that difference is a result in its own right."""
    return {
        "presets": [
            {"key": k, "label": v["label"], "description": v["description"],
             "edge_types": v["edge_types"]}
            for k, v in PRESETS.items()
        ]
    }


@router.get("", response_model=dict,
            dependencies=[Depends(rate_limit("graph.view"))])
def projected_graph(
    case_id: UUID,
    preset: str = Query("all"),
    include_inferred: bool = Query(False),
    min_confidence: str = Query("LOW"),
    as_of: datetime | None = Query(None),
    # le=5000 is a deliberate exception to the 1000 cap (CONVENTIONS.md): the sociogram draws the
    # whole projection, and the answer says `truncated` when it is cut.
    limit: int = page_limit(2000, 5000),
    user: CurrentUser = Depends(require("case.read")),
    conn: psycopg.Connection = Depends(get_conn),
) -> dict:
    p = _projection(case_id, preset, include_inferred, min_confidence, as_of)
    svc = _svc(conn, user, case_id)
    try:
        sub = svc.project(p, limit=limit)
        # docs/14 U2. Computed here and not inside project(), because ego,
        # path and metrics all call project() internally and would otherwise
        # each pay for two aggregates to answer a question nobody asked.
        withheld = svc.withheld(p)
    except ProjectionError as exc:
        raise Problem(400, "Invalid request", safe_detail(exc)) from exc
    return {
        "projection": sub.projection,
        "truncated": sub.truncated,
        # Absent entirely when the case discloses nothing -- "withheld:
        # false" would itself be an answer.
        **({"withheld": withheld.as_response()} if withheld.as_response() else {}),
        "nodes": [{**n, "id": str(n["id"])} for n in sub.nodes],
        "edges": [{**e, "id": str(e["id"]),
                   "src_node_id": str(e["src_node_id"]),
                   "dst_node_id": str(e["dst_node_id"])} for e in sub.edges],
    }


@router.get("/ego/{node_id}", response_model=dict,
            dependencies=[Depends(rate_limit("graph.view"))])
def ego(
    case_id: UUID, node_id: UUID,
    depth: int = Query(1, ge=1, le=4),
    preset: str = Query("all"),
    include_inferred: bool = Query(False),
    min_confidence: str = Query("LOW"),
    as_of: datetime | None = Query(None),
    user: CurrentUser = Depends(require("case.read")),
    conn: psycopg.Connection = Depends(get_conn),
) -> dict:
    p = _projection(case_id, preset, include_inferred, min_confidence, as_of)
    try:
        sub = _svc(conn, user, case_id).ego(p, node_id, depth)
    except ProjectionError as exc:
        # A centre the caller cannot see must not be distinguishable from one
        # that does not exist.
        raise Problem(404, "Not found", "node is not in this projection") from exc
    return {
        "projection": sub.projection,
        # True when the neighbourhood was cut at the most one view draws
        # (`NEIGHBOURHOOD_MAX_NODES`), the nearer entities kept.
        "truncated": sub.truncated,
        # Which bound cut it: "node_cap" (the entity bound, the nearer then the older kept) and/or
        # "row_cap" (one step reached more ties than it reads, so the entities kept at that step
        # are the oldest first and the newer ones at that distance are left out).
        "cut_by": sub.cut_by,
        "nodes": [{**n, "id": str(n["id"])} for n in sub.nodes],
        "edges": [{**e, "id": str(e["id"]),
                   "src_node_id": str(e["src_node_id"]),
                   "dst_node_id": str(e["dst_node_id"])} for e in sub.edges],
    }


@router.get("/path", response_model=dict,
            dependencies=[Depends(rate_limit("graph.view"))])
def path(
    case_id: UUID,
    src: UUID = Query(...),
    dst: UUID = Query(...),
    preset: str = Query("all"),
    include_inferred: bool = Query(False),
    min_confidence: str = Query("LOW"),
    user: CurrentUser = Depends(require("case.read")),
    conn: psycopg.Connection = Depends(get_conn),
) -> dict:
    """Shortest path between two entities — the shift-click interaction.
    Treated as undirected: "how are these two connected" does not care which
    way an edge points."""
    p = _projection(case_id, preset, include_inferred, min_confidence, None)
    try:
        found = _svc(conn, user, case_id).shortest_path(p, src, dst)
    except PathSearchLimit as exc:
        # Not "not connected": the search did not finish, and the console keeps that apart from an
        # answer that no path exists.
        raise Problem(422, "Search limit reached", safe_detail(exc)) from exc
    except ProjectionError as exc:
        raise Problem(404, "Not found", "both endpoints must be visible") from exc
    return {"projection": p.describe(),
            "path": [str(n) for n in found],
            "hops": max(0, len(found) - 1),
            "connected": bool(found)}


# Its own meter, `graph.metrics` (ratelimit.py): the console fetches it with every projection it
# draws, so sharing the `analytics.suite` budget would exhaust it in ordinary navigation.
@router.get("/metrics", response_model=dict,
            dependencies=[Depends(rate_limit("graph.metrics"))])
def metrics(
    case_id: UUID,
    preset: str = Query("all"),
    include_inferred: bool = Query(False),
    min_confidence: str = Query("LOW"),
    as_of: datetime | None = Query(None),
    user: CurrentUser = Depends(require("analytics.run")),
    conn: psycopg.Connection = Depends(get_conn),
) -> dict:
    """Degree, weighted/signed degree, clustering and k-core over the
    projection. Gated on analytics.run, and the projection parameters travel
    with the answer."""
    p = _projection(case_id, preset, include_inferred, min_confidence, as_of)
    try:
        return _svc(conn, user, case_id).metrics(p)
    except ProjectionError as exc:
        raise Problem(400, "Invalid request", safe_detail(exc)) from exc


# --- saved layout -------------------------------------------------------

class LayoutPosition(BaseModel):
    node_id: UUID
    # Finite only. JSON as Python parses it takes NaN, Infinity and 1e999 and double precision stores each,
    # but the response writes a non-finite float as null, which is not the float this model promises.
    x: float = Field(allow_inf_nan=False)
    y: float = Field(allow_inf_nan=False)
    is_pinned: bool = False


class LayoutBody(BaseModel):
    # Bounded, so one request cannot pin megabytes of JSON and drive an unbounded loop of INSERTs
    # behind a permission an ordinary analyst holds. 20k is far above the largest case this tool is
    # built for (docs/03 bands stop at 5k nodes).
    positions: list[LayoutPosition] = Field(max_length=20_000)


def _layout_projection_id(conn: psycopg.Connection, case_id: UUID,
                          user_id: UUID) -> UUID:
    """Layouts hang off analytics.projection. One row per case named
    '__layout__' backs the saved canvas, so an analyst's spatial memory
    survives a reload without needing the full projection-management UI
    (docs/06: people navigate these graphs spatially)."""
    # One atomic statement, not SELECT-then-INSERT: under UNIQUE (case_id, name) (migration 0026),
    # two concurrent first saves of a layout would leave the loser with an integrity error.
    return conn.execute(
        """INSERT INTO analytics.projection
               (id, case_id, name, edge_types, created_by)
           VALUES (%s, %s, '__layout__', '{}', %s)
           ON CONFLICT (case_id, name) DO UPDATE SET name = EXCLUDED.name
           RETURNING id""",
        (uuid4(), case_id, user_id),
    ).fetchone()[0]


@router.get("/layout", response_model=list[LayoutPosition])
def get_layout(
    case_id: UUID,
    user: CurrentUser = Depends(require("case.read")),
    conn: psycopg.Connection = Depends(get_conn),
) -> list[LayoutPosition]:
    row = conn.execute(
        """SELECT id FROM analytics.projection
            WHERE case_id = %s AND name = '__layout__'""",
        (case_id,),
    ).fetchone()
    if row is None:
        return []
    rows = conn.execute(
        """SELECT node_id, x, y, is_pinned FROM analytics.layout_position
            WHERE projection_id = %s""",
        (row[0],),
    ).fetchall()
    finite = [r for r in rows if math.isfinite(r[1]) and math.isfinite(r[2])]
    if len(finite) != len(rows):
        # Written before the model refused them. Left out, not zeroed: a made-up position would be saved
        # back as if the analyst had placed it. Saving that node again replaces the row.
        log.warning("layout of case %s: stored layout rows left out because a coordinate is not "
                    "finite: %d", case_id, len(rows) - len(finite))
    return [LayoutPosition(node_id=r[0], x=r[1], y=r[2], is_pinned=r[3])
            for r in finite]


@router.put("/layout", status_code=204,
            dependencies=[Depends(rate_limit("graph.view"))])
# 20,000 positions run past the default body ceiling.
@raise_body_ceiling(4 * 1024 * 1024, what="a saved layout")
def save_layout(
    case_id: UUID, body: LayoutBody,
    user: CurrentUser = Depends(require("graph.node.update")),
    conn: psycopg.Connection = Depends(get_conn),
):
    """Persist positions. Only nodes actually in this case are stored, so a
    crafted body cannot write rows referencing another case's nodes."""
    from fastapi import Response
    with conn.transaction():
        projection_id = _layout_projection_id(conn, case_id, user.user_id)
        valid = {r[0] for r in conn.execute(
            "SELECT id FROM core.node WHERE case_id = %s", (case_id,)
        ).fetchall()}
        # One batch, in the body's order, so a node named twice ends on its last position as it
        # did one statement at a time.
        rows = [(projection_id, pos.node_id, pos.x, pos.y, pos.is_pinned)
                for pos in body.positions if pos.node_id in valid]
        if rows:
            with conn.cursor() as cur:
                cur.executemany(
                    """INSERT INTO analytics.layout_position
                           (projection_id, node_id, x, y, is_pinned)
                       VALUES (%s, %s, %s, %s, %s)
                       ON CONFLICT (projection_id, node_id) DO UPDATE
                           SET x = EXCLUDED.x, y = EXCLUDED.y,
                               is_pinned = EXCLUDED.is_pinned""", rows)
    return Response(status_code=204)
