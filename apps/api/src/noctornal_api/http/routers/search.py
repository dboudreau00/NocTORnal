"""Search and selector lookup, scoped to a case and filtered by the caller's own labels.

An element may be classified above its case, so case-level authorization alone would leak labels
and titles. Each kind keeps the permission it has everywhere else: `case.read` for nodes,
`evidence.read` for evidence, global `collection.read` for documents; a kind the caller may not see
is named in `omitted` rather than silently absent. Searches match word starts, fragments of names
and file names, and an entity's selectors (the hit's `via`); `curation.py` says how and why. The
Search pane reads `/search/nodes`, `/search/evidence`, `/search/documents` and
`/search/assertions`; `/search/selectors` serves the command palette, and `with_total=true` adds
how many matched.
"""
from __future__ import annotations

from uuid import UUID

import psycopg
from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field

from noctornal_api.curation import SearchService
from noctornal_api.http.deps import (
    CurrentUser,
    effective_labels,
    get_conn,
    require,
    user_ceiling,
)
from noctornal_api.http.element_gate import gate_element
from noctornal_api.http.errors import Problem
from noctornal_api.http.limits import rate_limit
from noctornal_api.http.paging import page_limit
from noctornal_api.security.access import AccessResolutionError, evaluate
from noctornal_api.selectors import SelectorStore
from noctornal_api.stores import PgAccessResolver

router = APIRouter(prefix="/cases/{case_id}", tags=["search"])


class SelectorViaOut(BaseModel):
    """Which selector put an entity in the results. `value` is the selector as observed;
    `merged_from` names the merged record that holds it when that is not the entity itself."""
    selector_type: str
    value: str
    exact: bool
    more: int
    merged_from: str | None = None


class HitOut(BaseModel):
    """A search hit, with what explains why it is here.

    `merged_name`: the label of a record merged into this entity whose name matched when the
    entity's own did not, or matched less well. `attribute`: the key of the entity's own attribute
    that matched, when its name did not and neither `via` nor `merged_name` is set. `node_type`
    (null for an exhibit), `classification` and `in_label` (the hit's own name or title matched)
    draw a type chip, a TLP chip and the reason. `attributes` and `label_part` explain a query no
    single part holds: the keys whose values hold the words the name does not, and whether the
    name holds any. Each is null, empty or false otherwise."""
    id: str
    label: str
    rank: float
    via: SelectorViaOut | None = None
    merged_name: str | None = None
    attribute: str | None = None
    node_type: str | None = None
    classification: str | None = None
    in_label: bool = False
    attributes: list[str] = []
    label_part: bool = False


class HitPage(BaseModel):
    """`with_total=true`: the capped hits and how many matched, so a caller can say "showing 50 of
    73". `total` counts only rows the caller may see. The bare list stays the default because it
    is the documented shape every existing client reads."""
    hits: list[HitOut]
    total: int
    limit: int


def _hit_out(h) -> HitOut:
    via = None
    if h.via is not None:
        via = SelectorViaOut(**h.via.as_dict())
    return HitOut(id=str(h.id), label=h.label, rank=h.rank, via=via,
                  merged_name=h.merged_name, attribute=h.attribute,
                  node_type=h.node_type, classification=h.classification,
                  in_label=h.in_label, attributes=list(h.attributes),
                  label_part=h.label_part)


def _page_out(page, limit: int, with_total: bool) -> list[HitOut] | HitPage:
    hits = [_hit_out(h) for h in page.hits]
    if with_total:
        return HitPage(hits=hits, total=page.total, limit=limit)
    return hits


#: Longer than any selector an analyst pastes (an SSH public key is under 800 characters).
#: Fragment matching costs about one trigram lookup per character of the query, so an unbounded
#: query is an unbounded index scan, 120 times a minute under the `search` meter.
MAX_QUERY = 1024


_WITH_TOTAL = Query(
    False, description="Wrap the hits as {hits, total, limit} so a capped "
    "list can say how many matched in all.")


def _allowed_on_case(conn, user: CurrentUser, case_id: UUID,
                     permission_key: str) -> bool:
    """The five-part gate as a QUESTION rather than a refusal.

    `authorize_object` raises and audits an AUTHZ_DENIED; that is right
    for a route whose whole answer is one permission, and wrong for a
    combined search that legitimately returns the kinds a caller may see
    and names the ones they may not. Resolution failures answer False,
    which fails closed exactly as the raising form does.
    """
    try:
        eff_cls, eff_comp = effective_labels(conn, case_id)
        ctx = PgAccessResolver(conn).resolve(
            user_id=user.user_id, case_id=case_id,
            permission_key=permission_key,
            object_classification=eff_cls, object_compartments=eff_comp,
            mfa_satisfied_at=user.session_mfa_at,
            # A question, not an access: the request it serves was counted at its own gate.
            count_use=False)
    except AccessResolutionError:
        return False
    return evaluate(ctx).allowed


def _holds_global(conn, user: CurrentUser, permission_key: str) -> bool:
    """`require_global` as a question. Deliberately answers False for a
    permission flagged `requires_step_up`, whatever the session's
    freshness: nothing here needs one, and a helper that could quietly
    grant a step-up verb without the challenge is a helper somebody will
    reuse."""
    return conn.execute(
        """SELECT 1
             FROM iam.user_role ur
             JOIN iam.role_permission rp ON rp.role_key = ur.role_key
             JOIN iam.permission p ON p.key = rp.permission_key
             JOIN iam.app_user u ON u.id = ur.user_id
            WHERE ur.user_id = %s AND rp.permission_key = %s
              AND u.is_active AND NOT p.requires_step_up
            LIMIT 1""",
        (user.user_id, permission_key)).fetchone() is not None


@router.get("/search", response_model=dict,
            dependencies=[Depends(rate_limit("search"))])
def search_all(
    case_id: UUID,
    q: str = Query(..., min_length=1, max_length=MAX_QUERY),
    limit: int = page_limit(50, 200),
    user: CurrentUser = Depends(require("case.read")),
    conn: psycopg.Connection = Depends(get_conn),
) -> dict:
    """Nodes, evidence and collected documents, ranked together.

    Documents are filtered by the caller's own ceiling and included only when the caller holds the
    global `collection.read` that `/collection/documents` demands; otherwise `omitted.documents`
    says so. Evidence likewise needs `evidence.read` on the case; nodes need `case.read`, the gate
    above.
    """
    # No `case_id=`: this search's documents are every source's, not this case's, so a break-glass
    # grant on this case must not raise them. The per-kind node and evidence routes the console
    # uses read only this case and do.
    clearance, compartments = user_ceiling(conn, user.user_id)
    omitted: dict[str, str] = {}
    with_evidence = _allowed_on_case(conn, user, case_id, "evidence.read")
    if not with_evidence:
        omitted["evidence"] = "missing evidence.read on this case"
    with_documents = _holds_global(conn, user, "collection.read")
    if not with_documents:
        omitted["documents"] = "missing global collection.read"
    found = SearchService(conn).search_all(
        case_id=case_id, query=q, limit=limit,
        clearance=clearance.name, compartments=compartments,
        include_evidence=with_evidence, include_documents=with_documents)
    hits, totals = found["hits"], found["totals"]
    return {"hits": hits, "count": len(hits),
            "total": sum(totals.values()), "totals": totals,
            "omitted": omitted,
            "note": ("Documents are every source's, not this case's: a "
                     "collected post hangs off a source and is material in "
                     "however many cases cite it. A kind listed in "
                     "`omitted` was not searched, which is not the same as "
                     "having no matches. `count` is how many hits are "
                     "listed; `total` is how many matched, so a `count` "
                     "below `total` means the list was capped at `limit`.")}


# docs/05: "hard limits on export and search". Search is the shape a
# bulk-read of a case file takes, so the limit is about what leaves as much
# as about what the server spends.
@router.get("/search/nodes", response_model=list[HitOut] | HitPage,
            dependencies=[Depends(rate_limit("search"))])
def search_nodes(
    case_id: UUID,
    q: str = Query(..., min_length=1, max_length=MAX_QUERY),
    limit: int = page_limit(50, 200),
    with_total: bool = _WITH_TOTAL,
    user: CurrentUser = Depends(require("case.read")),
    conn: psycopg.Connection = Depends(get_conn),
) -> list[HitOut] | HitPage:
    """Entities by word start over name and attributes, by any fragment of
    the name, or by a selector attributed to them (reported as `via`).
    Filtered by the caller's own clearance and compartments; a selector is
    matched only through a node the caller may see."""
    clearance, compartments = user_ceiling(conn, user.user_id, case_id=case_id)
    page = SearchService(conn).node_page(
        case_id=case_id, query=q, limit=limit,
        clearance=clearance.name, compartments=compartments,
    )
    return _page_out(page, limit, with_total)


@router.get("/search/selectors", response_model=list[HitOut] | HitPage,
            dependencies=[Depends(rate_limit("search"))])
def search_selectors(
    case_id: UUID,
    q: str = Query(..., min_length=1, max_length=MAX_QUERY),
    limit: int = page_limit(50, 200),
    with_total: bool = _WITH_TOTAL,
    user: CurrentUser = Depends(require("case.read")),
    conn: psycopg.Connection = Depends(get_conn),
) -> list[HitOut] | HitPage:
    """Only the entities a selector matched, each with its `via`: the
    command palette's lookup, which matches names in memory and cannot see
    the selector table. Same gate as `/search/nodes`."""
    # Case-scoped like `/search/nodes`, so a break-glass grant on this case raises both or neither
    # and the palette finds what the Search pane finds. It reads only this case's rows
    # (selector_page takes case_id), unlike the combined `/search`, whose documents are every
    # source's.
    clearance, compartments = user_ceiling(conn, user.user_id, case_id=case_id)
    page = SearchService(conn).selector_page(
        case_id=case_id, query=q, limit=limit,
        clearance=clearance.name, compartments=compartments,
    )
    return _page_out(page, limit, with_total)


@router.get("/search/evidence", response_model=list[HitOut] | HitPage,
            dependencies=[Depends(rate_limit("search"))])
def search_evidence(
    case_id: UUID,
    q: str = Query(..., min_length=1, max_length=MAX_QUERY),
    limit: int = page_limit(50, 200),
    with_total: bool = _WITH_TOTAL,
    user: CurrentUser = Depends(require("evidence.read")),
    conn: psycopg.Connection = Depends(get_conn),
) -> list[HitOut] | HitPage:
    """Exhibits by word start over title, description and extracted text,
    or by any fragment of the title."""
    clearance, compartments = user_ceiling(conn, user.user_id, case_id=case_id)
    page = SearchService(conn).evidence_page(
        case_id=case_id, query=q, limit=limit,
        clearance=clearance.name, compartments=compartments,
    )
    return _page_out(page, limit, with_total)


def _roles_holding(conn, permission_key: str) -> str:
    """"Analyst, Lead investigator or Reviewer": the names of the roles
    that hold a permission, read from `iam.role_permission` so that a
    sentence naming them cannot drift from the grants."""
    names = [r[0] for r in conn.execute(
        """SELECT r.display_name FROM iam.role_permission rp
             JOIN iam.role r ON r.key = rp.role_key
            WHERE rp.permission_key = %s AND r.key <> 'SERVICE'
            ORDER BY r.display_name""", (permission_key,)).fetchall()]
    if len(names) < 2:
        return names[0] if names else "no role"
    return ", ".join(names[:-1]) + " or " + names[-1]


class DocumentHitOut(BaseModel):
    """A collected document as a Search hit. No `external_url`: the pane
    draws no link to a forum, because opening one from an analyst's own
    browser is the visit the collector exists to make instead."""
    id: str
    label: str
    excerpt: str | None = None
    source_name: str | None = None
    posted_at: str | None = None
    author_handle: str | None = None
    classification: str | None = None
    #: The document's compartments: only a reader holding every one of them is shown the hit, so
    #: they are the reader's keys.
    compartments: list[str] = Field(default_factory=list)
    rank: float


class DocumentPage(BaseModel):
    """`not_searched` says why the list is empty when the caller may not read collected
    documents, which is not the same answer as "none matched"."""
    hits: list[DocumentHitOut]
    total: int
    limit: int
    not_searched: str | None = None


@router.get("/search/documents", response_model=DocumentPage,
            dependencies=[Depends(rate_limit("search"))])
def search_documents(
    case_id: UUID,
    q: str = Query(..., min_length=1, max_length=MAX_QUERY),
    limit: int = page_limit(50, 200),
    user: CurrentUser = Depends(require("case.read")),
    conn: psycopg.Connection = Depends(get_conn),
) -> DocumentPage:
    """Collected documents, the Search pane's third column, with its own total and "show more".

    Read at the caller's case-less ceiling: a document hangs off a source that any number of cases
    cite, so a break-glass grant on this case must not raise it. A caller without the global
    `collection.read` that `/collection/documents` demands is answered, not refused, with
    `not_searched` naming the roles that read them: the question is asked on every search, and a
    refusal would be an audited AUTHZ_DENIED each time an analyst typed a query."""
    if not _holds_global(conn, user, "collection.read"):
        return DocumentPage(
            hits=[], total=0, limit=limit,
            not_searched=("Collected documents were not searched: reading "
                          "them comes with the "
                          + _roles_holding(conn, "collection.read")
                          + " role, held across the deployment, and your "
                          "account holds none of them. An administrator "
                          "grants it."))
    # And the reader's compartments, case-less as the clearance is: a capture into a
    # compartmented case carries its keys.
    clearance, held = user_ceiling(conn, user.user_id)
    rows, total = SearchService(conn).document_page(
        query=q, limit=limit, clearance=clearance.name, compartments=held)
    return DocumentPage(
        hits=[DocumentHitOut(
            id=r["id"], label=r["label"], excerpt=r["excerpt"],
            source_name=r["source_name"], posted_at=r["posted_at"],
            author_handle=r["author_handle"],
            classification=r["classification"],
            compartments=r["compartments"], rank=r["rank"])
            for r in rows],
        total=total, limit=limit)


class AssertionHitOut(BaseModel):
    """A live claim as a Search hit, with the element it holds up. `src_node_id` is a tie's
    source, so the console can fetch a tie beyond the first page it holds."""
    id: str
    element_kind: str
    element_id: str
    element_label: str
    edge_type: str | None = None
    src_node_id: str | None = None
    classification: str
    rationale: str | None = None
    grading: str
    confidence: str
    basis: str
    exhibit_title: str | None = None
    external_ref: str | None = None
    matched_in: str
    rank: float


class AssertionPage(BaseModel):
    hits: list[AssertionHitOut]
    total: int
    limit: int


@router.get("/search/assertions", response_model=AssertionPage,
            dependencies=[Depends(rate_limit("search"))])
def search_assertions(
    case_id: UUID,
    q: str = Query(..., min_length=1, max_length=MAX_QUERY),
    limit: int = page_limit(50, 200),
    user: CurrentUser = Depends(require("case.read")),
    conn: psycopg.Connection = Depends(get_conn),
) -> AssertionPage:
    """Live claims by their rationale, reference, claimed value, cited
    exhibit's title, or exact grading ("C3"). Gated as the inspector's
    assertion list: `case.read`, the case-scoped ceiling on the element,
    and the exhibit's title only under `evidence.read` on the case."""
    clearance, compartments = user_ceiling(conn, user.user_id, case_id=case_id)
    hits, total = SearchService(conn).assertion_page(
        case_id=case_id, query=q, limit=limit,
        clearance=clearance.name, compartments=compartments,
        may_see_exhibits=_allowed_on_case(conn, user, case_id, "evidence.read"))
    return AssertionPage(
        hits=[AssertionHitOut(
            id=str(h.id), element_kind=h.element_kind,
            element_id=str(h.element_id), element_label=h.element_label,
            edge_type=h.edge_type,
            src_node_id=str(h.src_node_id) if h.src_node_id else None,
            classification=h.classification, rationale=h.rationale,
            grading=h.grading, confidence=h.confidence, basis=h.basis,
            exhibit_title=h.exhibit_title, external_ref=h.external_ref,
            matched_in=h.matched_in, rank=h.rank)
            for h in hits],
        total=total, limit=limit)


class SelectorOut(BaseModel):
    id: str
    selector_type: str
    raw_value: str
    norm_value: str
    node_id: str | None
    observation_cnt: int


def _sel_out(row) -> SelectorOut:
    return SelectorOut(
        id=str(row.id), selector_type=row.selector_type, raw_value=row.raw_value,
        norm_value=row.norm_value,
        node_id=str(row.node_id) if row.node_id else None,
        observation_cnt=row.observation_cnt,
    )


@router.get("/selectors", response_model=SelectorOut | None)
def find_selector(
    case_id: UUID,
    selector_type: str = Query(...),
    value: str = Query(...),
    user: CurrentUser = Depends(require("case.read")),
    conn: psycopg.Connection = Depends(get_conn),
) -> SelectorOut | None:
    """Exact-match selector lookup. The query value is normalised the same way it was stored, so
    callers need not know the canonical form.

    A selector row above the caller, or attributed to a node the caller cannot see, is withheld:
    the selector is an observable about that node. The answer is the strictest row the caller may
    read, so a value held only above them reads as none, as `POST /selectors` leaves it: their own
    sighting is a row of their own, so a read after a post finds it either way."""
    clearance, compartments = user_ceiling(conn, user.user_id, case_id=case_id)
    row = SelectorStore(conn).find_for_reader(
        case_id=case_id, selector_type=selector_type, raw_value=value,
        clearance=clearance.name, compartments=compartments)
    return _sel_out(row) if row is not None else None


class RecordSelectorBody(BaseModel):
    selector_type: str
    raw_value: str
    node_id: UUID | None = None


@router.post("/selectors", response_model=SelectorOut, status_code=201)
def record_selector(
    case_id: UUID, body: RecordSelectorBody,
    user: CurrentUser = Depends(require("graph.node.update")),
    conn: psycopg.Connection = Depends(get_conn),
) -> SelectorOut:
    """Record one observation of a selector.

    The index is keyed by labels (migration 0134), so a value held only above the caller is not
    among the rows they can read and their sighting is a row of their own: a repeat post counts on
    the same id, a read finds it, a second entity of the value is told of the first, and the id is
    a real row a merge may cite. So the route is no membership oracle, as `find_selector` is not.
    A named entity is gated at its own labels first, with the same 400 for one that is missing, in
    another case or above the caller."""
    if body.node_id is not None:
        # The refusal this route has always given for a node that is not this
        # case's to name, one sentence for missing, another case's and above
        # the caller (the 400 `SelectorStore` raises, which row security made
        # the answer for a hidden node already).
        try:
            gate_element(conn, user, case_id=case_id, kind="node",
                         element_id=body.node_id,
                         permission_key="graph.node.update",
                         missing_detail="node_id does not belong to this case")
        except Problem as exc:
            if exc.status != 404:
                raise
            raise Problem(400, "Invalid request", exc.detail) from None
    clearance, held = user_ceiling(conn, user.user_id, case_id=case_id)
    row, _norm = SelectorStore(conn).record_for_reader(
        case_id=case_id, selector_type=body.selector_type,
        raw_value=body.raw_value, node_id=body.node_id,
        clearance=clearance.name, compartments=held,
    )
    return _sel_out(row)
