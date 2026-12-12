"""Evidence endpoints: upload (WORM), download, integrity check, custody
log, and linking to graph elements.

Element-level authorization: an exhibit may be classified more restrictively
than its case, so these handlers gate on the EVIDENCE row's own
classification/compartments via authorize_object — one complete five-part
decision against the right object.
"""
from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
from uuid import UUID

import psycopg
from fastapi import APIRouter, Depends, File, Form, Query, Request, Response, UploadFile
from pydantic import BaseModel

from noctornal_api import evidence as _evidence
from noctornal_api.config import EVIDENCE_CAP_ENV, cap_is_declared, declared_cap
from noctornal_api.deception import defang_text
from noctornal_api.evidence import (
    DEFAULT_RETENTION,
    EvidenceService,
    EvidenceStorage,
    NotProducible,
    ProductionRefused,
    lock_short_before,
    lock_target,
)
from noctornal_api.db import SystemPurpose, bind_ticket, system_connection
from noctornal_api.http.deps import (
    CurrentUser,
    audit_auth_event,
    authorize_object,
    check_writable_labels,
    counted_at_case_gate,
    current_user,
    effective_labels,
    get_conn,
    holds_global,
    require,
    user_ceiling,
)
from noctornal_api.http.body_ceiling import credential_in_body
from noctornal_api.http.element_gate import authorize_element, facts_or_phantom
from noctornal_api.http.errors import Problem, safe_detail
from noctornal_api.http.limits import BodyCappedRoute, body_cap, rate_limit
# The Lab's own door policy for the sample origin, shared by the exhibit production so that origin
# keeps one: the address meter, the peer hash and the ticket body's bound.
from noctornal_api.http.paging import page_limit, page_offset
from noctornal_api.http.routers.samples import (
    _TICKET_BODY_CAP,
    _ip_hash,
    _meter_download,
)
from noctornal_api.samples import SampleError, origin_split
from noctornal_api.security.access import (
    CHECK_STEP_UP,
    AccessResolutionError,
    Tlp,
    evaluate,
    tlp_from_name,
)
from noctornal_api.stores import PgAccessResolver
from noctornal_api.wording import count_of

# `route_class=BodyCappedRoute` is what makes the `@body_cap` marker on
# `upload` do anything: the class wraps the ASGI receive that FastAPI's
# multipart parser reads through, and only for endpoints that carry the
# marker. Every other route on this router is untouched by it.
router = APIRouter(prefix="/cases/{case_id}/evidence", tags=["evidence"],
                   route_class=BodyCappedRoute)

#: Declared by NOCTORNAL_MAX_EVIDENCE_BYTES (`config.declared_cap`), 256 MiB when a development
#: deployment leaves it unset; a production boot refuses without it, as the number is a permanent
#: commitment the deployment must take (docs/08, "Exhibit size policy"). It bounds storage, since
#: every exhibit is kept under a COMPLIANCE lock no credential can shorten, and memory, since
#: `EvidenceService.ingest` holds the exhibit whole and reads it back to verify.
MAX_EVIDENCE_BYTES = declared_cap(EVIDENCE_CAP_ENV)


def _svc(conn: psycopg.Connection) -> EvidenceService:
    return EvidenceService(conn, EvidenceStorage())


#: One sentence for an exhibit that is missing, in another case or above the
#: caller's labels.
EXHIBIT_MISSING = "evidence does not exist in this case"


def _authorize_exhibit(
    conn: psycopg.Connection, user: CurrentUser, case_id: UUID,
    evidence_id: UUID, permission_key: str,
) -> None:
    """Authorize an exhibit, deciding access before revealing existence.

    A caller who fails the case gate gets the same 403 whether or not the exhibit id is real. Once
    it passes, the exhibit's own labels apply on top; an exhibit above the caller's labels answers
    as a missing one, the same 404 and sentence (`element_gate.authorize_element`), with its
    AUTHZ_DENIED row still written, and an id that names no exhibit of the case is gated at the
    phantom's labels, so it costs and records the same (decision 230).
    """
    authorize_object(conn, user, case_id=case_id, permission_key=permission_key)
    # The element's case and labels as facts (`element_gate.facts_or_phantom`), so the gate below
    # decides, and audits, an element above the caller's labels rather than row-level security
    # hiding it. Content is read only after the gate.
    facts = facts_or_phantom(conn, "evidence", evidence_id, case_id=case_id)
    # The second gate: one open is one use of a break-glass grant, not one per gate.
    authorize_element(conn, user, case_id=case_id, permission_key=permission_key,
                      classification=facts.classification,
                      compartments=facts.compartments,
                      missing_detail=EXHIBIT_MISSING, absent=facts.absent)


#: What a stale sign-in is told when it is the ONLY thing between a caller
#: and an export: the words `routers/reports.py` uses for the same gate, so
#: the console recognises one sentence for both.
STEP_UP_DETAIL = ("re-authenticate with your second factor before "
                  "performing this operation")


def _authorize_export(conn: psycopg.Connection, user: CurrentUser,
                      case_id: UUID, evidence_id: UUID) -> None:
    """`_authorize_exhibit(..., "evidence.export")`, except that a sign-in which is the only thing
    missing is told so.

    `authorize_object` answers a stale sign-in with "missing permission", which a holder of the
    step-up `evidence.export` would misread. As in `reports._require_export`, it is one five-part
    decision, reworded only when step-up freshness is the sole failed check. Case first, exhibit
    second, as `_authorize_exhibit` orders them, and one export is one break-glass use: the
    exhibit's gate counts only when the case's did not (`counted_at_case_gate`)."""
    def gate(classification=None, compartments=frozenset(), *,
             count_use: bool = True) -> None:
        eff_cls, eff_comp = effective_labels(conn, case_id, classification,
                                             compartments)
        decision = evaluate(PgAccessResolver(conn).resolve(
            user_id=user.user_id, case_id=case_id,
            permission_key="evidence.export",
            object_classification=eff_cls, object_compartments=eff_comp,
            mfa_satisfied_at=user.session_mfa_at, count_use=count_use))
        if decision.allowed:
            return
        if decision.failed_checks == (CHECK_STEP_UP,):
            # The row `authorize_object` would have written, case included.
            audit_auth_event(conn, "AUTHZ_DENIED", user.user_id, case_id,
                             {"permission": "evidence.export",
                              "failed_checks": list(decision.failed_checks)})
            raise Problem(403, "Forbidden", STEP_UP_DETAIL)
        # Reached only on a refusal, which records no use; the flag rides
        # along so this call can never be the one that counts twice.
        authorize_object(conn, user, case_id=case_id,
                         permission_key="evidence.export", count_use=count_use,
                         classification=classification, compartments=compartments)

    gate()
    # The element's case and labels as facts (`element_gate.facts_or_phantom`), so the gate below
    # decides, and audits, an element above the caller's labels, and an id that names no exhibit of
    # the case at the phantom's labels (decision 230). Content is read only after the gate.
    facts = facts_or_phantom(conn, "evidence", evidence_id, case_id=case_id)
    # The case's gate has passed, step-up included, so a refusal here is the
    # exhibit's labels: answered as a missing exhibit, as `_authorize_exhibit`
    # answers it.
    try:
        gate(facts.classification, facts.compartments,
             count_use=not counted_at_case_gate(conn, user, case_id))
    except Problem as exc:
        if exc.status != 403:
            raise
        raise Problem(404, "Not found", EXHIBIT_MISSING) from None
    if facts.absent:
        raise Problem(404, "Not found", EXHIBIT_MISSING)


#: Why a hostile exhibit's bytes are refused here, in the words the console shows beside it; the
#: card's production control serves them from the sample origin instead.
HOSTILE_DETAIL = (
    "this exhibit is attacker-authored markup (an email, a captured page or "
    "a HAR), and its bytes are never served from the application origin. "
    "Produce it from its card instead: the separate sample origin serves it "
    "in a password-protected archive and writes the EXPORTED custody entry.")


class IngestOut(BaseModel):
    evidence_id: str
    sha256: str
    deduplicated: bool


#: Bounds on the typed provenance fields: room for a paragraph of
#: description or a long URL, small enough that a custody row stays a row.
_DESCRIPTION_MAX = 4000
_SOURCE_MAX = 2000
_AUTHORITY_MAX = 200
#: How far ahead of this server's clock a stated acquisition time may run
#: (a workstation clock a little fast) before it is refused as the future.
_CLOCK_SKEW = timedelta(minutes=5)


def _known_classification(classification: str) -> None:
    """An unknown classification is the caller's mistake, said as one before anything else is
    read; `check_writable_labels` would refuse it with a 403, as if a permission were missing."""
    try:
        tlp_from_name(classification)
    except AccessResolutionError:
        raise Problem(400, "Invalid request",
                      f"unknown classification {classification!r}: it must "
                      f"be one of {', '.join(Tlp.__members__)}") from None


def _provenance(method: str, description: str | None, source_url: str | None,
                acquired_at: str | None, authority_ref: str | None,
                *, now: datetime | None = None) -> dict:
    """The upload form's provenance fields, checked and normalised.

    Blank means not given. A time with no offset is UTC, the zone every
    time in the console is shown and entered in. Raises the 400 the form
    shows beside itself."""
    def text(value: str | None, limit: int, name: str) -> str | None:
        value = (value or "").strip()
        if len(value) > limit:
            raise Problem(400, "Invalid request",
                          f"{name} is longer than {limit} characters")
        return value or None

    out: dict = {
        "description": text(description, _DESCRIPTION_MAX, "the description"),
        "source_url": text(source_url, _SOURCE_MAX, "the source"),
        "authority_ref": text(authority_ref, _AUTHORITY_MAX,
                              "the authority reference"),
        "acquired_at": None,
    }
    raw = (acquired_at or "").strip()
    if raw:
        try:
            when = datetime.fromisoformat(raw)
        except ValueError:
            raise Problem(400, "Invalid request",
                          f"acquired_at {raw!r} is not a date and time. Give "
                          "it as ISO 8601 in UTC, for example "
                          "2026-09-17T15:18:00Z.") from None
        if when.tzinfo is None:
            when = when.replace(tzinfo=timezone.utc)
        current = now or datetime.now(timezone.utc)
        if when > current + _CLOCK_SKEW:
            raise Problem(400, "Invalid request",
                          "acquired_at is in the future. It is when the "
                          "material was obtained, in UTC; leave it out for "
                          "material obtained just now.")
        out["acquired_at"] = when
    if method == "LEGAL" and not out["authority_ref"]:
        raise Problem(400, "Invalid request",
                      "a legal process acquisition needs its authority "
                      "reference: the warrant, production order or other "
                      "instrument the material was obtained under.")
    return out


# Every ingest writes to object-locked WORM storage. Those bytes cannot be
# deleted before their retention expires, so an upload loop is a permanent
# storage commitment nobody can undo — a limit here is about cost that
# cannot be reclaimed, not about CPU.
@router.post("", response_model=IngestOut, status_code=201,
             dependencies=[Depends(rate_limit("evidence.ingest"))])
@body_cap(lambda: MAX_EVIDENCE_BYTES, what="an evidence upload")
async def upload(
    case_id: UUID,
    file: UploadFile = File(...),
    title: str = Form(...),
    acquisition_method: str = Form("MANUAL_UPLOAD"),
    classification: str = Form("AMBER"),
    description: str | None = Form(None),
    source_url: str | None = Form(None),
    acquired_at: str | None = Form(None),
    authority_ref: str | None = Form(None),
    user: CurrentUser = Depends(require("evidence.upload")),
    conn: psycopg.Connection = Depends(get_conn),
) -> IngestOut:
    """Lodge an exhibit. The request body is capped at `MAX_EVIDENCE_BYTES`.

    `BodyCappedRoute` enforces the cap on the bytes as they arrive, since FastAPI parses the form
    before the handler runs; the 413 states the cap and nothing is stored. `acquired_at` is when the
    material was obtained (ISO 8601, UTC when it has no offset; receipt when left out), and
    `authority_ref` is required for a legal-process acquisition. Both are checked before a byte is
    stored.
    """
    _known_classification(classification)
    provenance = _provenance(acquisition_method, description, source_url,
                             acquired_at, authority_ref)
    data = await file.read()
    if not data:
        raise Problem(400, "Invalid request", "empty upload")
    check_writable_labels(conn, user, classification=classification)
    res = _svc(conn).ingest(
        case_id=case_id, title=title,
        media_type=file.content_type or "application/octet-stream",
        data=data, acquired_by=user.user_id,
        acquisition_method=acquisition_method, classification=classification,
        # Bytes of an exhibit above the uploader are lodged as their own exhibit, never
        # deduplicated onto the hidden one.
        reader_ceiling=user_ceiling(conn, user.user_id, case_id=case_id),
        filename=file.filename,
        **provenance,
    )
    return IngestOut(evidence_id=str(res.evidence_id), sha256=res.sha256_hex,
                     deduplicated=res.deduplicated)


@router.get("/policy", response_model=dict)
def size_policy(case_id: UUID,
                user: CurrentUser = Depends(current_user)) -> dict:
    """What this deployment accepts as one exhibit, so the console can say so before a 413.

    The cap is the deployment's, so any signed-in account may read it and the case in the path is
    not consulted. `max_bytes` is the constant `upload` enforces, so the two cannot disagree.
    """
    return {
        "max_bytes": MAX_EVIDENCE_BYTES,
        "declared": cap_is_declared(EVIDENCE_CAP_ENV),
        # The storage lock's length, counted from lodging (the server's receipt), not the stated
        # acquisition time. That is the shortest lock: it runs to the case's retention date when
        # that is later, at lodging and whenever the date is extended, but never more than
        # `lock_horizon_days` ahead in one step. An exhibit whose lock still ends first says so
        # (`lock_short_of_case`), and the pane offers to lengthen it.
        "lock_days": DEFAULT_RETENTION.days,
        "lock_follows_case_retention": True,
        # Read from the module when asked, as `lock_target` reads it, so
        # the policy states the horizon the locks are actually set by.
        "lock_horizon_days": _evidence.LOCK_HORIZON.days,
        "notice": (
            "Every accepted byte is written once under an object lock that "
            "runs to the case's retention date, and for at least "
            f"{count_of(DEFAULT_RETENTION.days, 'day', 'days')} from the "
            "moment it is lodged. Extending the date lengthens it, up to "
            f"{count_of(_evidence.LOCK_HORIZON.days, 'day', 'days')} ahead at a time, "
            "and nobody can shorten it. Above the cap there is no partial path: "
            "do not split an exhibit, because the digest of the whole is "
            "what custody attests; either the deployment raises its declared "
            "cap or the object is held under the unit's exhibit procedure "
            "with its hash recorded as a case note."),
    }


# --- the exhibit register -------------------------------------------------
#
# The register gives each exhibit's lock date, what it backs, its provenance and last verification,
# a page at a time with the total, under the reader's own ceiling as `/evidence-list` filters.
#
# "Backs" is the projection's rule read backwards (`projections.evidenced_sql`): an exhibit backs
# an element when a live assertion carries it or an evidence_link attaches it, the exhibit is not
# purged, and the element is one the canvas would draw for this reader (in the case, not deleted or
# merged away, holding live provenance, within the reader's labels, and for a tie both ends too).
# Counting the same way keeps "backs nothing" in step with the hollow marks on the canvas.

def _live_node(alias: str) -> str:
    """The projection's node predicate, for `alias`, with named binds."""
    return f"""{alias}.case_id = %(case)s AND {alias}.deleted_at IS NULL
               AND {alias}.merged_into_id IS NULL
               AND {alias}.classification <= %(clr)s::core.tlp
               AND {alias}.compartments <@ %(comp)s
               AND EXISTS (SELECT 1 FROM core.assertion la
                            WHERE la.node_id = {alias}.id
                              AND la.retracted_at IS NULL
                              AND la.superseded_at IS NULL)"""


def _live_edge(alias: str) -> str:
    """The projection's edge predicate: its own labels and provenance, and
    both ends drawable."""
    return f"""{alias}.case_id = %(case)s AND {alias}.deleted_at IS NULL
               AND {alias}.classification <= %(clr)s::core.tlp
               AND {alias}.compartments <@ %(comp)s
               AND EXISTS (SELECT 1 FROM core.assertion le
                            WHERE le.edge_id = {alias}.id
                              AND le.retracted_at IS NULL
                              AND le.superseded_at IS NULL)
               AND EXISTS (SELECT 1 FROM core.node es
                            WHERE es.id = {alias}.src_node_id AND {_live_node('es')})
               AND EXISTS (SELECT 1 FROM core.node ed
                            WHERE ed.id = {alias}.dst_node_id AND {_live_node('ed')})"""


def _attached(column: str, ev: str) -> str:
    """Ids in `column` ('node_id' or 'edge_id') that exhibit `ev` is attached to by a link or a
    live assertion, while `ev` is unpurged. Both are literals from this module, never client
    input.

    The purge leg is the projection's (`evidenced_sql`): an element cannot rest on bytes the record
    says are gone, so a purged exhibit backs nothing, as the canvas draws it."""
    if column not in ("node_id", "edge_id"):  # not `assert`: stripped under python -O, and this guards SQL text
        raise ValueError("refused identifier outside the allow-list")
    unpurged = f"""EXISTS (SELECT 1 FROM core.evidence bx
                            WHERE bx.id = {ev} AND bx.purged_at IS NULL)"""
    return f"""SELECT bl.{column} FROM core.evidence_link bl
                WHERE bl.evidence_id = {ev} AND bl.{column} IS NOT NULL
                  AND {unpurged}
               UNION
               SELECT ba.{column} FROM core.assertion ba
                WHERE ba.evidence_id = {ev} AND ba.{column} IS NOT NULL
                  AND ba.retracted_at IS NULL AND ba.superseded_at IS NULL
                  AND {unpurged}"""


def _backs_counts(ev: str) -> str:
    """Two columns, `backs_nodes` and `backs_edges`, for exhibit `ev`."""
    return f"""(SELECT count(*) FROM core.node bn
                 WHERE bn.id IN ({_attached('node_id', ev)})
                   AND {_live_node('bn')}) AS backs_nodes,
               (SELECT count(*) FROM core.edge bg
                 WHERE bg.id IN ({_attached('edge_id', ev)})
                   AND {_live_edge('bg')}) AS backs_edges"""


def _backs_nothing(alias: str) -> str:
    """A boolean: the exhibit aliased `alias` backs nothing the reader would see drawn.

    `_backs_counts`' rule as an existence test, for the case-wide "backs nothing" figure and
    filter: it stops at the first live attachment, as counting for every exhibit grows with the
    case (docs/17). The counts themselves are taken for the page's own rows only."""
    return f"""({alias}.purged_at IS NOT NULL OR NOT (
          EXISTS (SELECT 1 FROM core.assertion ba JOIN core.node bn ON bn.id = ba.node_id
                   WHERE ba.evidence_id = {alias}.id AND ba.retracted_at IS NULL
                     AND ba.superseded_at IS NULL AND {_live_node('bn')})
          OR EXISTS (SELECT 1 FROM core.evidence_link bl JOIN core.node bn ON bn.id = bl.node_id
                      WHERE bl.evidence_id = {alias}.id AND {_live_node('bn')})
          OR EXISTS (SELECT 1 FROM core.assertion ba JOIN core.edge bg ON bg.id = ba.edge_id
                      WHERE ba.evidence_id = {alias}.id AND ba.retracted_at IS NULL
                        AND ba.superseded_at IS NULL AND {_live_edge('bg')})
          OR EXISTS (SELECT 1 FROM core.evidence_link bl JOIN core.edge bg ON bg.id = bl.edge_id
                      WHERE bl.evidence_id = {alias}.id AND {_live_edge('bg')})))"""


def _visible_exhibit(alias: str) -> str:
    return f"""{alias}.case_id = %(case)s
               AND {alias}.classification <= %(clr)s::core.tlp
               AND {alias}.compartments <@ %(comp)s"""


def _like(q: str) -> str:
    """`q` as an ILIKE pattern that matches it literally, anywhere."""
    escaped = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


class LastCheck(BaseModel):
    """The newest integrity check on the custody record: an explicit
    Verify, or a read that found a mismatch."""
    at: datetime
    ok: bool | None
    by_name: str | None = None


class ExhibitOut(BaseModel):
    id: str
    title: str
    media_type: str
    byte_size: int
    sha256: str
    classification: str
    acquisition_method: str
    #: When the material was obtained. Stated by the uploader, or the
    #: moment of receipt when nobody stated one (`acquired_at_stated`).
    acquired_at: datetime
    acquired_at_stated: bool
    acquired_by: str
    acquired_by_name: str | None = None
    #: When the server received the bytes (`core.evidence.created_at`).
    lodged_at: datetime
    #: Typed free text as `defang_text` runs, never raw (`custody_detail`).
    description_segments: list[dict] = []
    source_segments: list[dict] = []
    authority_segments: list[dict] = []
    is_worm_locked: bool
    #: The last day of the storage lock (the object's COMPLIANCE retention), None on a row that
    #: never recorded one. Set at lodging, to the case's retention date when that is later than the
    #: default period, and moved later when the case's retention is extended past it.
    lock_until: date | None = None
    #: The instant the lock ends, from the newest custody row that set it: ACQUIRED, or
    #: LOCK_EXTENDED once the case's retention lengthened it. None on an older exhibit, never
    #: extended, whose record carries only the day.
    lock_ends_at: datetime | None = None
    #: True once the lock cannot be counted on: from `lock_ends_at`, or, when only the day is
    #: known, from the start of that day. The chip then stops saying the store refuses a delete.
    lock_lapsed: bool = False
    #: True when the lock ends before the case's retention date, so the store would accept a delete
    #: the case still forbids, and lengthening it would change that (`evidence.lock_short_before`).
    lock_short_of_case: bool = False
    legal_hold: bool = False
    #: Why the hold was placed, for a reader who holds `retention.manage` here and no other
    #: (`RegisterOut.may_hold`): a hold's text is for the people who place and lift it, as the due
    #: list's is.
    legal_hold_reason: str | None = None
    #: The open request to lift this exhibit's hold as it stands (decision 229), for a reader who
    #: may hold (`RegisterOut.may_hold`): its id and state, whether it is the reader's, who asked and
    #: who approved, and when it expires (`approvals.open_lift_requests`). None otherwise.
    lift_request: dict | None = None
    is_hostile_markup: bool = False
    purged_at: datetime | None = None
    backs_nodes: int = 0
    backs_edges: int = 0
    last_check: LastCheck | None = None


class RegisterOut(BaseModel):
    #: Every exhibit in the case this reader may see.
    total: int
    #: Of those, how many back nothing on the live graph.
    backs_nothing: int
    #: How many the filters match; `items` is one page of them.
    matching: int
    offset: int
    limit: int
    items: list[ExhibitOut]
    #: Whether the reader holds `evidence.export` here, asked as if their sign-in were fresh (the
    #: route asks for one when it is not), and the global `audit.read` the custody-chain check
    #: needs. For showing controls only; every route decides for itself.
    may_export: bool = False
    may_audit: bool = False
    #: Whether the reader may place and lift a legal hold on an exhibit here: `retention.manage`
    #: through a global role and on the case, asked as if the sign-in were fresh. For showing the
    #: card's Hold control only; the route decides.
    may_hold: bool = False
    #: Of the exhibits this reader may see, how many hold a lock short of the case
    #: (`ExhibitOut.lock_short_of_case`) across every page; the instant `POST .../locks` would
    #: lengthen them to; and whether the reader holds `case.update`, the verb that route and the
    #: retention date share.
    locks_short: int = 0
    lock_target: datetime | None = None
    may_lock: bool = False


#: The register's page size bounds. 50 is what the pane asks for.
REGISTER_MAX = 200


def _asks(conn: psycopg.Connection, user: CurrentUser, case_id: UUID,
          permission_key: str, *, fresh: bool = False) -> bool:
    """The five-part gate as a question, as `search._allowed_on_case`
    asks it (`count_use=False`: a question is not an access). `fresh`
    asks as if the sign-in were recent, so a step-up verb's control is
    offered and the route then asks for the sign-in itself."""
    try:
        eff_cls, eff_comp = effective_labels(conn, case_id)
        ctx = PgAccessResolver(conn).resolve(
            user_id=user.user_id, case_id=case_id, permission_key=permission_key,
            object_classification=eff_cls, object_compartments=eff_comp,
            mfa_satisfied_at=(datetime.now(timezone.utc) if fresh
                              else user.session_mfa_at),
            count_use=False)
    except AccessResolutionError:
        return False
    return evaluate(ctx).allowed


def _holds_audit_read(conn: psycopg.Connection, user: CurrentUser) -> bool:
    return conn.execute(
        """SELECT 1 FROM iam.user_role ur
             JOIN iam.role_permission rp ON rp.role_key = ur.role_key
             JOIN iam.app_user u ON u.id = ur.user_id
            WHERE ur.user_id = %s AND rp.permission_key = 'audit.read'
              AND u.is_active LIMIT 1""",
        (user.user_id,)).fetchone() is not None


def lock_state(lock_until: date | None, acquired_detail: dict,
               now: datetime) -> tuple[datetime | None, bool]:
    """(the instant the storage lock ends, whether it cannot be counted on any more), from the day
    on the row and the ACQUIRED custody detail.

    The store's COMPLIANCE lock ends part way through the day `retention_until` keeps, at the
    lodging instant plus the lock period, which `ingest` records. An older exhibit carries only the
    day, so its lock is not counted on from the start of that day, and the console never claims a
    lock the store may already have released."""
    if lock_until is None:
        return None, False
    ends_at = None
    raw = acquired_detail.get("lock_ends_at")
    if isinstance(raw, str):
        try:
            ends_at = datetime.fromisoformat(raw)
        except ValueError:
            ends_at = None
        if ends_at is not None and ends_at.tzinfo is None:
            ends_at = ends_at.replace(tzinfo=timezone.utc)
        if ends_at is not None and ends_at.astimezone(timezone.utc).date() != lock_until:
            ends_at = None              # not this lock's instant: trust the day
    if ends_at is not None:
        return ends_at, now >= ends_at
    return None, now.astimezone(timezone.utc).date() >= lock_until


def lock_is_short(lock_until: date | None, ends_at: datetime | None,
                  short_before: datetime | None) -> bool:
    """Whether a live, locked exhibit's lock ends before `short_before`
    (`evidence.lock_short_before`), from what `lock_state` read. A record
    that carries only the day is taken to end at the START of it, the
    reading the chip counts on; one with no day at all holds no lock
    anybody can count on, so it is short whenever anything is."""
    if short_before is None:
        return False
    if ends_at is None:
        if lock_until is None:
            return True
        ends_at = datetime.combine(lock_until, datetime.min.time(),
                                   tzinfo=timezone.utc)
    return ends_at < short_before


def case_lock_bounds(conn: psycopg.Connection, case_id: UUID,
                     now: datetime) -> tuple[datetime | None, datetime | None]:
    """(`lock_short_before`, the instant a lengthened lock would reach) for
    the case, or (None, None) when nothing can be lengthened: the case is
    due, or PURGED, whose exhibits are being destroyed and must not have
    their locks moved out of the purge's way."""
    row = conn.execute(
        'SELECT retention_until, status FROM core."case" WHERE id = %s',
        (case_id,)).fetchone()
    if row is None or row[1] == "PURGED":
        return None, None
    short_before = lock_short_before(row[0], now)
    if short_before is None:
        return None, None
    return short_before, lock_target(row[0], now)[0]


#: The newest lock end per exhibit: the ACQUIRED row's, a later LOCK_EXTENDED row's once the
#: case's retention lengthened it, or a RESTORED row's once the exhibit was re-lodged into a new store
#: (that object's lock, not the lost one's). The register, its count of short locks and the inspector's
#: list all read it from here, so they cannot disagree.
NEWEST_LOCK_SQL = """LEFT JOIN LATERAL (
                   SELECT c.detail ->> 'lock_ends_at' AS lock_ends_at
                     FROM core.evidence_custody c
                    WHERE c.evidence_id = {ev}.id
                      AND c.action IN ('ACQUIRED', 'LOCK_EXTENDED', 'RESTORED')
                      AND c.detail ? 'lock_ends_at'
                    ORDER BY c.occurred_at DESC, c.id DESC LIMIT 1) lk ON true"""


def _count_short_locks(conn: psycopg.Connection, binds: dict,
                       short_before: datetime | None, now: datetime) -> int:
    """How many live, locked exhibits the reader may see hold a lock short
    of the case, over the whole case rather than one page. Each is read by
    `lock_state` and `lock_is_short`, the rules the page's own items use."""
    if short_before is None:
        return 0
    rows = conn.execute(
        f"""SELECT e.retention_until, lk.lock_ends_at
              FROM core.evidence e
              {NEWEST_LOCK_SQL.format(ev='e')}
             WHERE {_visible_exhibit('e')}
               AND e.purged_at IS NULL AND e.is_worm_locked""", binds).fetchall()
    short = 0
    for lock_until, raw in rows:
        ends_at, _ = lock_state(lock_until, {"lock_ends_at": raw}, now)
        short += lock_is_short(lock_until, ends_at, short_before)
    return short


#: How far before its lodging an exhibit's recorded acquisition time must
#: sit, on a row with no `acquired_at_stated` flag, to be read as stated.
#: Five minutes, the upload's own allowance for clock skew (`_provenance`).
LEGACY_STATED_MARGIN = timedelta(minutes=5)


def time_was_stated(acquired_detail: dict, acquired_at: datetime,
                    lodged_at: datetime) -> bool:
    """Whether the exhibit's acquisition time is one somebody stated, rather than the moment the
    server received the bytes.

    The ACQUIRED custody row carries the flag; an older row has none, and then a time more than the
    skew margin before the lodging was stated, while a default one sits on the lodging instant."""
    flag = acquired_detail.get("acquired_at_stated")
    if isinstance(flag, bool):
        return flag
    if acquired_at is None or lodged_at is None:
        return False
    return lodged_at - acquired_at > LEGACY_STATED_MARGIN


def exhibit_register(conn: psycopg.Connection, *, case_id: UUID, clearance: str,
                     compartments: list[str], offset: int = 0, limit: int = 50,
                     q: str | None = None, backs_nothing: bool = False,
                     evidence_id: UUID | None = None,
                     now: datetime | None = None,
                     reveal_hold_reason: bool = False) -> dict:
    """One page of the register, with the totals the pane states. Public
    so a test can call it without a request. `reveal_hold_reason` puts a
    held exhibit's reason on its row, for a reader who may place and lift
    holds and no other."""
    binds = {"case": case_id, "clr": clearance, "comp": list(compartments),
             "q": _like(q) if q else None, "id": evidence_id,
             "off": offset, "lim": limit}
    visible = _visible_exhibit("e")
    # The case-wide figure is an existence test per exhibit; what each
    # exhibit backs, as numbers, is counted below for the page's rows only.
    totals = conn.execute(
        f"""SELECT count(*), count(*) FILTER (WHERE {_backs_nothing('e')})
              FROM core.evidence e WHERE {visible}""", binds).fetchone()
    where = """(%(q)s::text IS NULL OR e.title ILIKE %(q)s
                 OR coalesce(e.description, '') ILIKE %(q)s)
               AND (%(id)s::uuid IS NULL OR e.id = %(id)s)"""
    if backs_nothing:
        where += f" AND {_backs_nothing('e')}"
    if q or evidence_id is not None:
        matching = conn.execute(
            f"SELECT count(*) FROM core.evidence e WHERE {visible} AND {where}",
            binds).fetchone()[0]
    else:
        # No text and no id: every exhibit matches, or every unbacked one,
        # which the totals have just counted.
        matching = totals[1] if backs_nothing else totals[0]
    rows = conn.execute(
        f"""SELECT r.id, r.title, r.media_type, r.byte_size, r.sha256,
                   r.classification, r.acquisition_method, r.acquired_at,
                   r.acquired_by, au.display_name, r.created_at,
                   r.description, r.source_url, r.is_worm_locked,
                   r.retention_until, r.legal_hold, r.is_hostile_markup,
                   r.purged_at, bk.backs_nodes, bk.backs_edges,
                   acq.detail, chk.occurred_at, chk.hash_verified,
                   cu.display_name, lk.lock_ends_at, r.legal_hold_reason
              FROM (SELECT e.* FROM core.evidence e WHERE {visible} AND {where}
                     ORDER BY e.acquired_at DESC, e.id
                    OFFSET %(off)s LIMIT %(lim)s) r
              CROSS JOIN LATERAL (SELECT {_backs_counts('r.id')}) bk
              LEFT JOIN iam.app_user au ON au.id = r.acquired_by
              LEFT JOIN LATERAL (
                   SELECT c.detail FROM core.evidence_custody c
                    WHERE c.evidence_id = r.id AND c.action = 'ACQUIRED'
                    ORDER BY c.occurred_at, c.id LIMIT 1) acq ON true
              {NEWEST_LOCK_SQL.format(ev='r')}
              LEFT JOIN LATERAL (
                   SELECT c.occurred_at, c.hash_verified, c.actor_id
                     FROM core.evidence_custody c
                    WHERE c.evidence_id = r.id AND c.action = 'HASH_VERIFIED'
                    ORDER BY c.occurred_at DESC, c.id DESC LIMIT 1) chk ON true
              LEFT JOIN iam.app_user cu ON cu.id = chk.actor_id
             ORDER BY r.acquired_at DESC, r.id""", binds).fetchall()
    at = now or datetime.now(timezone.utc)
    short_before, target = case_lock_bounds(conn, case_id, at)
    items = []
    for r in rows:
        detail = r[20] or {}
        lock_until = r[14]
        ends_at, lapsed = lock_state(lock_until, {"lock_ends_at": r[24]}, at)
        live_lock = r[13] and r[17] is None
        items.append(ExhibitOut(
            id=str(r[0]), title=r[1], media_type=r[2], byte_size=r[3],
            sha256=bytes(r[4]).hex(), classification=r[5],
            acquisition_method=r[6], acquired_at=r[7],
            acquired_at_stated=time_was_stated(detail, r[7], r[10]),
            acquired_by=str(r[8]), acquired_by_name=r[9], lodged_at=r[10],
            description_segments=defang_text(r[11]),
            source_segments=defang_text(r[12]),
            authority_segments=defang_text(detail.get("authority_ref")),
            is_worm_locked=r[13], lock_until=lock_until,
            lock_ends_at=ends_at, lock_lapsed=lapsed,
            lock_short_of_case=bool(live_lock) and lock_is_short(
                lock_until, ends_at, short_before),
            legal_hold=r[15],
            legal_hold_reason=r[25] if reveal_hold_reason and r[15] else None,
            is_hostile_markup=r[16], purged_at=r[17],
            backs_nodes=r[18], backs_edges=r[19],
            last_check=(LastCheck(at=r[21], ok=r[22], by_name=r[23])
                        if r[21] is not None else None),
        ))
    locks_short = _count_short_locks(conn, binds, short_before, at)
    return {"total": totals[0], "backs_nothing": totals[1],
            "matching": matching, "offset": offset, "limit": limit,
            "items": items, "locks_short": locks_short,
            "lock_target": target if locks_short else None}


def _attach_lift_requests(conn: psycopg.Connection, user: CurrentUser, case_id: UUID,
                          items: list[ExhibitOut]) -> None:
    """The open lift request of each held exhibit on the page (decision 229), for a reader who may
    hold: the exhibit is on their page, so they are cleared for it, as a signer of its lift must be."""
    from noctornal_api.approvals import LIFT_EXHIBIT, lift_exhibit_payload, open_lift_requests

    held = [i.id for i in items if i.legal_hold and not i.purged_at]
    if not held:
        return
    payloads = {str(r[0]): lift_exhibit_payload(r[0], r[1]) for r in conn.execute(
        "SELECT id, legal_hold_epoch FROM core.evidence WHERE id = ANY(%s::uuid[])",
        (held,)).fetchall()}
    found = open_lift_requests(conn, viewer_id=user.user_id, operation=LIFT_EXHIBIT,
                               case_id=case_id, payloads=payloads)
    for item in items:
        item.lift_request = found.get(item.id)


@router.get("", response_model=RegisterOut)
def register(
    case_id: UUID,
    offset: int = page_offset(),
    limit: int = page_limit(50, REGISTER_MAX),
    q: str | None = Query(None, max_length=200),
    backs_nothing: bool = Query(False),
    evidence_id: UUID | None = Query(None),
    user: CurrentUser = Depends(require("evidence.read")),
    conn: psycopg.Connection = Depends(get_conn),
) -> RegisterOut:
    """The case's exhibits, a page at a time, with how many there are.

    `q` matches the title or description, `backs_nothing` keeps the exhibits nothing on the live
    graph rests on, and `evidence_id` asks for one exhibit (the pane's "show this one"). Filtered
    by the reader's own clearance and compartments."""
    clearance, compartments = user_ceiling(conn, user.user_id, case_id=case_id)
    # Whether this reader places and lifts holds here: the global role the
    # route demands and the case's, as `routers/governance.legal_hold` asks
    # for both. Only they are told why an exhibit is held.
    may_hold = (holds_global(conn, user.user_id, "retention.manage")
                and _asks(conn, user, case_id, "retention.manage", fresh=True))
    page = exhibit_register(
        conn, case_id=case_id, clearance=clearance.name,
        compartments=list(compartments), offset=offset, limit=limit,
        q=(q or "").strip() or None, backs_nothing=backs_nothing,
        evidence_id=evidence_id, reveal_hold_reason=may_hold)
    if may_hold:
        _attach_lift_requests(conn, user, case_id, page["items"])
    return RegisterOut(**page,
                       may_export=_asks(conn, user, case_id, "evidence.export",
                                        fresh=True),
                       may_hold=may_hold,
                       may_audit=_holds_audit_read(conn, user),
                       may_lock=(bool(page["locks_short"])
                                 and _asks(conn, user, case_id, "case.update")))


class LockExtensionOut(BaseModel):
    """What lengthening did, counted over the exhibits the caller may see
    (`EvidenceService.extend_locks`); every live exhibit was asked."""
    #: Where the locks now end, and whether the horizon stopped them short
    #: of the case's retention date.
    lock_ends_at: datetime
    capped: bool
    exhibits: int
    extended: int
    already_held: int
    failed: int
    date_passed: bool


@router.post("/locks", response_model=LockExtensionOut,
             dependencies=[Depends(rate_limit("request"))])
def lengthen_locks(
    case_id: UUID,
    user: CurrentUser = Depends(require("case.update")),
    conn: psycopg.Connection = Depends(get_conn),
) -> LockExtensionOut:
    """Lengthen every live exhibit's storage lock to the case's retention date as it stands, as
    extending that date would.

    For a lock short of the case, which re-saving an unchanged date cannot fix; the Evidence pane
    offers it when its register counts one. `case.update`, the verb that moves the date, and
    governance, so it stays open on a CLOSED or ARCHIVED case. Refused on a PURGED case, where a
    lock moved now would stand in the purge's way."""
    row = conn.execute(
        'SELECT retention_until, status FROM core."case" WHERE id = %s',
        (case_id,)).fetchone()
    if row is None:
        raise Problem(404, "Not found", "case does not exist")
    if row[1] == "PURGED":
        raise Problem(409, "Conflict",
                      "this case is marked for destruction, so its exhibits' "
                      "storage locks are not lengthened")
    from noctornal_api.http.routers.cases import _extend_exhibit_locks
    from psycopg.types.json import Json
    report = _extend_exhibit_locks(conn, case_id, row[0], user.user_id)
    # One row for the act itself: each lengthened exhibit has its own, but a press that found every
    # lock long enough would otherwise leave no trace of the request (invariant 12).
    conn.execute(
        """INSERT INTO audit.event
               (actor_id, actor_kind, action, object_type, object_id, case_id, detail)
           VALUES (%s, 'USER', 'CASE_EXHIBIT_LOCKS_LENGTHENED', 'case', %s, %s, %s)""",
        (user.user_id, case_id, case_id, Json(report)))
    return LockExtensionOut(**report)


class IndexItem(BaseModel):
    id: str
    title: str
    media_type: str


class IndexOut(BaseModel):
    total: int
    items: list[IndexItem]


#: The most exhibits one index answer carries. The pickers are built from
#: it and say so when a case holds more.
INDEX_MAX = 5000


@router.get("/index", response_model=IndexOut)
def index(
    case_id: UUID,
    user: CurrentUser = Depends(require("evidence.read")),
    conn: psycopg.Connection = Depends(get_conn),
) -> IndexOut:
    """Every exhibit's id, title and type, for the attach pickers.

    Every exhibit the reader may see up to `INDEX_MAX`, with the total, so a picker that cannot
    list them all says so rather than dropping the oldest without a word."""
    clearance, compartments = user_ceiling(conn, user.user_id, case_id=case_id)
    binds = {"case": case_id, "clr": clearance.name, "comp": list(compartments)}
    total = conn.execute(
        f"SELECT count(*) FROM core.evidence e WHERE {_visible_exhibit('e')}",
        binds).fetchone()[0]
    rows = conn.execute(
        f"""SELECT e.id, e.title, e.media_type FROM core.evidence e
             WHERE {_visible_exhibit('e')}
             ORDER BY e.acquired_at DESC, e.id LIMIT {INDEX_MAX}""",
        binds).fetchall()
    return IndexOut(total=total, items=[
        IndexItem(id=str(r[0]), title=r[1], media_type=r[2]) for r in rows])


class BackedOut(BaseModel):
    """One element an exhibit backs, and by which route."""
    kind: str                  # 'node' | 'edge'
    id: str
    label: str
    node_type: str | None = None
    edge_type: str | None = None
    src_id: str | None = None
    src_label: str | None = None
    dst_id: str | None = None
    dst_label: str | None = None
    #: 'ASSERTION' (a live claim carries it) and/or 'LINK' (attached).
    via: list[str]


class BacksOut(BaseModel):
    nodes: int
    edges: int
    items: list[BackedOut]
    #: True when `items` stops short of `nodes + edges`.
    truncated: bool


#: The most elements one answer names. The counts are always whole.
BACKS_MAX = 500


@router.get("/{evidence_id}/backs", response_model=BacksOut)
def backs(
    case_id: UUID, evidence_id: UUID,
    user: CurrentUser = Depends(current_user),
    conn: psycopg.Connection = Depends(get_conn),
) -> BacksOut:
    """What rests on this exhibit: the entities and relationships it backs, under the rule the
    register counts by, each one the console opens in the inspector."""
    _authorize_exhibit(conn, user, case_id, evidence_id, "evidence.read")
    clearance, compartments = user_ceiling(conn, user.user_id, case_id=case_id)
    binds = {"case": case_id, "clr": clearance.name, "comp": list(compartments),
             "ev": evidence_id}
    via = """array_remove(ARRAY[
                 CASE WHEN EXISTS (SELECT 1 FROM core.assertion va
                                    WHERE va.evidence_id = %(ev)s
                                      AND va.{col} = {el}.id
                                      AND va.retracted_at IS NULL
                                      AND va.superseded_at IS NULL)
                      THEN 'ASSERTION' END,
                 CASE WHEN EXISTS (SELECT 1 FROM core.evidence_link vl
                                    WHERE vl.evidence_id = %(ev)s
                                      AND vl.{col} = {el}.id)
                      THEN 'LINK' END], NULL)"""
    nodes = conn.execute(
        f"""SELECT n.id, n.label, n.node_type,
                   {via.format(col='node_id', el='n')}
              FROM core.node n
             WHERE n.id IN ({_attached('node_id', '%(ev)s')})
               AND {_live_node('n')}
             ORDER BY lower(n.label), n.id""", binds).fetchall()
    edges = conn.execute(
        f"""SELECT g.id, g.edge_type, s.id, s.label, d.id, d.label,
                   {via.format(col='edge_id', el='g')}
              FROM core.edge g
              JOIN core.node s ON s.id = g.src_node_id
              JOIN core.node d ON d.id = g.dst_node_id
             WHERE g.id IN ({_attached('edge_id', '%(ev)s')})
               AND {_live_edge('g')}
             ORDER BY lower(s.label), g.edge_type, lower(d.label), g.id""",
        binds).fetchall()
    items = [BackedOut(kind="node", id=str(r[0]), label=r[1], node_type=r[2],
                       via=list(r[3])) for r in nodes]
    items += [BackedOut(kind="edge", id=str(r[0]), label=r[1], edge_type=r[1],
                        src_id=str(r[2]), src_label=r[3], dst_id=str(r[4]),
                        dst_label=r[5], via=list(r[6])) for r in edges]
    return BacksOut(nodes=len(nodes), edges=len(edges), items=items[:BACKS_MAX],
                    truncated=len(items) > BACKS_MAX)


@router.get("/{evidence_id}/content")
def download(
    case_id: UUID, evidence_id: UUID,
    user: CurrentUser = Depends(current_user),
    conn: psycopg.Connection = Depends(get_conn),
) -> Response:
    """Serve the exhibit bytes as an attachment with nosniff. The service re-verifies the hash and
    fails closed, so a tampered object is never served. The separate origin docs/11 requires for
    sample bytes is a deployment concern, not enforced here.

    Attacker-authored markup is refused with 409 (docs/19 section 1.1), after the gate, so the
    refusal says nothing to a caller who may not see the row; see
    `EvidenceService.refuse_if_hostile`."""
    _authorize_exhibit(conn, user, case_id, evidence_id, "evidence.read")
    svc = _svc(conn)
    if svc.refuse_if_hostile(evidence_id, user.user_id, purpose="content"):
        raise Problem(409, "Not served from this origin", HOSTILE_DETAIL)
    data = svc.view(evidence_id, user.user_id)
    return Response(
        content=data, media_type="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{evidence_id}"',
                 "X-Content-Type-Options": "nosniff"},
    )


@router.post("/{evidence_id}/export",
             dependencies=[Depends(rate_limit("evidence.export"))])
def export(
    case_id: UUID, evidence_id: UUID,
    user: CurrentUser = Depends(current_user),
    conn: psycopg.Connection = Depends(get_conn),
) -> Response:
    """Export for release outside the platform, from the console's "Export for disclosure".

    `evidence.export` is a step-up permission, so the gate's fifth check demands fresh MFA, and the
    service refuses AMBER_STRICT and RED (invariant 8). A stale sign-in is told so in words the
    console acts on (`_authorize_export`); attacker-authored markup is refused as on `/content`."""
    _authorize_export(conn, user, case_id, evidence_id)
    svc = _svc(conn)
    if svc.refuse_if_hostile(evidence_id, user.user_id, purpose="export"):
        raise Problem(409, "Not served from this origin", HOSTILE_DETAIL)
    data = svc.export(evidence_id, user.user_id)
    return Response(
        content=data, media_type="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{evidence_id}"',
                 "X-Content-Type-Options": "nosniff"},
    )


# --- attacker markup, produced through the sample origin -----------------
#
# docs/19 section 1.1: a DOM, HAR or `.eml` exhibit leaves only from the separate sample origin,
# through the gate a Lab download passes. Two legs, as in routers/samples.py: a ticket minted here
# under the cookie session, its CSRF double-submit and the export gate; then that ticket spent
# there, by a request that carries no cookie and no header, because none can cross.

class ProductionTicketOut(BaseModel):
    #: Returned once. The row holds its SHA-256 and nothing else (0061).
    ticket: str
    expires_at: str
    #: Absolute, on the SAMPLE origin, so the console never assembles it
    #: from its own origin, which refuses (routers/samples.py says why).
    download_url: str


def production_url(sample_origin: str, case_id: UUID, evidence_id: UUID) -> str:
    """Where a production ticket is spent: the path `app.py` lets through
    on the sample origin (`_EXHIBIT_DOWNLOAD_PATH`), built from the same
    prefix. Deferred import, as `samples._download_url`'s: app.py imports
    this module."""
    from noctornal_api.http.app import API_PREFIX
    return (f"{sample_origin}{API_PREFIX}/cases/{case_id}/evidence/"
            f"{evidence_id}/download")


@router.post("/{evidence_id}/production-ticket",
             response_model=ProductionTicketOut, status_code=201,
             dependencies=[Depends(rate_limit("evidence.export"))])
def mint_production_ticket(
    case_id: UUID, evidence_id: UUID, request: Request,
    user: CurrentUser = Depends(current_user),
    conn: psycopg.Connection = Depends(get_conn),
) -> ProductionTicketOut:
    """A one-shot, sixty-second authority to produce one exhibit of attacker markup from the
    sample origin.

    The gate is `POST /export`'s: `evidence.export` on the case and the exhibit's own labels, with
    a sign-in from the last fifteen minutes. The service then refuses a split that cannot serve
    and an exhibit that is not attacker markup or was purged (409), and one the egress gate keeps
    in (400, audited), before a row is written. A POST, so the CSRF double-submit applies and no
    prefetcher can mint a credential."""
    _authorize_export(conn, user, case_id, evidence_id)
    # No store: minting touches no bytes, and must not fail over bucket
    # credentials it never uses (`samples._ticket_svc`'s reason).
    try:
        # A ticket row binds its holder once spent, so the request role may not write one (0109):
        # minted on a system connection, after the export gate above.
        with system_connection(SystemPurpose.TICKETS, reuse=conn) as sconn:
            ticket = EvidenceService(sconn, storage=None).issue_production_ticket(
                evidence_id, case_id=case_id, actor_id=user.user_id,
                session_id=user.session_id, ip_hash=_ip_hash(request))
    except NotProducible as exc:
        raise Problem(409, "Not producible", safe_detail(exc)) from exc
    except SampleError as exc:
        # `_mint_split`'s refusals: the origin split is off, wrong, or this
        # process is the sample origin.
        raise Problem(409, "Conflict", safe_detail(exc)) from exc
    return ProductionTicketOut(
        ticket=ticket.raw, expires_at=ticket.expires_at.isoformat(),
        download_url=production_url(origin_split().sample or "", case_id,
                                    evidence_id))


def _production_presented(request: Request) -> None:
    """Refuse, before a connection opens, what needs no database to refuse.

    On a process that is not the sample origin, with the split's own
    sentence, which names where to go: asked FIRST so a ticket presented
    to the application by mistake is not spent there. Then a request with
    no body, which cannot carry a ticket, as the Lab's
    `_credential_presented` refuses one. No session is read on this path
    at all, a cookie or a bearer included: the ticket is the credential."""
    split = origin_split()
    if not split.serves_here:
        raise Problem(409, "Not served from this origin", split.refusal or "")
    if request.headers.get("transfer-encoding"):
        return
    if (request.headers.get("content-length") or "0") != "0":
        return
    raise Problem(401, "Unauthenticated", "no production ticket")


@router.post("/{evidence_id}/download",
             dependencies=[Depends(_meter_download)])
@body_cap(_TICKET_BODY_CAP, what="a production ticket")
@credential_in_body
def produce(
    case_id: UUID, evidence_id: UUID, request: Request,
    #: In the FORM BODY, never the URL, and form-encoded so the console's
    #: request is a simple cross-origin one (routers/samples.py `download`).
    ticket: str | None = Form(default=None),
    _presented: None = Depends(_production_presented),
    conn: psycopg.Connection = Depends(get_conn),
) -> Response:
    """The exhibit in the Lab's archive (ZIP, password `infected`), served by the sample origin
    only, on a production ticket only.

    The ticket is spent first, in one statement, and the holder's authority re-derived from it;
    then `EvidenceService.produce` decides on the exhibit again, returns the verified bytes and
    writes the EXPORTED custody row naming the ticket. The headers are the Lab download's: an
    attachment, `nosniff` and a sandboxing CSP, so nothing upstream can turn it into a page."""
    if not ticket:
        raise Problem(401, "Unauthenticated", "no production ticket")
    try:
        holder, ticket_id = EvidenceService(conn, storage=None).redeem_production_ticket(
            ticket, case_id=case_id, evidence_id=evidence_id,
            ip_hash=_ip_hash(request))
    except ProductionRefused as exc:
        # 401: a spent or expired ticket is an expired credential, and one
        # answer for every reason (the Lab's rule).
        raise Problem(401, "Unauthenticated", safe_detail(exc)) from exc
    # Bound to the spent ticket's holder before the exhibit is read or its custody appended. The
    # redemption above spends the ticket unbound, as it must, and binds it before its own gate;
    # this read does not lean on that.
    bind_ticket(conn, ticket)
    try:
        blob, digest = _svc(conn).produce(
            evidence_id, case_id=case_id, actor_id=holder, ticket_id=ticket_id)
    except NotProducible as exc:
        raise Problem(409, "Not producible", safe_detail(exc)) from exc
    return Response(
        content=blob, media_type="application/octet-stream",
        headers={
            "Content-Disposition":
                f'attachment; filename="exhibit-{digest[:16]}.zip"',
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'none'; sandbox",
            "Cache-Control": "no-store",
            "X-Sample-Archive-Password": "infected",
        },
    )


class VerifyOut(BaseModel):
    ok: bool


@router.post("/{evidence_id}/verify", response_model=VerifyOut)
def verify(
    case_id: UUID, evidence_id: UUID,
    user: CurrentUser = Depends(current_user),
    conn: psycopg.Connection = Depends(get_conn),
) -> VerifyOut:
    _authorize_exhibit(conn, user, case_id, evidence_id, "evidence.read")
    return VerifyOut(ok=_svc(conn).verify_integrity(evidence_id, user.user_id))


class CustodyOut(BaseModel):
    action: str
    actor_id: str
    occurred_at: datetime
    #: Three states a reader must keep apart: True, the stored bytes matched the recorded digest
    #: when this row was written; False, they did not (a HASH_VERIFIED row recording a mismatch,
    #: the tamper alarm); None, this row attests no check.
    hash_verified: bool | None
    #: The actor's display name, so the log names a person rather than an eight-hex id.
    actor_name: str | None = None
    #: What the row says beyond its action: a re-acquisition of bytes already held, the method, the
    #: stated acquisition time, the source and authority, what a check found. Without it two
    #: ACQUIRED rows read as one exhibit acquired twice. `custody_detail` decides what leaves.
    detail: dict = {}


#: The custody detail keys a reader is shown, and nothing else, so a key a
#: future writer adds reaches the console only once it is named here.
_CUSTODY_DETAIL_KEYS = ("deduplicated", "acquisition_method",
                        "acquired_at_stated", "acquired_at", "bytes",
                        "lock_ends_at", "sha256_ok", "blake3_ok", "on_read",
                        # How a production left, and what a lock extension moved. The ticket id
                        # and the origin stay on the row for whoever audits it; the log a reader
                        # sees says how, not which ticket.
                        "via", "archive_format", "previous_lock_ends_at",
                        "case_retention_until", "capped_at_horizon")


def custody_detail(raw: dict | None, *, purged: bool = False) -> dict:
    """A custody row's detail as the console may draw it. Typed free text
    (the source, the authority reference) leaves as `defang_text` runs and
    never raw: a source is often the phishing URL itself, and a live link
    on the custody record is one click from announcing the investigation
    (docs/19 section 5).

    The ACQUIRED row is append-only and keeps the source address it was lodged with, so a purged
    exhibit's source is withheld here: the purge emptied it from the exhibit, and a reader of the
    trail is not to have it back (docs/08). The authority reference stays, as the record of the
    right to take it."""
    raw = raw or {}
    out = {k: raw[k] for k in _CUSTODY_DETAIL_KEYS if k in raw}
    for key, runs in (("source_url", "source_segments"),
                      ("authority_ref", "authority_segments")):
        if key == "source_url" and purged:
            continue
        if raw.get(key):
            out[runs] = defang_text(str(raw[key]))
    return out


def custody_entries(conn: psycopg.Connection, evidence_id: UUID) -> list[CustodyOut]:
    """The custody trail of an exhibit the caller has already been admitted to, as the console may
    draw it: the exhibit's own `purged_at` decides whether its source address is still shown."""
    row = conn.execute("SELECT purged_at IS NOT NULL FROM core.evidence WHERE id = %s",
                       (evidence_id,)).fetchone()
    purged = bool(row and row[0])
    return [
        CustodyOut(action=e.action, actor_id=str(e.actor_id),
                   occurred_at=e.occurred_at, hash_verified=e.hash_verified,
                   actor_name=e.actor_name,
                   detail=custody_detail(e.detail, purged=purged))
        for e in _svc(conn).custody_log(evidence_id)
    ]


@router.get("/{evidence_id}/custody", response_model=list[CustodyOut])
def custody(
    case_id: UUID, evidence_id: UUID,
    user: CurrentUser = Depends(current_user),
    conn: psycopg.Connection = Depends(get_conn),
) -> list[CustodyOut]:
    """The chain of custody — 'who touched this exhibit, and when'."""
    _authorize_exhibit(conn, user, case_id, evidence_id, "evidence.read")
    return custody_entries(conn, evidence_id)


class LinkBody(BaseModel):
    node_id: UUID | None = None
    edge_id: UUID | None = None
    relevance: str | None = None
    page_ref: str | None = None


@router.post("/{evidence_id}/links", status_code=204)
def link(
    case_id: UUID, evidence_id: UUID, body: LinkBody,
    user: CurrentUser = Depends(current_user),
    conn: psycopg.Connection = Depends(get_conn),
) -> Response:
    if (body.node_id is None) == (body.edge_id is None):
        raise Problem(400, "Invalid request", "exactly one of node_id / edge_id")
    _authorize_exhibit(conn, user, case_id, evidence_id, "evidence.upload")
    # The link target must live in the SAME case: core.evidence_link has no
    # same-case constraint (unlike core.edge), so an unchecked node_id would
    # attach an evidentiary claim to a node in a case the caller has no
    # rights over, audited only under this case. A tie is the caller's to cite only when row
    # security admits its two entities as well as the tie: one joining an entity above them is
    # drawn for nobody below that entity, so it is refused as a missing tie is, in one statement.
    target_ok = conn.execute(
        "SELECT 1 FROM core.node WHERE id = %s AND case_id = %s"
        if body.node_id is not None else
        """SELECT 1 FROM core.edge e
             JOIN core.node s ON s.id = e.src_node_id
             JOIN core.node d ON d.id = e.dst_node_id
            WHERE e.id = %s AND e.case_id = %s""",
        (body.node_id or body.edge_id, case_id),
    ).fetchone()
    if target_ok is None:
        raise Problem(400, "Invalid request", "link target is not in this case")
    svc = _svc(conn)
    if body.node_id is not None:
        svc.link_to_node(evidence_id=evidence_id, node_id=body.node_id,
                         created_by=user.user_id, relevance=body.relevance,
                         page_ref=body.page_ref)
    else:
        svc.link_to_edge(evidence_id=evidence_id, edge_id=body.edge_id,
                         created_by=user.user_id, relevance=body.relevance,
                         page_ref=body.page_ref)
    return Response(status_code=204)
