"""Social-engineering evidence over HTTP: captures, BEC email, vishing calls (docs/19).

Metadata renders, bytes do not, except `/captures/{id}/screenshot`, the one inline exhibit path.
It is guarded five ways: the gate at the capture's labels and again at the exhibit's own; exhibit
ids checked in-case and readable at create; hostile markup refused, but only after those checks;
the content type taken from the magic bytes, never the uploader's `media_type`; and a sandboxing
CSP with `nosniff` and same-origin CORP. Permissions are `evidence.read` and `evidence.upload`, so
the exhibit and the row describing it cannot drift apart. A capture or a call can be labelled below
an exhibit it cites, so a reader who may not see that exhibit is not given its id
(`element_gate.withhold_cited`).
"""
from __future__ import annotations

import ipaddress
import string
from datetime import date, datetime
from uuid import UUID

import psycopg
from fastapi import APIRouter, Depends, File, Form, Query, Response, UploadFile
from pydantic import BaseModel

from noctornal_api.deception import (
    MAX_EML_BYTES,
    DeceptionError,
    DeceptionService,
    defang,
    merge_candidates,
    parse_eml,
    raster_type_of,
    selector_candidates_for_call,
    selector_candidates_for_email,
)
from noctornal_api.http.deps import (
    CurrentUser,
    authorize_object,
    check_writable_labels,
    current_user,
    get_conn,
    user_ceiling,
)
from noctornal_api.http.element_gate import gate_element, withhold_cited
from noctornal_api.http.errors import Problem, safe_detail
from noctornal_api.http.limits import BodyCappedRoute, body_cap, rate_limit
from noctornal_api.http.paging import page_limit

# `route_class=BodyCappedRoute` gives the `@body_cap` marker on
# `upload_email` its effect (routers/evidence.py explains the mechanism);
# every other route on this router is untouched by it.
router = APIRouter(prefix="/cases/{case_id}/deception", tags=["deception"],
                   route_class=BodyCappedRoute)


def _svc(conn: psycopg.Connection) -> DeceptionService:
    return DeceptionService(conn)


def _ceiling(conn: psycopg.Connection, user: CurrentUser, case_id: UUID):
    # Captures, emails and calls all belong to the case in the path, so a break-glass grant scoped
    # to it counts here as it does on the graph.
    tlp, comps = user_ceiling(conn, user.user_id, case_id=case_id)
    return tlp.name, comps


#: The exhibits a capture and a call cite, which can sit above the record's own labels.
_CAPTURE_EXHIBITS = {"screenshot_evidence_id": "evidence", "dom_evidence_id": "evidence",
                     "har_evidence_id": "evidence"}
_CALL_EXHIBITS = {"evidence_id": "evidence", "recording_evidence_id": "evidence"}


def _gate_the_item(conn: psycopg.Connection, user: CurrentUser,
                   case_id: UUID, row: dict) -> None:
    """The gate again, against one capture's or message's own labels.

    The route's first gate runs at the case's labels, before anything is fetched; the row is then
    read under `_ceiling`, which a break-glass grant raises. This refuses nothing new: it records
    the grant's use when an item above the case's labels is opened, as the screenshot and exhibit
    routes do. As a second gate (`after_case_gate`) it counts only what the case's gate did not,
    so one open is one use. Lists stay uncounted."""
    authorize_object(conn, user, case_id=case_id,
                     permission_key="evidence.read", after_case_gate=True,
                     classification=row["classification"],
                     compartments=frozenset(row.get("compartments") or []))


# ---------------------------------------------------------------------------
# Captures
# ---------------------------------------------------------------------------

#: Mirrored from the `_known` CHECK constraints in migrations 0048/0050, so a bad value is a 422
#: with a sentence rather than a CheckViolation 500. The constraints still hold for other writers.
_CAPTURE_METHODS = frozenset({
    "MANUAL_BROWSER", "HEADLESS", "VENDOR_API", "ANALYST_UPLOAD",
    "VICTIM_SUPPLIED", "PASSIVE_FEED"})
#: The methods by which somebody ELSE captured the page, which need no
#: egress profile (`capture_active_needs_egress_profile`).
_PASSIVE_METHODS = frozenset({"ANALYST_UPLOAD", "VICTIM_SUPPLIED",
                              "PASSIVE_FEED"})
_EMAIL_DIRECTIONS = frozenset({
    "INBOUND_TO_VICTIM", "OUTBOUND_FROM_VICTIM", "INTERNAL", "UNKNOWN"})
_HOP_KINDS = frozenset({
    "REQUESTED", "HTTP_30X", "META_REFRESH", "JS", "FRAME", "DNS_CNAME"})
_CALL_DIRECTIONS = frozenset({
    "INBOUND_TO_VICTIM", "OUTBOUND_FROM_VICTIM", "UNKNOWN"})
_RECORD_SOURCES = frozenset({
    "CARRIER_CDR", "PBX_LOG", "SIP_CAPTURE", "VICTIM_STATEMENT",
    "HANDSET_LOG", "THIRD_PARTY_REPORT"})
_DISPOSITIONS = frozenset({
    "ANSWERED", "NO_ANSWER", "BUSY", "VOICEMAIL", "REJECTED", "FAILED"})
_ATTESTATIONS = frozenset({"A", "B", "C"})


def _one_of(value, allowed, field):
    if value is not None and value not in allowed:
        raise Problem(422, "Invalid field",
                      f"{field} must be one of {', '.join(sorted(allowed))}")
    return value


def _spki_sha256(value: str | None) -> bytes | None:
    """The key hash as the 32 bytes the table holds, or a sentence naming the field.

    The console sends the field as typed, so hex of another length (a SHA-1 pin, a hash cut short)
    is refused here rather than at the capture_spki_is_a_sha256 CHECK. The colons and spaces a
    certificate viewer prints are dropped first, since that is how the hash is copied."""
    raw = "".join((value or "").replace(":", " ").split())
    if not raw:
        return None
    said = ("the TLS public-key hash (tls_spki_sha256) is a SHA-256 of the "
            "certificate's key, 64 hex characters, and this one ")
    if set(raw) - set(string.hexdigits):
        raise Problem(422, "Invalid field", said + "is not hex")
    if len(raw) != 64:
        raise Problem(422, "Invalid field",
                      said + f"has {len(raw)}. A SHA-1 pin or a shortened "
                      "hash cannot be read as one.")
    return bytes.fromhex(raw)


def _clean_hops(hops: list[dict]) -> list[dict]:
    """Validate the free-form hop list before it reaches the driver.

    `hops: list[dict]` is unvalidated by pydantic, so `{"hops": [{}]}`
    raised KeyError inside the service -- neither DeceptionError nor
    ValueError, therefore a 500.
    """
    out = []
    for i, hop in enumerate(hops or []):
        if not isinstance(hop, dict) or not str(hop.get("url", "")).strip():
            raise Problem(422, "Invalid field",
                          f"hops[{i}] needs a non-empty url")
        _one_of(hop.get("hop_kind"), _HOP_KINDS, f"hops[{i}].hop_kind")
        # The two typed columns, checked here for the same reason: the console's form sends them,
        # and a bad address would reach the driver as an inet cast error, a 500.
        if hop.get("resolved_ip") not in (None, ""):
            try:
                ipaddress.ip_address(str(hop["resolved_ip"]).strip())
            except ValueError as exc:
                raise Problem(422, "Invalid field",
                              f"hops[{i}].resolved_ip is not an IP address"
                              ) from exc
        if hop.get("asn") not in (None, ""):
            try:
                if int(str(hop["asn"]).upper().removeprefix("AS")) < 0:
                    raise ValueError
            except ValueError as exc:
                raise Problem(422, "Invalid field",
                              f"hops[{i}].asn is not an AS number") from exc
            hop = {**hop,
                   "asn": int(str(hop["asn"]).upper().removeprefix("AS"))}
        for key in ("resolved_ip", "asn", "http_status", "server_header"):
            if hop.get(key) == "":
                hop = {**hop, key: None}
        out.append(hop)
    return out


class CaptureIn(BaseModel):
    requested_url: str
    capture_method: str
    final_url: str | None = None
    capture_tool: str | None = None
    egress_profile_id: str | None = None
    user_agent: str | None = None
    viewport: str | None = None
    http_status: int | None = None
    is_live: bool | None = None
    page_title: str | None = None
    visible_text: str | None = None
    favicon_hash: str | None = None
    screenshot_evidence_id: str | None = None
    dom_evidence_id: str | None = None
    har_evidence_id: str | None = None
    tls_subject: str | None = None
    tls_issuer: str | None = None
    tls_spki_sha256: str | None = None
    #: The certificate's validity window; the console reads the issue date against the first lure.
    tls_not_before: date | None = None
    tls_not_after: date | None = None
    #: docs/19 §6, legal item L5. Entering credentials — including canary
    #: ones — into a phishing page may constitute unauthorised access.
    #: There is no code in this platform that does it; this records that a
    #: human did, under a written authority.
    submitted_input: bool = False
    submission_authority_ref: str | None = None
    hops: list[dict] = []
    note: str | None = None
    classification: str = "AMBER"
    compartments: list[str] = []


def _gate_exhibits(conn: psycopg.Connection, user: CurrentUser, case_id: UUID,
                   body: BaseModel, fields: tuple[str, ...]) -> dict[str, UUID | None]:
    """Every exhibit the body names must be in this case and readable by this caller, checked
    before anything is written: the evidence columns are only FK-constrained, and the constraint
    runs as the table owner, so any id in `core.evidence` would otherwise do, including one the
    screenshot route would then render, and an id that names nothing would be a 500.

    One answer for an exhibit that does not exist, belongs to a case the caller cannot see, or is
    above their labels, so the status is no existence oracle; the refusal still writes its
    AUTHZ_DENIED row (`gate_element`, decision 230). `evidence.read`, which the route's gate did
    not ask, is asked first whether or not the exhibit exists. Content is read only after the gate.
    Returns each field's id as a UUID, None where the body left it out."""
    parsed: dict[str, UUID | None] = {}
    for field in fields:
        raw = getattr(body, field)
        if not raw:
            parsed[field] = None
            continue
        try:
            exhibit_id = UUID(raw)
        except ValueError as exc:
            raise Problem(422, "Invalid field", f"{field} is not a UUID") from exc
        gate_element(conn, user, case_id=case_id, kind="evidence",
                     element_id=exhibit_id, permission_key="evidence.read",
                     missing_detail=f"no such exhibit for {field}",
                     case_gated=False)
        parsed[field] = exhibit_id
    return parsed


@router.post("/captures", status_code=201,
             dependencies=[Depends(rate_limit("capture"))])
def create_capture(
    case_id: UUID, body: CaptureIn,
    user: CurrentUser = Depends(current_user),
    conn: psycopg.Connection = Depends(get_conn),
) -> dict:
    authorize_object(conn, user, case_id=case_id, permission_key="evidence.upload")
    check_writable_labels(conn, user, classification=body.classification,
                          compartments=frozenset(body.compartments))
    exhibits = _gate_exhibits(
        conn, user, case_id, body,
        ("screenshot_evidence_id", "dom_evidence_id", "har_evidence_id"))
    _one_of(body.capture_method, _CAPTURE_METHODS, "capture_method")
    # The table refuses an active capture with no egress profile; said here as a sentence, as the
    # console's form posts to this route and a CHECK violation is a 500.
    if (body.capture_method not in _PASSIVE_METHODS
            and not body.egress_profile_id):
        raise Problem(422, "Invalid field",
                      "an active capture (fetched from this estate) needs the "
                      "egress profile it went out through; a capture somebody "
                      "else made is VICTIM_SUPPLIED, ANALYST_UPLOAD or "
                      "PASSIVE_FEED")
    hops = _clean_hops(body.hops)
    spki = _spki_sha256(body.tls_spki_sha256)
    if not body.requested_url.strip():
        raise Problem(422, "Invalid field", "requested_url is required")
    try:
        capture_id = _svc(conn).record_capture(
            case_id=case_id,
            requested_url=body.requested_url,
            capture_method=body.capture_method,
            captured_by=user.user_id,
            final_url=body.final_url,
            hops=hops,
            egress_profile_id=(UUID(body.egress_profile_id)
                               if body.egress_profile_id else None),
            screenshot_evidence_id=exhibits["screenshot_evidence_id"],
            dom_evidence_id=exhibits["dom_evidence_id"],
            har_evidence_id=exhibits["har_evidence_id"],
            tls={"subject": body.tls_subject, "issuer": body.tls_issuer,
                 "not_before": body.tls_not_before,
                 "not_after": body.tls_not_after,
                 "spki_sha256": spki},
            submitted_input=body.submitted_input,
            submission_authority_ref=body.submission_authority_ref,
            classification=body.classification,
            compartments=frozenset(body.compartments),
            capture_tool=body.capture_tool, user_agent=body.user_agent,
            viewport=body.viewport, http_status=body.http_status,
            is_live=body.is_live, page_title=body.page_title,
            visible_text=body.visible_text, favicon_hash=body.favicon_hash,
            note=body.note,
        )
    except DeceptionError as exc:
        raise Problem(422, "Capture refused", safe_detail(exc)) from exc
    except psycopg.errors.ForeignKeyViolation as exc:
        # A well-formed profile id that names no row is the one foreign key the body can still
        # break (the exhibits were gated above): a sentence, with no id echoed, and no row stored.
        if exc.diag.constraint_name != "capture_egress_profile_id_fkey":
            raise
        raise Problem(422, "Invalid field",
                      "egress_profile_id names no egress profile") from None
    except ValueError as exc:
        raise Problem(422, "Invalid field", safe_detail(exc)) from exc
    return {"id": str(capture_id)}


@router.get("/captures")
def list_captures(
    case_id: UUID, limit: int = page_limit(100),
    user: CurrentUser = Depends(current_user),
    conn: psycopg.Connection = Depends(get_conn),
) -> dict:
    authorize_object(conn, user, case_id=case_id, permission_key="evidence.read")
    clearance, comps = _ceiling(conn, user, case_id)
    svc = _svc(conn)
    captures = svc.captures(case_id, clearance=clearance, compartments=comps,
                            limit=min(limit, 500))
    # An exhibit above this caller is not named by the capture citing it.
    withhold_cited(conn, user, case_id, captures, _CAPTURE_EXHIBITS)
    # `also_seen` and `proposable` on every row, computed over what this caller may see, like the
    # rows themselves.
    return {"captures": svc.annotate(case_id, "capture", captures,
                                     clearance=clearance, compartments=comps)}


@router.get("/captures/{capture_id}")
def get_capture(
    case_id: UUID, capture_id: UUID,
    user: CurrentUser = Depends(current_user),
    conn: psycopg.Connection = Depends(get_conn),
) -> dict:
    authorize_object(conn, user, case_id=case_id, permission_key="evidence.read")
    clearance, comps = _ceiling(conn, user, case_id)
    capture = _svc(conn).capture(capture_id, clearance=clearance, compartments=comps)
    if capture is None or capture["case_id"] != str(case_id):
        # Identical answer for "does not exist", "belongs to another case"
        # and "you may not see it" — a status code must not be an
        # existence oracle for a compartmented case.
        raise Problem(404, "Not found", "no such capture")
    _gate_the_item(conn, user, case_id, capture)
    withhold_cited(conn, user, case_id, [capture], _CAPTURE_EXHIBITS)
    svc = _svc(conn)
    svc.annotate(case_id, "capture", [capture], clearance=clearance,
                 compartments=comps)
    # What the certificate's issue date is read against: the earliest message or call in the case.
    capture["first_lure"] = svc.first_lure(case_id, clearance=clearance,
                                           compartments=comps)
    return capture


#: One answer for a capture whose screenshot is above the caller, in another case or not there.
NO_SCREENSHOT = "this capture has no screenshot"


@router.get("/captures/{capture_id}/screenshot")
def capture_screenshot(
    case_id: UUID, capture_id: UUID,
    user: CurrentUser = Depends(current_user),
    conn: psycopg.Connection = Depends(get_conn),
) -> Response:
    """The one inline exhibit path in the platform. See the module
    docstring for the five guards; each `Problem` below is one of them."""
    from noctornal_api.evidence import EvidenceService, EvidenceStorage, IntegrityError

    authorize_object(conn, user, case_id=case_id, permission_key="evidence.read")
    clearance, comps = _ceiling(conn, user, case_id)
    capture = _svc(conn).capture(capture_id, clearance=clearance, compartments=comps)
    if capture is None or capture["case_id"] != str(case_id):
        raise Problem(404, "Not found", "no such capture")
    evidence_id = capture.get("screenshot_evidence_id")
    exhibit = UUID(evidence_id) if evidence_id else None

    # The exhibit's own case and labels, through `gate_element`: `EvidenceService.view()` has no
    # authorisation of its own, and a capture can cite an exhibit above its labels or in another
    # case, so the gate runs here as in `routers/evidence._authorize_exhibit` (gate rules (a) and
    # (b)). An exhibit above the caller, another case's and a capture with none are one 404 with
    # one AUTHZ_DENIED row (decision 230), before anything else about the exhibit is revealed,
    # including whether it is hostile. As a second gate it counts a break-glass use only when the
    # route's gate did not: one screenshot served is one use.
    gate_element(conn, user, case_id=case_id, kind="evidence", element_id=exhibit,
                 permission_key="evidence.read", missing_detail=NO_SCREENSHOT)
    hostile = conn.execute(
        "SELECT is_hostile_markup FROM core.evidence WHERE id = %s",
        (exhibit,)).fetchone()
    if hostile is None:
        raise Problem(404, "Not found", NO_SCREENSHOT)

    if hostile[0]:
        raise Problem(
            409, "Not renderable",
            "this exhibit is marked as attacker-authored markup and is "
            "download-only. Fetch it from the sample origin.")

    try:
        data = EvidenceService(conn, EvidenceStorage()).view(exhibit, user.user_id)
    except IntegrityError as exc:
        raise Problem(409, "Integrity failure", safe_detail(exc)) from exc

    media_type = raster_type_of(data)
    if media_type is None:
        # The stored media_type said image; the bytes disagree. That is
        # either a broken upload or the attack this check exists for, and
        # both end the same way.
        raise Problem(
            415, "Not an image",
            "the stored bytes are not a raster image (the declared media "
            "type is client-supplied and is not trusted here)")
    return Response(
        content=data, media_type=media_type,
        headers={
            "Content-Disposition": f'inline; filename="{capture_id}"',
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'none'; sandbox",
            "Cross-Origin-Resource-Policy": "same-origin",
            "Referrer-Policy": "no-referrer",
            "Cache-Control": "private, no-store",
        },
    )


# ---------------------------------------------------------------------------
# Email (BEC)
# ---------------------------------------------------------------------------

@router.post("/emails", status_code=201,
             dependencies=[Depends(rate_limit("evidence.ingest"))])
@body_cap(lambda: MAX_EML_BYTES, what="an email exhibit")
async def upload_email(
    case_id: UUID,
    file: UploadFile = File(...),
    direction: str = Form("INBOUND_TO_VICTIM"),
    classification: str = Form("AMBER"),
    display_name_impersonates: str | None = Form(None),
    user: CurrentUser = Depends(current_user),
    conn: psycopg.Connection = Depends(get_conn),
) -> dict:
    """Ingest a `.eml`: store the raw bytes as a hostile exhibit, then
    parse the headers into findings.

    The exhibit lands FIRST and the parse is derived from it, never the
    other way round. If the parser is improved next year, the exhibit is
    still the thing the analysis was made from — invariant 5's spirit: the
    original is not edited by a better reading of it.
    """
    from noctornal_api.evidence import EvidenceService, EvidenceStorage

    authorize_object(conn, user, case_id=case_id, permission_key="evidence.upload")
    check_writable_labels(conn, user, classification=classification)
    # Checked before the exhibit is written: an unknown direction would fail a CHECK in
    # `record_email` after the .eml was already stored write-once with nothing recording it.
    _one_of(direction, _EMAIL_DIRECTIONS, "direction")

    # BodyCappedRoute capped the body at MAX_EML_BYTES before the multipart parser saw it (the
    # marker above), and `parse_eml` re-checks the length. An empty exhibit is a mistake the 422
    # names.
    data = await file.read()
    if not data:
        raise Problem(422, "Empty", "no bytes were uploaded")
    svc = EvidenceService(conn, EvidenceStorage())
    result = svc.ingest(
        case_id=case_id,
        title=file.filename or "message.eml",
        media_type="message/rfc822",
        data=data,
        acquired_by=user.user_id,
        acquisition_method="MANUAL_UPLOAD",
        classification=classification,
        is_hostile_markup=True,      # explicit; the derivation agrees
        reader_ceiling=user_ceiling(conn, user.user_id, case_id=case_id),
    )
    parsed = parse_eml(data)
    try:
        message_id = _svc(conn).record_email(
            case_id=case_id, evidence_id=result.evidence_id, parsed=parsed,
            recorded_by=user.user_id, direction=direction,
            display_name_impersonates=display_name_impersonates,
            classification=classification)
    except DeceptionError as exc:
        raise Problem(422, "Not recorded", safe_detail(exc)) from exc
    except psycopg.DataError as exc:
        # A backstop: the parser swaps out what a column cannot hold. The exhibit is lodged and a
        # retry deduplicates onto it, so the analyst is told that rather than handed a 500.
        raise Problem(
            422, "Not recorded",
            f"the message was lodged as exhibit {result.evidence_id}, but a "
            f"header it carries could not be recorded "
            f"({safe_detail(exc)}).") from exc
    return {"id": str(message_id), "evidence_id": str(result.evidence_id),
            "parse_gaps": parsed.gaps,
            "from_replyto_divergent": parsed.from_replyto_divergent,
            "selector_candidates": selector_candidates_for_email(parsed)}


@router.get("/emails")
def list_emails(
    case_id: UUID, divergent_only: bool = False, limit: int = page_limit(100),
    user: CurrentUser = Depends(current_user),
    conn: psycopg.Connection = Depends(get_conn),
) -> dict:
    authorize_object(conn, user, case_id=case_id, permission_key="evidence.read")
    clearance, comps = _ceiling(conn, user, case_id)
    svc = _svc(conn)
    return {"emails": svc.annotate(
        case_id, "email",
        svc.emails(case_id, clearance=clearance, compartments=comps,
                   divergent_only=divergent_only, limit=min(limit, 500)),
        clearance=clearance, compartments=comps)}


@router.get("/emails/{message_id}")
def get_email(
    case_id: UUID, message_id: UUID,
    user: CurrentUser = Depends(current_user),
    conn: psycopg.Connection = Depends(get_conn),
) -> dict:
    authorize_object(conn, user, case_id=case_id, permission_key="evidence.read")
    clearance, comps = _ceiling(conn, user, case_id)
    message = _svc(conn).email(message_id, clearance=clearance, compartments=comps)
    if message is None or message["case_id"] != str(case_id):
        raise Problem(404, "Not found", "no such message")
    _gate_the_item(conn, user, case_id, message)
    return _svc(conn).annotate(case_id, "email", [message],
                               clearance=clearance, compartments=comps)[0]


# ---------------------------------------------------------------------------
# Calls (vishing)
# ---------------------------------------------------------------------------

class CallIn(BaseModel):
    started_at: datetime
    direction: str
    record_source: str
    #: WHAT THE VICTIM SAW. Attacker-chosen; never becomes a selector.
    presented_number: str | None = None
    presented_number_e164: str | None = None
    presented_name: str | None = None
    #: WHAT THE NETWORK SAW. Durable.
    originating_trunk: str | None = None
    p_asserted_identity: str | None = None
    carrier_name: str | None = None
    stir_shaken_attestation: str | None = None
    stir_shaken_verified: bool = False
    called_number_e164: str | None = None
    ended_at: datetime | None = None
    duration_seconds: int | None = None
    disposition: str | None = None
    sip_call_id: str | None = None
    sip_from_uri: str | None = None
    sip_to_uri: str | None = None
    source_ip: str | None = None
    evidence_id: str | None = None
    #: Legal item L4. Content, not metadata — refused without a basis.
    recording_evidence_id: str | None = None
    recording_lawful_basis: str | None = None
    note: str | None = None
    classification: str = "AMBER"
    compartments: list[str] = []


@router.post("/calls", status_code=201,
             dependencies=[Depends(rate_limit("capture"))])
def create_call(
    case_id: UUID, body: CallIn,
    user: CurrentUser = Depends(current_user),
    conn: psycopg.Connection = Depends(get_conn),
) -> dict:
    authorize_object(conn, user, case_id=case_id, permission_key="evidence.upload")
    check_writable_labels(conn, user, classification=body.classification,
                          compartments=frozenset(body.compartments))
    exhibits = _gate_exhibits(conn, user, case_id, body,
                              ("evidence_id", "recording_evidence_id"))
    payload = body.model_dump()
    for key in ("started_at", "direction", "record_source", "classification",
                "compartments", "recording_evidence_id",
                "recording_lawful_basis"):
        payload.pop(key, None)
    payload["evidence_id"] = exhibits["evidence_id"]
    _one_of(body.direction, _CALL_DIRECTIONS, "direction")
    _one_of(body.record_source, _RECORD_SOURCES, "record_source")
    _one_of(body.disposition, _DISPOSITIONS, "disposition")
    _one_of(body.stir_shaken_attestation, _ATTESTATIONS,
            "stir_shaken_attestation")
    # Two more of the table's CHECKs, said as sentences for the console's form rather than 500s.
    if body.stir_shaken_verified and not body.stir_shaken_attestation:
        raise Problem(422, "Invalid field",
                      "a verified STIR/SHAKEN signature needs the attestation "
                      "level it carried")
    if body.ended_at is not None and body.ended_at < body.started_at:
        raise Problem(422, "Invalid field", "the call ends before it starts")
    if body.duration_seconds is not None and body.duration_seconds < 0:
        raise Problem(422, "Invalid field", "a call's duration cannot be negative")
    if body.source_ip:
        import ipaddress
        try:
            ipaddress.ip_address(body.source_ip)
        except ValueError as exc:
            raise Problem(422, "Invalid field",
                          "source_ip is not an IP address") from exc
    try:
        call_id = _svc(conn).record_call(
            case_id=case_id, started_at=body.started_at,
            direction=body.direction, record_source=body.record_source,
            recorded_by=user.user_id,
            recording_evidence_id=exhibits["recording_evidence_id"],
            recording_lawful_basis=body.recording_lawful_basis,
            classification=body.classification,
            compartments=frozenset(body.compartments), **payload)
    except DeceptionError as exc:
        raise Problem(422, "Call refused", safe_detail(exc)) from exc
    except ValueError as exc:
        raise Problem(422, "Invalid field", safe_detail(exc)) from exc
    return {"id": str(call_id)}


@router.get("/calls")
def list_calls(
    case_id: UUID, limit: int = page_limit(100),
    user: CurrentUser = Depends(current_user),
    conn: psycopg.Connection = Depends(get_conn),
) -> dict:
    authorize_object(conn, user, case_id=case_id, permission_key="evidence.read")
    clearance, comps = _ceiling(conn, user, case_id)
    svc = _svc(conn)
    calls = svc.calls(case_id, clearance=clearance,
                      compartments=comps, limit=min(limit, 500))
    # An exhibit above this caller is not named by the call citing it.
    withhold_cited(conn, user, case_id, calls, _CALL_EXHIBITS)
    for call in calls:
        # One row per selector, reasons merged, so a SIP URI arriving as From and as
        # P-Asserted-Identity is listed once.
        call["selector_candidates"] = merge_candidates(
            selector_candidates_for_call({
                **call["durable"], **{
                    "called_number_e164": call["called_number_e164"],
                    "sip_from_uri": call["sip_from_uri"],
                    "sip_to_uri": call["sip_to_uri"],
                    "presented_number_e164": call["presented"]["number_e164"],
                }}))
    return {"calls": svc.annotate(case_id, "call", calls,
                                  clearance=clearance, compartments=comps)}


class ProposeBody(BaseModel):
    #: A `key` from the record's `proposable` list. Nothing else is taken:
    #: the proposal is derived from the stored record.
    key: str


#: The path segment each channel is listed under, and the channel's name.
_PROPOSE_CHANNELS = {"captures": "capture", "emails": "email",
                     "calls": "call"}


@router.post("/{kind}/{record_id}/propose", status_code=201,
             dependencies=[Depends(rate_limit("capture"))])
def propose_from_record(
    case_id: UUID, kind: str, record_id: UUID, body: ProposeBody,
    user: CurrentUser = Depends(current_user),
    conn: psycopg.Connection = Depends(get_conn),
) -> dict:
    """Propose an INFRA or LURE entity from one capture's, message's or call's durable fields,
    into this case's triage queue.

    Gated like `/proposals/capture`, on `evidence.upload`; accepting stays `proposal.review`'s. The
    record is fetched under the caller's labels, and the proposal is held to what they could author
    (`check_writable_labels`, which a break-glass grant does not raise): others will act on it.
    """
    if kind not in _PROPOSE_CHANNELS:
        raise Problem(404, "Not found", "no such record kind")
    channel = _PROPOSE_CHANNELS[kind]
    authorize_object(conn, user, case_id=case_id,
                     permission_key="evidence.upload")
    clearance, comps = _ceiling(conn, user, case_id)
    svc = _svc(conn)
    if channel == "capture":
        record = svc.capture(record_id, clearance=clearance, compartments=comps)
    elif channel == "email":
        record = svc.email(record_id, clearance=clearance, compartments=comps)
    else:
        record = svc.call(record_id, clearance=clearance, compartments=comps)
    if record is None or record["case_id"] != str(case_id):
        raise Problem(404, "Not found", f"no such {channel}")
    check_writable_labels(
        conn, user, classification=record["classification"],
        compartments=frozenset(record.get("compartments") or []))
    try:
        return svc.propose(case_id, channel, record, body.key,
                           clearance=clearance, compartments=comps)
    except DeceptionError as exc:
        raise Problem(409, "Conflict", safe_detail(exc)) from exc


@router.get("/search", dependencies=[Depends(rate_limit("search"))])
def search_records(
    case_id: UUID,
    q: str = Query(..., min_length=1, max_length=1024),
    limit: int = page_limit(50, 200),
    user: CurrentUser = Depends(current_user),
    conn: psycopg.Connection = Depends(get_conn),
) -> dict:
    """The captures, messages and calls in this case whose hosts, addresses or URLs contain `q`
    (defanged forms accepted), for the Search pane.

    Gated as the three lists are, on `evidence.read`, filtered by the caller's own ceiling on this
    case, and metered on the `search` meter. The query cap is `routers/search.py`'s `MAX_QUERY`."""
    authorize_object(conn, user, case_id=case_id, permission_key="evidence.read")
    clearance, comps = _ceiling(conn, user, case_id)
    return _svc(conn).search(case_id, q, clearance=clearance,
                             compartments=comps, limit=limit)


@router.get("/defang")
def defang_preview(
    case_id: UUID, value: str,
    user: CurrentUser = Depends(current_user),
    conn: psycopg.Connection = Depends(get_conn),
) -> dict:
    """Defang an arbitrary string for safe display or a report.

    Case-scoped and gated even though it is a pure function of its input:
    an ungated utility endpoint on an authenticated API is a free oracle,
    and there is no reason to hand one out.
    """
    authorize_object(conn, user, case_id=case_id, permission_key="evidence.read")
    return {"value": value[:4096], "defanged": defang(value[:4096])}
