"""Administration, Egress: where anything may leave this deployment (docs/00 decision 68).

Reads need egress.log.read (SYS_ADMIN, SECURITY_OFFICER) and are filtered by the caller's own
clearance. Every write needs the step-up egress.manage (SYS_ADMIN), is metered by admin.egress and
is audited by egress_admin.py. An exit's host, port, user name and password are sealed for the
egress proxy and appear in no response, audit detail or log line; a 422 names the field and never
echoes the value.
"""
from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

import psycopg
from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field

from noctornal_api import egress_ledger
from noctornal_api.db import SystemPurpose
from noctornal_api.egress_admin import EgressAdminError, EgressAdminService
from noctornal_api.http.deps import (
    CurrentUser,
    get_conn,
    require_global,
    system_conn,
    user_ceiling,
)
from noctornal_api.http.errors import Problem, safe_detail
from noctornal_api.http.limits import rate_limit
from noctornal_api.http.paging import page_limit
from noctornal_api.security.access import TLP_NAMES
from noctornal_api.security.egress_seal import ExitEndpoint

router = APIRouter(prefix="/admin/egress", tags=["admin"])

MANAGE = "egress.manage"
READ = "egress.log.read"
_WRITE = [Depends(rate_limit("admin.egress"))]
#: Every write lands on a system connection (0179): the egress tables are read-only to the request
#: role, so a statement injected into a request cannot add a route or widen a profile without this
#: gate, its step-up and the service's audit row.
_CONFIG = system_conn(SystemPurpose.CONFIGURATION)


class PolicyBody(BaseModel):
    ceiling: Literal[*TLP_NAMES] | None = None
    allowed_ports: list[int] | None = Field(default=None, max_length=16)
    any_public_host: bool | None = None
    allowed_host_suffixes: list[str] | None = Field(default=None, max_length=64)
    allowed_cidrs: list[str] | None = Field(default=None, max_length=64)
    allow_onion: bool | None = None
    resolve_at_proxy: bool | None = None
    idle_timeout_s: int | None = Field(default=None, ge=5, le=3600)
    max_session_s: int | None = Field(default=None, ge=10, le=86400)
    max_concurrent: int | None = Field(default=None, ge=1, le=64)


class CreateProfileBody(BaseModel):
    name: str = Field(min_length=3, max_length=80)
    kind: Literal["RESIDENTIAL", "DATACENTRE", "TOR", "VPN"]
    region: str | None = Field(default=None, max_length=80)
    # Required, with no default: the label a profile may carry is a
    # decision, and a default here would be one nobody took.
    ceiling: Literal[*TLP_NAMES]
    policy: PolicyBody = Field(default_factory=PolicyBody)


class ExitBody(BaseModel):
    exit_kind: Literal["DIRECT", "HTTP", "HTTPS", "SOCKS5"]
    host: str | None = Field(default=None, max_length=253)
    port: int | None = Field(default=None, ge=1, le=65535)
    username: str = Field(default="", max_length=255)
    password: str = Field(default="", max_length=255)
    cleartext_ack: bool = False


class ReasonBody(BaseModel):
    reason: str = Field(min_length=5, max_length=500)


class LimitsBody(BaseModel):
    idle_timeout_s: int | None = Field(default=None, ge=5, le=3600)
    max_session_s: int | None = Field(default=None, ge=10, le=86400)
    max_concurrent: int | None = Field(default=None, ge=1, le=64)


class CreateRouteBody(BaseModel):
    name: str = Field(min_length=2, max_length=40)
    description: str = Field(min_length=5, max_length=500)
    limits: LimitsBody = Field(default_factory=LimitsBody)


class UpdateRouteBody(BaseModel):
    description: str | None = Field(default=None, min_length=5, max_length=500)
    limits: LimitsBody = Field(default_factory=LimitsBody)
    is_active: bool | None = None


class DestinationBody(BaseModel):
    entry: str = Field(min_length=3, max_length=300)
    note: str = Field(min_length=5, max_length=500)


class CheckBody(BaseModel):
    route_kind: Literal["persona", "integration"]
    route_id: UUID
    host: str = Field(min_length=1, max_length=260)
    port: int = Field(ge=1, le=65535)


def _refuse(exc: EgressAdminError) -> Problem:
    if exc.status == 404:
        return Problem(404, "Not found", safe_detail(exc))
    return Problem(409, "Conflict", safe_detail(exc))


def _svc(conn) -> EgressAdminService:
    return EgressAdminService(conn)


def _clearance(conn, user: CurrentUser) -> tuple[str, frozenset[str]]:
    level, held = user_ceiling(conn, user.user_id)
    return level.name, held


@router.get("", response_model=dict)
def overview(
    user: CurrentUser = Depends(require_global(READ)),
    conn: psycopg.Connection = Depends(get_conn),
) -> dict:
    """Profiles, routes and the proxy's state, within the caller's
    clearance, and what the caller may do here."""
    clearance, held = _clearance(conn, user)
    body = _svc(conn).overview(clearance=clearance, compartments=held)
    manage = conn.execute(
        """SELECT EXISTS (SELECT 1 FROM iam.user_role ur
             JOIN iam.role_permission rp ON rp.role_key = ur.role_key
            WHERE ur.user_id = %s AND rp.permission_key = %s)""",
        (user.user_id, MANAGE)).fetchone()[0]
    body["you"] = {"may_manage": bool(manage), "clearance": clearance}
    return body


@router.post("/profiles", response_model=dict, status_code=201, dependencies=_WRITE)
def create_profile(body: CreateProfileBody,
                   user: CurrentUser = Depends(require_global(MANAGE)),
                   conn: psycopg.Connection = Depends(get_conn),
                   sconn: psycopg.Connection = Depends(_CONFIG)) -> dict:
    try:
        return _svc(sconn).create_profile(
            actor_id=user.user_id, name=body.name, kind=body.kind, region=body.region,
            ceiling=body.ceiling, policy=body.policy.model_dump(exclude_none=True))
    except EgressAdminError as exc:
        raise _refuse(exc) from exc


@router.patch("/profiles/{profile_id}/policy", response_model=dict, dependencies=_WRITE)
def set_policy(profile_id: UUID, body: PolicyBody,
               user: CurrentUser = Depends(require_global(MANAGE)),
               conn: psycopg.Connection = Depends(get_conn),
               sconn: psycopg.Connection = Depends(_CONFIG)) -> dict:
    clearance, _held = _clearance(conn, user)
    try:
        return _svc(sconn).set_policy(actor_id=user.user_id, profile_id=profile_id,
                                     clearance=clearance,
                                     policy=body.model_dump(exclude_none=True))
    except EgressAdminError as exc:
        raise _refuse(exc) from exc


@router.put("/profiles/{profile_id}/exit", response_model=dict, dependencies=_WRITE)
def seal_exit(profile_id: UUID, body: ExitBody,
              user: CurrentUser = Depends(require_global(MANAGE)),
              conn: psycopg.Connection = Depends(get_conn),
              sconn: psycopg.Connection = Depends(_CONFIG)) -> dict:
    """Seal an exit for the egress proxy. The answer carries the key id and
    whether the profile now reaches further, never any part of the exit."""
    endpoint = None
    if body.exit_kind != "DIRECT":
        if not body.host or body.port is None:
            raise Problem(409, "Conflict", "Give the exit's host and port.")
        endpoint = ExitEndpoint(body.host, body.port, body.username, body.password)
    try:
        return _svc(sconn).seal_exit(actor_id=user.user_id, profile_id=profile_id,
                                    exit_kind=body.exit_kind, endpoint=endpoint,
                                    cleartext_ack=body.cleartext_ack)
    except EgressAdminError as exc:
        raise _refuse(exc) from exc


@router.post("/profiles/{profile_id}/passive-default", response_model=dict,
             dependencies=_WRITE)
def passive_default(profile_id: UUID,
                    user: CurrentUser = Depends(require_global(MANAGE)),
                    conn: psycopg.Connection = Depends(get_conn),
                    sconn: psycopg.Connection = Depends(_CONFIG)) -> dict:
    try:
        return _svc(sconn).set_passive_default(actor_id=user.user_id, profile_id=profile_id)
    except EgressAdminError as exc:
        raise _refuse(exc) from exc


@router.post("/profiles/{profile_id}/activate", response_model=dict, dependencies=_WRITE)
def activate(profile_id: UUID, user: CurrentUser = Depends(require_global(MANAGE)),
             conn: psycopg.Connection = Depends(get_conn),
             sconn: psycopg.Connection = Depends(_CONFIG)) -> dict:
    try:
        return _svc(sconn).set_active(actor_id=user.user_id, profile_id=profile_id,
                                     active=True)
    except EgressAdminError as exc:
        raise _refuse(exc) from exc


@router.post("/profiles/{profile_id}/deactivate", response_model=dict, dependencies=_WRITE)
def deactivate(profile_id: UUID, user: CurrentUser = Depends(require_global(MANAGE)),
               conn: psycopg.Connection = Depends(get_conn),
               sconn: psycopg.Connection = Depends(_CONFIG)) -> dict:
    try:
        return _svc(sconn).set_active(actor_id=user.user_id, profile_id=profile_id,
                                     active=False)
    except EgressAdminError as exc:
        raise _refuse(exc) from exc


@router.post("/profiles/{profile_id}/retire", response_model=dict, dependencies=_WRITE)
def retire(profile_id: UUID, body: ReasonBody,
           user: CurrentUser = Depends(require_global(MANAGE)),
           conn: psycopg.Connection = Depends(get_conn),
           sconn: psycopg.Connection = Depends(_CONFIG)) -> dict:
    try:
        return _svc(sconn).retire(actor_id=user.user_id, profile_id=profile_id,
                                 reason=body.reason)
    except EgressAdminError as exc:
        raise _refuse(exc) from exc


@router.post("/routes", response_model=dict, status_code=201, dependencies=_WRITE)
def create_route(body: CreateRouteBody,
                 user: CurrentUser = Depends(require_global(MANAGE)),
                 conn: psycopg.Connection = Depends(get_conn),
                 sconn: psycopg.Connection = Depends(_CONFIG)) -> dict:
    try:
        return _svc(sconn).create_route(actor_id=user.user_id, name=body.name,
                                       description=body.description,
                                       limits=body.limits.model_dump(exclude_none=True))
    except EgressAdminError as exc:
        raise _refuse(exc) from exc


@router.patch("/routes/{route_id}", response_model=dict, dependencies=_WRITE)
def update_route(route_id: UUID, body: UpdateRouteBody,
                 user: CurrentUser = Depends(require_global(MANAGE)),
                 conn: psycopg.Connection = Depends(get_conn),
                 sconn: psycopg.Connection = Depends(_CONFIG)) -> dict:
    try:
        return _svc(sconn).update_route(actor_id=user.user_id, route_id=route_id,
                                       description=body.description,
                                       limits=body.limits.model_dump(exclude_none=True),
                                       is_active=body.is_active)
    except EgressAdminError as exc:
        raise _refuse(exc) from exc


@router.post("/routes/{route_id}/retire", response_model=dict, dependencies=_WRITE)
def retire_route(route_id: UUID, body: ReasonBody,
                 user: CurrentUser = Depends(require_global(MANAGE)),
                 conn: psycopg.Connection = Depends(get_conn),
                 sconn: psycopg.Connection = Depends(_CONFIG)) -> dict:
    try:
        return _svc(sconn).retire_route(actor_id=user.user_id, route_id=route_id,
                                       reason=body.reason)
    except EgressAdminError as exc:
        raise _refuse(exc) from exc


@router.post("/routes/{route_id}/destinations", response_model=dict, status_code=201,
             dependencies=_WRITE)
def add_destination(route_id: UUID, body: DestinationBody,
                    user: CurrentUser = Depends(require_global(MANAGE)),
                    conn: psycopg.Connection = Depends(get_conn),
                    sconn: psycopg.Connection = Depends(_CONFIG)) -> dict:
    try:
        return _svc(sconn).add_destination(actor_id=user.user_id, route_id=route_id,
                                          entry=body.entry, note=body.note)
    except EgressAdminError as exc:
        raise _refuse(exc) from exc


@router.post("/routes/{route_id}/destinations/{destination_id}/retire",
             response_model=dict, dependencies=_WRITE)
def retire_destination(route_id: UUID, destination_id: UUID,
                       user: CurrentUser = Depends(require_global(MANAGE)),
                       conn: psycopg.Connection = Depends(get_conn),
                       sconn: psycopg.Connection = Depends(_CONFIG)) -> dict:
    try:
        return _svc(sconn).retire_destination(actor_id=user.user_id, route_id=route_id,
                                             destination_id=destination_id)
    except EgressAdminError as exc:
        raise _refuse(exc) from exc


@router.get("/connections", response_model=dict)
def connections(
    route_id: str | None = Query(default=None, max_length=60),
    event: Literal["OPEN", "REFUSED", "PREAUTH", "REWRAP"] | None = None,
    since: datetime | None = None,
    limit: int = page_limit(200, 500),
    user: CurrentUser = Depends(require_global(READ)),
    conn: psycopg.Connection = Depends(get_conn),
) -> dict:
    """The connection log within the caller's clearance, newest first, each
    OPEN paired with its CLOSE, and whether any row of the whole log was
    withheld, whatever route, event or window was asked about. Never how
    many."""
    if since is not None and since.tzinfo is None:
        raise Problem(422, "Validation failed", "Times are UTC: send an offset.")
    clearance, held = _clearance(conn, user)
    return egress_ledger.listing(conn, clearance=clearance, compartments=held,
                                 route_id=route_id or None, event=event, since=since,
                                 limit=limit)


@router.get("/connections/verify", response_model=dict)
def verify(user: CurrentUser = Depends(require_global(READ)),
           conn: psycopg.Connection = Depends(get_conn)) -> dict:
    """Recompute the ledger's hash chain. The number of rows checked goes only to a reader the log
    hides nothing from, because the chain's length less the rows shown is how many were withheld;
    a break is reported to every reader, with the sequence number of the first broken row."""
    clearance, held = _clearance(conn, user)
    out = egress_ledger.verify(conn)
    if egress_ledger.withholds_any(conn, clearance=clearance, compartments=held):
        out["rows"] = None
    return out


@router.post("/check", response_model=dict, dependencies=_WRITE)
def check(body: CheckBody, user: CurrentUser = Depends(require_global(READ)),
          conn: psycopg.Connection = Depends(get_conn)) -> dict:
    """Would a route allow host:port? A dry run by name: no DNS and no
    connection. A profile above the caller's clearance is 404."""
    clearance, held = _clearance(conn, user)
    try:
        return _svc(conn).check(route_kind=body.route_kind, route_id=body.route_id,
                                host=body.host, port=body.port, clearance=clearance,
                                compartments=held)
    except EgressAdminError as exc:
        raise _refuse(exc) from exc
