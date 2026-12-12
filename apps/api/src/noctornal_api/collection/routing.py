"""Which egress route a source or a persona reads through, and the checks on its profile (docs/17, docs/20)."""
from __future__ import annotations

from contextlib import contextmanager
from uuid import UUID

import psycopg

from noctornal_api import egress
from noctornal_api.collection.contract import (
    SourceRow,
    _attr,
)
from noctornal_api.collection.errors import (
    EgressUnavailable,
)
from noctornal_api.collection.service_support import (
    EGRESS_NONE_SENTENCE,
    EGRESS_RETIRED_SENTENCE,
)
from noctornal_api.egress_policy import (
    PASSIVE_PROFILE,
    EgressRoute,
)
from noctornal_api.pinned_http import (
    RouteUnavailable,
    redact,
    secret_in_scope,
)


@contextmanager
def _route_secret(route: EgressRoute):
    """The route's proxy token is registered for redaction for the life of the route: a library
    holding it as a plain password (Telethon's proxy dict) could otherwise echo it into an error
    this codebase stores. A DIRECT route carries none."""
    token = getattr(route, "token", None) if route is not None else None
    if route is not None and route.proxied and token:
        with secret_in_scope(token):
            yield
    else:
        yield


def _route_for_source(conn: psycopg.Connection, source: SourceRow,
                      persona: dict | None, *, adapter,
                      run_id: UUID) -> EgressRoute:
    """The egress route of one poll (docs/00 decision 68, docs/20
    sections 6 and 9).

    An adapter that needs no authority (RSS) ALWAYS takes the passive
    default, so an RSS poll keeps working once a proxy is configured; an
    authority adapter takes the persona's egress profile, or the source's
    own for a persona-less read. The context is the run, whose row is
    committed already. A route the layer refuses is EgressUnavailable,
    carrying its sentence through redact(): a BLOCKED run, configuration
    rather than parser health. route_for refuses a production persona
    route that is not the passive default when no proxy is configured, so
    no forum or Telegram source is ever read directly in production."""
    if not _attr(adapter, "requires_authority"):
        name = PASSIVE_PROFILE
    else:
        profile = (persona["egress_profile_id"] if persona is not None
                   else source.egress_profile_id)
        name = _checked_profile(conn, profile)
    try:
        return egress.route_for("persona", name, conn=conn,
                                context=f"run:{run_id}")
    except RouteUnavailable as exc:
        raise EgressUnavailable(redact(str(exc))) from None


def _route_for_persona(conn: psycopg.Connection, persona: dict, *,
                       context: str) -> EgressRoute:
    """The egress route of a persona's attended act: its own egress
    profile, with an act, stop or run context (the source form could not
    carry an act, which has no source)."""
    name = _checked_profile(conn, persona.get("egress_profile_id"))
    try:
        return egress.route_for("persona", name, conn=conn, context=context)
    except RouteUnavailable as exc:
        raise EgressUnavailable(redact(str(exc))) from None


def _checked_profile(conn: psycopg.Connection, profile) -> str:
    if profile is None:
        raise EgressUnavailable(EGRESS_NONE_SENTENCE)
    row = conn.execute(
        "SELECT is_active FROM collect.egress_profile WHERE id = %s",
        (profile,)).fetchone()
    if row is None or not row[0]:
        raise EgressUnavailable(EGRESS_RETIRED_SENTENCE)
    return str(profile)
