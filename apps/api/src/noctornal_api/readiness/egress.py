"""The egress boundary rows."""
from __future__ import annotations

import psycopg

from noctornal_api.readiness.core import Check, _joined


# The network boundary (docs/20 section 6.4, docs/00 decision 68). Its PROXY branch is the route provider's own
# verdict, so the egress proxy fills it without a line here.
_EGRESS_DEV_CAVEAT = (
    "The network boundary is not in force: outbound traffic leaves from this "
    "host's own address. That is acceptable in development only.")


def _egress_boundary(conn: psycopg.Connection) -> Check:
    """Whether outbound connections leave through the egress proxy.

    Not blocking, and with no consequence entry: the failure is reversible configuration and is refused where
    it matters, at route_for, by name (the reasoning `sys_admin_present` gives for itself). Uses are stated,
    never named: a readiness report is not the place a source's name or a relay's host is shown. The collection
    use is a presence rather than a count, because a count would tell an administrator below a source's label
    that the source exists."""
    from noctornal_api import egress
    from noctornal_api.egress_policy import DECISION_REF

    name = "egress_boundary"
    problem = egress.proxy_problem()
    if problem is not None:
        return Check(name, False, problem,
                     f"set {egress.PROXY_URL_ENV} to http://HOST:PORT, or unset it")
    settings = egress.proxy_settings()
    try:
        provider = egress._route_provider()
    except egress.RouteUnavailable as exc:
        # A provider module that does not load or does not match refuses
        # every route, with or without a proxy, so the row cannot say that
        # connections are being made directly.
        return Check(name, False, str(exc),
                     "install a build whose egress route provider matches this one")
    if settings is not None:
        if provider is None:
            return Check(
                name, False,
                f"{egress.PROXY_URL_ENV} is set and no egress route provider is "
                f"loaded, so every outbound connection that asks for a route is "
                f"refused.",
                f"Check that noctornal_api.egress_routes imports (the API log says "
                f"why it did not), or unset {egress.PROXY_URL_ENV}.")
        verdict = provider.boundary_probe(conn, settings)
        # A failed row always says what to do (the register's own rule); a
        # provider verdict that names no action still gets one.
        return Check(name, bool(verdict.ok), verdict.evidence,
                     "" if verdict.ok else (
                         verdict.action or "Check the egress proxy and its routes."),
                     caveat=(verdict.caveat or "") if verdict.ok else "")
    uses = egress.outbound_uses(conn)
    if not egress._production():
        evidence = ("No egress proxy is configured: outbound connections are made "
                    "directly by this process under the in-process policy "
                    "(egress_policy.py). ")
        evidence += (f"Configured: {_joined(uses)}." if uses else
                     "No collection source is polled and no outbound integration "
                     "is configured.")
        return Check(name, True, evidence, caveat=_EGRESS_DEV_CAVEAT)
    if not uses:
        return Check(name, True,
                     "No collection source is polled, no outbound integration is "
                     "configured, and no egress proxy is.")
    return Check(
        name, False,
        f"No egress proxy is configured, and {_joined(uses)}: each of those "
        f"connections leaves from this host's own address, with no network "
        f"boundary in force ({DECISION_REF}).",
        f"Run the egress proxy and set {egress.PROXY_URL_ENV}.")


# The egress proxy: two rows beside egress_boundary, whose PROXY branch is the route provider's own probe.
# Neither is blocking: each failure is refused where it matters, at route_for and at the proxy, and none
# becomes irreversible once material arrives, the bar BLOCKING_CHECKS states. Both state presence or counts of
# configuration, never a source's name or a count of sources.
def _egress_routes_cover_sources(conn: psycopg.Connection) -> Check:
    """Whether every outbound use has a route to leave through: feeds a
    passive default, persona and persona-less sources a profile that can
    carry them, and each configured integration its route."""
    from noctornal_api import egress_routes
    ok, evidence, action, caveat = egress_routes.cover_sources(conn)
    return Check("egress_routes_cover_sources", ok, evidence, action, caveat=caveat)


def _egress_exits_open(conn: psycopg.Connection) -> Check:
    """Whether the egress proxy holds the key every sealed exit is sealed
    under and can open each one (the probe route's headers)."""
    from noctornal_api import egress_routes
    ok, evidence, action, caveat = egress_routes.exits_open(conn)
    return Check("egress_exits_open", ok, evidence, action, caveat=caveat)
