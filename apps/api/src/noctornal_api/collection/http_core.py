"""The collector's two wrappers over the one outbound client, and its test seam.

The address classifier is in egress_policy.py and the pinned client with its deadline and primitives
is in pinned_http.py, the one outbound HTTP client every process uses (docs/00 decision 72). The
names imported here are the same objects (`collection.http_core._Deadline is pinned_http.Deadline`).
What lives here is the collector's test seam and the two thin wrappers every collector call goes
through."""
from __future__ import annotations

import ssl

from noctornal_api import egress, pinned_http
from noctornal_api.egress_policy import (
    DECISION_REF,
    PASSIVE_PROFILE,
    PUBLIC_POLICY,
    EgressRoute,
)
from noctornal_api.egress_policy import (
    is_blocked as _is_blocked,
)
from noctornal_api.pinned_http import (
    COLLECTOR_USER_AGENT,
    MAX_FETCH_SECONDS,
    MAX_REDIRECTS,
    MAX_RESPONSE_BYTES,
    Fetched,
    RouteUnavailable,
)
from noctornal_api.pinned_http import Hop as _Hop


def _live_is_blocked(address) -> bool:
    """The classifier as the collector's suites see it: this module's
    `_is_blocked`, read at CALL time. test_collection_hardening,
    test_collection_ssrf_rebinding and test_collection_fetch_deadline patch
    `collection._is_blocked` to stand a loopback address in for a public
    one, and the patch still reaches the connect through here. Passed to
    pinned_http's private `_fetch_response` only: no public signature
    carries a switch that changes the classifier."""
    return _is_blocked(address)


def _legacy_route() -> EgressRoute:
    """The route for a call that named none.

    Once a proxy is configured it is refused (no_route): every outbound connection takes its route
    from egress.route_for, and a forgotten one must not go direct past the proxy. So is a production
    call once a route provider exists (proxy_required). Otherwise it is the direct public route that
    `fetch` uses. RouteUnavailable rather than DestinationRefused, because the code decides the
    class."""
    if egress.proxy_settings() is not None:
        raise RouteUnavailable(
            "a proxy is configured, and this call named no route: every "
            "outbound connection takes its route from egress.route_for "
            f"({DECISION_REF})", code="no_route")
    if egress._production() and egress._route_provider() is not None:
        raise RouteUnavailable(
            "in production every outbound connection leaves through the egress "
            f"proxy, and this call named no route ({DECISION_REF})",
            code="proxy_required")
    return EgressRoute.direct(
        "persona", PASSIVE_PROFILE, PUBLIC_POLICY,
        note="no route given: the direct public route fetch has always used")


def _resolve_and_check(url: str) -> _Hop:
    """Validate one hop on the legacy route and pin it, under the name callers and suites use. The
    work is pinned_http.resolve's: one lookup, every answer admitted, the answers the only addresses
    a connection may use (docs/17)."""
    return pinned_http._resolve(url, route=_legacy_route(),
                                _blocked_override=_live_is_blocked)


def fetch(url: str, *, etag: str | None = None,
          timeout: float = 15.0,
          max_redirects: int = MAX_REDIRECTS,
          max_bytes: int = MAX_RESPONSE_BYTES,
          tls_context: ssl.SSLContext | None = None,
          max_seconds: float = MAX_FETCH_SECONDS,
          route: EgressRoute | None = None,
          ) -> tuple[bytes, int, str | None, str | None]:
    """An outbound HTTP GET that connects only to addresses it has checked.

    Refuses non-HTTP schemes, credentials in the URL and any name that resolves into private space,
    on every redirect hop rather than the first URL only. `tls_context` is for a private CA; it must
    still verify certificates against the name, and None means the platform trust store.

    `timeout` bounds each socket operation and `max_seconds` bounds the whole call, every hop
    included. The second is the one a hostile source cannot stretch: a watchdog shuts the socket
    down under a read still going when it runs out, so a body drip-fed one byte at a time ends on
    time (`pinned_http.Deadline`).

    No proxy is consulted from the environment (HTTP_PROXY, HTTPS_PROXY, the Windows system
    setting): a forward proxy resolves the name itself, so a check made here would say nothing about
    where it connected. `route` is the route from egress.route_for; None is the direct public route,
    refused once a proxy is configured. This is a thin wrapper over pinned_http, the one outbound client; it keeps
    the collector's signature, return tuple and messages.

    The check and the connect are one lookup: each hop's name is resolved once and the answers that
    were judged are the addresses the pinned connection dials, by number, so a zone answering public
    and then internal (DNS rebinding) has nothing to rebind. The name still goes everywhere a name
    belongs (the `Host` header, TLS SNI, the certificate check), so a pinned address serves only the
    host the URL names. No proxy is read from the environment, because a forward proxy resolves the
    name itself and a check made here would say nothing about where it connected; a proxy is used
    only when the caller passes a PROXY route from egress.route_for, and then the egress proxy is
    the single resolver and this process resolves only the proxy's own address (docs/00 decision
    68).

    Redirects (docs/17) are followed hop by hop, never inside the HTTP library, so every hop is
    checked: a public host answering `302 -> http://127.0.0.1/` cannot make this fetch the internal
    page.
    """
    fetched = pinned_http._fetch_response(
        url, route=route if route is not None else _legacy_route(), etag=etag,
        timeout=timeout, max_redirects=max_redirects, max_bytes=max_bytes,
        tls_context=tls_context, max_seconds=max_seconds,
        accept_status=frozenset({304}), user_agent=COLLECTOR_USER_AGENT,
        _blocked_override=_live_is_blocked)
    if fetched.status == 304:
        return b"", 304, etag, None
    return fetched.body, fetched.status, fetched.etag, fetched.last_modified


def fetch_response(url: str, *, route: EgressRoute | None = None, **kwargs) -> Fetched:
    """pinned_http.fetch_response with the collector's test seam: the call a collection adapter's
    RunContext makes (docs/20 section 9), so a suite that patches `collection._is_blocked` reaches
    the connect through this path as it does through `fetch`. `route` None is the legacy route
    `fetch` uses."""
    return pinned_http._fetch_response(
        url, route=route if route is not None else _legacy_route(),
        _blocked_override=_live_is_blocked, **kwargs)
