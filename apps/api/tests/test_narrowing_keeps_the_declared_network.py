"""A caller's declared rule narrows an administrator's route by its network as well as by its name.

docs/20 section 2.6 step 5: narrowing never adds a destination or a network. A NONE lookup provider
declares its approved private network on the rule for its URL (section 9, the lookups row). Where an
administrator route names the same host at another network, matching the narrowing rule by name alone
let the administrator's network decide admission and `private_network`, so the lookup and its key went
to a network the provider's two-person approval never named. The administrator's network must lie
inside the declared one, or the destination is refused at name level, before any lookup, on DIRECT and
PROXY routes alike.
"""
from __future__ import annotations

import ipaddress

import pytest

from noctornal_api.egress_policy import (
    EgressRoute,
    Refusal,
    RoutePolicy,
    check_destination,
    parse_rule,
)

HOST = "misp.internal.example"
APPROVED = parse_rule(f"{HOST}@10.20.0.0/24:443")


def _policy(entry: str, *, narrow=(APPROVED,), admission="local") -> RoutePolicy:
    return RoutePolicy("integration", (parse_rule(entry),), narrow=narrow,
                       any_public=False, admission=admission)


@pytest.mark.parametrize("admission", ["local", "proxy"])
@pytest.mark.parametrize("entry", [
    f"{HOST}@10.30.0.0/24:443",      # another private network
    f"{HOST}@10.20.0.0/16:443",      # wider than the approved one
    f"{HOST}:443",                   # no network at all: public answers
])
def test_an_administrator_network_outside_the_declared_one_is_refused(entry, admission):
    policy = _policy(entry, admission=admission)
    with pytest.raises(Refusal) as caught:
        check_destination(policy, HOST, 443)
    assert caught.value.code == "destination_not_allowed"
    if admission == "proxy":
        return
    route = EgressRoute.direct("integration", "lookup-misp", policy)
    assert not route.permits(HOST, 443)
    assert route.private_network(HOST, 443) is None


@pytest.mark.parametrize("entry, network", [
    (f"{HOST}@10.20.0.0/24:443", "10.20.0.0/24"),
    (f"{HOST}@10.20.0.0/25:443", "10.20.0.0/25"),
])
def test_an_administrator_network_inside_the_declared_one_still_carries_it(entry, network):
    policy = _policy(entry)
    assert check_destination(policy, HOST, 443) == parse_rule(entry)
    route = EgressRoute.direct("integration", "lookup-misp", policy)
    assert route.private_network(HOST, 443) == ipaddress.ip_network(network)


def test_a_declared_rule_with_no_network_narrows_by_name_only():
    policy = _policy(f"{HOST}@10.30.0.0/24:443", narrow=(parse_rule(f"{HOST}:443"),))
    assert check_destination(policy, HOST, 443) == parse_rule(f"{HOST}@10.30.0.0/24:443")


def test_a_literal_inside_the_declared_network_is_still_matched_by_it():
    policy = RoutePolicy("integration", (parse_rule("10.20.0.0/16:443"),),
                         narrow=(parse_rule("10.20.0.0/24:443"),), any_public=False,
                         admission="proxy")
    assert check_destination(policy, "10.20.0.5", 443) == parse_rule("10.20.0.0/16:443")
    with pytest.raises(Refusal) as caught:
        check_destination(policy, "10.20.1.5", 443)
    assert caught.value.code == "destination_not_allowed"


# ---------------------------------------------------------------------------
# A networkless administrator entry for a declared network: refused, and the refusal says what to do.
# Documentation ranges only; the resolver is replaced by one that fails the test if it is ever asked.
# ---------------------------------------------------------------------------

JIRA = "jira.corp.example"
FIX = "203.0.113.0/24 or a narrower network"


def _route_for(entry: str):
    """route_for as the provider builds a DIRECT integration route: the administrator's entry is the
    allowlist and the caller's declared rules narrow it."""
    def route_for(kind, name, *, conn, context=None, declared=()):
        policy = RoutePolicy("integration", (parse_rule(entry),), narrow=tuple(declared),
                             any_public=False)
        return EgressRoute.direct(kind, name, policy)
    return route_for


@pytest.fixture
def no_resolver(monkeypatch):
    import socket

    def refuse(*_args, **_kwargs):
        raise AssertionError("nothing may resolve or dial here")
    monkeypatch.setattr(socket, "getaddrinfo", refuse)


def test_a_declared_public_network_against_a_networkless_entry_says_what_to_do(no_resolver):
    from noctornal_api import pinned_http
    declared = parse_rule(f"{JIRA}@203.0.113.0/24:443")
    policy = RoutePolicy("integration", (parse_rule(f"{JIRA}:443"),), narrow=(declared,),
                         any_public=False)
    route = EgressRoute.direct("integration", "jira", policy)
    assert not route.permits(JIRA, 443)
    sentence = route.uncovered_network(JIRA, 443)
    assert sentence is not None and "the jira route" in sentence and FIX in sentence
    assert f"{JIRA}@203.0.113.0/24:443" in sentence
    with pytest.raises(pinned_http.DestinationRefused) as caught:
        pinned_http.resolve(f"https://{JIRA}/", route=route)
    assert caught.value.code == "destination_not_allowed" and FIX in str(caught.value)
    given = EgressRoute.direct("integration", "jira", RoutePolicy(
        "integration", (parse_rule(f"{JIRA}@203.0.113.0/24:443"),), narrow=(declared,),
        any_public=False))
    assert given.permits(JIRA, 443) and given.uncovered_network(JIRA, 443) is None


def test_an_ipv4_declared_network_against_an_ipv6_entry_is_refused():
    route = EgressRoute.direct("integration", "sandbox", RoutePolicy(
        "integration", (parse_rule("sandbox.corp.example@[2001:db8::/48]:443"),),
        narrow=(parse_rule("sandbox.corp.example@198.51.100.0/24:443"),), any_public=False))
    sentence = route.uncovered_network("sandbox.corp.example", 443)
    assert sentence is not None and "the sandbox route" in sentence
    assert "198.51.100.0/24 or a narrower network" in sentence


def test_jira_route_state_names_the_network_to_give_the_entry(monkeypatch, no_resolver):
    from noctornal_api import jira
    monkeypatch.setenv(jira.NETWORK_ENV, "203.0.113.0/24")
    state = jira.route_state(None, f"https://{JIRA}", JIRA, 443,
                             route_for=_route_for(f"{JIRA}:443"))
    assert not state.ok and FIX in state.why and "jira route" in state.why
    state = jira.route_state(None, f"https://{JIRA}", JIRA, 443,
                             route_for=_route_for(f"{JIRA}@203.0.113.0/24:443"))
    assert state.ok, state.why
