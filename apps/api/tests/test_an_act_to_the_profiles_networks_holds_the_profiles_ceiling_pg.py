"""An ACT tunnel to an address in the profile's networks is held to the profile's ceiling, as a RUN is.

Telegram's data centres are the profile's networks, so a join or a chat resolution reaches them by
address, labelled by every source bound to the persona. A RUN to the same address refuses a source above
the profile's ceiling (above_route_ceiling); an act there checked its targets and its authority but not
the label, so lowering a profile's ceiling below its Telegram source (which voids no authority: only a
widening does) left joins and resolutions open while runs were refused. A name reached by an act was
already held to the ceiling through its source. A persona with no source bound keeps its enrolment.

A real proxy on an ephemeral loopback port, the fake chained exit and fake resolver of
test_egress_proxy_pg. Env-gated on DATABASE_URL.
"""
from __future__ import annotations

import os

import pytest

import egress_support as es
from test_egress_proxy_pg import (
    PREFIX,
    FakeUpstream,
    _connect,
    _expect,
    _persona_user,
    _status,
    _world,
)
from noctornal_api import egress_policy

DATABASE_URL = os.environ.get("DATABASE_URL", "")
pytestmark = pytest.mark.skipif(not DATABASE_URL, reason="DATABASE_URL not set")

_REAL_IS_BLOCKED = egress_policy.is_blocked
DATA_CENTRE = "127.0.0.1:443"


@pytest.fixture(scope="module")
def conn():
    from noctornal_api.db import connect
    c = connect()
    with es.preserved(c), es.collection_standin(c):
        yield c
        es.teardown(c, PREFIX)
    c.close()


@pytest.fixture(scope="module")
def people(conn):
    return (es.user(conn, "CASE_OWNER", prefix=PREFIX, clearance="RED"),
            es.user(conn, "CASE_OWNER", prefix=PREFIX, clearance="RED"))


@pytest.fixture
def loopback_public(monkeypatch):
    def fake(address):
        address = getattr(address, "ipv4_mapped", None) or address
        if address.version == 4 and str(address).startswith("127."):
            return False
        return _REAL_IS_BLOCKED(address)
    monkeypatch.setattr(egress_policy, "is_blocked", fake)


@pytest.fixture
def resolver(monkeypatch):
    import socket
    fake = es.FakeResolver()
    monkeypatch.setattr(socket, "getaddrinfo", fake)
    return fake


@pytest.fixture
def proxy():
    runner = es.ProxyRunner()
    yield runner
    runner.stop()


@pytest.fixture
def upstream():
    up = FakeUpstream()
    yield up
    up.close()


def _act(proxy, pid, persona, target=DATA_CENTRE):
    head, sock = _connect(proxy, _persona_user(pid, f"act.{persona}"), target)
    sock.close()
    return _status(head)


def _telegram(conn, people, upstream):
    return _world(conn, people, 443, source_kind="TELEGRAM", host=None,
                  cidrs=("127.0.0.0/24",), upstream=upstream.port)


def _lower(conn, pid, ceiling):
    conn.execute("UPDATE collect.egress_profile SET ceiling = %s::core.tlp WHERE id = %s",
                 (ceiling, pid))


def test_lowering_the_ceiling_below_a_telegram_source_closes_its_acts_as_its_runs(
        conn, people, loopback_public, resolver, proxy, upstream):
    pid, persona, sid, aid = _telegram(conn, people, upstream)
    assert _act(proxy, pid, persona)[0] == 200
    _lower(conn, pid, "GREEN")
    run = es.run(conn, sid, profile=pid, persona=persona, authority=aid)
    _expect(proxy, _persona_user(pid, f"run.{run}"), DATA_CENTRE, "above_route_ceiling")
    assert _act(proxy, pid, persona)[1] == "above_route_ceiling"


def test_an_act_before_any_target_is_held_to_the_ceiling_by_the_bound_sources(
        conn, people, loopback_public, resolver, proxy, upstream):
    pid, persona, sid, _aid = _telegram(conn, people, upstream)
    # The only target's source moves to another persona: no target of this persona's own sources, and an
    # AMBER Telegram source bound without one (a chat resolved before its target is added).
    elsewhere = es.persona(conn, PREFIX, profile=es.profile(conn, PREFIX, kind="VPN",
                                                            exit_kind=None))
    conn.execute("UPDATE collect.source SET collection_account_id = %s WHERE id = %s",
                 (elsewhere, sid))
    es.source(conn, PREFIX, kind="TELEGRAM", parser="xenforo", base_url=None,
              classification="AMBER", persona=persona)
    assert _act(proxy, pid, persona)[0] == 200
    _lower(conn, pid, "GREEN")
    assert _act(proxy, pid, persona)[1] == "above_route_ceiling"


def test_enrolment_with_no_source_bound_is_not_held_by_a_label_it_does_not_carry(
        conn, people, loopback_public, resolver, proxy, upstream):
    pid, persona, sid, _aid = _telegram(conn, people, upstream)
    elsewhere = es.persona(conn, PREFIX, profile=es.profile(conn, PREFIX, kind="VPN",
                                                            exit_kind=None))
    conn.execute("UPDATE collect.source SET collection_account_id = %s WHERE id = %s",
                 (elsewhere, sid))
    _lower(conn, pid, "CLEAR")
    assert _act(proxy, pid, persona)[0] == 200
