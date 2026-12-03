"""A NONE lookup provider is reached only inside the private network two administrators approved.

The provider's private network is a determination of its own: changing it opens a new exposure change
(test_provider_exposure_change_pg). An egress route entry is an administrator's allowlist, and the
provider's declared rule narrows it (docs/20 sections 6.1 and 9). An entry naming the provider's host at
ANOTHER network, or at a wider one, must not carry the lookups and the key there: route_state answers not
OK, so nothing is sent, and the network it reports is never one the approval did not name. The real
route_for and route provider, in development (DIRECT) and through the proxy. Env-gated on DATABASE_URL.
"""
from __future__ import annotations

import pytest

import egress_support as es
from outbound_support import DATABASE_URL, make_provider, make_user, teardown

pytestmark = pytest.mark.skipif(not DATABASE_URL, reason="DATABASE_URL not set")

PREFIX = "pvnet-"
HOST = "misp.internal.example"


@pytest.fixture(scope="module")
def conn():
    from noctornal_api.db import connect
    c = connect()
    with es.preserved(c):
        try:
            yield c
        finally:
            teardown(c, PREFIX)
    c.close()


@pytest.fixture(autouse=True)
def env(monkeypatch):
    from noctornal_api import egress
    es.clear_egress_env(monkeypatch)
    for key, value in es.keys().items():
        monkeypatch.setenv(key, value)
    egress._reset_route_provider()
    yield
    egress._reset_route_provider()


def _route(conn, name, entries):
    """The administrator route `name` with these entries, replacing any live one."""
    _retire(conn, name)
    rid = conn.execute(
        "INSERT INTO collect.egress_integration_route (name, description, is_active) "
        "VALUES (%s, %s, true) RETURNING id", (name, f"{PREFIX}route")).fetchone()[0]
    for entry in entries:
        conn.execute("INSERT INTO collect.egress_destination (route_id, entry, note) "
                     "VALUES (%s, %s, 'private network suite')", (rid, entry))


def _retire(conn, name):
    conn.execute("""UPDATE collect.egress_integration_route SET is_active = false,
                      retired_at = now(), retired_by = (SELECT id FROM iam.app_user LIMIT 1),
                      retire_reason = 'private network suite'
                    WHERE name = %s AND retired_at IS NULL""", (name,))


@pytest.fixture(scope="module")
def provider(conn):
    a, _ = make_user(conn, PREFIX, clearance="RED", global_roles=("SYS_ADMIN",))
    b, _ = make_user(conn, PREFIX, clearance="RED", global_roles=("SYS_ADMIN",))
    p, _rf = make_provider(conn, a, b, adapter="misp_rest", level="NONE",
                           private_cidr="10.20.0.0/24", enable=False)
    assert str(p.private_cidr) == "10.20.0.0/24"
    yield p
    _retire(conn, p.egress_route)


@pytest.mark.parametrize("entry", [
    f"{HOST}@10.30.0.0/24:443",
    f"{HOST}@10.20.0.0/16:443",
])
@pytest.mark.parametrize("proxied", [False, True])
def test_a_route_entry_at_another_network_sends_nothing(conn, provider, monkeypatch,
                                                        entry, proxied):
    from noctornal_api import egress, providers
    if proxied:
        monkeypatch.setenv(egress.PROXY_URL_ENV, "http://127.0.0.1:3128")
    _route(conn, provider.egress_route, [entry])
    state = providers.route_state(conn, provider)
    assert state["state"] != "OK", state
    assert state["route"] is None and state["network"] is None


@pytest.mark.parametrize("entry, network", [
    (f"{HOST}@10.20.0.0/24:443", "10.20.0.0/24"),
    (f"{HOST}@10.20.0.0/25:443", "10.20.0.0/25"),
])
def test_a_route_entry_inside_the_approved_network_carries_it(conn, provider, entry, network):
    from noctornal_api import providers
    _route(conn, provider.egress_route, [entry])
    state = providers.route_state(conn, provider)
    assert state["state"] == "OK" and state["network"] == network, state


def test_the_provider_status_says_which_network_to_give_the_entry(conn, provider):
    from noctornal_api import providers
    _route(conn, provider.egress_route, [f"{HOST}@10.30.0.0/24:443"])
    state = providers.route_state(conn, provider)
    assert state["state"] == "NOT_ADMITTED", state
    assert f"the {provider.egress_route} route" in state["detail"]
    assert "10.20.0.0/24 or a narrower network" in state["detail"]
