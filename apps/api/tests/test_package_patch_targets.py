"""Where a patched name is looked up, now that `collection` and `samples` are packages.

A suite patches a name through `patch_helpers.patch_names`, which lands the patch on the package and on
each submodule that holds the name. These tests pin which submodules those are for the names the suites
patch, and show that the patch is the one a caller meets: the fake is called, not the real thing.

Pure: no database.
"""
from __future__ import annotations

import pytest
from patch_helpers import holders, patch_names

from noctornal_api import collection, samples
from noctornal_api.collection import adapters, http_core, routing, service_poll, service_watches


def _names(package, name):
    return {m.__name__.rsplit(".", 1)[-1] for m in holders(package, name)[1:]}


@pytest.mark.parametrize("package, name, expected", [
    (collection, "_is_blocked", {"http_core"}),
    (collection, "fetch", {"adapters"}),
    (collection, "default_adapters", {"service"}),
    (collection, "WATCH_MAX_PER_CASE", {"service_watches"}),
    (collection, "_route_for_source", {"service_poll"}),
    (collection, "_route_for_persona", {"gate"}),
    (samples, "PreservationStorage", {"service_screening"}),
    (samples, "policy_declared", {"service_submit", "service_screening"}),
    (samples, "REJECT_LOCK_TIMEOUT", {"service_reject", "service_screening"}),
    (samples, "LAB_EXCLUSIONS", {"lab_gate"}),
    (samples, "MAX_SAMPLE_BYTES", {"service_submit"}),
    (samples, "_NOTED_UNUSABLE", {"origins"}),
])
def test_the_names_the_suites_patch_are_held_where_their_callers_look_them_up(package, name, expected):
    assert expected <= _names(package, name), (name, _names(package, name))


def test_a_name_no_submodule_holds_is_refused(monkeypatch):
    with pytest.raises(AssertionError, match="no submodule"):
        patch_names(monkeypatch, collection, "__doc__", None)


def test_the_collectors_address_check_is_the_patched_one(monkeypatch):
    patch_names(monkeypatch, collection, "_is_blocked", lambda address: "patched")
    assert http_core._live_is_blocked("10.0.0.1") == "patched"
    assert collection._is_blocked("10.0.0.1") == "patched"


def test_the_rss_adapter_calls_the_patched_fetch(monkeypatch):
    calls = []

    def fake(url, **kwargs):
        calls.append(url)
        raise RuntimeError("stop here")

    patch_names(monkeypatch, collection, "fetch", fake)
    with pytest.raises(RuntimeError, match="stop here"):
        adapters.RssAdapter().fetch(base_url="http://feed.invalid/rss")
    assert calls == ["http://feed.invalid/rss"]


def test_the_service_builds_its_adapters_from_the_patched_registry(monkeypatch):
    registry = {"stub": object()}
    patch_names(monkeypatch, collection, "default_adapters", lambda: registry)
    assert collection.CollectionService(None).adapters is registry


def test_the_poll_and_the_routing_see_the_patched_route(monkeypatch):
    def sentinel(*args, **kwargs):
        return "route"

    patch_names(monkeypatch, collection, "_route_for_source", sentinel)
    assert service_poll._route_for_source is sentinel
    assert routing._route_for_source is sentinel


def test_the_watch_cap_is_the_patched_one(monkeypatch):
    patch_names(monkeypatch, collection, "WATCH_MAX_PER_CASE", 2)
    assert service_watches.WATCH_MAX_PER_CASE == 2


def test_the_policy_gate_is_the_patched_one(monkeypatch):
    patch_names(monkeypatch, samples, "policy_declared", lambda: (False, "none"))
    assert samples.service_submit.policy_declared() == (False, "none")
    assert samples.policy_declared() == (False, "none")
