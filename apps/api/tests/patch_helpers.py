"""Patching a name of a package that was a single module.

`collection` and `samples` are packages whose names are defined in submodules. A call site looks a
name up in the submodule it lives in, and code elsewhere reads it off the package at call time
(`from noctornal_api.samples import SampleStorage` inside a function), so a patch has to land in
both places. `patch_names` finds every submodule whose namespace holds the very object being
replaced, patches those and the package, and refuses when no submodule holds it: a patch that
reaches only the package would silently stop applying to the package's own callers.
"""
from __future__ import annotations

import sys

_ABSENT = object()


def holders(package, name: str) -> list:
    """The package and every submodule of it whose `name` is the package's own object."""
    old = getattr(package, name)
    prefix = package.__name__ + "."
    subs = [module for key, module in sorted(sys.modules.items())
            if module is not None and key.startswith(prefix)
            and module.__dict__.get(name, _ABSENT) is old]
    return [package, *subs]


def patch_names(monkeypatch, package, name: str, value) -> list:
    """`monkeypatch.setattr` on the package and on each submodule that looks `name` up."""
    targets = holders(package, name)
    if len(targets) == 1:
        raise AssertionError(
            f"no submodule of {package.__name__} looks up {name!r}: patching the package alone "
            f"would not reach its callers")
    for target in targets:
        monkeypatch.setattr(target, name, value)
    return targets
