"""The query parameters every list route shares.

A list is paged with `limit` and `offset`, never a cursor (CONVENTIONS.md), and `limit` is capped at
`PAGE_MAX` unless a route says otherwise on purpose and states the cap. Spelling them here keeps the
bounds and the OpenAPI description the same on every route; a route's own default and cap stay its
own, as the arguments.

The helpers return `Query(...)` defaults, so a route keeps its `limit` and `offset` arguments and a
test that calls the route function passes them by name as before.
"""
from __future__ import annotations

from typing import Any

from fastapi import Query

#: The most rows one page of a list returns, unless a route names a lower or a documented higher cap.
PAGE_MAX = 1000


def page_limit(default: int = PAGE_MAX, maximum: int = PAGE_MAX) -> Any:
    """`limit`: a whole number from 1 to `maximum`, `default` when the client sends none."""
    return Query(default, ge=1, le=maximum)


def page_offset() -> Any:
    """`offset`: how many rows of the ordered list to skip, from 0."""
    return Query(0, ge=0)
