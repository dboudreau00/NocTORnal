"""The RSS adapter and the one registry of adapters (docs/04)."""
from __future__ import annotations

from noctornal_api.collection.contract import (
    Adapter,
    FetchResult,
)
from noctornal_api.collection.feed import (
    MAX_FEED_ITEMS,
    read_feed,
)
from noctornal_api.collection.http_core import (
    fetch,
)
from noctornal_api.collection.run_warnings import (
    ITEM_SKIPPED,
    RunWarning,
)
from noctornal_api.egress_policy import (
    EgressRoute,
)
from noctornal_api.wording import agree, count_of


class RssAdapter(Adapter):
    """The simplest adapter, and the one that proves the pipeline.

    docs/09 puts RSS first for that reason: it needs no persona, no authorisation and no target that
    can notice it, so the plumbing can be proved before any of the risk arrives.

    Parsed with the stdlib XML parser and entity resolution disabled: an XXE in a feed you did not
    write is a file-read primitive, and a feed is by definition attacker-adjacent.

    Reads RSS and WEB sources only: a XENFORO or TELEGRAM source with parser_key 'rss' would
    otherwise be read with no authority at all, bypassing docs/00 decision 69.
    """

    key = "rss"
    version = "1"
    source_kinds = frozenset({"RSS", "WEB"})

    def fetch(self, *, base_url: str, cursor: dict | None = None,
              etag: str | None = None, secret: str | None = None,
              context=None, route: EgressRoute | None = None) -> FetchResult:
        body, status, new_etag, last_modified = fetch(base_url, etag=etag,
                                                      route=route)
        if status == 304 or not body:
            return FetchResult(items=[], etag=etag, http_status=status)
        items, no_id, over_cap = read_feed(body)
        warnings = []
        if no_id:
            warnings.append(RunWarning(ITEM_SKIPPED, (
                f"{count_of(no_id, 'item', 'items')} of the feed carried no guid, "
                f"id, link or title to tell {agree(no_id, 'it', 'them')} apart, "
                f"and {agree(no_id, 'was', 'were')} skipped.")))
        if over_cap:
            warnings.append(RunWarning(ITEM_SKIPPED, (
                f"{count_of(over_cap, 'item was', 'items were')} past the "
                f"{MAX_FEED_ITEMS} a feed is read for, and "
                f"{agree(over_cap, 'was', 'were')} skipped.")))
        return FetchResult(items=items, etag=new_etag, warnings=warnings,
                           last_modified=last_modified, http_status=status)


#: The append point for a category only collection produces.
COLLECT_ONLY_CATEGORIES: tuple[str, ...] = (
    "FORUM_MEMBER",  # a forum member's profile
)


def document_categories() -> tuple[str, ...]:
    """ingest.CATEGORIES plus the collect-only ones. Imported here rather
    than at the top, to keep this module's import graph as it is."""
    from noctornal_api.ingest import CATEGORIES
    return tuple(CATEGORIES) + COLLECT_ONLY_CATEGORIES


def default_adapters() -> dict[str, Adapter]:
    """THE registry: CollectionService with no adapters argument uses it,
    the routes obtain it through get_adapters() in routers/collection.py,
    and the readiness rows read it. An adapter is registered by one line
    here and nowhere else."""
    from noctornal_api.forum_adapters import forum_registry
    from noctornal_api.telegram import TelegramAdapter

    return {
        "rss": RssAdapter(),
        **forum_registry(),  # xenforo and mybb, public boards
        "telegram": TelegramAdapter(),
    }
