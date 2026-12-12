"""Collection: sources, authority, forum and Telegram collection, and the collector split."""
from __future__ import annotations

import psycopg

from noctornal_api.readiness.core import Check, _joined


# The collection foundation (docs/00 decision 69). Two informative rows, not blocking and with no CONSEQUENCES
# entry: what each failure stops is said in its evidence and action, and the poll enforces every refusal.
# Counts, never names: a readiness report is not the place a source's name is shown.
_COLLECTION_IDLE = "No forum or Telegram source is active, so nothing is read from one."


#: cause -> (one, many) for the configured row's evidence.
_CAUSE_WORDS = {
    "kind": ("is read by a parser that does not read its kind",
             "are read by a parser that does not read their kind"),
    "binding": ("has a binding its parser does not take",
                "have a binding their parser does not take"),
    "inactive": ("is deactivated", "are deactivated"),
    "above_ceiling": ("is labelled above the ceiling declared for its kind",
                      "are labelled above the ceiling declared for their kind"),
    "no_egress": ("has no egress profile", "have no egress profile"),
    "persona": ("is read by a persona that does not fit",
                "are read by a persona that does not fit"),
    "adapter": ("is refused by its parser", "are refused by their parser"),
}


def _authority_sources(conn: psycopg.Connection):
    """(active sources read by an adapter that requires authority, the
    registry): the sources the two rows are about."""
    from noctornal_api.collection import (
        _SOURCE_COLUMNS,
        _attr,
        _row_to_source,
        default_adapters,
    )

    adapters = default_adapters()
    rows = conn.execute(
        f"SELECT {_SOURCE_COLUMNS} FROM collect.source s WHERE s.is_active"
    ).fetchall()
    sources = [s for s in (_row_to_source(r) for r in rows)
               if (a := adapters.get(s.parser_key)) is not None
               and _attr(a, "requires_authority")]
    return sources, adapters


def _collection_sources_configured(conn: psycopg.Connection) -> Check:
    """Whether every active forum and Telegram source could be read: a
    declared ceiling it sits within, an exit or a persona that fits, and a
    parser that does not refuse it. Passes with a caveat when a parser that
    keeps raw markup is active and there is nowhere to keep it."""
    from collections import Counter

    from noctornal_api.collection import CollectionService, _attr
    from noctornal_api.rawstore import (
        collect_raw_bucket,
        document_raw_bucket_exists,
    )
    from noctornal_api.wording import agree, count_of

    name = "collection_sources_configured"
    sources, adapters = _authority_sources(conn)
    if not sources:
        return Check(name, True, _COLLECTION_IDLE)
    svc = CollectionService(conn, adapters)
    causes: Counter = Counter()
    unset: Counter = Counter()
    for source in sources:
        found = svc.refusal_cause(source, adapters[source.parser_key])
        if found is None:
            continue
        causes[found[0]] += 1
        if found[0] == CollectionService.CAUSE_NO_CEILING:
            var = _ceiling_var(source.kind)
            if var:
                unset[var] += 1
    total = len(sources)
    head = (f"{count_of(total, 'active forum and Telegram source', 'active forum and Telegram sources')}")
    refused = sum(causes.values())
    if refused:
        parts = []
        if causes.get(CollectionService.CAUSE_NO_CEILING):
            n = causes[CollectionService.CAUSE_NO_CEILING]
            variables = ", ".join(sorted(v for v in unset if v))
            parts.append(f"{n} {agree(n, 'has', 'have')} no ceiling declared"
                         + (f" ({variables})" if variables else ""))
        for cause, (one, many) in _CAUSE_WORDS.items():
            n = causes.get(cause, 0)
            if n:
                parts.append(f"{n} {one if n == 1 else many}")
        return Check(
            name, False,
            f"{head}; {refused} {agree(refused, 'is', 'are')} refused before "
            f"any request: {_joined(parts)}.",
            "declare the ceiling for each kind and restart, bind an egress "
            "profile or a persona to each source under Feeds, Sources, or "
            "deactivate it")
    caveat = ""
    if any(_attr(adapters[s.parser_key], "keeps_raw") for s in sources):
        try:
            exists = document_raw_bucket_exists()
        except Exception:  # noqa: BLE001 - a store that does not answer is the caveat
            exists = False
        if exists is None:
            caveat = ("No object storage is configured for collected pages: "
                      "raw markup is not kept, so collected pages cannot be "
                      "re-parsed.")
        elif not exists:
            caveat = (f"The bucket {collect_raw_bucket()} does not exist or does "
                      f"not answer: raw markup is not kept, so collected pages "
                      f"cannot be re-parsed.")
    return Check(name, True,
                 f"{head}; {agree(total, 'it', 'each')} could be read once "
                 f"its authority is confirmed.", caveat=caveat)


def _ceiling_var(kind: str) -> str:
    from noctornal_api.collection_authority import SOURCE_CEILING_ENV
    return SOURCE_CEILING_ENV.get(kind, "")


def _collection_authority_current(conn: psycopg.Connection) -> Check:
    """Whether every active forum and Telegram source is covered by a
    confirmed authority, and whether any authority ends soon."""
    from noctornal_api.collection_authority import CollectionAuthorityService
    from noctornal_api.wording import agree, count_of

    name = "collection_authority_current"
    sources, adapters = _authority_sources(conn)
    if not sources:
        return Check(name, True, _COLLECTION_IDLE)
    service = CollectionAuthorityService(conn, adapters)
    uncovered = len(service.uncovered_map(sources))
    if uncovered:
        return Check(
            name, False,
            f"{count_of(uncovered, 'active forum and Telegram source', 'active forum and Telegram sources')} "
            f"{agree(uncovered, 'has', 'have')} no confirmed authority, so the "
            f"collector leaves {agree(uncovered, 'it', 'them')} alone.",
            "a collection manager records the authority for each source under "
            "Feeds, Sources, and a security officer confirms it under Oversight")
    expiring = service.expiring_count()
    caveat = (f"{count_of(expiring, 'authority expires', 'authorities expire')} "
              f"within 14 days." if expiring else "")
    total = len(sources)
    return Check(name, True,
                 f"{count_of(total, 'active forum and Telegram source', 'active forum and Telegram sources')}; "
                 f"{agree(total, 'it is', 'each is')} covered by a confirmed "
                 f"authority.", caveat=caveat)


# The forum adapters. Not blocking, no CONSEQUENCES entry: the poll enforces every refusal the row describes.
# Fails while NOCTORNAL_FORUM_ALLOW_DIRECT is set (a forum read with no proxy leaves from this host) or while
# forum sources are active and the parser is not installed; passes with a caveat while no retention rule covers
# FORUM_POST or FORUM_MEMBER. Counts, never names.
def _forum_collection(conn: psycopg.Connection) -> Check:
    from noctornal_api import forum_adapters

    ok, evidence, action, caveat = forum_adapters.readiness(conn)
    return Check("forum_collection", ok, evidence, action, caveat=caveat)


# ---------------------------------------------------------------------------
# The similarity indexes. Not blocking. Neither row carries a count or a proportion: the register is read by
# user.manage holders, who need not read collected documents, and a deployment-wide count of what is indexed
# is a volume disclosure.
# ---------------------------------------------------------------------------


# Telegram collection. Not blocking and with no CONSEQUENCES entry: every refusal is enforced where it matters,
# by the poll and the acts. The library, the enrolled sessions and the machine locks only; the ceiling and the
# proxy are other rows'.
def _telegram_collection(conn: psycopg.Connection) -> Check:
    from noctornal_api import telegram_service

    ok, evidence, action = telegram_service.readiness_verdict(conn)
    return Check("telegram_collection", ok, evidence, "" if ok else action)


def _collector_split(conn: psycopg.Connection) -> Check:
    """A collector process: the API holds no persona key, a collector drains the persona act queue, and every
    persona credential is under the persona ring. Not blocking: the acts and polls a missing collector stops are
    refused by name where they are asked for."""
    from noctornal_api import persona_acts

    ok, evidence, action = persona_acts.readiness_verdict(conn)
    return Check("collector_split", ok, evidence, "" if ok else action)
