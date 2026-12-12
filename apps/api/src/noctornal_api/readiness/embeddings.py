"""The embedding wording and meaning-endpoint rows."""
from __future__ import annotations

from datetime import datetime, timezone

import psycopg

from noctornal_api.readiness.core import Check, _utc_words


def _embedding_wording_current(conn: psycopg.Connection) -> Check:
    """Whether similar wording is built and still reproduces itself: an
    active index whose built-in model this build carries, whose stored
    canary equals a fresh local embedding of the canary text (compared in
    SQL after the vector(768) cast, at distance zero), and no item that
    has been failing for over an hour."""
    from noctornal_api import embedders as E
    from noctornal_api.embeddings import FAILED_STALE, EmbeddingService

    name = "embedding_wording_current"
    cfg = E.configured()
    if cfg.wording_setting == "off":
        return Check(name, True, f"{E.WORDING_ENV} is off.", caveat=(
            "Similar wording is off by configuration, so reposts, light edits and "
            "transliterations of a passage cannot be found."))
    service = EmbeddingService(conn, embedders=cfg, blocking_failures=lambda _c: [])
    active = service.active(E.ROLE_WORDING)
    building = service.building(E.ROLE_WORDING)
    if active is None and building is None and service.ever_registered(E.ROLE_WORDING):
        # Only the first index registers itself; one an administrator retired stays retired.
        return Check(name, False, "The similar wording index was retired and no new "
                     "one has been started.",
                     "rebuild it under Administration, Embeddings")
    if active is None:
        return Check(name, False, "No similar wording index exists yet.",
                     "run scripts/embed_pass.py, or start the embed-pass service")
    embedder = E.builtin(active.model)
    if embedder is None:
        return Check(
            name, False,
            f"The similar wording index was built with {active.model}, which this "
            f"build no longer carries, so it serves no query and receives nothing.",
            "run scripts/embed_pass.py: it builds the index again with this build's "
            "model in a free slot (Administration, Embeddings frees one)")
    canary = embedder.embed_one(E.CANARY_TEXT).vector
    same = conn.execute(
        "SELECT (canary <-> %s::vector(768)) = 0 FROM core.embedding_space WHERE id = %s",
        (E.vector_literal(canary), active.id)).fetchone()[0]
    if not same:
        return Check(
            name, False,
            "The built-in embedder no longer reproduces its own canary: a code change "
            "altered vectors without a new version.",
            "install a build whose built-in model is versioned, or rebuild the "
            "similar wording index under Administration, Embeddings")
    stale = any(conn.execute(
        f"SELECT EXISTS (SELECT 1 FROM {table} WHERE slot = %s AND status = 'FAILED' "
        f"AND first_failed_at < now() - interval '{FAILED_STALE}')",
        (active.slot,)).fetchone()[0]
        for table in ("collect.document_embedding", "core.evidence_embedding",
                      "core.assertion_embedding"))
    if stale:
        return Check(name, False,
                     "Some items have failed to embed for over an hour.",
                     "read the embed-pass log")
    evidence = (f"Model {active.model} in slot {active.slot}, active since "
                f"{_utc_words(active.activated_at)}.")
    caveat = ""
    if building is not None:
        caveat = ("A rebuild of the similar wording index is in progress; queries use "
                  "the current index until it completes.")
    elif active.model != E.BUILTIN_CURRENT and service._free_slot() is None:
        caveat = ("This build carries a newer built-in model and no slot is free to "
                  "rebuild the index with it: retire an index under Administration, "
                  "Embeddings.")
    return Check(name, True, evidence, caveat=caveat)


def _embedding_meaning_endpoint(conn: psycopg.Connection) -> Check:
    """Whether similar meaning can reach its model endpoint lawfully:
    settings without problems, a route that reaches it, AUTHORITY for an
    endpoint outside this host, the model unchanged. The canary is read
    from the pass's last result and sent again only when that result is
    over an hour old (a send on every render would be a network call
    triggered by opening a page), and never while a blocking
    check fails or without AUTHORITY outside this host."""
    from noctornal_api import embedders as E
    from noctornal_api.egress import _production
    from noctornal_api.embeddings import (
        CANARY_FRESH_SECONDS,
        EmbeddingService,
        EmbedRefused,
        reason_text,
    )

    name = "embedding_meaning_endpoint"
    cfg = E.configured()
    if not cfg.meaning_url_set:
        return Check(name, True, (
            "No model endpoint is configured, so no case text is sent anywhere to be "
            "embedded. Similar meaning is off."))
    settings = cfg.meaning_settings
    if settings is None:
        problems = [p for p in cfg.problems if E.MEANING_PREFIX in p]
        return Check(name, False, " ".join(problems),
                     "correct the settings named above and restart")
    service = EmbeddingService(conn, embedders=cfg)
    try:
        endpoint = service.open(settings, context_kind="check")
    except EmbedRefused as exc:
        if exc.code in ("unrouted", "route_refused"):
            return Check(name, False, f"No egress route reaches the model endpoint: {exc}",
                         f"create the integration route embeddings under "
                         f"Administration, Egress, and allow {settings.endpoint} on it")
        return Check(name, False, "The model endpoint cannot be reached: "
                     + reason_text(exc.code) + ".",
                     "check the model server's address in NOCTORNAL_EMBED_MEANING_URL")
    locality = endpoint.locality
    evidence = (f"Endpoint {settings.endpoint}, {locality.words}; destination "
                f"{endpoint.destination.value}; ceiling TLP:{settings.ceiling}; "
                f"authority {settings.authority or 'not declared'}; message authority "
                f"{settings.message_authority or 'not declared'}.")
    if not locality.on_this_host and not settings.authority:
        return Check(
            name, False,
            evidence + " The endpoint is outside this host and no written authority to "
            "send case text there is declared, so nothing is sent, not even the public "
            "canary.",
            "record the decision (docs/16) and set NOCTORNAL_EMBED_MEANING_AUTHORITY to "
            "its reference, or use a model server on this host")
    caveats = []
    if not locality.on_this_host and settings.scheme == "http":
        if locality.kind == "internet":
            return Check(name, False, evidence + " It is reached over plain http "
                         "across the internet.",
                         "use an https:// address for the model endpoint")
        caveats.append("The model endpoint is reached over plain http, which anyone "
                       "on that network can read.")
    if settings.local_host and _production():
        caveats.append("NOCTORNAL_EMBED_MEANING_LOCAL_HOST has no effect in production: "
                       "a model endpoint there is always outside this host.")
    blocked = service._blocking_failures(conn)
    if blocked:
        caveats.append("Sends are paused while blocking readiness checks fail.")
    active = service.active(E.ROLE_MEANING)
    if active is None:
        if (service.building(E.ROLE_MEANING) is None
                and service.ever_registered(E.ROLE_MEANING)):
            caveats.append("The similar meaning index was retired, and nothing is sent "
                           "until an administrator rebuilds it (Administration, "
                           "Embeddings).")
        else:
            caveats.append("No similar meaning index exists yet: the next embedding "
                           "pass builds it.")
        return Check(name, True, evidence, caveat=" ".join(caveats))
    fresh = (active.canary_checked_at is not None
             and (datetime.now(timezone.utc) - active.canary_checked_at).total_seconds()
             < CANARY_FRESH_SECONDS)
    if not fresh and not blocked:
        try:
            service._check_canaries(settings, [active], timeout_s=5,
                                     context_kind="check")
        except EmbedRefused:
            pass
        active = service.space(active.id)
    if active.model_mismatch_at is not None:
        return Check(name, False, evidence + " The model behind the endpoint has changed "
                     "since the index was built.",
                     "rebuild the similar meaning index under Administration, Embeddings")
    if active.canary_ok is False:
        return Check(name, False, evidence + " The last canary sent to the model "
                     "endpoint failed: " + reason_text(active.canary_problem) + ".",
                     "check the model server and its route; the embed-pass log names "
                     "the failure")
    if active.canary_checked_at is not None:
        evidence += f" Canary last checked {_utc_words(active.canary_checked_at)}."
    return Check(name, True, evidence, caveat=" ".join(caveats))
