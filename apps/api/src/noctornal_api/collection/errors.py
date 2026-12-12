"""The refusals collection raises, one class per cause (docs/04). Each is a `CollectionError`, whose
refusal sentence is what a route shows."""
from __future__ import annotations

from datetime import datetime

from noctornal_api.pinned_http import (
    CollectionError,
)
from noctornal_api.wording import count_of


class PersonaUnavailable(CollectionError):
    """The persona cannot be used right now -- cooling down, locked or
    burnt. A distinct type because the caller's response differs: a
    cooldown is a wait, a burn is a replacement."""


class CollectionNotFound(CollectionError):
    """The row does not exist, is not on the case named, or sits above the caller's clearance, and
    the caller is told none of which. A distinct type because the router answers 404 here, where a
    bad argument (a triage state that is not one, a reason too short to be one) is a 400."""


class CollectionBusy(CollectionError):
    """Another poll of this same source is in flight, so this call did nothing at all: no fetch, no
    rows, not even a `collection_run`.

    A distinct type because "nothing was done" is not "something went wrong": a FAILED run recorded
    here would libel a source that is being collected from perfectly well at this moment, and
    `consecutive_failures` drives the health rollup the Feeds pane shows. The caller decides what to
    do with it: `scripts/collection_poll.py` counts it as `skipped` and still exits 0."""


class CollectionConflict(CollectionError):
    """The write would repeat something that is already there (a watch's
    name on its case). A distinct type because the router's answer is a 409
    where a bad argument is a 400: the request was well formed, and it is
    the case that already holds the thing."""


# The adapter interface (docs/00 decision 69): one frozen contract, built once so the forum and
# Telegram adapters only implement and register an adapter, since two separate readings of this
# layer would disagree. test_collection_contract.py pins every name here, so a change to the
# contract fails where it is made, not in an adapter later.

class SourceRefused(CollectionError):
    """The source is configured so that it is not read: no ceiling
    declared, a label above it, no exit, a binding that does not fit, a
    parser that does not read its kind. Refused before the lock, before a
    run row and before any network, so nothing is recorded as a failure and
    nothing touches the site. The routes answer 409."""


class SourceBlocked(CollectionError):
    """A poll that started and could not read: the run is BLOCKED, the
    source carries the sentence as `blocked_reason`, and no failure is
    counted, because this is configuration, not parser health."""


class RateLimited(CollectionError):
    """The site asked for a wait (HTTP 429, a 503 with Retry-After, a
    platform's flood wait). The run is RATE_LIMITED, the next poll waits
    the asked time and more, and no failure is counted."""

    def __init__(self, retry_after_s: float, sentence: str | None = None):
        self.retry_after_s = max(0.0, float(retry_after_s or 0))
        super().__init__(sentence or (
            f"The site asked for a wait of "
            f"{count_of(int(round(self.retry_after_s)), 'second', 'seconds')}, "
            f"and the next poll waits at least that long."))


class LoginWall(CollectionError):
    """The page the adapter asked for is behind a sign-in. The run FAILED
    with its own class, and nothing is stored."""


class BudgetSpent(CollectionError):
    """The poll's wall clock, its page budget or its byte budget is spent.
    Raised by RunContext.fetch before anything is sent; an adapter catches
    it and returns what it has, and the run carries a note, not a fault."""


class CursorTooLarge(CollectionError):
    """The resume cursor an adapter returned is over 16 KiB serialised: an
    adapter defect, surfaced as a FAILED run."""


class PersonaResting(CollectionError):
    """The persona is outside its active hours. Not a failure, and nothing
    was done."""

    def __init__(self, sentence: str, *, until: datetime | None = None):
        super().__init__(sentence)
        self.until = until


class PersonaSuspended(CollectionError):
    """The platform refused the persona's credential: revoked, banned, the
    wrong account, or (alert_officers) the same session in use from two
    places at once. The persona is locked by the machine until a new
    credential is enrolled; the run is BLOCKED."""

    def __init__(self, sentence: str, *, lock_code: str = "PLATFORM_REFUSED",
                 alert_officers: bool = False):
        super().__init__(sentence)
        self.lock_code = lock_code
        self.alert_officers = alert_officers


class WorkAbandoned(CollectionError):
    """A session outlived its budget and may still be open. The persona
    rests (a machine hold) so no second session starts beside it; the run
    FAILED."""


class EgressUnavailable(CollectionError):
    """No route may be taken: no egress profile, a retired one, or the
    route layer refused (no proxy where one is required, a destination the
    policy refuses). BLOCKED, never FAILED: configuration, not parser
    health (docs/20 section 9)."""
