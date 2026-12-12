"""A persona's lifecycle states, its row shape, its active window and its lease (docs/04)."""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from uuid import UUID

from noctornal_api.egress_policy import explain as egress_sentence
from noctornal_api.pinned_http import (
    MIN_REDACTABLE_LENGTH,
    CollectionError,
)

#: docs/04's persona lifecycle. A burnt persona never returns to HEALTHY:
#: reusing one that a forum admin has already flagged is how you burn the
#: next one too.
HEALTHY, COOLDOWN, LOCKED, BURNED = "HEALTHY", "COOLDOWN", "LOCKED", "BURNED"

_TERMINAL = frozenset({BURNED})


#: Persona holds: the machine's own columns. Only `PersonaVault.signal` writes them and the human
#: `set_status` never does, so a platform's wait cannot be undone by hand in any number of steps
#: (guard_persona_holds, migration 0082, holds it against every writer).
HOLD_RATE_LIMITED, HOLD_ABANDONED = "RATE_LIMITED", "ABANDONED"

MACHINE_HOLD_REASONS = (HOLD_RATE_LIMITED, HOLD_ABANDONED)

MACHINE_LOCK_CODES = ("CREDENTIAL_REVOKED", "CREDENTIAL_DUPLICATED",
                      "ACCOUNT_BANNED", "WRONG_ACCOUNT", "PLATFORM_REFUSED")

#: The source kinds a persona can be an account on (the CHECK in 0082).
PERSONA_PLATFORMS = ("XENFORO", "MYBB", "PHPBB", "TELEGRAM", "DISCORD")

#: The one reading of "this persona may be used now", as SQL over the alias `a`: PersonaGate.check,
#: the due list's persona hold and the egress proxy's `persona_unavailable` all evaluate this, so
#: they cannot disagree about a COOLDOWN with no end or a HEALTHY persona with a future cooldown.
#: Usable is HEALTHY with no cooldown still running, or COOLDOWN whose end has passed, and no live
#: machine hold or machine lock. BURNED, LOCKED and anything else are unusable.
PERSONA_USABLE_SQL = (
    "(a.status IN ('HEALTHY', 'COOLDOWN')"
    " AND coalesce(a.cooldown_until <= clock_timestamp(), a.status = 'HEALTHY')"
    " AND (a.machine_hold_until IS NULL"
    " OR a.machine_hold_until <= clock_timestamp())"
    " AND a.machine_lock_code IS NULL)")

#: A persona is visible to a caller when no source it is registered on or bound to sits above the
#: caller's ceiling, so an AMBER holder cannot burn, lock or unlock a persona whose chats or boards
#: are RED. A source's compartments count too: a persona bound to a source the caller does not hold
#: every key of is as hidden as one bound above their ceiling, so it is not listed with its venue's
#: name and address, cannot be locked, burnt or used, and answers as a missing one. Placeholders are
#: named: `%(clearance)s` and `%(held)s` (the reader's own compartments; `_held()` of none fails
#: closed). A NULL clearance is the worker's and sees every persona.
PERSONA_VISIBLE_SQL = (
    "(%(clearance)s::core.tlp IS NULL OR NOT EXISTS ("
    "SELECT 1 FROM collect.source vs"
    " WHERE (vs.id = a.source_id OR vs.collection_account_id = a.id)"
    " AND (vs.classification > %(clearance)s::core.tlp"
    " OR NOT vs.compartments <@ %(held)s::text[])))")

#: What a persona the caller may not see reads as, wherever a visible row would otherwise name it.
#: No id, no handle: the listing of personas omits it, so a name here would be a chip that leads
#: nowhere and a presence signal per persona.
HIDDEN_PERSONA = {"hidden": True, "label": "a persona you cannot see"}

_ACTIVE_WINDOW = re.compile(r"^([01][0-9]|2[0-3]):([0-5][0-9])-([01][0-9]|2[0-3]):([0-5][0-9])$")

#: A header value a persona may present: printable ASCII only, so a
#: careless or hostile fingerprint never reaches the HTTP client as the
#: "programming error" it treats a CR, LF or NUL as.
_HEADER_TEXT = re.compile(r"^[\x20-\x7e]+$")


@dataclass(frozen=True)
class Persona:
    id: UUID
    source_id: UUID
    handle: str
    status: str
    cooldown_until: datetime | None
    egress_profile_id: UUID | None
    last_used_at: datetime | None
    burn_reason: str | None

    def is_usable(self, now: datetime | None = None) -> bool:
        """PERSONA_USABLE_SQL's reading of the fields this row carries. It carries no machine hold
        or lock, so the SQL, never this, decides a use."""
        now = now or datetime.now(timezone.utc)
        if self.status not in (HEALTHY, COOLDOWN):
            return False
        if self.cooldown_until is None:
            return self.status == HEALTHY
        return self.cooldown_until <= now


def header_text_problem(label: str, value, *, low: int, high: int) -> str | None:
    """Why `value` cannot be presented as a request header (a persona's
    user agent or language), or None. One rule for the create route and
    for the poll, which refuses a stored value that bypassed the route."""
    if not isinstance(value, str) or not low <= len(value) <= high:
        return f"The {label} is between {low} and {high} characters."
    if not _HEADER_TEXT.match(value):
        return (f"The {label} is printable ASCII on one line: no control "
                f"characters and no line breaks.")
    return None


def active_window(text) -> tuple[int, int] | None:
    """'HH:MM-HH:MM' as (start minute, end minute) of the UTC day, or None
    when the persona has no window. The window may wrap midnight."""
    if not text:
        return None
    match = _ACTIVE_WINDOW.match(str(text).strip())
    if match is None:
        raise ValueError("an active window is HH:MM-HH:MM in UTC")
    h1, m1, h2, m2 = (int(g) for g in match.groups())
    return h1 * 60 + m1, h2 * 60 + m2


def window_opening(window: tuple[int, int], now: datetime) -> datetime | None:
    """None when `now` is inside `window`, else the next UTC time it opens."""
    start, end = window
    minute = now.hour * 60 + now.minute
    inside = (start <= minute < end) if start < end else (
        minute >= start or minute < end)
    if start == end or inside:
        return None
    today = now.replace(hour=start // 60, minute=start % 60, second=0,
                        microsecond=0)
    return today if today > now else today + timedelta(days=1)


def _secret_leaves(secret: str) -> tuple[str, ...]:
    """Every string leaf of a JSON credential, so `redact` removes a
    session string or an API hash exactly and not only the whole blob. A
    credential that is not JSON has no leaves: the whole value is
    registered anyway."""
    import json

    try:
        parsed = json.loads(secret)
    except (TypeError, ValueError):
        return ()
    found: list[str] = []

    def walk(node, depth=0):
        if depth > 16:
            return
        if isinstance(node, str):
            if len(node) >= MIN_REDACTABLE_LENGTH:
                found.append(node)
        elif isinstance(node, dict):
            for value in node.values():
                walk(value, depth + 1)
        elif isinstance(node, list):
            for value in node:
                walk(value, depth + 1)

    walk(parsed)
    return tuple(found)


class Lease:
    """The plaintext of one persona credential for the life of one block.

    `reseal(new)` asks for a credential the platform moved (a session that
    rotated) to be sealed back on exit, by compare-and-set, so a credential
    somebody stored meanwhile wins. `resealed` is None until the block
    ends, then True or False. The value never appears in a repr."""

    __slots__ = ("_value", "_new", "resealed")

    def __init__(self, value: str):
        self._value = value
        self._new: str | None = None
        self.resealed: bool | None = None

    @property
    def value(self) -> str:
        return self._value

    def reseal(self, new_value: str) -> None:
        if not isinstance(new_value, str) or not new_value:
            raise CollectionError("a resealed credential is a non-empty string")
        self._new = new_value

    def __repr__(self) -> str:
        return "Lease(value=[REDACTED])"


def persona_exit_refusal(exit_kind: str | None, is_passive_default: bool) -> str:
    """The sentence for an egress profile that cannot carry persona traffic.

    The words are the egress proxy's own, from `egress_policy.explain`, so a persona refused here
    and one refused at the proxy are told the same thing: no exit at all is `no_exit`, this host's
    own address is `persona_needs_exit`, and the passive default, which serves feeds and web runs
    and never a persona, is `passive_route_misused`. The order is the order the proxy asks in. The
    last line covers a profile `persona_capable` refuses for a reason this function does not know:
    it fails closed with the nearest sentence rather than letting the persona through.
    """
    if exit_kind is None:
        return egress_sentence("no_exit")
    if exit_kind == "DIRECT":
        return egress_sentence("persona_needs_exit")
    if is_passive_default:
        return egress_sentence("passive_route_misused")
    return egress_sentence("persona_needs_exit")


def _utc(moment: datetime) -> str:
    """Every time a sentence carries is UTC and says so, as the console's are (YYYY-MM-DD HH:MM
    UTC)."""
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _persona_ref(persona: dict | None) -> dict | None:
    """A persona as a row that names it may show it: {id, handle} when the
    caller may see it, else HIDDEN_PERSONA, never its id or handle."""
    if persona is None:
        return None
    if not persona.get("visible", True):
        return dict(HIDDEN_PERSONA)
    return {"id": str(persona["id"]), "handle": persona["handle"]}


def _persona_hold_sentence(persona: dict, now: datetime
                           ) -> tuple[str, datetime | None]:
    """Why a persona cannot be used now, for the held list. Never names a
    source."""
    status = persona.get("status")
    if status == BURNED:
        return "This persona is burnt and must not be used again.", None
    if status == LOCKED:
        return "This persona is locked.", None
    if persona.get("lock_code"):
        return ("This persona is locked because its platform refused its "
                "credential. It comes back only with a new credential "
                "enrolled after the lock."), None
    hold = persona.get("hold_until")
    if hold and hold > now:
        return (f"This persona is resting until {_utc(hold)}: its platform "
                f"asked it to wait."), hold
    cooldown = persona.get("cooldown_until")
    if cooldown and cooldown > now:
        return f"This persona is resting until {_utc(cooldown)}.", cooldown
    if status == COOLDOWN and not cooldown:
        return ("This persona is resting until a person lifts its "
                "cooldown."), None
    return "This persona cannot be used now.", None
