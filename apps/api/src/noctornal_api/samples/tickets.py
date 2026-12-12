"""Download tickets: the one-shot token, its redemption record and the sampled warning for unknown ones."""
from __future__ import annotations

import secrets
import threading
import time
from dataclasses import dataclass
from datetime import datetime
from typing import NamedTuple
from uuid import UUID

from noctornal_api.samples.constants import (
    DOWNLOAD_TICKET_TTL_SECONDS,
)

#: The refusal reason from `_ticket_refusal` that names nobody: a presented string that matched no row.
#: An unauthenticated caller can produce it on demand, so it is counted rather than written down.
_UNKNOWN_TICKET = "unknown_ticket"

#: What every refused redemption says, whatever the reason, so a caller cannot tell the refusals apart:
#: "already redeemed" would tell the holder of a stolen ticket that it was real. It lists the
#: possibilities so a legitimate analyst is not sent to the wrong one, and the audit records which it was.
_TICKET_REFUSED = (
    "this download ticket is not valid: it has been used, it has expired, "
    "it was not issued for this sample, or the account it was issued to "
    "may no longer download samples. Tickets are good for one download "
    f"within {DOWNLOAD_TICKET_TTL_SECONDS} seconds. Ask the console for "
    "another."
)

#: How often the unknown-ticket warning may be written, in seconds. The
#: peer chooses how often that event happens, so a line per event lets the
#: peer choose how fast the log grows -- the same reasoning, and the same
#: mechanism, as the pre-accept refusal sampler in `routers/live.py`.
_UNKNOWN_TICKET_LOG_SECONDS = 30.0


class _SampledWarning:
    """At most one log line per window, carrying the count of everything the window swallowed.

    A deliberate smaller copy of the class in `http/routers/live.py`: a service module must not import a
    router. `threading.Lock` because the ASGI threadpool runs handlers on more than one thread.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._last: float | None = None
        self._since = 0

    def note(self) -> int | None:
        """Count one event. Returns how many the due line stands for -- on
        the first ever, and on the first after each window -- and None when
        this one is to be swallowed into the next line's count."""
        now = time.monotonic()
        with self._lock:
            self._since += 1
            if (self._last is not None
                    and now - self._last < _UNKNOWN_TICKET_LOG_SECONDS):
                return None
            self._last = now
            n, self._since = self._since, 0
            return n


_unknown_tickets = _SampledWarning()


class Redemption(NamedTuple):
    """What a spent ticket proves: who, which ticket, and for what."""

    user_id: UUID
    ticket_id: UUID
    purpose: str


@dataclass(frozen=True)
class DownloadTicket:
    """What a mint hands back.

    `raw` exists in this object and in the response that carries it, and nowhere else: the row holds
    `hash_token(raw)`, and no audit detail, log line or URL repeats it (0061). `expires_at` comes back
    from the INSERT because the expiry is set by the database clock and compared against it at
    redemption; a Python clock would add a second clock to a sixty-second window.
    """

    id: UUID
    raw: str
    sample_id: UUID
    user_id: UUID
    expires_at: datetime


def new_download_ticket() -> str:
    """256 bits, URL-safe, from the CSPRNG -- the same construction as a
    session token, because a ticket is guessed the same way one is."""
    return secrets.token_urlsafe(32)
