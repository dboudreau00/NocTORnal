"""Constants and small pure helpers the service uses: source kinds, refusal sentences, text caps."""
from __future__ import annotations

import re

from noctornal_api import pinned_http
from noctornal_api.pinned_http import (
    redact,
)

#: `collect.document.triage_state`, as 0011 declares it in a column comment and the Collected pane's
#: filter offers it. A `text` column with no CHECK, so this tuple is the only thing standing between
#: the dropdown and a fifth state the filter cannot select: a document in one would vanish from
#: every view without being deleted.
TRIAGE_STATES = ("NEW", "TRIAGED", "LINKED", "DISCARDED")

#: A suppression is a hit removed from the queue on somebody's say-so, and
#: the reason is the only record of whose and why. Same floor the persona
#: status route applies, for the same reason.
MIN_SUPPRESS_REASON_LENGTH = 5


#: The kinds of `collect.source_kind`, as create_source validates them.
SOURCE_KINDS = ("RSS", "XENFORO", "MYBB", "PHPBB", "TELEGRAM", "DISCORD",
                "PASTE", "WEB", "MANUAL", "VENDOR_API")

#: What a source with no exit is told, at creation, in the held list and at
#: the route: a direct read would show the investigating host.
EGRESS_NONE_SENTENCE = ("This source has no egress profile, so it is not "
                        "read: a direct read would show the investigating "
                        "host.")

EGRESS_RETIRED_SENTENCE = ("The egress profile this source is read through "
                           "is missing or retired.")

#: The collection authority's refusal about a PERSON, answered 409 before
#: any run row and with no change to the source.
CONFIRMER_SENTENCE = ("The person who confirmed this authority does not run "
                      "the collection it covers. Somebody else runs it.")

SUSPENDED_SOURCE_SENTENCE = ("The persona that reads this source was "
                             "suspended by its platform.")

#: What `mark_interrupted_runs` writes on a run whose poll ended before it did.
INTERRUPTED_RUN_SENTENCE = ("The process polling this source ended before the "
                            "run did, so the run stored nothing. The source "
                            "is polled again at its next turn.")

#: The labels a watch may match an item's `meta['match_ids']` under.
_MATCH_LABEL = re.compile(r"^[a-z_]{1,24}$")

_DEFAULT_STORE = object()


class _ItemInvalid(Exception):
    """An item the framework will not store; becomes ITEM_SKIPPED."""


def _clean_text(value):
    """NUL is replaced with U+FFFD and a lone surrogate with '?': Postgres
    stores neither, and one poison post must not fail a whole poll."""
    if value is None:
        return None
    text = str(value).replace("\x00", "�")
    return text.encode("utf-8", "replace").decode("utf-8")


def _capped(value, limit: int):
    return None if value is None else value[:limit]


def _str(value) -> str | None:
    return str(value) if value is not None else None


#: The ids our own adapters write for an item, exactly: a Telegram message, `c:<chat>/<message>` for
#: a channel or a supergroup and `g:<chat>/<message>@u:<persona>` for a basic group, whose message
#: ids belong to one account (`TelegramAdapter._external_id`); and a forum post or member,
#: `post:<n>` and `member:<n>` (`forum_parse.post_ref`, `member_ref`, ids below 2**53). ASCII digits
#: only and nothing around them, matched with fullmatch. Held to the adapters' own writers by
#: test_item_label_typed_ids.
_TYPED_ITEM_ID = re.compile(
    r"[cg]:[1-9][0-9]{0,19}/[1-9][0-9]{0,19}(?:@u:[1-9][0-9]{0,19})?"
    r"|(?:post|member):[1-9][0-9]{0,15}")


def _item_label(item) -> str:
    """An item's id for a warning: redacted and short, because the id is the site's text and the
    warning is stored.

    The ids our own adapters write are the one shape kept as they are. The redactor reads `c:123/45`
    or `post:1001` alone on a line as `user:password` and masks it, so a warning would say "Item
    'c:[REDACTED]' was skipped" and the analyst could not tell which message it meant. The exemption
    is the whole string being that shape, which is digits and fixed separators and carries nothing a
    site could smuggle a credential in, and it is withheld when the string is a secret live right
    now (a persona's credential that happens to have the shape is still masked by the exact layer).
    Anything else, a longer string that merely contains one included, goes through `redact`."""
    external = getattr(item, "external_id", None)
    if not isinstance(external, str) or not external:
        return "with no id"
    text = external.replace("\x00", "�")
    if _TYPED_ITEM_ID.fullmatch(text) and not pinned_http.live_secret_in(text):
        return repr(text)
    return repr(redact(text)[:120])


def _address_problem(url) -> str | None:
    """Why a source address is not one this collector reads, or None."""
    import urllib.parse

    if not isinstance(url, str) or not url.strip() or len(url) > 2048:
        return "A source's address is an http or https URL of at most 2048 characters."
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in url):
        return "A source's address carries no spaces or control characters."
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return "A source's address is an http or https URL with a host."
    if parts.username is not None or parts.password is not None:
        return "A source's address carries no user name or password."
    return None
