"""The rules a watch is held to: limits, term cleaning, the chat-watch shape and the row dict."""
from __future__ import annotations

import re

from noctornal_api.collection.contract import (
    Item,
)
from noctornal_api.pinned_http import (
    CollectionError,
)

#: The one watch target kind the matcher acts on. `collect.watch.target_kind` is free text (0010's
#: comment lists BOARD, THREAD, USER, CHANNEL, FEED and SEARCH, and nothing reads them: a watch
#: matches what its source collects). A TELEGRAM_CHAT watch names its chat by the typed id in
#: `target_ref` (0130 holds that to `c:<id>` or `g:<id>`), fires only on messages collected from
#: that chat, says so in its reasons (`chat:<id>` first), and with no keyword, selector or pattern
#: fires on every message there, which is what "watch this chat" means and what the column's own
#: comment ("NULL keywords = capture everything from the target") says.
WATCH_TELEGRAM_CHAT = "TELEGRAM_CHAT"

#: What a watch may be made with. `target_kind` is free text in the database, so the creation path
#: holds the list: the six kinds 0010 names, and the one kind the matcher acts on. Exactly this
#: spelling, upper case: 0130 refuses a TELEGRAM_CHAT written in any other case, and a kind outside
#: the list is a watch the console has no word for.
WATCH_TARGET_KINDS = ("BOARD", "THREAD", "USER", "CHANNEL", "FEED", "SEARCH",
                      WATCH_TELEGRAM_CHAT)

#: How much one watch may carry. Every term is tried against every item the
#: source yields, so the lists are bounded the way the other inputs a person
#: chooses are.
WATCH_MAX_TERMS = 100

WATCH_MAX_TERM_CHARS = 500

WATCH_MAX_REF_CHARS = 2048

#: How long a watch may fold repeat hits on one thread: up to a week. The
#: default is an hour, and 0 is one hit per message.
WATCH_MAX_SUPPRESS_S = 7 * 86400

#: Watches on one case. Every poll of a source tries every watch on it
#: against every item, so the count is bounded as the lists are.
WATCH_MAX_PER_CASE = 500

#: A Telegram chat is named by its typed durable id, never by an @username
#: (a username is recycled, invariant 9). 0130 holds the database to the same
#: shape; this is the refusal that says why, before the CHECK would.
_WATCH_CHAT_REF = re.compile(r"[cg]:[1-9][0-9]{0,19}")


def _watch_texts(item: Item) -> tuple[str, str]:
    """The two texts a watch is matched against: the title and body, and a
    forum post's signature, each lower-cased. One function so the regex
    verdicts asked for before the transaction and the keyword matching inside
    it read the same text."""
    haystack = f"{item.title or ''}\n{item.body}".lower()
    meta = item.meta if isinstance(item.meta, dict) else {}
    forum = meta.get("forum")
    signature = forum.get("signature") if isinstance(forum, dict) else None
    return haystack, (signature.lower() if isinstance(signature, str) else "")


def _watch_line(value, what: str, low: int, high: int) -> str:
    """One line of text a watch carries, stripped. A control character is
    refused: NUL cannot be stored, and a line break would read as two terms
    in a list the console draws one to a line."""
    text = value.strip() if isinstance(value, str) else ""
    if not text and low <= 1:
        raise CollectionError(f"{what} cannot be empty.")
    if not low <= len(text) <= high:
        raise CollectionError(
            f"{what} is between {low} and {high} characters." if low > 1 else
            f"{what} is at most {high} characters.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        raise CollectionError(f"{what} cannot contain a control character.")
    return text


def _pattern_problem(pattern: str) -> str | None:
    """Why `pattern` is not a regular expression, or None. The same
    flags the matching child compiles with (`watch_regex`). This only
    PARSES: no text is ever matched in this process (that is the child's
    bounded run), and the pattern's length is capped before it gets here."""
    try:
        re.compile(pattern, re.IGNORECASE)
    except re.error as exc:
        where = f" at position {exc.pos}" if exc.pos is not None else ""
        return f"{exc.msg}{where}"
    except (RecursionError, OverflowError, ValueError):
        return "it is nested or repeated beyond what can be compiled"
    return None


def _watch_terms(values, one: str, many: str, *,
                 patterns: bool = False) -> list[str]:
    """A list of keywords, selectors or patterns, each a stripped line.
    An empty entry is refused, not dropped: it would be a term that matches
    nothing, and a person who typed it meant something else."""
    if values is None:
        return []
    if not isinstance(values, (list, tuple)):
        raise CollectionError(f"The {many} are a list.")
    if len(values) > WATCH_MAX_TERMS:
        raise CollectionError(
            f"A watch carries at most {WATCH_MAX_TERMS} {many}.")
    out = []
    for value in values:
        text = _watch_line(value, f"A {one}", 1, WATCH_MAX_TERM_CHARS)
        if patterns:
            problem = _pattern_problem(text)
            if problem:
                raise CollectionError(f"A pattern does not compile: {problem}.")
        out.append(text)
    return out


# The rules a watch obeys, one set for the two writers that hold them: `create_watch` and
# `edit_watch`. Each says its refusal in a sentence, and a change to a rule is made here.

def _clean_watch_name(name) -> str:
    """A watch's name: one stripped line of 3 to 200 characters."""
    return _watch_line(name, "A watch's name", 3, 200)


def _clean_watch_terms(keywords, selectors, regexes
                       ) -> tuple[list[str], list[str], list[str]]:
    """The three lists a watch matches with, each cleaned, in the order the matcher reads them.
    Patterns are parsed and never matched here."""
    return (_watch_terms(keywords, "keyword", "keywords"),
            _watch_terms(selectors, "selector", "selectors"),
            _watch_terms(regexes, "pattern", "patterns", patterns=True))


def _check_watch_terms(chat_watch: bool, terms) -> None:
    """A watch of any kind but a Telegram chat needs one term. With none it matches nothing, and a
    silent watch reads exactly like a quiet one."""
    if not chat_watch and not any(terms):
        raise CollectionError(
            "A watch needs a keyword, a selector or a pattern: with none "
            "it matches nothing. Only a Telegram chat watch may have "
            "none, and it then fires on every message of that chat.")


def _clean_watch_priority(priority) -> int:
    if (isinstance(priority, bool) or not isinstance(priority, int)
            or not 1 <= priority <= 5):
        raise CollectionError(
            "A watch's priority is a whole number from 1 (most urgent) "
            "to 5.")
    return priority


def _clean_watch_window(window) -> int:
    if (isinstance(window, bool) or not isinstance(window, int)
            or not 0 <= window <= WATCH_MAX_SUPPRESS_S):
        raise CollectionError(
            "The time a watch folds repeat hits on one thread is "
            f"between 0 and {WATCH_MAX_SUPPRESS_S} seconds.")
    return window


#: What an edit may change, in the order a change is reported. The source, the kind and the target
#: are not here: they say what a watch is.
_WATCH_EDITABLE = ("name", "keywords", "selectors", "regexes", "priority",
                   "suppress_window_s")

_WATCH_TERM_FIELDS = ("keywords", "selectors", "regexes")

#: The column each editable field is written to (the selector list is `selector_watch`, as
#: `_watch_dict` says), and the cast the array columns need. Both are read into SQL, so they are
#: fixed here and never taken from a request.
_WATCH_COLUMN_OF = {"name": "name", "keywords": "keywords", "selectors": "selector_watch",
                    "regexes": "regexes", "priority": "priority",
                    "suppress_window_s": "suppress_window_s"}

_WATCH_CAST_OF = {"keywords": "::text[]", "selectors": "::text[]", "regexes": "::text[]"}


def _watch_shape(values: dict) -> dict:
    """What an audit row may say of a watch: how many terms of each kind and the two numbers.
    Never a term and never the name, because the audit trail is read by people with no access to
    the case's content."""
    return {"keywords": len(values["keywords"]), "selectors": len(values["selectors"]),
            "regexes": len(values["regexes"]), "priority": values["priority"],
            "suppress_window_s": values["suppress_window_s"]}


_WATCH_COLUMNS = (
    "w.id, w.source_id, s.name, s.kind::text, s.is_active, w.name, "
    "w.target_kind, w.target_ref, w.keywords, w.selector_watch, w.regexes, "
    "w.priority, w.suppress_window_s, w.is_active, w.created_at, "
    "w.last_hit_at")


def _watch_dict(row) -> dict:
    """A watch as the console reads it, from `_WATCH_COLUMNS`. The selector
    list is `selectors` here and `selector_watch` in the table: the column's
    name says what the matcher does with it, and the word a person types is
    the one that goes out."""
    return {"id": str(row[0]), "source_id": str(row[1]),
            "source_name": row[2], "source_kind": row[3],
            "source_active": bool(row[4]), "name": row[5],
            "target_kind": row[6], "target_ref": row[7],
            "keywords": list(row[8] or []), "selectors": list(row[9] or []),
            "regexes": list(row[10] or []), "priority": row[11],
            "suppress_window_s": row[12], "is_active": bool(row[13]),
            "created_at": row[14].isoformat() if row[14] else None,
            "last_hit_at": row[15].isoformat() if row[15] else None}
