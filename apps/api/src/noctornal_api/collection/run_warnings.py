"""What a poll records on its run without failing it: the warning kinds, their order and the one
record shape (docs/04)."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class RunWarning:
    """Something a run wants known. `kind` is a key of WARNING_KINDS; the
    text is a sentence under the console copy rules that never names the
    source."""

    kind: str
    text: str


PARSER_DRIFT = "PARSER_DRIFT"

ITEM_SKIPPED = "ITEM_SKIPPED"

RAW_NOT_KEPT = "RAW_NOT_KEPT"

WATCH_PATTERN = "WATCH_PATTERN"

BUDGET_SPENT = "BUDGET_SPENT"

RETENTION_UNCLOCKED = "RETENTION_UNCLOCKED"

TIME_WITHOUT_ZONE = "TIME_WITHOUT_ZONE"

EGRESS_DIRECT = "EGRESS_DIRECT"

#: kind -> (error_class, makes_partial, holds_cursor). A kind that does not
#: make a run PARTIAL is a NOTE: stored in collection_run.notes and never a
#: fault. A drift holds the cursor, so the next poll starts where this one
#: started and nothing the parser missed is skipped for ever.
WARNING_KINDS: dict[str, tuple[str | None, bool, bool]] = {
    PARSER_DRIFT: ("ParserDrift", True, True),
    ITEM_SKIPPED: ("ItemSkipped", True, False),
    RAW_NOT_KEPT: ("RawNotKept", True, False),
    WATCH_PATTERN: ("WatchPatternError", True, False),
    BUDGET_SPENT: (None, False, False),
    RETENTION_UNCLOCKED: (None, False, False),
    TIME_WITHOUT_ZONE: (None, False, False),
    EGRESS_DIRECT: (None, False, False),
}

#: When several partial kinds occur, the run's error_class is the first of
#: these that is present.
_PARTIAL_ORDER = ("ParserDrift", "ItemSkipped", "RawNotKept",
                  "WatchPatternError")

EGRESS_DIRECT_NOTE = (
    "This poll was read directly from this host under the in-process egress "
    "policy: no egress proxy is configured.")
