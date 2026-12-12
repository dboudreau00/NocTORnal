"""The register row type and the guard every probe runs under."""
from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import dataclass
from datetime import timezone


log = logging.getLogger("noctornal.readiness")


#: How long a readiness probe waits on a service that does not answer.
#: Longer than the limiter's own 250ms (this is an operator asking once,
#: not a request path) but short enough that a hung MinIO does not hold
#: the whole report for minutes -- urllib3's default is five.
_PROBE_CONNECT_S = 1.0


_PROBE_READ_S = 5.0


@dataclass(frozen=True)
class Check:
    """One line of the register.

    `action` is what an operator does about a failure; it is empty when `ok` is True.

    `blocking` says a caller may refuse on this row. It is stamped from the register in `run_checks`, never by
    the probe, so one list decides what refuses.

    `consequence` (what the product refuses while the check fails) and `ui_target` (where in the console the
    check is settled, as "tab/subtab") are stamped the same way, only on a failed row. `consequence` is empty
    when the check passes; `ui_target` is empty when the check is settled by configuration.

    `caveat` is the probe's, only on a passing row: a standing condition the operator has to see although the
    verdict is right to pass. The console draws it outside the fold of passing rows. A failed row has an action
    instead, so `_register_facts` drops a caveat from it.
    """
    check: str
    ok: bool
    evidence: str
    action: str = ""
    blocking: bool = False
    consequence: str = ""
    ui_target: str = ""
    caveat: str = ""

    def as_dict(self) -> dict:
        return {"check": self.check, "ok": self.ok,
                "evidence": self.evidence, "action": self.action,
                "blocking": self.blocking, "consequence": self.consequence,
                "ui_target": self.ui_target, "caveat": self.caveat}


def _guarded(name: str, action: str, probe: Callable[[], Check]) -> Check:
    """Run one probe; an exception is a failed check with the error as
    evidence, and never propagates. See the module docstring for why."""
    try:
        return probe()
    except Exception as exc:  # noqa: BLE001 - every failure is a verdict here
        log.warning("readiness check %s raised", name, exc_info=True)
        # Type name first so a truncated message still says what happened;
        # truncated because a urllib3 MaxRetryError repeats itself for
        # several hundred characters.
        detail = f"{type(exc).__name__}: {str(exc)[:300]}"
        return Check(name, False, detail, action)


# ---------------------------------------------------------------------------
# The checks
# ---------------------------------------------------------------------------


def _joined(sentences: list[str]) -> str:
    if len(sentences) <= 1:
        return "".join(sentences)
    return ", ".join(sentences[:-1]) + " and " + sentences[-1]


def _utc_words(moment) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
