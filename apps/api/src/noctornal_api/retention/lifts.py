"""The two-person lift of a legal hold: the approver, the refusals and the wording of each."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from uuid import UUID

from noctornal_api.retention.sql import _ceiling_parts


#: What a lift that names no approval is told, by the route and the service alike (decision 229).
LIFT_TAKES_TWO = (
    "lifting a legal hold takes two people: ask for a second signature first, a "
    "colleague cleared for what the hold covers approves it, and then you lift it "
    "with that approval")


#: What a lift is told when the colleague who approved it can no longer be its second person. One
#: sentence for every such reason, which the audit row names.
_SECOND_PERSON_GONE = (
    "this approval cannot be used now: the colleague who approved it is no longer "
    "active, no longer holds retention.manage here, or is no longer cleared for "
    "everything the lift releases. The hold stays and nothing was changed; ask "
    "for a new approval.")


_PURGE_SECOND_PERSON_GONE = (
    "this approval cannot be used now: the colleague who approved it is no longer "
    "active, no longer holds evidence.purge here, or is no longer cleared for every "
    "exhibit it destroys. Nothing was destroyed and the approval was not spent; ask "
    "for a new approval.")


_NOT_HELD_EXHIBIT = ("this exhibit is not under a legal hold of its own, so there "
                     "is nothing to lift")


_NOT_HELD_CASE = "this case is not under a legal hold, so there is nothing to lift"


_NOT_HELD_DOCUMENT = ("no version of this document is under a legal hold of its own, so "
                      "there is nothing to lift")


@dataclass(frozen=True)
class LiftApprover:
    """The colleague who approved a hold lift, as the lift judges them when it is spent (decision 229). An
    early purge judges its approver with the same shape, `permitted` then being evidence.purge on the case
    (`purge_out_of_schedule`).

    The route builds it on the system connection at the spend, from the approval's `decided_by`: whether
    ANOTHER account is still active, assigned and cleared is not the request role's to read (0109, 0177).
    `permitted` is the gate asked as a question: an active account holding retention.manage through a
    global role and on the case (their second factor was asked when they approved). `ceiling` is their
    (clearance, compartments) on the case and `document_ceiling` the same outside it, where a collected
    document is read. The service compares both with the material inside the lift's own transaction, so a
    clearance lowered since they approved voids the lift."""
    user_id: UUID
    permitted: bool
    ceiling: tuple | None
    document_ceiling: tuple | None = None


@dataclass(frozen=True)
class _Signed:
    """The approval a lift is about to spend, read under its row lock."""
    id: UUID
    requested_by: UUID
    decided_by: UUID
    decided_at: datetime

    def detail(self) -> dict:
        """Who asked and who approved, as ids and a time: the lift's audit row names both people."""
        return {"approval_request_id": str(self.id),
                "requested_by": str(self.requested_by),
                "approved_by": str(self.decided_by),
                "approved_at": self.decided_at.isoformat()}


class _LiftRefused(Exception):
    """A lift refused inside its transaction, so the transaction rolls back and the refusal is
    recorded after it."""

    def __init__(self, refusal: str):
        super().__init__(refusal)
        self.refusal = refusal


def _ceiling_dominates(ceiling: tuple | None, classification: str,
                       compartments) -> bool:
    """Whether a (clearance, compartments) ceiling admits an element at these labels. No ceiling admits
    nothing, and an unreadable label raises, failing closed."""
    from noctornal_api.security.access import tlp_from_name

    if ceiling is None:
        return False
    clearance, held = _ceiling_parts(ceiling)
    return (tlp_from_name(clearance) >= tlp_from_name(classification)
            and set(compartments or ()) <= set(held))


def _approver_refusal(signed: _Signed, approver: LiftApprover | None,
                      covered: bool) -> str | None:
    """Why the colleague who approved a lift cannot be its second person at the spend, or None. Facts
    about anyone but the approval's own approver judge nobody, so they refuse."""
    if approver is None or approver.user_id != signed.decided_by:
        return "approver_not_judged"
    if not approver.permitted:
        return "approver_no_longer_permitted"
    if not covered:
        return "approver_below_material"
    return None
