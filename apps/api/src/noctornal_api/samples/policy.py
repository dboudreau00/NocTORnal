"""Whether sample handling is allowed at all: the prohibited-content policy declaration and the
rejected-sample disposition."""
from __future__ import annotations

import os

from noctornal_api.samples.constants import (
    DISPOSITION_ENV,
    DISPOSITIONS,
    PRESERVE,
)
from noctornal_api.samples.errors import (
    SampleError,
)


def disposition_setting() -> tuple[str | None, str | None]:
    """`(disposition, problem)` for `NOCTORNAL_REJECTED_SAMPLE_DISPOSITION`.

    Unset or blank means `preserve`, the owner's default and the direction
    that loses nothing. A value that is neither `preserve` nor `destroy`
    comes back as a problem naming the variable, never as a guess: a typo
    that silently became either one would be a disposition nobody chose,
    and one of the two cannot be undone.
    """
    raw = os.environ.get(DISPOSITION_ENV, "").strip().lower()
    if not raw:
        return PRESERVE, None
    if raw in DISPOSITIONS:
        return raw, None
    return None, (
        f"{DISPOSITION_ENV}={raw!r} is not a disposition this build knows. "
        f"Set it to 'preserve' (the default: a rejected sample's ciphertext "
        f"moves into the preservation store under a legal hold and its "
        f"data key is kept) or 'destroy' (the bytes and the data key are "
        f"deleted). Rejections that dispose of the bytes are refused until "
        f"it is one of the two.")


def rejected_sample_disposition() -> str:
    """The configured disposition, or a refusal naming the variable."""
    value, problem = disposition_setting()
    if value is None:
        raise SampleError(problem)
    return value


def policy_declared() -> tuple[bool, str]:
    """Has an operator declared a prohibited-content policy?

    Two environment variables, both required:

    - `NOCTORNAL_PROHIBITED_CONTENT_POLICY`: a reference an auditor can follow (a document id, a ticket,
      a URL). Not a boolean, because "true" is what somebody types to make an error go away.
    - `NOCTORNAL_DESIGNATED_PERSON`: who material is escalated to. docs/11 requires a documented
      procedure with a named person, not a product feature.

    This is a declaration, not a verification: the software cannot check that the policy exists or has
    been read. It does stop ingesting being a one-click accident, and puts the operator's own reference
    in the audit trail.
    """
    reference = os.environ.get("NOCTORNAL_PROHIBITED_CONTENT_POLICY", "").strip()
    person = os.environ.get("NOCTORNAL_DESIGNATED_PERSON", "").strip()
    if not reference or not person:
        return False, (
            "sample ingest is refused until an operator declares a "
            "prohibited-content policy: set "
            "NOCTORNAL_PROHIBITED_CONTENT_POLICY to a reference an auditor "
            "can follow, and NOCTORNAL_DESIGNATED_PERSON to whoever material "
            "is escalated to. Counsel must have written that policy first; "
            "this check records the declaration, it cannot verify "
            "it.")
    return True, reference
