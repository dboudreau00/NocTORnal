"""The refusals sample handling raises, one class per cause, and the helpers that read a failure."""
from __future__ import annotations

from uuid import UUID

import psycopg

from noctornal_api.samples.constants import (
    REJECT_LOCK_TIMEOUT,
)
from noctornal_api.samples.records import (
    PreservedObject,
)


def _row_busy() -> SampleError:
    """The refusal when a rejection could not get the sample's row lock within `REJECT_LOCK_TIMEOUT`.

    Raise it `from None`, never from the LockNotAvailable: the router's `safe_detail` replaces the whole
    message of an error chained to a psycopg one.
    """
    return SampleError(
        f"another change to this sample is still in progress (most likely "
        f"somebody else rejecting it), and this rejection stopped after "
        f"waiting {REJECT_LOCK_TIMEOUT} for it. Nothing has changed and "
        f"nothing was copied. Reopen the sample and try again.")


def _db_error_in(exc: BaseException) -> psycopg.Error | None:
    """The psycopg error anywhere in `exc`'s chain, as cause or context.

    `http.errors.safe_detail` throws away the whole message of an error whose cause chain holds a psycopg
    error (its text is raw PQ output). A refusal whose authored text must reach the analyst is therefore
    raised `from None`, names the database error by class only, and logs it against a ref the message
    carries. Bounded and cycle-guarded, like `safe_detail`'s walk.
    """
    seen: set[int] = set()
    todo: list[BaseException | None] = [exc]
    while todo and len(seen) < 16:
        cur = todo.pop()
        if cur is None or id(cur) in seen:
            continue
        if isinstance(cur, psycopg.Error):
            return cur
        seen.add(id(cur))
        todo.extend((cur.__cause__, cur.__context__))
    return None


class SampleError(Exception):
    pass


class PolicyNotDeclared(SampleError):
    """Raised when nothing has been ingested because nobody has said the
    prohibited-content policy exists."""


class SampleCaseReadOnly(SampleError):
    """The sample's case is CLOSED, ARCHIVED or PURGED (`cases.CONTENT_READ_ONLY_STATES`).

    A sample attached to a case is that case's content, so the Lab records nothing more against it. The
    routers refuse first, through `deps.refuse_if_case_read_only`; this is the service's own check for a
    caller that is not a router and for a case closed after the router looked. Its message does not name
    the case, which a Lab analyst may not be able to open."""


class SampleIntegrityError(SampleError):
    """The decrypted bytes do not hash to the recorded SHA-256: a tamper or a storage fault.

    Raised by `_verified_plaintext` after the alarm has been committed on its own, so the custody row and
    the audit row stay whatever the caller does next."""


class AuthorisationRequired(SampleError):
    """A preserved sample was asked for by somebody with no live
    authorisation for it. The router answers 451, as victim PII does: the
    refusal is the two-person control working, not a fault."""


class PreservationUnverified(SampleError):
    """The held PUT returned, so a held version exists, but the store could not confirm what it holds.

    Carries `copy`, the version the PUT reported, so the rejection can name it; otherwise each retry
    would write another held version that nothing names."""

    def __init__(self, message: str, copy: PreservedObject) -> None:
        super().__init__(message)
        self.copy = copy


class PreservationUnconfirmed(SampleError):
    """The held PUT was sent and no answer came back (a timeout, a dropped connection).

    A held version may or may not exist at `bucket`/`key`, and if it does its version id is not known
    here. Distinct from a refusal, where the store answered and nothing was written."""

    def __init__(self, message: str, bucket: str, key: str) -> None:
        super().__init__(message)
        self.bucket = bucket
        self.key = key


class NothingToPreserve(SampleError):
    """The working store says the object is absent and the preservation store holds no copy of it.

    `_adopt_held_copy`'s refusal, a class of its own so the screening path can tell it from a store that
    did not answer."""


class HeldKeyUnavailable(SampleError):
    """A sample's data key could not be opened, so nothing can be proved against it. Names the exception's
    class and never its text, which can carry key material."""


def _put_may_have_landed(exc: BaseException) -> bool:
    """Whether a failed working-store put can have stored its bytes: the request can have reached the
    store and the store did not answer with a refusal. A refusal is the store saying nothing was written,
    and a connect failure sent nothing; anything else (a read timeout, a reset, a reply that is not S3's)
    is taken as possibly stored, which costs one review and never loses a key."""
    from noctornal_api.objectstore import errors
    if isinstance(exc, errors.StoreRefusal):
        return False
    return not errors.never_reached(exc)


class _StoreFailed(Exception):
    """The working-store put of a matched submission failed; carries
    the cause so the second transaction can record it."""

    def __init__(self, cause: BaseException) -> None:
        super().__init__(str(cause))
        self.cause = cause


class ProhibitedContentMatch(SampleError):
    """A submission matched a prohibited-content hash list.

    The router answers 451 with `str(exc)`, which never names the list or its category. Carries what the
    alert reached."""

    def __init__(self, message: str, *, result_id: UUID,
                 officers_notified: int, alert_outcome: str) -> None:
        super().__init__(message)
        self.result_id = result_id
        self.officers_notified = officers_notified
        self.alert_outcome = alert_outcome
