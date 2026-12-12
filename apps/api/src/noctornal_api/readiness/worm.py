"""The write-once and hold probes: canary objects proving a store refuses to delete or shorten a locked version."""
from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone

from noctornal_api.objectstore.settings import StoreSettings
from noctornal_api.readiness.core import _PROBE_CONNECT_S, _PROBE_READ_S


#: The one object each probed bucket carries for this. A fixed key, so
#: repeated probes reuse one locked version instead of filling the bucket.
WORM_CANARY_KEY = ".noctornal-worm-canary"


#: The preservation bucket's second canary, for the mechanism its samples rely on: a legal hold and no
#: retention. Its own key, never WORM_CANARY_KEY, because a held version does not lapse and `_tidy_canaries`
#: would retry it on every probe. One held version is kept for good: it costs one small object and no tidying.
HOLD_CANARY_KEY = ".noctornal-hold-canary"


#: How long a canary is locked. COMPLIANCE cannot be shortened by anyone,
#: so a new canary version is written at most about once a day per bucket,
#: and the versions whose day has passed are removed by the probe that
#: next succeeds (`_tidy_canaries`), so the bucket carries one or two.
CANARY_RETENTION = timedelta(days=1)


#: A canary with less than this left is replaced rather than tested, so a
#: lock that lapses between the read and the delete cannot be reported as
#: a store that does not enforce one.
CANARY_MARGIN = timedelta(hours=1)


#: The longest one CHECK's proof may take, every attempt included. A proof is up to six store calls, so a slow
#: store could otherwise hold the register for most of a minute. Checked before every call: the worst case is
#: this plus one read timeout.
_PROBE_BUDGET_S = 10.0


#: Old canary versions one probe removes at most, so tidying up after an
#: outage that left many cannot itself become the slow part.
_TIDY_LIMIT = 5


_CANARY_BODY = (
    b"NocTORnal write-once canary. Written by the readiness register "
    b"(readiness/) under a short COMPLIANCE retention; every probe tries to "
    b"delete this exact version and passes only when the store refuses.\n")


_HOLD_CANARY_BODY = (
    b"NocTORnal legal-hold canary. Written by the readiness register "
    b"(readiness/) under a legal hold and no retention, the way a rejected "
    b"sample is preserved; every probe tries to delete this exact version "
    b"and passes only when the store refuses. A hold has no expiry, so this "
    b"version is kept for good.\n")


#: What a HEAD of an absent key comes back as. minio-py synthesises the
#: code for a bodiless 404, and a delete marker as the latest version is
#: a 404 too.
_ABSENT = frozenset({"NoSuchKey", "NoSuchVersion"})


#: The refusal that is about the CREDENTIALS rather than the object.
_DENIED = "AccessDenied"


@dataclass(frozen=True)
class _Proof:
    ok: bool
    evidence: str
    #: True when a step was refused by the credentials' own policy
    #: (`AccessDenied` that `is_retention_refusal` does not recognise), so
    #: this attempt says nothing about the store either way.
    denied: bool = False
    #: For a denied proof, the refused step in a few words ("may not
    #: delete a version (AccessDenied)"), for a sentence about the account.
    step: str = ""
    #: Denied at the very first step: these credentials may not even read
    #: the bucket, which is a different fact from "may not delete in it".
    unreadable: bool = False
    #: The account rejected samples are preserved WITH was refused a step
    #: `PreservationStorage.preserve` takes itself (a held PUT, or reading
    #: the hold back), so every rejection is refused, and a proof made
    #: around it with another credential would hide exactly that.
    cannot_preserve: bool = False


class _OutOfTime(Exception):
    """The proof's budget ran out before its next store call."""


class _NotCompliance(Exception):
    """The store recorded another mode than COMPLIANCE on a canary this probe wrote under COMPLIANCE."""

    def __init__(self, version: str, mode: str | None, until: datetime | None):
        super().__init__(version)
        self.version, self.mode, self.until = version, mode, until


def _stamp(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%d %H:%M UTC")


_MISSING = _Proof(False, (
    "the bucket does not exist (NoSuchBucket), so nothing can be written "
    "to it, locked or not"))


def _denied(what: str, exc, tail: str = "") -> _Proof:
    """A step refused on the credentials' own policy: says nothing either
    way, and says so."""
    return _Proof(False, (
        f"these credentials may not {what}{tail} ({exc.code}: "
        f"{exc.message}). A permissions refusal says nothing about "
        f"write-once either way"),
        denied=True, step=f"may not {what} ({exc.code})")


def _lock_words(client, exc) -> bool:
    """Whether a refused PUT reads as a lock problem rather than a policy denial. The minio profile's rule;
    the s3 profile never reads a store's words, so there an `AccessDenied` is the policy's."""
    from noctornal_api.objectstore.classify import is_retention_refusal
    from noctornal_api.objectstore.settings import S3

    return getattr(client, "profile", None) != S3 and is_retention_refusal(exc)


def _permission_control(client, bucket: str, what: str) -> _Proof | None:
    """On the s3 profile, the control that must pass before a refused DELETE is credited to a lock
    (`objectstore.classify.delete_control`); None when it passed, or on the minio profile, which reads the
    refusal's own code and words as it always has. A denied control is a denied proof, so the preservation
    check moves to its second credential exactly as for a denied DELETE."""
    from noctornal_api.objectstore.classify import (
        CONTROL_ALLOWED,
        CONTROL_DENIED,
        CONTROL_NO_MARKER,
        DELETE_CONTROL_KEY,
        delete_control,
    )
    from noctornal_api.objectstore.settings import S3

    if getattr(client, "profile", None) != S3:
        return None
    control = delete_control(client, bucket)
    if control.outcome == CONTROL_ALLOWED:
        return None
    if control.outcome == CONTROL_DENIED:
        return _denied(control.step, control.refusal,
                       f" (the permission control, {DELETE_CONTROL_KEY}), so a "
                       f"refused DELETE of {what} could not be told from a policy "
                       f"denial")
    if control.outcome == CONTROL_NO_MARKER:
        return _Proof(False, (
            f"a DELETE naming no version of {DELETE_CONTROL_KEY}, a key nothing "
            f"holds, left no delete marker, so the permission control the s3 "
            f"profile needs cannot run and a refused DELETE of {what} cannot be "
            f"told from a policy denial; this fails closed (docs/22)"))
    exc = control.refusal
    return _Proof(False, (
        f"the permission control ({DELETE_CONTROL_KEY}) could not {control.step} "
        f"({exc.code}: {exc.message}), so a refused DELETE of {what} cannot be "
        f"told from a policy denial (docs/22)"))


def _not_compliance(exc: _NotCompliance) -> _Proof:
    until = f" until {_stamp(exc.until)}" if exc.until else ""
    return _Proof(False, (
        f"the store recorded {exc.mode}{until} on canary {WORM_CANARY_KEY} "
        f"version {exc.version}, which this probe only ever writes under "
        f"COMPLIANCE. A plain DELETE is refused under GOVERNANCE too, and "
        f"GOVERNANCE yields to anyone holding s3:BypassGovernanceRetention "
        f"(the root credential included), so nothing here is proven "
        f"write-once. If that retention was set by hand rather than by the "
        f"store, remove that version and the next probe writes a fresh "
        f"canary"))


def _out_of_time(exc: _OutOfTime) -> _Proof:
    return _Proof(False, (
        f"the proof did not finish within {_PROBE_BUDGET_S:g}s (it had "
        f"reached {exc}): the store answers, but too slowly for this "
        f"probe to show that it refuses anything"))


class _Budgeted:
    """A store whose every call first checks one shared deadline. A plain attribute (the store's
    `profile`, its `host`) is passed through as it is."""

    def __init__(self, client, deadline: float, clock: Callable[[], float]):
        self._client, self._deadline, self._clock = client, deadline, clock

    def __getattr__(self, name: str):
        method = getattr(self._client, name)
        if not callable(method):
            return method

        def call(*args, **kwargs):
            if self._clock() >= self._deadline:
                raise _OutOfTime(name)
            return method(*args, **kwargs)
        return call


def _probe_store(settings: StoreSettings):
    """The `ObjectStore` the settings name, on a pool that gives up quickly. Module level so a test can swap
    in a fake store without a network. The client's default pool waits five minutes and retries five times;
    a readiness probe against a hung store would hold the report for longer than the operator waits."""
    import urllib3

    from noctornal_api.objectstore.store import open_store

    http = urllib3.PoolManager(
        timeout=urllib3.Timeout(connect=_PROBE_CONNECT_S, read=_PROBE_READ_S),
        retries=urllib3.Retry(total=0),
    )
    return open_store(settings, http=http)


def _utc(moment: datetime) -> datetime:
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def _live_canary(client, bucket: str, now: datetime):
    """`(version_id, retain_until, how)` of a canary locked for long enough to test, or None. Anything short of
    that (absent, a delete marker on top, no retention, about to lapse) is None, and the caller writes a fresh
    one. A failed HEAD other than "absent" raises, for the caller to name, and so does a canary the store
    recorded under another mode than COMPLIANCE (`_NotCompliance`).

    Credentials that may not READ a retention (`s3:GetObjectRetention`, which nothing else in the product needs)
    get the canary's lock from its write time: this probe is the only writer of the key and always asks for
    `CANARY_RETENTION`. The inference picks WHICH version to test, never the verdict: if the store did not lock
    it, the delete below succeeds and the check fails.
    """
    from noctornal_api.objectstore.types import COMPLIANCE
    from noctornal_api.objectstore.errors import StoreRefusal

    try:
        stat = client.head(bucket, WORM_CANARY_KEY)
    except StoreRefusal as exc:
        if exc.code in _ABSENT:
            return None
        raise
    if not stat.version_id:
        return None
    try:
        retention = client.get_retention(
            bucket, WORM_CANARY_KEY, version_id=stat.version_id)
    except StoreRefusal as exc:
        written = getattr(stat, "last_modified", None)
        if exc.code != _DENIED or written is None:
            # The PUT below meets the same store and reports what it says
            # precisely; guessing at it here would be a second, vaguer
            # reading.
            return None
        until, how = _utc(written) + CANARY_RETENTION, "inferred"
    else:
        if retention is None:
            return None
        if retention.mode != COMPLIANCE:
            # This probe is the key's only writer and always asks for COMPLIANCE, so another mode is the store's
            # answer, not a reason to write another canary.
            raise _NotCompliance(stat.version_id, retention.mode,
                                 _utc(retention.until))
        until, how = _utc(retention.until), "read"
    if until <= now + CANARY_MARGIN:
        return None
    return stat.version_id, until, how


def _tidy_canaries(client, bucket: str, *, keep: str,
                   now: datetime) -> tuple[int, str]:
    """Remove canary versions whose day has passed; `(removed, problem)`.

    Runs only after a proof passed. Touches nothing but `WORM_CANARY_KEY`, never the version just tested, and
    only versions written more than `CANARY_RETENTION` ago (plus any delete marker, which hides nothing). A
    version still locked, by clock skew or a longer retention some other tool applied, is refused and kept.
    Best effort: a failure here is reported beside a proof that stands.

    Any failure means any: the probe's client retries nothing and reads for five seconds at most, so a reset
    connection, a read timeout or a proxy's HTML answer (the seam's StoreUnreachable and StoreBadAnswer,
    neither a StoreRefusal) is ordinary here.
    """
    from noctornal_api.objectstore.classify import version_delete_is_locked
    from noctornal_api.objectstore.errors import StoreRefusal

    removed = attempts = 0
    try:
        for v in client.list_versions(bucket, WORM_CANARY_KEY):
            if attempts >= _TIDY_LIMIT:
                break
            if v.key != WORM_CANARY_KEY or v.version_id == keep:
                continue
            written = getattr(v, "last_modified", None)
            if not v.is_delete_marker and (
                    written is None or _utc(written) + CANARY_RETENTION > now):
                continue
            attempts += 1
            try:
                client.delete_version(bucket, WORM_CANARY_KEY,
                                     version_id=v.version_id)
            except StoreRefusal as exc:
                if version_delete_is_locked(client, bucket, WORM_CANARY_KEY,
                                            v.version_id, exc):
                    continue
                return removed, exc.code
            if not v.is_delete_marker:
                removed += 1
    except StoreRefusal as exc:
        return removed, exc.code
    except _OutOfTime:
        return removed, "the probe's time ran out"
    except Exception as exc:  # noqa: BLE001 - best effort, see the docstring
        return removed, f"{type(exc).__name__}: {str(exc)[:120]}"
    return removed, ""


def _prove(client, bucket: str, *, now: datetime, deadline: float,
           clock: Callable[[], float]) -> _Proof:
    """The proof itself; see `prove_write_once` for what passes."""
    try:
        return _prove_steps(_Budgeted(client, deadline, clock), bucket, now)
    except _OutOfTime as exc:
        return _out_of_time(exc)


def _prove_steps(client, bucket: str, now: datetime) -> _Proof:
    from noctornal_api.objectstore.classify import (
        LOCKED,
        classify_version_delete_refusal,
    )
    from noctornal_api.objectstore.errors import StoreRefusal
    from noctornal_api.objectstore.types import COMPLIANCE

    try:
        live = _live_canary(client, bucket, now)
    except _NotCompliance as exc:
        return _not_compliance(exc)
    except StoreRefusal as exc:
        if exc.code == "NoSuchBucket":
            return _MISSING
        if exc.code == _DENIED:
            return replace(_denied("read this bucket", exc), unreadable=True)
        return _Proof(False, (
            f"the store would not say whether the canary exists "
            f"({exc.code}: {exc.message})"))
    #: The store reported NO retention on the version this probe just wrote
    #: under one, so a refused DELETE below cannot be tied to COMPLIANCE.
    unrecorded = False
    if live is None:
        requested = now + CANARY_RETENTION
        try:
            result = client.put(
                bucket, WORM_CANARY_KEY, _CANARY_BODY, media_type="text/plain",
                retain_until=requested)
        except StoreRefusal as exc:
            if exc.code == "NoSuchBucket":
                return _MISSING
            if exc.code == _DENIED and not _lock_words(client, exc):
                return _denied("write an object under a retention "
                               "(s3:PutObjectRetention)", exc)
            return _Proof(False, (
                f"the store refused to write a canary under a COMPLIANCE "
                f"retention ({exc.code}: {exc.message}); on a bucket without "
                f"object lock that is the refusal to expect, and nothing "
                f"written to this bucket is write-once"))
        version = getattr(result, "version_id", None)
        if not version:
            return _Proof(False, (
                "the store accepted a canary under a COMPLIANCE retention and "
                "returned no version id, so the bucket is not versioned and "
                "no lock can be holding it. A store that accepts a retention "
                "it cannot enforce is the failure this probe exists to catch"))
        # What the store RECORDED, not what was asked: a plain DELETE is refused under GOVERNANCE too, so only
        # this read tells the modes apart. A permissions refusal is the account's policy and the proof goes on,
        # saying the mode is requested and not confirmed. Any other answer is the store declining to name the
        # lock, which fails.
        try:
            applied = client.get_retention(
                bucket, WORM_CANARY_KEY, version_id=version)
        except StoreRefusal as exc:
            if exc.code != _DENIED:
                return _Proof(False, (
                    f"the store took canary {WORM_CANARY_KEY} version "
                    f"{version} under a COMPLIANCE retention and then would "
                    f"not say what retention it recorded ({exc.code}: "
                    f"{exc.message}), so the lock a refused DELETE meets "
                    f"cannot be named"))
            lock = f"COMPLIANCE requested until {_stamp(requested)}"
            how = ("written by this probe; these credentials may not read a "
                   "retention, so the mode the store recorded is not "
                   "confirmed")
        else:
            if applied is not None and applied.mode != COMPLIANCE:
                return _not_compliance(_NotCompliance(
                    version, applied.mode, _utc(applied.until)))
            if applied is None:
                unrecorded = True
                lock = f"COMPLIANCE requested until {_stamp(requested)}"
                how = "written by this probe; the store reports no retention on it"
            else:
                lock = f"COMPLIANCE until {_stamp(_utc(applied.until))}"
                how = "written by this probe and read back"
    else:
        version, until, how = live
        if how == "read":
            lock, how = f"COMPLIANCE until {_stamp(until)}", "reused"
        else:
            lock = f"COMPLIANCE requested until {_stamp(until)}"
            how = ("reused; its lock is taken from when it was written, as "
                   "these credentials may not read a retention, so the mode "
                   "the store recorded is not confirmed")

    what = f"canary {WORM_CANARY_KEY} version {version} ({lock}, {how})"
    control = _permission_control(client, bucket, what)
    if control is not None:
        return control
    try:
        client.delete_version(bucket, WORM_CANARY_KEY, version_id=version)
    except StoreRefusal as exc:
        if classify_version_delete_refusal(client, bucket, WORM_CANARY_KEY,
                                           version, exc, now) != LOCKED:
            if exc.code == _DENIED:
                return _denied("delete a version", exc,
                               f", so a DELETE of {what} proved nothing")
            return _Proof(False, (
                f"a DELETE of {what} was refused, but not for retention "
                f"({exc.code}: {exc.message}), so the refusal says nothing "
                f"about write-once"))
        refusal = exc.code
    else:
        return _Proof(False, (
            f"a DELETE of {what} SUCCEEDED: this store accepts a COMPLIANCE "
            f"retention and does not enforce it, so no object in this bucket "
            f"is write-once"))
    try:
        client.head(bucket, WORM_CANARY_KEY, version_id=version)
    except StoreRefusal as exc:
        if exc.code in _ABSENT:
            return _Proof(False, (
                f"a DELETE of {what} was answered with a retention refusal "
                f"({refusal}) and the version is gone anyway ({exc.code})"))
        return _Proof(False, (
            f"a DELETE of {what} was refused for retention ({refusal}), but "
            f"the version could not be read back to confirm it is still "
            f"there ({exc.code}: {exc.message})"), denied=exc.code == _DENIED,
            step=f"may not read a version back ({exc.code})")
    if unrecorded:
        return _Proof(False, (
            f"a DELETE of {what} was refused ({refusal}) and the version is "
            f"still there, but with no retention recorded on it the refusal "
            f"cannot be tied to COMPLIANCE, and a GOVERNANCE lock refuses a "
            f"plain DELETE too"))
    tidied, problem = _tidy_canaries(client, bucket, keep=version, now=now)
    after = ""
    if tidied:
        after += (f"; {tidied} canary version{'s' if tidied > 1 else ''} "
                  f"past {'their' if tidied > 1 else 'its'} lock removed")
    if problem:
        after += f"; older canary versions were not tidied ({problem})"
    return _Proof(True, (
        f"write-once PROVEN, not read from configuration: a DELETE of {what} "
        f"was refused ({refusal}) and the version is still there{after}"))


def prove_write_once(client, bucket: str, *, now: datetime | None = None,
                     clock: Callable[[], float] = time.monotonic
                     ) -> tuple[bool, str]:
    """Try to delete the canary's locked version; `(ok, evidence)`.

    `ok` is True only when the store REFUSED a DELETE naming the version id, the refusal is a lock by the
    profile's rule (`objectstore.classify`, the rule the purge uses, so a policy denial counts here as little
    as on a tombstone: on the minio profile the refusal's code and words, on the s3 profile the version's state
    read back after the permission control passed), the version is still readable afterwards, and the store has
    not reported a mode other than COMPLIANCE on it. Every other answer, a missing bucket included, is False with a sentence saying
    which. A store that cannot be reached raises, and the register reports it through `_guarded`. `client` is
    an `ObjectStore` (`objectstore.store`).
    """
    proof = _prove(client, bucket, now=now or datetime.now(timezone.utc),
                   deadline=clock() + _PROBE_BUDGET_S, clock=clock)
    return proof.ok, proof.evidence


def _prove_hold(client, bucket: str, *, writer: str,
                deleters: list[tuple[str, Callable[[], object]]],
                deadline: float, clock: Callable[[], float]) -> _Proof:
    """Prove a LEGAL HOLD holds.

    The COMPLIANCE proof says nothing about a hold: they are separate S3 headers, APIs and enforcement paths.
    The canary is written by `client`, the account rejections are preserved with, the way
    `PreservationStorage.preserve` writes (hold in the PUT, then read back as ON), so a pass also shows that
    account can do what a rejection needs. The DELETE goes to each of `deleters` in turn, `(variable, client
    factory)`, moving on only when one is refused on its own permissions, because the production preservation
    account may not delete by design. The budget is the caller's, shared with the proof above.

    A refused DELETE is the hold's only when nothing else could have refused it. An unexpired retention, of any
    mode, refuses a plain DELETE with the same words and the same code as a hold, and a bucket's default
    retention rides on a PUT that asked for none, so the version's retention is read back before the DELETE
    is made, by the first credential that may read one (the preservation account's own policy does not), and
    the proof stands only on an answer of none. A held canary that carries one is not the test of a hold and
    is passed over for a fresh one.
    """
    def budgeted(factory: Callable[[], object]) -> Callable[[], object]:
        return lambda: _Budgeted(factory(), deadline, clock)

    try:
        return _prove_hold_steps(
            _Budgeted(client, deadline, clock), bucket, writer,
            [(label, budgeted(factory)) for label, factory in deleters])
    except _OutOfTime as exc:
        return _out_of_time(exc)


def _prove_hold_steps(client, bucket: str, writer: str,
                      deleters: list[tuple[str, Callable[[], object]]]
                      ) -> _Proof:
    from noctornal_api.objectstore.classify import (
        LOCKED,
        classify_version_delete_refusal,
    )
    from noctornal_api.objectstore.errors import StoreRefusal

    def refused(what: str, exc: StoreRefusal) -> _Proof:
        # The account rejected samples are written with may not do what
        # `preserve()` does, so every rejection is refused rather than
        # preserved. Proving the hold with another credential would hide
        # exactly that, so nothing else is tried.
        return _Proof(False, (
            f"{writer} may not {what} ({exc.code}: {exc.message}), and "
            f"rejected samples are preserved with that account, so every "
            f"rejection is refused rather than preserved"),
            cannot_preserve=True)

    def held(version: str) -> bool | _Proof:
        try:
            return client.legal_hold_is_on(
                bucket, HOLD_CANARY_KEY, version_id=version)
        except StoreRefusal as exc:
            if exc.code == _DENIED:
                return refused("read a legal hold (s3:GetObjectLegalHold)", exc)
            return _Proof(False, (
                f"the store would not say whether hold canary "
                f"{HOLD_CANARY_KEY} version {version} is held ({exc.code}: "
                f"{exc.message})"))

    def retention_of(version: str):
        """`(retention or None, who read it)`, or a failed proof. None is what the store answered, and is
        the only answer the hold's proof stands on."""
        denied: list[str] = []
        tried: set[str] = set()
        for label, make in [(writer, lambda: client), *deleters]:
            if label in tried:
                continue
            tried.add(label)
            try:
                return make().get_retention(bucket, HOLD_CANARY_KEY, version_id=version), label
            except StoreRefusal as exc:
                if exc.code == _DENIED:
                    denied.append(f"{label} may not read a retention (s3:GetObjectRetention)")
                    continue
                return _Proof(False, (
                    f"the store would not say what retention hold canary {HOLD_CANARY_KEY} "
                    f"version {version} carries ({exc.code}: {exc.message}), so a refusal of a "
                    f"DELETE of it cannot be tied to the hold and not to a retention"))
        return _Proof(False, (
            f"no credential this process holds may read the retention of hold canary "
            f"{HOLD_CANARY_KEY} version {version} ({'; '.join(denied)}), so a refusal of a DELETE "
            f"of it cannot be tied to the hold and not to a retention"),
            denied=True, step="may not read a retention")

    version = None
    reader = ""
    try:
        stat = client.head(bucket, HOLD_CANARY_KEY)
    except StoreRefusal as exc:
        if exc.code == "NoSuchBucket":
            return _MISSING
        if exc.code == _DENIED:
            return refused("read this bucket", exc)
        if exc.code not in _ABSENT:
            return _Proof(False, (
                f"the store would not say whether the hold canary exists "
                f"({exc.code}: {exc.message})"))
    else:
        if stat.version_id:
            answer = held(stat.version_id)
            if isinstance(answer, _Proof):
                return answer
            if answer:
                found = retention_of(stat.version_id)
                if isinstance(found, _Proof):
                    return found
                if found[0] is None:
                    version, how, reader = stat.version_id, "reused", found[1]
                # else a held canary that also carries a retention: not reused, a fresh one is written
    if version is None:
        # Absent, or its hold no longer reads ON: a fresh held version, and the old one stays where it is.
        try:
            result = client.put(
                bucket, HOLD_CANARY_KEY, _HOLD_CANARY_BODY, media_type="text/plain",
                legal_hold=True)
        except StoreRefusal as exc:
            if exc.code == "NoSuchBucket":
                return _MISSING
            if exc.code == _DENIED and not _lock_words(client, exc):
                return refused("write an object under a legal hold "
                               "(s3:PutObjectLegalHold)", exc)
            return _Proof(False, (
                f"the store refused to write a canary under a legal hold "
                f"({exc.code}: {exc.message}); on a bucket without object "
                f"lock that is the refusal to expect, and nothing preserved "
                f"in this bucket is held"))
        version = getattr(result, "version_id", None)
        if not version:
            return _Proof(False, (
                "the store accepted a canary under a legal hold and returned "
                "no version id, so the bucket is not versioned and no hold "
                "can be keeping it"))
        answer = held(version)
        if isinstance(answer, _Proof):
            return answer
        if not answer:
            return _Proof(False, (
                f"the store took hold canary {HOLD_CANARY_KEY} version "
                f"{version} under a legal hold and then reported no hold on "
                f"it; a rejected sample is written and read back the same "
                f"way, so every rejection is refused"))
        found = retention_of(version)
        if isinstance(found, _Proof):
            return found
        if found[0] is not None:
            # Asked for none and given one: the bucket's default retention rides on every PUT. A rejected
            # sample is written the same way, so it carries it too, and a refused DELETE here could be the
            # retention's, which proves nothing about the hold.
            return _Proof(False, (
                f"hold canary {HOLD_CANARY_KEY} version {version} was written under a legal hold and "
                f"asked for no retention; the store recorded a {found[0].mode} retention on it until "
                f"{_stamp(_utc(found[0].until))} (read with {found[1]}): a bucket default retention is "
                f"applied to a write that asked for none. A refusal of a DELETE of it could be the "
                f"retention's and not the hold's, so the hold cannot be proven here, and a rejected "
                f"sample written the same way carries that retention"))
        how = f"written by this probe with {writer}, as a rejected sample is"
        reader = found[1]

    how = f"{how}; no retention read back with {reader}"
    what = (f"hold canary {HOLD_CANARY_KEY} version {version} (legal hold ON "
            f"and no retention, {how})")
    passed_over: list[str] = []
    for label, make in deleters:
        deleter = make()
        control = _permission_control(deleter, bucket, what)
        if control is not None:
            if control.denied:
                passed_over.append(f"{label} {control.step}")
                continue
            return control
        try:
            deleter.delete_version(bucket, HOLD_CANARY_KEY, version_id=version)
        except StoreRefusal as exc:
            if classify_version_delete_refusal(deleter, bucket, HOLD_CANARY_KEY,
                                               version, exc) == LOCKED:
                refusal, by = exc.code, label
                break
            if exc.code == _DENIED:
                passed_over.append(f"{label} may not delete a version "
                                   f"({exc.code})")
                continue
            return _Proof(False, (
                f"a DELETE of {what} with {label} was refused, but not for a "
                f"lock ({exc.code}: {exc.message}), so the refusal says "
                f"nothing about the hold"))
        else:
            return _Proof(False, (
                f"a DELETE of {what} with {label} SUCCEEDED: this store "
                f"accepts a legal hold and does not enforce it, so no "
                f"rejected sample preserved in this bucket is held"))
    else:
        return _Proof(False, (
            f"a DELETE of {what} was refused on the credentials' own "
            f"permissions ({'; '.join(passed_over)}) and no other credential "
            f"this process holds addresses that store, so the hold cannot be "
            f"proven from here"), denied=True, step="may not delete a version")
    try:
        client.head(bucket, HOLD_CANARY_KEY, version_id=version)
    except StoreRefusal as exc:
        if exc.code in _ABSENT:
            return _Proof(False, (
                f"a DELETE of {what} was answered with a lock refusal "
                f"({refusal}) and the version is gone anyway ({exc.code})"))
        return _Proof(False, (
            f"a DELETE of {what} was refused for a lock ({refusal}), but the "
            f"version could not be read back to confirm it is still there "
            f"({exc.code}: {exc.message})"))
    around = (f"; {', '.join(passed_over)}, so the DELETE was made with {by}"
              if passed_over else "")
    return _Proof(True, (
        f"legal hold PROVEN: a DELETE of {what} with {by} was refused "
        f"({refusal}) and the version is still there{around}"))
