"""The object-store rows: evidence and preservation lock, custody declaration and the evidence size cap."""
from __future__ import annotations

import time
from dataclasses import dataclass, replace
from datetime import datetime, timezone

import psycopg

from noctornal_api.config import EVIDENCE_CAP_ENV
from noctornal_api.objectstore.settings import StoreConfigError
from noctornal_api.objectstore.settings import resolve as resolve_store
from noctornal_api.readiness.core import Check
from noctornal_api.readiness.policy import (
    DISPOSITION_ENV,
    PRESERVE_BUCKET_ENV,
    _screening_active,
    rejected_sample_disposition,
)
from noctornal_api.readiness.worm import _PROBE_BUDGET_S, _probe_store, _prove, _prove_hold


@dataclass(frozen=True)
class PreservationSettings:
    """Where rejected samples are preserved, resolved as `samples.PreservationStorage.__init__` resolves it:
    both read the one store settings reader (`objectstore.settings`, role `preserve`), and
    `test_readiness_worm_probe` still holds the two to each other. Each field is `(variable, value)` so the
    evidence can name a fallback.
    """
    endpoint: tuple[str, str]
    access: tuple[str, str]
    secret: tuple[str, str]
    secure: bool
    bucket: str


def preservation_store_settings() -> PreservationSettings:
    s = resolve_store("preserve")
    return PreservationSettings(
        endpoint=s.named("endpoint"), access=s.named("access_key"),
        secret=s.named("secret_key"), secure=s.secure, bucket=s.bucket)


def _config_gap(name: str, bucket: str, endpoint: tuple[str, str],
                access: tuple[str, str], secret: tuple[str, str],
                wanted: tuple[str, ...], action: str) -> Check | None:
    """The failed Check for a store this process cannot even address, or
    None. `wanted` names the variables an operator would set (endpoint,
    access key, secret key), each with its fallbacks."""
    if not endpoint[1].strip():
        return Check(name, False,
                     f"{wanted[0]} is not set: the store cannot be reached, so "
                     f"nothing can be written to {bucket}", action)
    missing = [w for w, (_, v) in zip(wanted[1:], (access, secret), strict=True)
               if not v]
    if missing:
        return Check(name, False,
                     f"{endpoint[0]}={endpoint[1].strip()} but "
                     f"{' and '.join(missing)} not set", action)
    return None


def _with_lock(profile: str) -> str:
    """How an operator creates a bucket with object lock, in the words of the store's profile: the MinIO
    command on the bundled store, the S3 requirement and the operator's page on any other."""
    if profile == "minio":
        return "(`mc mb --with-lock`)"
    return "(object lock enabled at creation and versioning on, docs/22)"


def _store_named(check: Check, role: str) -> Check:
    """`check` with the store's profile and host after its evidence ("store: s3 at host:port"), so a reader
    knows which rule read the refusal and which store answered. Never a key."""
    try:
        s = resolve_store(role)
    except StoreConfigError:
        return check
    if not s.configured:
        return check
    return replace(check, evidence=f"{check.evidence}; store: {s.profile} at {s.host}")


def _evidence_bucket_object_lock(conn: psycopg.Connection) -> Check:
    """`_evidence_lock_check`, naming the store's profile and host."""
    return _store_named(_evidence_lock_check(conn), "evidence")


def _evidence_lock_check(conn: psycopg.Connection) -> Check:
    """The WORM guarantee `EvidenceStorage.put` relies on, proven by the
    store refusing to destroy a locked version (see the block above), read
    through the same variables `EvidenceStorage` constructs from."""
    name = "evidence_bucket_object_lock"
    try:
        s = resolve_store("evidence")
    except StoreConfigError as exc:
        return Check(name, False, str(exc), "set it to one of the values it takes and restart")
    bucket = s.bucket
    endpoint, access, secret = s.named("endpoint"), s.named("access_key"), s.named("secret_key")
    action = (
        "set OBJECT_STORE_ENDPOINT / OBJECT_STORE_ACCESS_KEY / OBJECT_STORE_SECRET_KEY "
        "(or their MINIO_* names), and create the evidence bucket WITH object lock "
        f"{_with_lock(s.profile)} on a store "
        "that enforces it; lock cannot be switched on for a bucket that "
        "already exists, so an unlocked bucket has to be replaced, and a store "
        "that accepts a lock and deletes anyway has to be replaced (docs/16 "
        "C2, docs/17 F24, docs/22)")
    gap = _config_gap(name, bucket, endpoint, access, secret,
                      tuple(f"OBJECT_STORE_{w} (or MINIO_{w})"
                            for w in ("ENDPOINT", "ACCESS_KEY", "SECRET_KEY")),
                      action)
    if gap:
        return gap
    where = f"bucket {bucket} at {endpoint[1].strip()}"
    client = _probe_store(s)
    proof = _prove(client, bucket, now=datetime.now(timezone.utc),
                   deadline=time.monotonic() + _PROBE_BUDGET_S,
                   clock=time.monotonic)
    evidence = proof.evidence
    if proof.denied:
        evidence += (". The API writes and purges exhibits with these same "
                     "credentials, so they need that permission anyway")
    return Check(name, proof.ok, f"{where}: {evidence}",
                 "" if proof.ok else action)


def _preservation_bucket_object_lock(conn: psycopg.Connection) -> Check:
    """`_preservation_lock_check`, naming the store's profile and host."""
    return _store_named(_preservation_lock_check(conn), "preserve")


def _preservation_lock_check(conn: psycopg.Connection) -> Check:
    """docs/17 F2: rejected samples are preserved under a legal hold in their own bucket, and a hold on a store
    that does not enforce it preserves nothing. Two proofs, and both must pass: the evidence bucket's COMPLIANCE
    proof, and a LEGAL HOLD proof (`_prove_hold`), because the hold is what a preserved sample carries.

    The store is addressed exactly as `samples.PreservationStorage` addresses it
    (`preservation_store_settings`), and the evidence names the variable that supplied each credential so a
    fallback in production is visible. When the deployment declared `destroy`, nothing is preserved and the
    bucket is not probed; an unrecognised disposition fails here, because every rejection is refused until it
    is fixed.

    ## The preservation account may not delete, by design

    infra/production/compose.yml mints PRESERVE_ACCESS_KEY with a policy that can write, read and set a hold,
    and nothing that deletes or sets a retention, so its refusal is `AccessDenied` whatever the store would do.
    When it is refused on its own permissions and the MINIO_* credentials address the SAME endpoint, the proof
    is made with those instead (in the shipped topology the store's root) and the evidence says so. Where no
    credential here may delete on that store, the check fails and says the proof cannot be made from this
    process, rather than passing on a refusal that proves nothing.

    The one refusal that does NOT go to the second credential is the first step's: an account that may not even
    read the bucket is not the least-privilege preservation account but one whose policy does not reach this
    bucket (the SAMPLE_* fallback), and every rejection would be refused. The hold proof holds the same line:
    the held PUT and the read-back of the hold are always the preservation account's, and only its DELETE may
    move to MINIO_*.
    """
    name = "preservation_bucket_object_lock"
    disposition, raw = rejected_sample_disposition()
    action = (
        f"set {PRESERVE_BUCKET_ENV} and PRESERVE_ENDPOINT / PRESERVE_ACCESS_KEY / "
        f"PRESERVE_SECRET_KEY (a production deployment gives the preservation "
        f"store its own credentials), and create the bucket WITH object lock "
        f"on a store that enforces it (docs/17 F2, docs/16 C2)")
    if disposition is None:
        return Check(
            name, False,
            f"{DISPOSITION_ENV}={raw.strip()!r} is neither preserve nor destroy; "
            f"every rejection is refused until it is corrected",
            f"set {DISPOSITION_ENV} to preserve (the default) or destroy, as the "
            f"prohibited-content policy decides (docs/16 L1), and restart")
    # A HELD sample that matches a screening list is always preserved, whatever the disposition, so while a list
    # is active the bucket is probed under destroy too.
    if disposition == "destroy" and not _screening_active(conn):
        return Check(
            name, True,
            f"not probed: {DISPOSITION_ENV}=destroy, so a rejected sample is "
            f"destroyed and nothing is preserved. That is the deployment's "
            f"declared choice (docs/16 L1), which this register records and "
            f"cannot verify")
    try:
        own = resolve_store("preserve")
        ev = resolve_store("evidence")
    except StoreConfigError as exc:
        return Check(name, False, str(exc), "set it to one of the values it takes and restart")
    s = PreservationSettings(
        endpoint=own.named("endpoint"), access=own.named("access_key"),
        secret=own.named("secret_key"), secure=own.secure, bucket=own.bucket)
    gap = _config_gap(
        name, s.bucket, s.endpoint, s.access, s.secret,
        tuple(f"PRESERVE_{w} (or SAMPLE_{w}, OBJECT_STORE_{w}, MINIO_{w})"
              for w in ("ENDPOINT", "ACCESS_KEY", "SECRET_KEY")),
        action)
    if gap:
        return gap
    fallback = [n for n in (s.endpoint[0], s.access[0], s.secret[0])
                if not n.startswith("PRESERVE_")]
    note = (f"; endpoint and credentials from "
            f"{', '.join(dict.fromkeys(fallback))} (fallback, meant for a "
            f"single-node development stack)" if fallback else "")
    where = f"bucket {s.bucket} at {s.endpoint[1]}"
    now = datetime.now(timezone.utc)
    deadline = time.monotonic() + _PROBE_BUDGET_S
    reach = (
        "give the preservation store its own account (PRESERVE_ACCESS_KEY / "
        "PRESERVE_SECRET_KEY) with a policy that reaches this bucket and may "
        "set and read a hold, as infra/production/compose.yml mints it "
        "(docs/17 F2)")
    elsewhere = (
        f"run the preservation bucket on the {ev.sources['endpoint']} store, whose "
        "credentials the proof can use, or prove its object lock out of "
        "band and record how (docs/16 C2)")
    own_client = _probe_store(own)
    m_label = ev.sources["access_key"]
    #: The one other credential that may make a DELETE here: the evidence store's (OBJECT_STORE_* or MINIO_*)
    #: on the SAME endpoint, and only when it is a different account. Built once, and only if a proof needs it.
    other = bool(ev.configured
                 and ev.endpoint.strip() == s.endpoint[1].strip()
                 and ev.access_key != s.access[1])
    built: list = []

    def minio_client():
        if not built:
            built.append(_probe_store(ev))
        return built[0]

    proof = _prove(own_client, s.bucket, now=now, deadline=deadline,
                   clock=time.monotonic)
    retention = proof.evidence
    if proof.denied:
        own = f"{s.access[0]} {proof.step}"
        if proof.unreadable:
            return Check(
                name, False,
                f"{where}: {own}, so the account rejected samples are "
                f"preserved with cannot reach this bucket and every rejection "
                f"is refused rather than preserved{note}", reach)
        if not other:
            return Check(
                name, False,
                f"{where}: {own}, and no other credential this process holds "
                f"addresses that store, so write-once cannot be proven from "
                f"here{note}", elsewhere)
        second = _prove(minio_client(), s.bucket, now=now, deadline=deadline,
                        clock=time.monotonic)
        retention = (f"{own}, as its policy intends, so the proof was made "
                     f"with {m_label} on the same store: "
                     f"{second.evidence}")
        if not second.ok:
            return Check(name, False, f"{where}: {retention}{note}", action)
    elif not proof.ok:
        return Check(name, False, f"{where}: {retention}{note}", action)

    deleters = [(s.access[0], lambda: own_client)]
    if other:
        deleters.append((m_label, minio_client))
    hold = _prove_hold(own_client, s.bucket, writer=s.access[0],
                       deleters=deleters, deadline=deadline,
                       clock=time.monotonic)
    if hold.ok:
        return Check(name, True, f"{where}: {retention}; {hold.evidence}{note}")
    return Check(
        name, False,
        f"{where}: {hold.evidence}. The COMPLIANCE retention proof on this "
        f"bucket passed, and a retention says nothing about a hold{note}",
        reach if hold.cannot_preserve else elsewhere if hold.denied else action)


def _object_store_custody_declared(conn: psycopg.Connection) -> Check:
    """Whether a store somebody else operates holds this deployment's bytes, and if so, whether it is declared.

    Exhibits and samples are plaintext to whoever runs the store, so a store outside the deployment is a
    custody decision before it is a setting (docs/16 C2, docs/22). An endpoint is read for what it names and
    never resolved (`objectstore.custody`): a single-label name, `localhost`, or a loopback, private or
    link-local address is inside; anything else is off-host and fails here until NOCTORNAL_OBJECT_STORE_CUSTODY
    names who operates it, the jurisdiction and the legal-process contact. The evidence also says whether
    counsel's declaration lets it hold AMBER_STRICT and RED, which the upload refuses on such a store until it
    does (invariant 8). Not blocking: the refusal that matters is at the upload, and a declaration is text this
    register records and cannot verify.
    """
    from noctornal_api.objectstore.custody import COUNSEL_ENV, CUSTODY_ENV, custody_of
    from noctornal_api.objectstore.settings import configured

    name = "object_store_custody_declared"
    roles = [r for r in ("evidence", "sample", "preserve") if configured(r)]
    if not roles:
        return Check(name, True, "no object store is configured, so no store holds anything")
    held = [custody_of(r) for r in roles]
    outside = [h for h in held if not h.inside]
    hosts = ", ".join(dict.fromkeys(h.host for h in held))
    if not outside:
        return Check(name, True, f"every object store is inside the deployment ({hosts}), read "
                                 f"from the configured names")
    where = ", ".join(dict.fromkeys(h.host for h in outside))
    restricted = (f"counsel's declaration is recorded ({COUNSEL_ENV}), so it may hold AMBER_STRICT "
                  f"and RED" if outside[0].counsel else
                  "AMBER_STRICT and RED uploads are refused on it until counsel's declaration "
                  f"is recorded in {COUNSEL_ENV}")
    custody = outside[0].custody
    if not custody:
        return Check(
            name, False,
            f"a store operated outside the deployment holds this deployment's bytes ({where}), and "
            f"{CUSTODY_ENV} does not say who operates it, under which jurisdiction, or who answers "
            f"legal process for it; {restricted}",
            f"set {CUSTODY_ENV} to the operator, the jurisdiction and the legal-process contact, "
            f"after the custody questions in docs/22 are answered, and restart")
    return Check(name, True,
                 f"a store operated outside the deployment holds this deployment's bytes ({where}), "
                 f"declared as: {custody[:200]}; {restricted}")


def _evidence_size_cap_declared(conn: psycopg.Connection) -> Check:
    """Is the exhibit size cap a decision or a default, and is the value this process ENFORCES the one the
    environment now says?

    The declaration (docs/08) matters because every accepted exhibit byte is locked under COMPLIANCE for the
    retention period, so a cap left at the 256 MiB default is a permanent commitment nobody decided. The routers
    read the declaration once, at import, so the check reads their constants and says "restart" when they and
    the environment differ.

    Both caps are read through `config`, the reader the routers use. Not blocking: an exhibit accepted under the
    default is expensive, not unlawful.
    """
    from noctornal_api import samples
    from noctornal_api.config import (
        SAMPLE_CAP_ENV,
        cap_is_declared,
        cap_problem,
        declared_cap,
    )
    from noctornal_api.http.routers import evidence as evidence_router

    name = "evidence_size_cap_declared"
    action = (
        f"declare {EVIDENCE_CAP_ENV} (bytes, or 512MiB) in the API's "
        f"environment and restart it; every accepted exhibit byte is locked "
        f"under COMPLIANCE for the retention period (docs/08)")

    def mib(n: int) -> str:
        return f"{n / (1 << 20):g} MiB"

    enforced = (f"this process accepts exhibits up to "
                f"{mib(evidence_router.MAX_EVIDENCE_BYTES)} and samples up to "
                f"{mib(samples.MAX_SAMPLE_BYTES)}")
    for env_name, in_force in ((EVIDENCE_CAP_ENV, evidence_router.MAX_EVIDENCE_BYTES),
                               (SAMPLE_CAP_ENV, samples.MAX_SAMPLE_BYTES)):
        problem = cap_problem(env_name)
        if problem:
            return Check(name, False, f"{problem}; {enforced}", action)
        if declared_cap(env_name) != in_force:
            return Check(
                name, False,
                f"{env_name} now reads {mib(declared_cap(env_name))} but this "
                f"process started with {mib(in_force)} and enforces that; "
                f"restart it", action)
    if not cap_is_declared(EVIDENCE_CAP_ENV):
        return Check(name, False,
                     f"{EVIDENCE_CAP_ENV} is unset: {enforced}, the default, "
                     f"which nobody in this deployment decided", action)
    evidence = f"{EVIDENCE_CAP_ENV} declared; {enforced}"
    if not cap_is_declared(SAMPLE_CAP_ENV):
        evidence += f" ({SAMPLE_CAP_ENV} unset, default)"
    return Check(name, True, evidence)
