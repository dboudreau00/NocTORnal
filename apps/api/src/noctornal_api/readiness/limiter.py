"""Rate limiting and the Redis limiter store: reachability, eviction policy, key census and ACL isolation."""
from __future__ import annotations

import os
import time
from dataclasses import dataclass

import psycopg

from noctornal_api.readiness.core import Check, log
from noctornal_api.wording import agree, count_of


def _rate_limiting_enabled(conn: psycopg.Connection) -> Check:
    """Reads the limiter's own off-switch, not a copy of it."""
    from noctornal_api.http.limits import rate_limiting_disabled

    setting = os.environ.get("NOCTORNAL_RATELIMIT", "")
    if rate_limiting_disabled():
        return Check(
            "rate_limiting_enabled", False,
            f"NOCTORNAL_RATELIMIT={setting.strip()!r}: RATE LIMITING IS DISABLED; "
            f"login guessing is braked only by the account lockout and the "
            f"analytics endpoints are an unmetered CPU-bound path",
            "unset NOCTORNAL_RATELIMIT (or set it to anything but an off value) "
            "and restart the API")
    return Check(
        "rate_limiting_enabled", True,
        f"NOCTORNAL_RATELIMIT is {'unset' if not setting.strip() else repr(setting.strip())}; "
        f"the limiter is built at startup")


def _redis_limiter_store(conn: psycopg.Connection) -> Check:
    """Reachable, and not an evictor. An unknown policy is NOT ok: the register lists things confirmed, and
    "the server would not say" confirms nothing. The action tells the operator to confirm it by other means
    (docs/16 C8)."""
    from noctornal_api.http.limits import redacted_url
    from noctornal_api.ratelimit_redis import (
        CONNECT_TIMEOUT_S,
        RedisBackend,
        is_evicting_policy,
    )

    url = os.environ.get("REDIS_URL", "").strip()
    if not url:
        return Check(
            "redis_limiter_store", False,
            "REDIS_URL is not set: rate limiting is per process, so N uvicorn "
            "workers enforce N times the configured rate",
            "set REDIS_URL to a Redis reserved for the limiter, running with "
            "maxmemory-policy=noeviction (docs/16 C8)")
    where = redacted_url(url)
    backend = RedisBackend(url)
    try:
        if not backend.ping():
            return Check(
                "redis_limiter_store", False,
                f"Redis at {where} did not answer PING within {CONNECT_TIMEOUT_S}s; "
                f"every limit with on_backend_failure=DENY is refusing requests",
                "start Redis, or point REDIS_URL at the instance that is running")
        policy = backend.maxmemory_policy()
    finally:
        backend.close()
    if policy is None:
        return Check(
            "redis_limiter_store", False,
            # INFO is asked first because of the limiter's Redis ACL, so UNKNOWN means neither answered, not CONFIG alone.
            f"Redis at {where} answers PING; maxmemory-policy is UNKNOWN because "
            f"neither INFO memory nor CONFIG GET reported it (managed Redis "
            f"usually disables CONFIG)",
            "confirm out of band that the limiter's Redis runs with "
            "maxmemory-policy=noeviction, or point REDIS_URL at one whose INFO "
            "memory reports it (docs/16 C8)")
    if is_evicting_policy(policy):
        # An evicting policy seen here is an operator's own Redis, or a dev stack started from an older file and
        # never recreated, so the action names the command that recreates it.
        return Check(
            "redis_limiter_store", False,
            f"Redis at {where} answers PING; maxmemory-policy={policy}, which "
            f"deletes live rate-limit meters under memory pressure, and a deleted "
            f"meter admits the subject it was refusing with a full burst",
            "run the limiter's Redis with maxmemory-policy=noeviction, or give "
            "it its own instance (docs/16 C8). The bundled "
            "infra/docker-compose.yml runs noeviction; a dev stack started "
            "from an older copy of that file keeps its old policy until "
            "`docker compose -f infra/docker-compose.yml up -d` recreates it")
    return Check(
        "redis_limiter_store", True,
        f"Redis at {where} answers PING; maxmemory-policy="
        f"{policy or '(unset, defaults to noeviction)'}; whether the "
        f"limiter has this instance to itself is redis_limiter_isolated's "
        f"question (docs/16 C8)")


# ---------------------------------------------------------------------------
# The limiter's Redis, to itself
# ---------------------------------------------------------------------------
#
# `noeviction` is half of docs/16 C8; the other half is that nothing else lives in that Redis. A co-tenant's
# keys hold memory, and `maxmemory` is per instance: under noeviction it makes every meter write fail and every
# fail-closed limit refuse everyone, and under an evicting policy its pressure deletes the meters.
#
# The check counts and reads no value: key NAMES in the limiter's own database (SCAN), split by whether they
# sit under the limiter's prefix, and the key COUNT of every other database (INFO keyspace). The evidence holds
# counts and never a key name, because names can carry a user id or an email and the evidence goes into
# screenshots.
#
# It cannot see a tenant that holds no keys at the moment, or a second instance behind the same address; the
# passing evidence says so. A green row means nothing else has left keys here.


#: SCAN page size, and the most keys one probe walks before it stops and says it did not finish. A real
#: deployment holds hundreds; the ceiling reports a Redis that is really a million-key cache as shared quickly.
_CENSUS_PAGE = 1000


_CENSUS_LIMIT = 100_000


_CENSUS_BUDGET_S = 2.0


#: Keys a managed Redis writes into database 0 for its own bookkeeping, matched by exact name, never by
#: pattern. AWS ElastiCache adds `ElastiCacheMasterReplicationTimestamp` to every cluster; it is one small
#: value rewritten in place, not a co-tenant. The evidence counts these separately and never prints a name.
_PROVIDER_BOOKKEEPING = frozenset({b"ElastiCacheMasterReplicationTimestamp"})


def _limiter_prefix() -> bytes:
    """The prefix every key the limiter writes starts with, meters and audit throttles alike
    (`rl:<limit>:<subject>`, `rl:audit:...`).

    Read through `ratelimit_redis.limiter_key_prefix`, the reader the production ACL's key pattern is built
    from, so the census and the ACL mean the same prefix."""
    from noctornal_api.ratelimit_redis import limiter_key_prefix

    return limiter_key_prefix().encode()


@dataclass(frozen=True)
class _Census:
    """What one walk of the limiter's Redis found. Counts only."""
    db: int
    total: int                  # DBSIZE of the limiter's database
    scanned: int                # keys the walk looked at (SCAN may repeat one)
    foreign: int                # distinct keys outside the limiter's prefix
    complete: bool              # the walk reached the end of the keyspace
    others: dict[int, int] | None  # {db: key count}; None when INFO was refused
    provider: int = 0           # distinct _PROVIDER_BOOKKEEPING keys, not foreign


def _text(value) -> str:
    return value.decode("utf-8", "replace") if isinstance(value, bytes) else str(value)


def _limiter_db(client) -> int:
    """The database number the client talks to, as redis-py parsed it out
    of REDIS_URL (the `/N` path or `?db=N`)."""
    kwargs = getattr(getattr(client, "connection_pool", None), "connection_kwargs", {})
    try:
        return int(kwargs.get("db", 0) or 0)
    except (TypeError, ValueError):
        return 0


def _other_databases(client, own: int) -> dict[int, int] | None:
    """`{db: keys}` for every database but `own` that holds a key, from
    INFO keyspace; None when the server will not answer INFO."""
    try:
        info = client.info("keyspace")
    except Exception as exc:  # noqa: BLE001 - an ACL or a renamed command
        log.debug("INFO keyspace was refused: %s: %s", type(exc).__name__, exc)
        return None
    others: dict[int, int] = {}
    for section, stats in (info or {}).items():
        label = _text(section)
        if not label.startswith("db"):
            continue
        try:
            index = int(label[2:])
        except ValueError:
            continue
        if isinstance(stats, dict):
            keys = stats.get("keys", stats.get(b"keys", 0))
        else:  # "keys=3,expires=1,avg_ttl=0", on a client that did not parse it
            keys = dict(p.split("=", 1) for p in _text(stats).split(",")
                        if "=" in p).get("keys", 0)
        if index != own and int(keys):
            others[index] = int(keys)
    return others


def _census(client, prefix: bytes, *, clock=time.monotonic) -> _Census:
    """Walk the limiter's database with SCAN and count, never read.

    SCAN, DBSIZE and INFO are the only commands sent: none returns a value, and a key's name is compared with
    the prefix and dropped (only foreign names are held, as a set, so a key SCAN returns twice is counted once).
    SCAN rather than KEYS, because KEYS blocks the server and this Redis is on the request path. The page,
    ceiling and budget are read at call time, so a test can shrink them.
    """
    page, limit = _CENSUS_PAGE, _CENSUS_LIMIT
    own = _limiter_db(client)
    total = int(client.dbsize())
    deadline = clock() + _CENSUS_BUDGET_S
    foreign: set[bytes] = set()
    provider: set[bytes] = set()
    scanned = 0
    cursor = 0
    complete = False
    while True:
        cursor, keys = client.scan(cursor=cursor, count=page)
        for key in keys:
            name = key if isinstance(key, bytes) else str(key).encode()
            scanned += 1
            if name.startswith(prefix):
                continue
            # Only in database 0, where the service writes it: the same name anywhere else was put there by somebody else.
            if own == 0 and name in _PROVIDER_BOOKKEEPING:
                provider.add(name)
            else:
                foreign.add(name)
        if int(cursor) == 0:
            complete = True
            break
        if scanned >= limit or clock() >= deadline:
            break
    return _Census(own, total, scanned, len(foreign), complete,
                   _other_databases(client, own), len(provider))


# ---------------------------------------------------------------------------
# The limiter's Redis ACL, read over the limiter's own connection
# ---------------------------------------------------------------------------
#
# The census can only report a co-tenant after it has written. The production Redis prevents one: its ACL
# disables `default` and gives the limiter a user that reads and writes under its prefix alone and runs its own
# commands alone (ratelimit_redis.LIMITER_ACL_COMMANDS). This reads that configuration with ACL WHOAMI and ACL
# GETUSER over the connection REDIS_URL opens, and sends no probe a correct ACL would refuse, so every entry in
# the server's ACL LOG is a real attempt to get round it.
#
# Production fails closed on what it reads: the limiter signed in as `default`; `default` enabled, with or
# without a password; the limiter's user holding a key outside its prefix, a channel, a selector, a category or
# a command it does not send; or an ACL it cannot read. A development Redis has none of this by design, so
# outside production the row says what it read and passes on the census. Another user the ACL defines can
# still write here and would show only in the census.


@dataclass(frozen=True)
class _AclUser:
    """One user's rules as ACL GETUSER states them. Never a password."""
    enabled: bool
    nopass: bool
    keys: tuple[str, ...]       # patterns, with `~` and `%R~`-style marks taken off
    channels: tuple[str, ...]
    granted: tuple[str, ...]    # every `+` rule, lowercased: commands and @categories
    selectors: int


@dataclass(frozen=True)
class _AclPosture:
    whoami: str | None
    default: _AclUser | None
    own: _AclUser | None
    unreadable: str | None      # why the ACL could not be read; no value in it


def _patterns(value, mark: str) -> tuple[str, ...]:
    """Key or channel patterns from either shape GETUSER has had: one
    string of `~pat` words (Redis 7) or a list of bare patterns (6.x)."""
    if value is None:
        return ()
    if isinstance(value, (bytes, str)):
        words = _text(value).split()
    else:
        words = [_text(item) for item in value]
    out = []
    for word in words:
        if mark in word and word.split(mark, 1)[0] in ("", "%R", "%W", "%RW"):
            word = word.split(mark, 1)[1]
        out.append(word)
    return tuple(out)


def _acl_user(reply) -> _AclUser | None:
    """Parse a raw ACL GETUSER reply: a RESP3 map or a RESP2 flat list.
    None when the user does not exist."""
    if reply is None:
        return None
    if isinstance(reply, dict):
        fields = {_text(k).lower(): v for k, v in reply.items()}
    elif isinstance(reply, (list, tuple)):
        fields = {_text(reply[i]).lower(): reply[i + 1]
                  for i in range(0, len(reply) - 1, 2)}
    else:
        raise ValueError("ACL GETUSER answered in a shape this check does not read")
    flags = {_text(f).lower() for f in (fields.get("flags") or [])}
    keys = _patterns(fields.get("keys"), "~")
    if "allkeys" in flags:  # Redis 6.x states ~* as a flag
        keys = (*keys, "*")
    channels = _patterns(fields.get("channels"), "&")
    if "allchannels" in flags:
        channels = (*channels, "*")
    words = _text(fields.get("commands") or "").lower().split()
    granted = [w[1:] for w in words if w.startswith("+")]
    if "allcommands" in flags:
        granted.append("@all")
    return _AclUser("on" in flags, "nopass" in flags, keys, channels,
                    tuple(granted), len(fields.get("selectors") or []))


def _acl_posture(client) -> _AclPosture:
    """WHOAMI, then GETUSER for `default` and for the limiter's own user,
    over the limiter's own client and its timeouts. Raw replies, parsed
    here, so the answer does not depend on which redis-py parses ACL
    replies how. Any refusal stops the reading and is recorded by kind,
    without the URL and without a value."""
    try:
        whoami = _text(client.execute_command("ACL", "WHOAMI"))
        default = _acl_user(client.execute_command("ACL", "GETUSER", "default"))
        own = (default if whoami == "default" else
               _acl_user(client.execute_command("ACL", "GETUSER", whoami)))
    except Exception as exc:  # noqa: BLE001 - a refused ACL read is a verdict
        log.debug("the limiter's ACL could not be read: %s", type(exc).__name__)
        return _AclPosture(None, None, None,
                           f"{type(exc).__name__}: {str(exc)[:160]}")
    return _AclPosture(whoami, default, own, None)


def _acl_faults(posture: _AclPosture, prefix: str) -> list[str]:
    """What, in a production limiter's ACL, is not the isolation the
    deployment promises. Empty when it is."""
    from noctornal_api.ratelimit_redis import LIMITER_ACL_COMMANDS

    if posture.unreadable is not None:
        return [f"its ACL could not be read ({posture.unreadable}), so nothing "
                f"shows that the server confines it"]
    faults: list[str] = []
    if posture.whoami == "default":
        faults.append("the limiter signs in as the default user, which no rule "
                      "confines to the limiter's keys or commands")
    default = posture.default
    if default is not None and default.enabled:
        faults.append(
            "the default user is enabled and asks for no password, so every "
            "client that reaches this Redis is signed in as it" if default.nopass
            else "the default user is enabled, so whoever holds its password "
                 "reaches every key the limiter writes")
    own = posture.own
    if own is None and posture.whoami != "default":
        faults.append(f"ACL GETUSER has no rules for its user {posture.whoami}, so "
                      f"nothing shows what that user may do")
    if own is not None and posture.whoami != "default":
        outside = [k for k in own.keys if not k.startswith(prefix)]
        extra = sorted(set(own.granted) - set(LIMITER_ACL_COMMANDS))
        if not own.keys:
            faults.append(f"its user {posture.whoami} may touch no key, so every "
                          f"meter write fails")
        if outside:
            faults.append(f"its user {posture.whoami} may touch "
                          f"{count_of(len(outside), 'key pattern', 'key patterns')} "
                          f"outside {prefix}")
        if extra:
            faults.append(f"its user {posture.whoami} may run "
                          f"{', '.join(extra)}, which the limiter never sends")
        if own.channels:
            faults.append(f"its user {posture.whoami} may use pub/sub channels")
        if own.selectors:
            faults.append(f"its user {posture.whoami} carries "
                          f"{count_of(own.selectors, 'selector', 'selectors')} "
                          f"granting more")
    return faults


def _acl_summary(posture: _AclPosture, prefix: str, faults: list[str]) -> str:
    """One sentence on what was read, for a row that passes: confined, or
    (outside production only) what production would fail it on."""
    from noctornal_api.ratelimit_redis import LIMITER_ACL_COMMANDS

    if faults:
        return ("Outside production the census alone decides this row, and the "
                "limiter's Redis is not confined the way production requires: "
                + "; ".join(faults) + ". That is the development stack's shape")
    granted = len(set(posture.own.granted)) if posture.own else 0
    sent = len(LIMITER_ACL_COMMANDS)
    commands = (f"the {sent} commands it sends" if granted == sent
                else f"{granted} of the {sent} commands it sends")
    # Reads and writes are confined; key NAMES, INFO and other users' rules are not, so the sentence says which.
    return (f"The server's ACL lets the limiter's user {posture.whoami} read and "
            f"write only keys under {prefix} and run only {commands}, and the "
            f"default user is disabled. That user can still list every key name "
            f"in its database, read INFO and read any user's ACL rules, which "
            f"the census and this row use; another user the ACL defines would "
            f"show only in the key census")


def _redis_limiter_isolated(conn: psycopg.Connection) -> Check:
    """docs/16 C8, the half `redis_limiter_store` cannot answer: does the limiter have its Redis to itself? See
    the block above for what is counted, what is never read, and what stays invisible.

    Not blocking, like the rest of C8: a shared Redis endangers the limits, and refusing a collection poll over
    it would refuse the wrong thing. A walk that cannot finish, or a server that will not answer SCAN or INFO,
    is NOT ok, on the rule `redis_limiter_store` states for an unknown eviction policy.

    It reads the server's ACL first (the block above `_acl_posture`), and under NOCTORNAL_ENV=production a
    limiter the ACL does not confine fails the row before the census runs.
    """
    from noctornal_api.config import is_production
    from noctornal_api.http.limits import redacted_url
    from noctornal_api.ratelimit_redis import (
        CONNECT_TIMEOUT_S,
        LIMITER_ACL_USER,
        RedisBackend,
    )

    name = "redis_limiter_isolated"
    action = (
        "give the rate limiter a Redis instance of its own, running "
        "maxmemory-policy=noeviction, and point REDIS_URL at it; move "
        "whatever else writes to this one elsewhere (docs/16 C8)")
    url = os.environ.get("REDIS_URL", "").strip()
    if not url:
        return Check(
            name, False,
            "REDIS_URL is not set, so there is no limiter Redis to inspect "
            "(redis_limiter_store reports the same fault)",
            "set REDIS_URL to a Redis reserved for the limiter, running with "
            "maxmemory-policy=noeviction (docs/16 C8)")
    where = redacted_url(url)
    prefix = _limiter_prefix()
    shown = prefix.decode()
    backend = RedisBackend(url)
    try:
        if not backend.ping():
            return Check(
                name, False,
                f"Redis at {where} did not answer PING within "
                f"{CONNECT_TIMEOUT_S}s, so who else uses it cannot be read "
                f"(redis_limiter_store reports the outage)",
                "start Redis, or point REDIS_URL at the instance that is running")
        # The backend's own client, so the walk runs under the limiter's
        # timeouts and no-retry setting (ratelimit_redis.py, point 3): a
        # sick Redis fails this row in a quarter of a second rather than
        # holding the whole register.
        posture = _acl_posture(backend._redis)
        faults = _acl_faults(posture, shown)
        if faults and is_production():
            return Check(
                name, False,
                f"Redis at {where} answers PING, and its ACL does not confine "
                f"the limiter to its own keys and commands: "
                + "; ".join(faults)
                + ". Anything holding a credential this Redis accepts can then "
                  "delete the limiter's meters, which admits whoever they were "
                  "refusing, or fill the instance until every limit that fails "
                  "closed refuses everyone",
                f"run the limiter's Redis with an ACL file that disables the "
                f"default user and gives the limiter its own user, confined to "
                f"keys under {shown} and the commands "
                f"ratelimit_redis.LIMITER_ACL_COMMANDS lists, and sign REDIS_URL "
                f"in as that user. infra/production/compose.yml writes that ACL "
                f"for the user {LIMITER_ACL_USER}, and sudo bash release/install.sh "
                f"--production-secrets (release/install.ps1 -ProductionSecrets) "
                f"writes REDIS_URL to match (docs/16 C8, "
                f"release/secrets-upgrade/README.md)")
        try:
            census = _census(backend._redis, prefix)
        except Exception as exc:  # noqa: BLE001 - a refused SCAN is a verdict
            return Check(
                name, False,
                f"Redis at {where} answers PING but would not list its keys "
                f"({type(exc).__name__}: {str(exc)[:200]}), so whether anything "
                f"else writes to it is UNKNOWN",
                "confirm out of band that nothing but the rate limiter uses "
                "this Redis, or let REDIS_URL's user run SCAN, DBSIZE and INFO "
                "(docs/16 C8)")
    finally:
        backend.close()

    db = f"database {census.db} at {where}"
    others = census.others
    shared: list[str] = []
    if census.foreign:
        shared.append(
            f"{'at least ' if not census.complete else ''}"
            f"{count_of(census.foreign, 'key', 'keys')} in it "
            f"{agree(census.foreign, 'is', 'are')} not the limiter's "
            f"(outside {shown}, of {census.total} in all)")
    if others:
        shared.append("other databases on the instance hold keys: " + ", ".join(
            f"db{index} {count_of(n, 'key', 'keys')}"
            for index, n in sorted(others.items())))
    if shared:
        if (not census.foreign and census.db != 0 and set(others or {}) == {0}
                and others[0] <= len(_PROVIDER_BOOKKEEPING)):
            # The one shape a managed service's bookkeeping leaves when the limiter is on another database: INFO
            # carries counts only, so the key in db0 cannot be recognised from here.
            action += (
                ". On AWS ElastiCache, database 0 always holds one key the "
                "service writes for itself, which this check recognises only "
                "in the limiter's own database: point REDIS_URL at database "
                "0 there")
        return Check(
            name, False,
            f"SHARED: the limiter uses {db}; {'; '.join(shared)}. maxmemory is "
            f"per instance, so a co-tenant's memory is what fills it until "
            f"every meter write fails, or what an evicting policy deletes "
            f"meters to make room for. No key name or value was read into "
            f"this evidence",
            action)
    if not census.complete:
        return Check(
            name, False,
            f"{db}: the first {census.scanned} of {census.total} keys scanned "
            f"are all under {shown}, and the walk stopped there, so the rest "
            f"are UNKNOWN",
            "confirm out of band that nothing but the rate limiter uses this "
            "Redis (docs/16 C8); a limiter alone does not usually hold this "
            "many live meters")
    meters = census.total - census.provider
    own = (f"{db} holds no keys (nothing has been metered yet)" if not census.total
           else f"{db} holds {count_of(census.total, 'key', 'keys')}, "
                f"{agree(census.total, 'and it is', 'all of them')} under the "
                f"limiter's prefix {shown}")
    if census.provider:
        # Said, not silently dropped, so every key is accounted for when the row is compared with DBSIZE.
        bookkeeping = (
            f"{count_of(census.provider, 'key', 'keys')} the hosting service "
            f"writes for its own replication bookkeeping (AWS ElastiCache), "
            f"which is not a co-tenant")
        own = (f"{db} holds nothing metered yet, only {bookkeeping}"
               if meters <= 0 else
               f"{db} holds {count_of(census.total, 'key', 'keys')}: "
               f"{meters} under the limiter's prefix {shown} and {bookkeeping}")
    if others is None:
        return Check(
            name, False,
            f"{own}, but INFO keyspace was refused, so the instance's other "
            f"databases are UNKNOWN",
            "confirm out of band that no other database on this instance is "
            "in use, or let REDIS_URL's user run INFO (docs/16 C8)")
    return Check(
        name, True,
        f"{own}, and no other database on the instance holds a key. A tenant "
        f"that holds no keys right now, or a second server behind the same "
        f"address, is not visible from here (docs/16 C8). "
        f"{_acl_summary(posture, shown, faults)}")


# ---------------------------------------------------------------------------
# Write-once, proven rather than read (docs/17 F24, docs/16 C2)
# ---------------------------------------------------------------------------
#
# A configuration read (`get_object_lock_config`) is the store's opinion of itself, and some stores accept a
# COMPLIANCE retention and let the delete succeed anyway (seaweedfs issues 8350 and 11333) or implement no
# object lock at all (Garage). So each probe tries to destroy something. One canary object per bucket lives at
# a fixed key, written under a short COMPLIANCE retention only when absent or about to expire. Every probe
# issues a DELETE of THAT VERSION ID and passes only when the store refuses it for retention and the version is
# still there afterwards. The version id is the whole test: on a versioned bucket a DELETE without one adds a
# delete marker and succeeds, which proves nothing.
#
# A refusal proves something only when the credentials were ALLOWED to make the attempt. An `AccessDenied` is
# the account's policy, not the lock, so a proof stopped by one says "denied" and never "proven" (the
# preservation check then tries the one credential here that may delete, because the preservation account is
# minted unable to).
#
# The mode is read back and anything but COMPLIANCE fails: a plain DELETE is refused under GOVERNANCE as well,
# and GOVERNANCE yields to anyone holding the bypass permission, root included. A preserved sample is protected
# by a LEGAL HOLD and no retention, a separate S3 mechanism a store can record without enforcing, so the
# preservation check also proves a hold (`_prove_hold`), written the way `preserve()` writes every rejected
# sample.
