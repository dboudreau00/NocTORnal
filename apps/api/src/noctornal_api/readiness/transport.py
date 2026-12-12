"""Where traffic goes: the sample origin, the trusted proxy hops and the encryption of internal hops."""
from __future__ import annotations

import os

import psycopg

from noctornal_api.readiness.core import Check
from noctornal_api.wording import count_of


def _sample_origin_configured(conn: psycopg.Connection) -> Check:
    """docs/16 C9. Reads `samples.origin_split()`, the one verdict `samples.download()` refuses or serves on,
    not the environment variables directly.

    Fails on the three deployment problems the download refuses on (unset, not an origin, equal to the
    application origin) and, when the split is usable, says which of the two origins this process is configured
    as. Unset is reported as the control being OFF: every download refuses, and a passing register must not read
    as "invariant 10 holds". What stays human: that the sample origin is served by a process configured as it,
    and that the two hostnames are a real split and not a CNAME.
    """
    from noctornal_api.samples import masked_origin, origin_split, sample_origin

    split = origin_split()
    action = (
        "set NOCTORNAL_SAMPLE_ORIGIN to a genuinely separate origin (its own "
        "host, cookie scope and CSP, never a path on the app's own host; "
        "docs/16 C9) and, on the process that serves it, set "
        "NOCTORNAL_PUBLIC_ORIGIN to the same value; NOCTORNAL_BASE_URL names "
        "the application origin on both. Until the split is usable, "
        "samples.download() refuses every request, so no analyst can "
        "retrieve a sample at all")
    if split.role == "unconfigured":
        return Check(
            "sample_origin_configured", False,
            "CONTROL OFF: NOCTORNAL_SAMPLE_ORIGIN is not set, so there is no "
            "origin split and samples.download() refuses every request on "
            "every process (invariant 10: sample bytes are only ever served "
            "from a separate origin). Nothing about this deployment satisfies "
            "the invariant",
            action)
    if split.split_problem is not None:
        return Check(
            "sample_origin_configured", False,
            f"NOCTORNAL_SAMPLE_ORIGIN={masked_origin(sample_origin())}: {split.split_problem}",
            action)
    if split.serves_here:
        return Check(
            "sample_origin_configured", True,
            f"NOCTORNAL_SAMPLE_ORIGIN={split.sample}; this process is configured "
            f"as the sample origin (NOCTORNAL_PUBLIC_ORIGIN) and serves sample "
            f"downloads to the console at {split.app} and nothing else. That "
            f"this is a real origin split and not a CNAME onto the app's own "
            f"host is a human confirmation (docs/16 C9), which the runtime "
            f"cannot make")
    return Check(
        "sample_origin_configured", True,
        f"NOCTORNAL_SAMPLE_ORIGIN={split.sample}; this process is configured "
        f"as the application origin ({split.this}) and refuses every "
        f"download, directing the console to {split.sample}. That a process "
        f"configured with NOCTORNAL_PUBLIC_ORIGIN={split.sample} is serving "
        f"there is that process's own readiness to confirm, and that the two "
        f"are a real origin split and not a CNAME onto the app's own host is "
        f"a human confirmation (docs/16 C9), which the runtime cannot make")


def _proxy_hops_declared(conn: psycopg.Connection) -> Check:
    """Does this process know how many proxies stand in front of it?

    `limits.client_ip` takes the client's address from the peer unless `NOCTORNAL_TRUSTED_PROXY_HOPS` counts the
    proxies, and then from that far along `X-Forwarded-For`, counted from the right. With no count the peer is
    whatever uvicorn reports, and unless it trusts the proxy (`--forwarded-allow-ips`, which `compose.yml` sets)
    that is the proxy: every client is one subject to the rate limiter and the sign-in audit names the proxy as
    the origin of every login. The count is read by `limits.trusted_proxy_hops`, the reader `client_ip` uses.

    Outside production the row passes and says what it read. In production a count below one fails it. Not
    blocking: it affects who the limiter and the audit think a client is, not material a poll collects. Nor is
    it a boot refusal, because a missing count cannot be told from a deployment that really has no proxy.
    """
    from noctornal_api.config import is_production
    from noctornal_api.http.limits import HOPS_ENV, trusted_proxy_hops

    name = "proxy_hops_declared"
    raw = os.environ.get(HOPS_ENV, "").strip()
    hops = trusted_proxy_hops()
    shown = "unset" if not raw else repr(raw)
    if hops >= 1:
        return Check(
            name, True,
            f"{HOPS_ENV} is {hops}: {count_of(hops, 'proxy stands', 'proxies stand')} "
            f"in front of this process, and the client's address is the entry "
            f"{hops} from the right of X-Forwarded-For")
    if not is_production():
        return Check(
            name, True,
            f"{HOPS_ENV} is {shown}, so the peer's address is the client's. That is "
            f"right with no proxy in front, as in development; in production the "
            f"count is the number of proxies in front of the API")
    return Check(
        name, False,
        f"{HOPS_ENV} is {shown}, which counts as 0: this process takes the address "
        f"its server reports for the peer as the client's, and never reads "
        f"X-Forwarded-For itself. Behind a proxy that is right only if the server "
        f"was told to read the forwarded address (uvicorn's --forwarded-allow-ips, "
        f"which this deployment's compose file sets); where it was not, the peer is "
        f"the proxy, the rate limiter meters every client as one subject, the "
        f"sign-in audit records the proxy as the origin of every login and session "
        f"binding pins every session to one address",
        f"set {HOPS_ENV} to the number of proxies in front of the API (1 behind the "
        f"Caddy this deployment ships) in secrets.env and restart, so the "
        f"application reads the client from X-Forwarded-For itself, counted from "
        f"the right, whatever the server was started with; a count above the real "
        f"one lets a client choose its own address")


def _internal_hops_encrypted(conn: psycopg.Connection) -> Check:
    """Are the hops to Postgres and to the limiter's Redis TLS that checks the server?

    Postgres: this register's own session, from `pg_stat_ssl` for its backend, and the sslmode each DSN
    this process holds asks for (`config.database_hop`, the reader the boot refusal uses), since a session
    that happens to be TLS under `prefer` could be downgraded on the next connection. Redis: the
    limiter's own connection, through `RedisBackend.transport`, which reads the negotiated protocol and
    the server certificate's end from the live socket, and the URL as `config.redis_hop` reads it.

    In production a hop that is not TLS 1.3, or a setting that does not check the server, fails the row,
    naming the hop; a unix socket stays on the host and passes. Outside production it passes and says
    what it read, as `proxy_hops_declared` does: the development stack is plain text on purpose. Not
    blocking: it describes the transport, not material a poll collects. The evidence names protocols,
    ciphers and a date, never a host, a user or a value.
    """
    from noctornal_api.config import database_hop, is_production, redis_hop
    from noctornal_api.db import WORKER_DSN_ENV
    from noctornal_api.ratelimit_redis import RedisBackend

    name = "internal_hops_encrypted"
    production = is_production()
    faults: list[str] = []
    said: list[str] = []

    hops = {variable: database_hop(os.environ[variable])
            for variable in ("DATABASE_URL", WORKER_DSN_ENV) if os.environ.get(variable, "").strip()}
    row = conn.execute("SELECT ssl, version, cipher FROM pg_stat_ssl "
                       "WHERE pid = pg_backend_pid()").fetchone()
    session_tls, session_version, session_cipher = (bool(row[0]), row[1], row[2]) if row else \
        (False, None, None)
    if session_tls:
        said.append(f"this register's database session is {session_version} ({session_cipher})")
    else:
        said.append("this register's database session is not encrypted")
    for variable, hop in hops.items():
        said.append(f"{variable} asks for "
                    + {"verified": "sslmode=verify-full", "socket": "a unix socket",
                       "unverified": "no sslmode=verify-full",
                       "unreadable": "something the driver cannot read"}[hop])
        if hop in ("unverified", "unreadable"):
            faults.append(f"{variable} does not ask for TLS that checks the database")
    all_socket = bool(hops) and all(hop == "socket" for hop in hops.values())
    if not all_socket and not (session_tls and session_version == "TLSv1.3"):
        faults.append("the database session is not TLS 1.3")

    url = os.environ.get("REDIS_URL", "").strip()
    if not url:
        said.append("REDIS_URL is not set, so there is no Redis hop "
                    "(redis_limiter_store reports that)")
    else:
        hop = redis_hop(url)
        backend = RedisBackend(url)
        try:
            seen = backend.transport()
        finally:
            backend.close()
        if hop == "socket":
            said.append("REDIS_URL is a unix socket")
        elif not seen["answered"]:
            said.append("the limiter's Redis did not answer, so its transport could not be read")
            faults.append("the Redis hop could not be read")
        elif seen["read_from"] == "socket":
            if seen["tls"]:
                said.append(f"the limiter's Redis connection is {seen['version']} "
                            f"({seen['cipher']}), its certificate valid until "
                            f"{seen['not_after'] or 'a date the client did not verify'}")
            else:
                said.append("the limiter's Redis connection is not encrypted")
            if not (seen["tls"] and seen["version"] == "TLSv1.3"):
                faults.append("the Redis hop is not TLS 1.3")
        else:
            said.append(f"the limiter's Redis connection keeps no socket this can read, so its "
                        f"transport is taken from the URL's scheme ({'TLS' if hop != 'plaintext' else 'plain text'})")
        if hop == "plaintext" and "the Redis hop is not TLS 1.3" not in faults:
            faults.append("REDIS_URL is not rediss://")
        elif hop == "unverified":
            faults.append("REDIS_URL switches off the check of the server")

    evidence = "; ".join(said)
    if not production:
        return Check(
            name, True,
            f"{evidence}. Outside production this passes whatever it read: the development "
            f"stack's database and Redis are plain text on purpose, and the production compose "
            f"file encrypts both")
    if faults:
        return Check(
            name, False,
            f"{evidence}. So {'; '.join(faults)}, and what crosses that hop (queries and rows, or "
            f"the limiter's password and meters) can be read on the network, or answered by "
            f"something that is not the server",
            "issue the internal certificates with scripts/internal_tls.py, then give every DSN "
            "sslmode=verify-full and REDIS_URL rediss:// naming the CA; for the compose "
            "deployment sudo bash release/install.sh --production-secrets rewrites both "
            "(infra/production/README.md, step 3 and Upgrading)")
    return Check(name, True, evidence)
