"""Static analysis: the analysis worker, the sample analysis row, YARA rules and the sandbox integration."""
from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone

import psycopg

from noctornal_api.readiness.core import Check
from noctornal_api.wording import agree, count_of


#: How long the oldest queued run may wait, with nothing finishing, before
#: the register says nothing is draining the queue. Five cron passes.
_TRIAGE_STALE_MINUTES = 60


#: What an operator does to put analysis in the worker.
_WORKER_ACTION = ("run the analysis-worker service from "
                  "infra/production/compose.yml and set NOCTORNAL_ANALYSIS_SOCKET "
                  "on api, cron and lab-triage (infra/production/README.md, "
                  "Analysis worker)")


def _address_of(host: str, port) -> str | None:
    """The address `host` resolves to from this process, as a literal (`host` itself when it is one
    already), or None when it does not resolve."""
    import ipaddress
    import socket
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    try:
        answers = socket.getaddrinfo(host, port if isinstance(port, int) else None,
                                     type=socket.SOCK_STREAM)
    except OSError:
        return None
    return answers[0][4][0] if answers else None


def _hand_addresses(probe: dict) -> list[str]:
    """Replace the names in the self-test's `probe` (the database host, the canary) with the addresses
    this process resolves them to, in place. A name that does not resolve is taken out of the probe, so
    the child is not left to wait out its time limit on a lookup it cannot make, and is returned by
    label ("database", "canary") as not tried."""
    unresolved = []
    if probe.get("host"):
        address = _address_of(probe["host"], probe.get("port"))
        if address is None:
            unresolved.append("database")
            del probe["host"]
            probe.pop("port", None)
        else:
            probe["host"] = address
    canary = probe.get("canary")
    if isinstance(canary, dict) and canary.get("host"):
        address = _address_of(canary["host"], canary.get("port"))
        if address is None:
            unresolved.append("canary")
            del probe["canary"]
        else:
            canary["host"] = address
    return unresolved


def _isolation_unproved(exposure: dict, *, canary_declared: bool) -> str | None:
    """Why a pod worker's self-test proves nothing, in a clause, or None when each target it was
    given was tried and not answered. Called only after an answered target has failed the row, so
    what is left is a target that was not tried: no usable one (None), or a name that did not resolve."""
    unresolved = exposure.get("unresolved")
    unresolved = unresolved if isinstance(unresolved, list) else []
    untried = []
    if exposure.get("database_reachable") is not False or "database" in unresolved:
        untried.append("the database host")
    if canary_declared and (exposure.get("canary_reachable") is not False
                            or "canary" in unresolved):
        untried.append("the canary")
    if not untried:
        return None
    return (" and ".join(untried) + (" was" if len(untried) == 1 else " were")
            + " not tried (no address to connect to)")


def _analysis_worker(choice, settings) -> tuple[Check | None, str, str]:
    """The isolated worker's own account, judged: (a failing Check or None, the sentence for the evidence, a
    caveat). Readiness asks the worker rather than trusting the compose file: its environment's names, how it
    keeps its children apart, its capabilities, no-new-privileges, a read-only root, its network interfaces, its
    parser versions, the largest request it takes, its pids limit, the state a child could leave behind, any
    slot it has retired and its children's task limit. Every one it does not report, or reports wrong, fails
    the row."""
    from noctornal_api import analysis_runner, lab_triage
    from noctornal_api.analysis_worker import (
        CHILD_MAX_TASKS,
        SUPERVISOR_CAPABILITIES,
        pids_ceiling,
        pids_needed,
        pids_problem,
    )
    from noctornal_api.yara_rules import MAX_COMPILED_BYTES
    name = "sample_static_analysis"
    own = ", ".join(sorted(analysis_runner.WORKER_OWN_ENV))
    try:
        status = analysis_runner.hello(choice.target)
    except analysis_runner.WorkerUnavailable:
        return (Check(name, False,
                      f"The isolated analysis worker did not answer at "
                      f"{choice.target}, so static triage and forum "
                      f"parsing are refused until it does.",
                      "start the analysis-worker service and read its log "
                      "(infra/production/README.md, Analysis worker)"), "", "")
    keys = status.get("environment_keys")
    keys = keys if isinstance(keys, list) else []
    foreign = analysis_runner.foreign_environment(keys)
    if status.get("environment_count") != len(keys):
        # Fail closed: an environment the worker did not list whole is
        # one nobody here has read.
        return (Check(name, False,
                      "The isolated analysis worker did not list its whole "
                      "environment, so what it holds cannot be judged.",
                      "rebuild and restart the analysis-worker service, and "
                      f"remove every variable from it but its own ({own})"),
                "", "")
    if foreign:
        return (Check(name, False,
                      f"The isolated analysis worker holds "
                      f"{count_of(len(foreign), 'setting', 'settings')} that "
                      f"{agree(len(foreign), 'is', 'are')} not its own ("
                      f"{', '.join(foreign[:10])}), and a parser exploit "
                      f"would hold {agree(len(foreign), 'it', 'them')} too.",
                      "remove every env_file and variable from the "
                      f"analysis-worker service but its own ({own}), and "
                      "restart it"), "", "")
    # The worker may be root (it gives each child a uid of its own, which needs setuid), so what is judged is
    # whether its children are kept apart and what the worker itself may do.
    children = status.get("children")
    children = children if isinstance(children, dict) else {}
    uids = children.get("uids")
    apart = (children.get("isolation") == "own_uid" and isinstance(uids, list)
             and bool(uids) and len(set(map(str, uids))) == len(uids)
             and all(isinstance(u, int) and not isinstance(u, bool) and u > 0
                     and u != status.get("uid") for u in uids))
    if not apart:
        return (Check(name, False,
                      "The isolated analysis worker runs its children as its "
                      "own user (it was started with --shared-uid, or reports "
                      "no user of their own), so a compromised child could put "
                      "itself at the worker's socket and outlive its request.",
                      "start the analysis-worker service as "
                      "infra/production/compose.yml does (user 0:10001, "
                      "cap_add KILL, SETGID and SETUID), without --shared-uid"),
                "", "")
    caps = status.get("capabilities")
    extra = (sorted(str(c)[:32] for c in set(map(str, caps))
                    - SUPERVISOR_CAPABILITIES)
             if isinstance(caps, list) else None)
    if extra is None or extra:
        return (Check(name, False,
                      "The isolated analysis worker did not report its "
                      "capabilities, so what it may do cannot be judged."
                      if extra is None else
                      f"The isolated analysis worker holds capabilities beyond "
                      f"kill, setgid and setuid ({', '.join(extra[:8])}).",
                      "run the analysis-worker service with cap_drop ALL and "
                      "cap_add KILL, SETGID and SETUID only, as "
                      "infra/production/compose.yml does"), "", "")
    if status.get("no_new_privileges") is not True:
        return (Check(name, False,
                      "The isolated analysis worker runs without "
                      "no-new-privileges, so a child could take a capability "
                      "back through a setuid program.",
                      "set security_opt no-new-privileges:true on the "
                      "analysis-worker service, as "
                      "infra/production/compose.yml does"), "", "")
    if status.get("read_only_root") is not True:
        return (Check(name, False,
                      "The isolated analysis worker's root filesystem is "
                      "writable, or it did not say.",
                      "set read_only: true on the analysis-worker service, as "
                      "infra/production/compose.yml does"), "", "")
    # The worker must report its pids limit, the state a child could leave behind, a lost slot and the
    # children's task limit.
    slots = status.get("concurrency")
    if isinstance(slots, bool) or not isinstance(slots, int) or slots < 1:
        return (Check(name, False,
                      "The isolated analysis worker did not report how many "
                      "requests it runs at once, so its pids limit cannot be "
                      "judged.",
                      "rebuild and restart the analysis-worker service from "
                      "the same image as the API (up -d --build)"), "", "")
    declared = status.get("pids_max_source") == "declared"
    pids = pids_problem(status.get("pids_max"), slots, "declared" if declared else None)
    if pids:
        return (Check(name, False, pids,
                      f"set pids_limit on the analysis-worker service to a "
                      f"number from {pids_needed(slots)} to "
                      f"{pids_ceiling(slots)}, as infra/production/compose.yml "
                      f"does, and restart it" if not declared else
                      f"set podPidsLimit on the nodes that run the analysis-worker pod "
                      f"and declare the same number, from {pids_needed(slots)} to "
                      f"{pids_ceiling(slots)}, in NOCTORNAL_ANALYSIS_PIDS_LIMIT"), "", "")
    left = status.get("state_left_open")
    if not isinstance(left, list):
        return (Check(name, False,
                      "The isolated analysis worker did not report whether a "
                      "child can leave state behind that outlives its request.",
                      "rebuild and restart the analysis-worker service from "
                      "the same image as the API (up -d --build)"), "", "")
    if left:
        shown = ", ".join(sorted(str(n)[:40] for n in left)[:8])
        return (Check(name, False,
                      f"The isolated analysis worker lets a child leave state "
                      f"behind that outlives its request ({shown}), which a "
                      f"later child could read and which counts against the "
                      f"worker's memory.",
                      "run the analysis-worker service with ipc none, the "
                      "sysctls and the /tmp that only root can write, as "
                      "infra/production/compose.yml does, and restart it"),
                "", "")
    retired = status.get("slots_retired")
    if isinstance(retired, bool) or not isinstance(retired, int):
        return (Check(name, False,
                      "The isolated analysis worker did not report how many "
                      "of its slots it has retired.",
                      "rebuild and restart the analysis-worker service from "
                      "the same image as the API (up -d --build)"), "", "")
    if retired != 0:
        return (Check(name, False,
                      f"The isolated analysis worker has retired {retired} of "
                      f"its {slots} slots, because a child's user could not be "
                      f"emptied, and is running at reduced capacity.",
                      "restart the analysis-worker service and read its log "
                      "for the user it could not empty"), "", "")
    if status.get("versions") != lab_triage._parent_versions():
        return (Check(name, False,
                      "The isolated analysis worker runs different parser "
                      "versions from this process, so every answer it gives "
                      "would be refused.",
                      "rebuild and restart the analysis-worker service from "
                      "the same image as the API (up -d --build)"), "", "")
    cap = status.get("max_request_bytes")
    need = settings.max_bytes + MAX_COMPILED_BYTES
    if isinstance(cap, bool) or not isinstance(cap, int) or cap < need:
        return (Check(name, False,
                      f"The isolated analysis worker takes requests of at most "
                      f"{(cap if isinstance(cap, int) else 0) >> 20} MiB, and "
                      f"a YARA scan of a sample at the analysis maximum needs "
                      f"{need >> 20} MiB, so the largest samples would be "
                      f"refused.",
                      "raise NOCTORNAL_ANALYSIS_WORKER_MAX_BYTES on the "
                      "analysis-worker service, and its memory limit with it"),
                "", "")
    interfaces = status.get("network_interfaces")
    if not isinstance(interfaces, list):
        return (Check(name, False,
                      "The isolated analysis worker did not report its network "
                      "interfaces, so whether it can reach anything cannot be "
                      "judged.",
                      "rebuild and restart the analysis-worker service with "
                      "network_mode none, as infra/production/compose.yml "
                      "does"), "", "")
    others = sorted(str(i)[:32] for i in interfaces if i != "lo")
    if status.get("transport") == "tcp_tls":
        # A worker reached over TCP is a pod, and a pod has one interface and a route: its isolation is
        # the cluster's NetworkPolicy, which an interface list cannot show, so the list is held to "no
        # more than one" and the self-test (a connection to the database and to the canary, which must
        # not be answered) is the proof.
        if len(others) > 1:
            return (Check(name, False,
                          f"The isolated analysis worker has {len(others)} network interfaces "
                          f"besides loopback ({', '.join(others[:5])}), and a pod's worker has "
                          f"one, so a parser exploit in it could reach more than the cluster's "
                          f"policy was written for.",
                          "run the analysis-worker as a pod of its own with a single "
                          "network interface, and no sidecar that adds one (infra/production/"
                          "README.md, Analysis worker)"), "", "")
        network = (f"{count_of(len(others), 'network interface', 'network interfaces')} "
                   f"besides loopback"
                   + (f" ({', '.join(others)})" if others else "")
                   + ", whose isolation the self-test proves and the interface list does not")
    elif others:
        return (Check(name, False,
                      f"The isolated analysis worker has a network interface "
                      f"besides loopback ({', '.join(others[:5])}), so a parser "
                      f"exploit in it could reach whatever that network "
                      f"reaches.",
                      "run the analysis-worker service with network_mode none, "
                      "as infra/production/compose.yml does, and restart it"),
                "", "")
    else:
        network = "no network interface but loopback"
    tasks = children.get("max_tasks")
    if (isinstance(tasks, bool) or not isinstance(tasks, int)
            or not 1 <= tasks <= CHILD_MAX_TASKS):
        # A limit above CHILD_MAX_TASKS fails, however large the worker says it is.
        return (Check(name, False,
                      f"The isolated analysis worker did not report a task "
                      f"limit for its children of at most {CHILD_MAX_TASKS}, "
                      f"so what one child could start is not bounded.",
                      "rebuild and restart the analysis-worker service from "
                      "the same image as the API (up -d --build)"), "", "")
    caveat = ""
    if declared:
        # A pod's limit is on the pod's cgroup, which no container can read: what was told is passed, and
        # what nothing here can check is said.
        caveat = ("The pids limit is declared in NOCTORNAL_ANALYSIS_PIDS_LIMIT, not read: a container in a "
                  "pod cannot read the pod's limit, so nothing here shows that the cluster applies it. "
                  "Set podPidsLimit on the nodes that run the worker.")
    words = (f"Analysis runs in the isolated worker at {choice.target}: "
             f"{count_of(len(keys), 'environment variable', 'environment variables')}, "
             f"none a secret and none a setting but its own; each child a user "
             f"of its own with at most {tasks} processes and threads; "
             f"{network}; a pids limit of "
             f"{status.get('pids_max')} for {slots} slots"
             f"{', declared and not read' if declared else ''}; no state a child "
             f"can leave behind.")
    return None, words, caveat


#: What the two YARA caveats add for a container deployment: its image carries yara-x unless it was built
#: without it on purpose, or before the image carried it by default.
_YARA_REBUILD = ("A production image built before 2026-11-15, or with "
                 "NOCTORNAL_EXTRAS set empty, has none: rebuild it with "
                 "up -d --build.")


def _sample_static_analysis(conn: psycopg.Connection) -> Check:
    """Whether static triage and forum parsing can run here, where, under which limits, and whether anything is
    draining the triage queue.

    Where: in the isolated analysis worker when NOCTORNAL_ANALYSIS_SOCKET names one, which must answer, hold no
    setting but its own, give each child a user of its own, hold no capability but kill, setgid and setuid, run
    with no-new-privileges and a read-only root, have no network interface but loopback, run this process's
    parser versions, take a request as large as the analysis maximum, run under a pids limit that holds its
    slots and bounds the container, leave no state a child could create behind it, have retired no slot, and
    have a child that must not reach the database host; otherwise in local child processes. A worker reached
    over mutual TLS (NOCTORNAL_ANALYSIS_ADDR, a pod) is held to every rule but the interface one, which becomes
    "at most one interface beside loopback": a pod has an interface and a route whatever its NetworkPolicy
    says, so its isolation is proved by the child's connection to the database host and to the canary
    (NOCTORNAL_EGRESS_CANARY, when set), neither of which may be answered, and both of which must have been
    tried: the child is handed the addresses this process resolves the two names to (a worker with no
    egress has no DNS, so a name it cannot look up proves nothing), and a target that was not tried fails
    the row. Production with
    neither setting refuses every analysis and fails here; production that chose the local child
    (NOCTORNAL_ANALYSIS_LOCAL=1) fails too, because the residual docs/17 F42 names is then the deployment's.
    Development's local child passes with a caveat for what it can still reach (lab_static's docstring).

    Also fails on a settings problem, on a child that will not start or whose selftest fails, and when the
    oldest queued run has waited an hour with no run finishing in that hour ("nothing is running static
    triage"); a large backfill that is draining does not fail it. Passes with a caveat for platforms that cannot
    bound memory, and when YARA is not installed; fails when yara-x is installed and the child's selftest could
    not compile and scan a one-rule test with it under the child's limits."""
    from urllib.parse import urlsplit

    from noctornal_api import analysis_runner, fuzzyhash, lab_static, lab_triage
    from noctornal_api.yara_rules import engine_version
    name = "sample_static_analysis"
    settings, problem = lab_triage.analysis_settings()
    if problem:
        return Check(name, False, problem,
                     "correct the setting it names and restart")
    from noctornal_api.samples import origin_split
    if origin_split().serves_here:
        # The sample origin serves downloads and parses nothing, and is given no worker socket (compose.yml): a
        # red row about a runner it never uses would teach an operator to read past this one.
        return Check(name, True,
                     "This process is the sample origin, which analyses "
                     "nothing; the application's register says where "
                     "analysis runs.")
    choice = analysis_runner.runner_choice()
    if choice.mode == "refused":
        if choice.reason == analysis_runner.NOT_CONFIGURED:
            return Check(
                name, False,
                "No isolated analysis worker is configured "
                "(NOCTORNAL_ANALYSIS_SOCKET and NOCTORNAL_ANALYSIS_ADDR are not set) in this production "
                "deployment, so static triage and forum parsing are refused: "
                "nothing hostile is parsed, and the triage queue waits.",
                _WORKER_ACTION + "; NOCTORNAL_ANALYSIS_LOCAL=1 would parse in "
                "this container instead, beside its secrets (docs/17 F42)")
        return Check(name, False, f"{choice.reason}.",
                     "correct the setting it names and restart")
    where, worker_caveat = "", ""
    if choice.mode == "isolated":
        failed, where, worker_caveat = _analysis_worker(choice, settings)
        if failed is not None:
            return failed
    dsn = urlsplit(os.environ.get("DATABASE_URL", "").replace("+psycopg", ""))
    try:
        probe = {"host": dsn.hostname, "port": dsn.port or 5432} \
            if dsn.hostname else {}
    except ValueError:
        probe = {}
    # The canary, where one is declared (a pod's NetworkPolicy must not let the worker reach it): the same
    # connection the egress boundary tries from this process, tried from inside the worker.
    from noctornal_api import egress_policy
    canary = analysis_runner.hostport(os.environ.get(egress_policy.CANARY_ENV, ""))
    if canary is not None:
        probe["canary"] = {"host": canary[0], "port": canary[1]}
    unresolved_here: list[str] = []
    if choice.address is not None:
        # A pod's worker has no egress at all, DNS included, so a name given to its child could never
        # resolve and "cannot reach" would be true whatever the policy did to the address. This process
        # has DNS: the child is handed what the names resolve to. A name that does not resolve here is
        # not handed on (the child's own lookup would only wait out its time limit) and is recorded as
        # not tried.
        unresolved_here = _hand_addresses(probe)
    try:
        out = lab_triage.selftest(settings, probe=probe)
    except RuntimeError as exc:
        if choice.mode == "isolated":
            return Check(name, False,
                         f"the analysis child in the isolated worker failed its "
                         f"selftest: {exc}",
                         "read the analysis-worker service's log")
        return Check(name, False, f"the analysis child failed its selftest: {exc}",
                     "check that this server's Python can run "
                     "python -m noctornal_api.lab_static, and its log")
    exposure = dict(out.get("exposure") or {})
    exposure["unresolved"] = [*(exposure.get("unresolved") or []), *unresolved_here]
    if choice.mode == "isolated":
        isolate = ("apply a NetworkPolicy to the analysis-worker pod that allows it no egress "
                   "at all, on a CNI that enforces it (infra/production/README.md, Analysis "
                   "worker)" if choice.address is not None else
                   "run the analysis-worker service with network_mode none, as "
                   "infra/production/compose.yml does")
        if exposure.get("database_reachable"):
            return Check(name, False,
                         f"{where} Its analysis child can open a connection to "
                         f"the database host, so the worker is not isolated.",
                         isolate)
        if exposure.get("canary_reachable"):
            return Check(name, False,
                         f"{where} Its analysis child can open a connection to "
                         f"the egress canary ({egress_policy.CANARY_ENV}), which "
                         f"the cluster's policy must not allow, so the worker is "
                         f"not isolated.", isolate)
        if choice.address is not None:
            unproved = _isolation_unproved(exposure, canary_declared=canary is not None)
            if unproved:
                return Check(name, False,
                             f"{where} The worker's isolation from the network is proved by its analysis "
                             f"child failing to connect, and {unproved}, so it is not proved.",
                             "give the database host" + (f" and {egress_policy.CANARY_ENV}"
                                                         if canary is not None else "")
                             + " as a name that resolves from this process, or as an address, "
                             "then check the NetworkPolicy of the analysis-worker pod "
                             "(infra/production/README.md, Analysis worker)")
        where += (" Its analysis child cannot reach the database host"
                  + (" or the canary." if exposure.get("canary_reachable") is False else "."))
    else:
        where = ("Analysis runs in local child processes on this host"
                 + (" by explicit choice (NOCTORNAL_ANALYSIS_LOCAL=1)."
                    if choice.explicit_local else "."))
    caps = out.get("capabilities") or {}
    kind = caps.get("limits")
    if kind not in lab_static.LIMITS_WORDS:
        kind = lab_static.limits_kind()
    leaked = [k for k in out.get("environment_keys") or []
              if k.startswith(("NOCTORNAL_", "DATABASE", "MINIO_", "SAMPLE_",
                               "PRESERVE_", "OBJECT_STORE_", "REDIS", "SMTP_"))]
    if leaked:
        return Check(name, False,
                     f"the analysis child was started with "
                     f"{count_of(len(leaked), 'secret setting', 'secret settings')} "
                     f"in its environment",
                     "report this: the child's environment must hold no "
                     "credential")
    # Any finished run proves a drainer ran: only lab_triage ends a run, SKIPPED and FAILED as much as DONE.
    depth, oldest, last_done = conn.execute(
        """SELECT count(*) FILTER (WHERE status = 'QUEUED'),
                  min(queued_at) FILTER (WHERE status = 'QUEUED'),
                  max(finished_at)
             FROM lab.static_run""").fetchone()
    def fmt(t) -> str:
        return (t.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
                if t else "never")
    yara = engine_version()
    evidence = (
        f"{where} "
        f"pefile {caps.get('pefile') or 'not installed'}; {fuzzyhash.TLSH_IMPLEMENTATION}; "
        f"{fuzzyhash.SSDEEP_IMPLEMENTATION}; yara-x {yara or 'not installed'}. "
        f"Limits: {lab_static.LIMITS_WORDS[kind]}. Analysis maximum "
        f"{settings.max_bytes // (1 << 20)} MiB, fuzzy hashing up to "
        f"{settings.fuzzy_max_bytes // (1 << 20)} MiB, "
        f"{settings.timeout_s} seconds per step. Queue: "
        f"{count_of(depth, 'run', 'runs')} waiting"
        + (f", the oldest since {fmt(oldest)}" if oldest else "")
        + f"; last finished run {fmt(last_done)}.")
    engine = out.get("yara")
    if yara is not None and isinstance(engine, dict) and engine.get("ok") is False:
        # Installed and unable to run is worse than absent: every YARA step would fail, and each sample would
        # be recorded unscanned for a reason this row would not otherwise state.
        error = engine.get("error_class")
        shown = (f" ({error})" if isinstance(error, str) and error.isidentifier()
                 and len(error) <= 64 else "")
        return Check(name, False,
                     f"{evidence} yara-x is installed, and the analysis child could "
                     f"not compile a one-rule test and scan with it{shown}, so no "
                     f"sample would be scanned with a rule.",
                     "the child's limits stop the engine: check "
                     f"{lab_triage.MEMORY_ENV} and "
                     + ("the analysis-worker service's pids and memory limits "
                        "against infra/production/README.md (Analysis worker), "
                        "and read its log" if choice.mode == "isolated"
                        else "this host's limits, and read the child's log"))
    now = datetime.now(timezone.utc)
    stale = timedelta(minutes=_TRIAGE_STALE_MINUTES)
    schedule = ("nothing is running static triage; schedule "
                "scripts/lab_triage.py (docs/11)")
    stale_queue = bool(depth and oldest and now - oldest > stale and (
        last_done is None or now - last_done > stale))
    explicit_local = choice.mode == "local" and choice.production
    if stale_queue and not explicit_local:
        return Check(name, False, evidence, schedule)
    caveats = [worker_caveat] if worker_caveat else []
    reach = []
    # In the worker, /proc/1/environ is the worker's own, which holds nothing (it refuses to start otherwise),
    # so only a local child's read of it is an exposure.
    if exposure.get("proc_environ_readable") and choice.mode == "local":
        reach.append("read the environment of processes running as this "
                     "user, which holds this deployment's secrets")
    if exposure.get("database_reachable"):
        reach.append("open a connection to the database host")
    if reach:
        # Worded so the sentence agrees whether one exposure applies or both.
        caveats.append(
            "The analysis child can " + " and ".join(reach) + ", so a "
            "parser exploit in a hostile sample could do the same. Run the "
            "analysis-worker service and set NOCTORNAL_ANALYSIS_SOCKET to "
            "close this (docs/17 F42).")
    if kind != "rlimit":
        caveats.append(f"On this platform the child is bounded by "
                       f"{lab_static.LIMITS_WORDS[kind]}.")
    if yara is None:
        caveats.append("YARA is not installed, so static triage scans with no "
                       "rules: install noctornal-api[yara]. " + _YARA_REBUILD)
    if explicit_local:
        # Chosen out loud, and still not isolated: the row stays red so a green register never hides it. A stale
        # queue is said in the same action rather than hiding this one.
        return Check(name, False, " ".join([evidence] + caveats),
                     _WORKER_ACTION + ", then unset NOCTORNAL_ANALYSIS_LOCAL "
                     "(docs/17 F42)" + (f"; and {schedule}" if stale_queue else ""))
    return Check(name, True, evidence, caveat=" ".join(caveats))


def _yara_rules_active(conn: psycopg.Connection) -> Check:
    """Whether every active YARA rule set has a build this host can load. Counts only: readiness has no caller,
    so it names no set and no person."""
    from noctornal_api.yara_rules import RulesetService, build_key
    name = "yara_rules_active"
    active = conn.execute(
        """SELECT a.version_id FROM lab.yara_activation a
            WHERE a.deactivated_at IS NULL""").fetchall()
    waiting = conn.execute(
        """SELECT count(*) FROM lab.yara_ruleset_version v
            WHERE NOT EXISTS (SELECT 1 FROM lab.yara_activation a
                               WHERE a.version_id = v.id
                                 AND a.deactivated_at IS NULL)
              AND NOT EXISTS (SELECT 1 FROM lab.yara_ruleset_version n
                               WHERE n.ruleset_id = v.ruleset_id
                                 AND n.version > v.version)""").fetchone()[0]
    key = build_key()
    if key is None:
        return Check(name, True,
                     f"{count_of(len(active), 'rule set is', 'rule sets are')} "
                     f"active; {count_of(waiting, 'version awaits', 'versions await')} "
                     f"activation.",
                     caveat="The YARA engine (yara-x) is not installed, so no "
                            "rule set scans anything: install "
                            "noctornal-api[yara]. " + _YARA_REBUILD)
    svc = RulesetService(conn)
    built = stuck = 0
    for (version_id,) in active:
        found = svc.build_status(version_id, key)
        if found.get("status") in ("COMPILED", "PARTIAL"):
            built += 1
            continue
        job = conn.execute(
            """SELECT status, attempts, updated_at FROM lab.yara_compile_job
                WHERE version_id = %s AND engine = %s AND platform = %s
                  AND fingerprint = %s""",
            (version_id, key.engine, key.platform, key.fingerprint)).fetchone()
        if (found.get("status") == "FAILED" or job is None
                or job[0] == "FAILED" or job[1] >= 1
                or datetime.now(timezone.utc) - job[2] > timedelta(minutes=15)):
            stuck += 1
    evidence = (f"{count_of(len(active), 'rule set is', 'rule sets are')} "
                f"active; {built} with a verified build for {key.engine} on "
                f"{key.platform}; "
                f"{count_of(waiting, 'version awaits', 'versions await')} "
                f"activation.")
    if stuck:
        return Check(name, False, evidence,
                     f"{count_of(stuck, 'active rule set has', 'active rule sets have')} "
                     f"no build this host can load after a full pass: deactivate "
                     f"{agree(stuck, 'it', 'them')} or upload a version that "
                     f"compiles, and check that scripts/lab_triage.py runs")
    if not active:
        return Check(name, True, evidence,
                     caveat="No YARA rule set is active, so static triage "
                            "scans with none.")
    return Check(name, True, evidence)


#: How long a QUEUED detonation may wait before the register says nothing
#: is sending (the worker runs every few minutes).
_SANDBOX_STALE_MINUTES = 60


def _sandbox_integration(conn: psycopg.Connection) -> Check:
    """Whether the configured CAPEv2 can be reached through its egress
    route, takes the token, and refuses every read made without it (its
    API and its web interface), and whether the worker is sending."""
    from uuid import uuid4

    from noctornal_api import sandbox
    from noctornal_api.pinned_http import OutboundError
    from noctornal_api.sandbox_capev2 import CapeV2Client
    name = "sandbox_integration"
    settings, problem = sandbox.sandbox_settings()
    if settings is None and problem is None:
        return Check(name, True,
                     f"no sandbox is configured ({sandbox.PROVIDER_ENV} is "
                     f"unset): a detonation request is recorded and nothing is "
                     f"sent anywhere")
    if settings is None:
        return Check(name, False, problem,
                     "correct the setting it names and restart")
    routes = ", ".join(f"{r} ({c.lower()})" for r, c in settings.routes)
    evidence = (f"{settings.provider} {settings.name} at {settings.host}; exposure "
                f"{settings.exposure}, declared by the operator (docs/16 D5); "
                f"ceiling TLP:{settings.ceiling}; network routes {routes}; the "
                f"worker's pass budget {settings.pass_budget_s} seconds")
    client = CapeV2Client(settings, conn=conn)
    rule_words = (f"{settings.target_host}"
                  + (f" in {settings.network}" if settings.network else ""))
    try:
        route = client.route(f"check:{uuid4()}")
        reachable = route.permits(settings.host, settings.port)
    except OutboundError as exc:
        return Check(name, False, f"{evidence}. No route: {exc}",
                     f"create the integration route sandbox under "
                     f"Administration, Egress, with an allowlist entry for "
                     f"{rule_words}")
    if not reachable:
        uncovered = getattr(route, "uncovered_network", None)
        why = uncovered(settings.host, settings.port) if uncovered else None
        return Check(name, False, f"{evidence}. The sandbox route does not name "
                     f"{settings.target_host}" + (f": {why}" if why else ""),
                     f"add an allowlist entry for {rule_words} to the sandbox "
                     f"route under Administration, Egress")
    probe = client.probe(context=f"check:{uuid4()}")
    evidence += f"; answered in {probe.latency_ms} ms"
    if probe.error:
        return Check(name, False, f"{evidence}. Unreachable: {probe.error}",
                     "check that the sandbox is running and reachable through "
                     "the egress route")
    if not probe.token_accepted:
        return Check(name, False, f"{evidence}. The token was refused",
                     f"set {sandbox.TOKEN_ENV} to a token the sandbox accepts")
    if probe.open_without_token:
        return Check(name, False,
                     f"{evidence}. It answers without a token at "
                     f"{', '.join(probe.open_paths)}, so anyone who can reach it "
                     f"can read every report and fetch every sample sent there",
                     "set token_auth_enabled = yes in CAPE's api.conf and "
                     "enabled = yes under [web_auth] in its web.conf, or do not "
                     "serve the web interface on the allowlisted host and port")
    stale, orphan, sent = conn.execute(
        """SELECT count(*) FILTER (WHERE status = 'QUEUED'
                                     AND requested_at < now() - %s),
                  count(*) FILTER (WHERE status IN ('AWAITING_SIGNOFF',
                                                    'QUEUED', 'SUBMITTED')
                                     AND target_key IS DISTINCT FROM %s),
                  count(*) FILTER (WHERE submitted_at IS NOT NULL)
             FROM lab.detonation WHERE mode = 'SUBMIT'""",
        (timedelta(minutes=_SANDBOX_STALE_MINUTES), settings.name)).fetchone()
    if stale:
        return Check(name, False,
                     f"{evidence}. Detonations have waited over an hour to be "
                     f"sent", "schedule scripts/sandbox_dispatch.py (the "
                     "production compose's lab-cron service runs it)")
    if orphan:
        return Check(name, False,
                     f"{evidence}. Requests in flight name a sandbox that is no "
                     f"longer configured",
                     "restore the sandbox's name, or cancel those requests")
    caveats = []
    if any(c == sandbox.LIVE for _r, c in settings.routes) or any(
            c == sandbox.LIVE for _m, c in settings.machines):
        caveats.append("A live network route or machine is offered: a sample "
                       "sent on it can reach its operators, and each such send "
                       "needs a second person's sign-off.")
    if settings.exposure != "NONE":
        caveats.append(f"The target's exposure is {settings.exposure}: every "
                       f"send needs a sign-off and a sample screened against "
                       f"every active hash list.")
    holders = conn.execute(
        """SELECT count(DISTINCT ur.user_id) FROM iam.role_permission rp
             JOIN iam.user_role ur ON ur.role_key = rp.role_key
             JOIN iam.app_user u ON u.id = ur.user_id
            WHERE rp.permission_key = 'sample.detonate' AND u.is_active""").fetchone()[0]
    if not holders:
        caveats.append("No active account holds sample.detonate, so nobody can "
                       "ask for a send.")
    if not sent:
        caveats.append("Nothing has been sent to it yet.")
    return Check(name, True, evidence + ".", caveat=" ".join(caveats))


# ---------------------------------------------------------------------------
# Row-level security. Not blocking, no console target, and EXPECTED to fail on every developer machine and in
# the main CI suite for app_db_role_not_owner's reason: they connect as the owner, which row security never
# filters.
# ---------------------------------------------------------------------------
