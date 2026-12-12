"""The database: the application role, migrations at head, row-level security."""
from __future__ import annotations

from pathlib import Path

import psycopg

from noctornal_api.readiness.core import Check
from noctornal_api.readyz import migration_heads
from noctornal_api.wording import count_of


#: Migration scripts, relative to this file (the repository root is five levels up). Resolved from `__file__`,
#: not the working directory, because the API starts from wherever the operator happens to be.
_REPO_ROOT = Path(__file__).resolve().parents[5]


_MIGRATIONS_DIR = _REPO_ROOT / "db" / "migrations"


#: The table whose ownership `_app_db_role_not_owner` reads; any Alembic-created table would answer. The
#: ledgers the answer is about are `audit.event` and `core.evidence_custody`, whose append-only triggers an
#: owner can switch off.
_OWNERSHIP_PROBE_TABLE = "core.node"


def _app_db_role_not_owner(conn: psycopg.Connection) -> Check:
    """Can the role this process is connected as switch off the append-only triggers?

    `audit.event` and `core.evidence_custody` are append-only because a BEFORE UPDATE OR DELETE trigger says so,
    and `ALTER TABLE ... DISABLE TRIGGER` is available to the table's owner and any superuser. The guarantee is
    that the server refuses it, which depends on the role the DSN names. The production compose file
    (infra/production/compose.yml) creates `noctornal`, which owns the schema and runs Alembic under
    NOCTORNAL_MIGRATION_DATABASE_URL, and `noctornal_app`, which is not the owner, not a member of it and not a
    superuser, and is what DATABASE_URL names for the API.

    Membership is read as well as ownership (`pg_has_role`): a role that may `SET ROLE noctornal` is the owner
    when it decides to be. `rolsuper` is read because a superuser may disable a trigger on any table.

    Not blocking, and expected to fail on developer machines and in CI, where the suites connect as the owner to
    disable triggers on purpose.
    """
    action = (
        "point DATABASE_URL at the least-privilege role `noctornal_app` and "
        "keep the owner `noctornal` for Alembic alone, in "
        "NOCTORNAL_MIGRATION_DATABASE_URL; infra/production/compose.yml sets "
        "both, and migration 0060 grants the app role the table privileges it "
        "needs without making it an owner, a member of one, or a superuser. "
        "On a development or CI database this check is expected to fail: the "
        "test suites own the tables because they disable the append-only "
        "triggers deliberately")
    row = conn.execute(
        """SELECT current_user,
                  c.relowner::regrole::text,
                  (SELECT r.rolsuper FROM pg_roles r
                    WHERE r.rolname = current_user),
                  pg_has_role(current_user, c.relowner, 'MEMBER')
             FROM pg_class c
            WHERE c.oid = to_regclass(%s)""",
        (_OWNERSHIP_PROBE_TABLE,),
    ).fetchone()
    if row is None:
        # `to_regclass` returns NULL for a table that is not there rather
        # than raising, so this is a missing schema and not a crash --
        # and reporting it as its own answer keeps the operator's action
        # right, which is to migrate rather than to change the DSN.
        who = conn.execute("SELECT current_user").fetchone()[0]
        return Check(
            "app_db_role_not_owner", False,
            f"connected as {who}; {_OWNERSHIP_PROBE_TABLE} does not exist in "
            f"this database, so there is no owner to read and nothing to "
            f"compare the connected role against",
            "run `alembic upgrade head` as the owner role first; this check "
            "reads the owner of a table that exists and cannot answer before "
            "one does")

    who, owner, is_super, is_member = row
    ledgers = ("the append-only ledgers (audit.event, core.evidence_custody) "
               "are enforced by convention rather than by the server")
    if is_super:
        return Check(
            "app_db_role_not_owner", False,
            f"connected as {who}, which is a SUPERUSER: ownership is beside "
            f"the point, because a superuser may ALTER TABLE ... DISABLE "
            f"TRIGGER on {_OWNERSHIP_PROBE_TABLE} and on every other table in "
            f"the cluster, so {ledgers}",
            action)
    if is_member:
        how = (f"and {who} IS that owner" if who == owner else
               f"and {who} is a member of it, so `SET ROLE {owner}` makes it "
               f"the owner on demand")
        return Check(
            "app_db_role_not_owner", False,
            f"connected as {who}, which is not a superuser; "
            f"{_OWNERSHIP_PROBE_TABLE} is owned by {owner}, {how}. ALTER "
            f"TABLE ... DISABLE TRIGGER is available to this connection, so "
            f"{ledgers}",
            action)
    return Check(
        "app_db_role_not_owner", True,
        f"connected as {who}, which is not a superuser; "
        f"{_OWNERSHIP_PROBE_TABLE} is owned by {owner} and {who} is not a "
        f"member of it, so ALTER TABLE ... DISABLE TRIGGER on the append-only "
        f"ledgers is refused by the server rather than merely absent from the "
        f"code")


def _migrations_at_head(conn: psycopg.Connection) -> Check:
    """The database's stamped revision against the head of the scripts on
    disk. A deployment whose code is ahead of its schema fails on the
    first query that touches the new column, and reports that as a bug in
    whatever endpoint happened to run first."""
    action = ("run `alembic upgrade head` from the repository root with "
              "DATABASE_URL set to this database")
    if not _MIGRATIONS_DIR.is_dir():
        return Check(
            "migrations_at_head", False,
            f"migration scripts not found at {_MIGRATIONS_DIR}; cannot compare",
            "run the API from a checkout that carries db/migrations, or set the "
            "layout right (this check locates the scripts relative to the "
            "package)")

    heads = migration_heads(_MIGRATIONS_DIR)
    stamped = [r[0] for r in conn.execute(
        "SELECT version_num FROM alembic_version ORDER BY version_num").fetchall()]
    evidence = (f"database at {', '.join(stamped) or '(no alembic_version row)'}; "
                f"scripts head {', '.join(heads)}")
    if stamped and sorted(stamped) == sorted(heads):
        return Check("migrations_at_head", True, evidence)
    return Check("migrations_at_head", False, evidence, action)


_RLS_ACTION = (
    "point DATABASE_URL at `noctornal_app` and NOCTORNAL_WORKER_DATABASE_URL at "
    "`noctornal_worker` (infra/production/compose.yml), keep the sample origin "
    "without the worker DSN, and if either role was created after its migration "
    "ran, run `python scripts/runtime_roles.py ensure --production` as a "
    "superuser; then `alembic upgrade head` as the owner")


def _row_level_security_enforced(conn: psycopg.Connection) -> Check:
    """Is row-level security actually the second line here?

    Four facts, all required: every table the registry puts under policy
    (`rls_registry.POLICY`) has row security enabled and at least one
    policy, and there are at least `POLICY_FLOOR` of them, so a database
    with no policies at all is not vacuously "enforced"; THIS connection is
    subject to it (the request role, not the owner, not a BYPASSRLS role);
    the IAM plane is read-only to this connection's role (0109), without
    which a forged session row would rebind it; and a system connection
    opens, is exempt, and is neither a superuser nor the owner, because the
    work that must see every row has to have somewhere to run.
    """
    from noctornal_api import rls_registry
    from noctornal_api.db import (
        _EXEMPT_SQL,
        SystemContextUnavailable,
        SystemPurpose,
        connect_system,
        is_exempt,
    )

    name = "row_level_security_enforced"
    wanted = sorted(rls_registry.POLICY)
    rows = conn.execute(
        """SELECT n.nspname || '.' || c.relname, c.relrowsecurity,
                  (SELECT count(*) FROM pg_policy p WHERE p.polrelid = c.oid)
             FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname || '.' || c.relname = ANY(%s)""",
        (wanted,)).fetchall()
    enforced = {r[0] for r in rows if r[1] and r[2] > 0}
    missing = [t for t in wanted if t not in enforced]
    who = conn.execute("SELECT current_user").fetchone()[0]
    problems: list[str] = []
    if missing or len(enforced) < rls_registry.POLICY_FLOOR:
        problems.append(
            f"{count_of(len(missing), 'table', 'tables')} the registry puts under "
            f"policy {'has' if len(missing) == 1 else 'have'} no row security: "
            f"{', '.join(missing)}")
    if is_exempt(conn):
        problems.append(
            f"connected as {who}, which row-level security does not filter "
            f"(the owner, a superuser or a BYPASSRLS role)")
    iam_writable = conn.execute(
        "SELECT has_table_privilege(current_user, 'iam.session', 'INSERT')"
    ).fetchone()[0]
    if iam_writable:
        problems.append(
            f"{who} may write the IAM plane, so an injected statement could "
            f"forge the session that binds it (0109)")
    try:
        system = connect_system(SystemPurpose.READINESS)
    except (SystemContextUnavailable, psycopg.Error) as exc:
        problems.append(f"no system connection: {exc}")
    else:
        try:
            _exempt, superuser, owner = system.execute(_EXEMPT_SQL).fetchone()
            system_role = system.execute("SELECT current_user").fetchone()[0]
        finally:
            system.close()
        if superuser or owner:
            problems.append(
                f"system connections use {system_role}, which is "
                f"{'a superuser' if superuser else 'the schema owner'}, not a "
                f"role that owns nothing")
    if problems:
        return Check(name, False, "; ".join(problems) + ".", _RLS_ACTION)
    return Check(
        name, True,
        f"connected as {who}, which row-level security filters; "
        f"{count_of(len(enforced), 'table carries', 'tables carry')} policies; "
        f"the IAM plane is read-only to {who}; system connections use "
        f"{system_role}, which owns nothing.")
