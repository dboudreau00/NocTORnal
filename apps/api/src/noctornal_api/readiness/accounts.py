"""Who holds the standing roles, and the account-level policies (role analysis thread cap, dual control)."""
from __future__ import annotations

import psycopg

from noctornal_api.readiness.core import Check
from noctornal_api.wording import count_of


def _active_holders(conn: psycopg.Connection, role: str) -> int:
    return conn.execute(
        """SELECT count(DISTINCT u.id)
             FROM iam.app_user u
             JOIN iam.user_role ur ON ur.user_id = u.id
            WHERE ur.role_key = %s AND u.is_active""",
        (role,),
    ).fetchone()[0]


def _security_officer_present(conn: psycopg.Connection) -> Check:
    """Break-glass refuses to grant when nobody can review it, so a deployment with no active SECURITY_OFFICER
    has no emergency access.

    The evidence names the holders and says when the only one can also invoke break-glass: nobody reviews their
    own, so `invoke()` refuses unless another officer exists (`break_glass.py`). The verdict does not move,
    because a single-operator install holding every role is a documented design choice
    (`iam_admin.create_first_admin`) and failing a BLOCKING check on it would refuse collection on every fresh
    install. It is reported as the row's `caveat`, not in the evidence, because the console folds passing rows
    away.
    """
    rows = conn.execute(
        """SELECT u.email,
                  EXISTS (SELECT 1 FROM iam.user_role r2
                            JOIN iam.role_permission rp
                              ON rp.role_key = r2.role_key
                           WHERE r2.user_id = u.id
                             AND rp.permission_key = 'break_glass.invoke')
             FROM iam.app_user u
             JOIN iam.user_role ur ON ur.user_id = u.id
            WHERE ur.role_key = 'SECURITY_OFFICER' AND u.is_active
            ORDER BY u.email""").fetchall()
    n = len(rows)
    # Agreed, not a bracketed plural: the register prints this as its evidence. The count stays first, because
    # tests and operators read it as the verdict.
    evidence = count_of(n, "active SECURITY_OFFICER account",
                        "active SECURITY_OFFICER accounts")
    if n:
        shown = ", ".join(r[0] for r in rows[:5])
        evidence += f" ({shown}{', and more' if n > 5 else ''})"
    caveat = ""
    if n == 1 and rows[0][1]:
        caveat = (
            f"{rows[0][0]} is the only Security Officer and can also invoke "
            "break-glass. Nobody reviews their own, so break-glass is refused "
            "to them until a second person holds this role. Grant "
            "SECURITY_OFFICER to a second person, ideally one who "
            "administers nothing and leads no case.")
    return Check(
        "security_officer_present", n >= 1, evidence,
        "" if n >= 1 else
        "grant SECURITY_OFFICER to an active account in the console under "
        "Admin, Accounts (Grant role), ideally to someone who is not the "
        "administrator configuring this: nobody reviews their own "
        "break-glass. Break-glass refuses every request while nobody can "
        "review it, and audit.read is held by this role alone. Over the "
        "API: POST /admin/users/{user_id}/roles",
        caveat=caveat)


def _sys_admin_present(conn: psycopg.Connection) -> Check:
    """`user.manage` is held by SYS_ADMIN alone. With none active, accounts
    can only be repaired from the database shell."""
    n = _active_holders(conn, "SYS_ADMIN")
    return Check(
        "sys_admin_present", n >= 1,
        count_of(n, "active SYS_ADMIN account", "active SYS_ADMIN accounts"),
        "" if n >= 1 else
        "grant SYS_ADMIN to an active account (Admin, Accounts); "
        "user.manage is held by SYS_ADMIN alone, so with none the only "
        "repair path is scripts/bootstrap.py on the server")


# This row fails when role analysis runs without its BLAS cap: numpy's OpenBLAS starts a thread per core, and
# four worker processes each running a worst case took about 50 s apiece uncapped against 6 s capped.
# threadpoolctl is not pinned, so `blockmodel` caps through it when installed and otherwise through the
# OpenBLAS numpy bundles; on a numpy with neither (Apple's Accelerate) the cap does nothing, and this row says
# so.
def _role_analysis_thread_capped(conn: psycopg.Connection) -> Check:
    """Reads the cap back from `blockmodel`, which took it on import. Never
    blocking: an uncapped BLAS is slow, not unsafe."""
    from noctornal_api import blockmodel
    capped, evidence = blockmodel.blas_cap_report()
    if capped:
        return Check("role_analysis_thread_capped", True, evidence)
    return Check(
        "role_analysis_thread_capped", False, evidence,
        "install threadpoolctl==3.7.0 with -c constraints.txt, or run on a "
        "numpy build that bundles OpenBLAS (the Linux and Windows wheels do), "
        "and restart the API")


def _dual_control_policy_changeable(conn: psycopg.Connection) -> Check:
    """Whether two DIFFERENT people could change which operations need two people: an active account that may
    propose a change, and an active account that may countersign one without also being able to propose it. An
    account holding both roles is one person and is never the second one, so the first-run account, which holds
    SYS_ADMIN and SECURITY_OFFICER, cannot countersign what it or anyone else proposes.

    Informative, not blocking, with no CONSEQUENCES entry: a policy nobody can change is frozen in the safe
    direction, every operation keeping the requirement it has. `dual_control.signers` is the one reader."""
    from noctornal_api.dual_control import (
        DualControlPolicyService,
        readiness_evidence,
    )

    signers = DualControlPolicyService(conn).signers()
    evidence = readiness_evidence(signers)
    if signers["distinct_pair"]:
        return Check("dual_control_policy_changeable", True,
                     evidence + ", so two different people can change which "
                     "operations need two people")
    return Check(
        "dual_control_policy_changeable", False, evidence,
        "grant SECURITY_OFFICER to an active account that is not an "
        "administrator, in the console under Admin, Accounts (Grant role). "
        "An account holding SYS_ADMIN proposes changes and never "
        "countersigns them, so the first-run account, which holds both, "
        "cannot be the second person. Until then nobody can change which "
        "operations need two people, which is the safe direction: every "
        "operation keeps the requirement it has. Over the API: POST "
        "/admin/users/{user_id}/roles")
