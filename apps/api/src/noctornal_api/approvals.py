"""Four-eyes approval: request, decide, consume (docs/05).

Migration 0028 holds the two-distinct-humans constraint; this module is the lifecycle around it.

- An approval is for a specific action, not a person: it is bound to `payload_hash` (operation, case
  and canonicalised payload), and `consume()` recomputes it against what is about to run and refuses
  on any difference.
- An approval is spent, not held: `consume()` is one atomic UPDATE guarded on `state = 'APPROVED'`,
  so it succeeds exactly once even under concurrency. Only `requested_by` may call it, so one action
  is never split across two names in the audit log.
- Whether the approver may approve is not decided here. The HTTP layer checks that they hold the
  operation's permission and a fresh second factor before calling `decide()`
  (`security/access.evaluate()` via `http/deps`), because a second human who could not have
  performed the operation is a witness, not a control.
- A deployment-wide operation (`Operation.scope`) has no case: it goes through the global
  `/approvals` routes and is told to everybody who could sign it.
- A refusal the caller's transaction must not roll back is written on a second connection
  (`_record_out_of_band`). `audit.chain_hash` holds an advisory lock to the end of the inserting
  transaction, so if the caller has already audited, a second connection would wait on a caller that
  is waiting for it, a cycle Postgres cannot see. `_record_out_of_band` then writes on the caller's
  own connection and logs that it did, and the side connection has a five-second lock timeout.
  `consume()` stays the first write in a transaction that spends an approval, and a refused policy
  change is recorded after its transaction has rolled back.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from uuid import UUID

import psycopg
from psycopg.types.json import Json

from noctornal_api import notify_events
from noctornal_api.wording import count_of

log = logging.getLogger("noctornal.approvals")

PENDING = "PENDING"
APPROVED = "APPROVED"
REJECTED = "REJECTED"
WITHDRAWN = "WITHDRAWN"
CONSUMED = "CONSUMED"

#: The deployment modes of a configurable operation, least strict first. PER_CASE: a case asks for
#: the second signature with its own switch. ALWAYS: every case needs it. There is no NEVER: a
#: deployment should not forbid a case from being stricter.
MODES = ("PER_CASE", "ALWAYS")

#: Where an operation is raised: in a case, or for the whole deployment.
SCOPES = ("case", "global")


class ApprovalError(Exception):
    pass


@dataclass(frozen=True)
class Operation:
    """One four-eyeable operation.

    `permission` is what the requester holds; `signer_permission` is what the approver must
    independently hold. They are the same permission unless `approver_permission` names another,
    because an approver drawn from a wider pool than the actors is a rubber stamp. The exception is
    a pair declared in `iam.separated_duty`, where the second person is by design a different kind
    of person (an administrator proposes, a Security officer countersigns): nobody holding the
    requester's permission may then sign, or one person holding both roles would be both people.

    `scope` and `enforced_at` have no default, so an entry that does not say whether it is raised in
    a case and which function spends it does not construct. `enforced_at` is
    "relative/path.py::Qualname" of the function that calls `consume` for this key, or None with
    `not_enforced_because` saying why; the Two-person controls screen shows that sentence, and
    `test_approvals_catalogue.py` holds both halves to the source.

    `modes[0]` is the operation's floor. An operation is configurable, with a row in
    `iam.dual_control_operation`, only when it lists more than one mode; the database can then make
    it stricter and never looser.

    `countersigner_seasoned`: the approver may not sign within seven days of someone else taking
    over their credentials or giving them the role that signs (`iam.countersign_blocked_by`).
    `signer_assignment_seasoned`: the approver must have held `signer_permission` on the case for
    the deployment's window (`relax_seasoning`, seven days unless declared otherwise, 0 off), read
    from the assignment's grant time by the database clock; the database cannot read the setting, so
    it does not check it.
    """

    key: str
    permission: str
    ttl: timedelta
    description: str
    scope: str
    enforced_at: str | None
    approver_permission: str | None = None
    modes: tuple[str, ...] = ("ALWAYS",)
    not_enforced_because: str = ""
    countersigner_seasoned: bool = False
    signer_assignment_seasoned: bool = False

    @property
    def signer_permission(self) -> str:
        return self.approver_permission or self.permission

    @property
    def configurable(self) -> bool:
        return len(self.modes) > 1


#: Lifting a legal hold (decision 229). Unconditional, as `evidence.purge` is: lifting is what makes a
#: destruction lawful, and a hold placed by one person on a court order is not undone by one. The
#: second person holds the same permission and is cleared for the same material.
LIFT_EXHIBIT = "legal_hold.lift_exhibit"
LIFT_CASE = "legal_hold.lift_case"
LIFT_DOCUMENT = "legal_hold.lift_document"

#: How long a lift's second signature lasts: three days, where a purge's is one. A court discharges a
#: preservation order in its own time, and an order signed late on a Friday should still be answerable
#: on the Monday morning without asking twice.
LIFT_TTL = timedelta(hours=72)

# The catalogue. docs/05 names four; docs/08 adds out-of-schedule purge; docs/04 adds credential
# reveal; the two-person policy itself, the case switch's relaxation and the hold lifts are also
# here. Operations not wired yet are registered so the control exists when they are built; each says
# why it is not wired, and the Two-person controls screen shows that sentence.
OPERATIONS: dict[str, Operation] = {
    "node.merge": Operation(
        key="node.merge", permission="graph.merge", ttl=timedelta(hours=8),
        description="Fold one entity into another",
        scope="case",
        enforced_at="http/routers/merges.py::_merge_under_dual_control",
        modes=("PER_CASE", "ALWAYS"),
    ),
    "case.delete": Operation(
        key="case.delete", permission="case.delete", ttl=timedelta(hours=24),
        description="Delete a case",
        scope="case", enforced_at=None,
        not_enforced_because=(
            "Marking a case PURGED takes one signature today, and destroying "
            "a case is not built."),
    ),
    "evidence.purge": Operation(
        key="evidence.purge", permission="evidence.purge",
        ttl=timedelta(hours=24),
        description="Destroy evidence outside the retention schedule",
        scope="case",
        enforced_at="retention/purge.py::PurgeMixin.purge_out_of_schedule",
    ),
    "role.manage": Operation(
        key="role.manage", permission="role.manage", ttl=timedelta(hours=24),
        description="Change a role definition",
        scope="global", enforced_at=None,
        not_enforced_because=(
            "Nothing changes a role definition yet: roles change only with "
            "a release."),
    ),
    "collection_account.reveal": Operation(
        key="collection_account.reveal",
        permission="collection_account.reveal",
        # Short: a credential reveal approved this morning and used this
        # evening is not the operation anybody agreed to.
        ttl=timedelta(minutes=30),
        description="Reveal a persona credential",
        scope="global", enforced_at=None,
        not_enforced_because=(
            "Deliberately not reachable over HTTP: a persona credential never "
            "leaves the vault, and revealing a Telegram session would hand "
            "over the whole account."),
    ),
    # A change to the two-person policy: which operations need a second signature, and which
    # permission pairs no role may hold. Proposed by an administrator and countersigned by a
    # Security officer, a declared separated pair (migration dual_control_policy).
    "dual_control.policy": Operation(
        key="dual_control.policy", permission="dual_control.manage",
        approver_permission="dual_control.countersign",
        ttl=timedelta(hours=24),
        description="Change which operations need two people",
        scope="global",
        enforced_at="dual_control.py::DualControlPolicyService.apply",
        countersigner_seasoned=True,
    ),
    # Turning a case's merge requirement OFF. The second person is another holder of case.update on
    # the case: a deputy or a second Lead investigator (0028's same-permission rule). Turning it on
    # takes no approval at all. That person must have held case.update on the case for the seasoning
    # window, or an account holding SYS_ADMIN and CASE_OWNER could create its own second person and
    # approve at once.
    "case.policy.relax": Operation(
        key="case.policy.relax", permission="case.update",
        ttl=timedelta(hours=24),
        description="Stop requiring a second signature on a case's merges",
        scope="case",
        enforced_at="http/routers/approvals.py::set_policy",
        signer_assignment_seasoned=True,
    ),
    # The second person is another holder of retention.manage, through a global role and on the
    # case, cleared for the exhibit, with a fresh second factor when they approve. Not seasoned and
    # the placer is not barred: the owner asked for two people, not for two particular people.
    LIFT_EXHIBIT: Operation(
        key=LIFT_EXHIBIT, permission="retention.manage", ttl=LIFT_TTL,
        description="Lift the legal hold on an exhibit",
        scope="case",
        enforced_at="retention/holds.py::HoldsMixin._lift_exhibit_hold",
    ),
    # A case's hold, the same way. The second person is cleared for everything the case's hold
    # governs, as the one who lifts must be (`retention.RetentionService.ceiling_covers`).
    LIFT_CASE: Operation(
        key=LIFT_CASE, permission="retention.manage", ttl=LIFT_TTL,
        description="Lift the legal hold on a case",
        scope="case",
        enforced_at="retention/holds.py::HoldsMixin._lift_case_hold",
    ),
    # A collected document's hold, every version at once. A document belongs to no case, so the
    # request is deployment-wide and decided through the global routes; the second person holds
    # retention.manage and collection.read through a global role, as the hold's own route asks, and
    # is cleared for every version and the source (`retention.document_chain_sql`).
    LIFT_DOCUMENT: Operation(
        key=LIFT_DOCUMENT, permission="retention.manage", ttl=LIFT_TTL,
        description="Lift the legal hold on a collected document",
        scope="global",
        enforced_at="retention/document_holds.py::DocumentHoldsMixin._lift_document_hold",
    ),
}

#: The hold lifts. Each is asked for from the hold itself (the exhibit, the case or the document),
#: which checks the requester is cleared for what the lift releases, and never through the generic
#: request route.
LIFT_OPERATIONS: frozenset[str] = frozenset({LIFT_EXHIBIT, LIFT_CASE, LIFT_DOCUMENT})

# A merge TTL of eight hours is one shift. Long enough that an approval
# obtained at handover survives to the end of the day; short enough that it
# cannot be banked.

#: The case column that says whether a PER_CASE operation is required in a
#: case. Read through one literal statement each (`_PER_CASE_READ`), never
#: an interpolated column name.
PER_CASE_COLUMN = {"node.merge": "dual_control_merge"}

_PER_CASE_READ = {
    "node.merge": 'SELECT dual_control_merge FROM core."case" WHERE id = %s',
}

#: The gate of the global approvals router: every permission either side of
#: a deployment-wide operation that something actually spends. An account
#: holding none of them is refused there instead of being handed a list
#: that can only ever be empty.
GLOBAL_GATE_PERMISSIONS: tuple[str, ...] = tuple(sorted(
    {p for op in OPERATIONS.values()
     if op.scope == "global" and op.enforced_at is not None
     for p in (op.permission, op.signer_permission)}))


def relax_payload(epoch: int) -> dict:
    """The one payload a `case.policy.relax` approval may carry: the switch
    as it stands (its epoch, migration case_merge_relax_two_people), so the
    approval applies to one state of the switch and cannot be banked across
    an off and on again."""
    return {"setting": "dual_control_merge", "from": True, "to": False,
            "epoch": epoch}


def lift_exhibit_payload(evidence_id: UUID, epoch: int) -> dict:
    """The one payload a `legal_hold.lift_exhibit` approval carries: the exhibit and its hold as it
    stands (its epoch, migration exhibit_hold_lift_two_people), so an approval is for one placing of
    the hold and cannot be kept across a lift and a new hold."""
    return {"evidence_id": str(evidence_id), "epoch": int(epoch)}


def lift_case_payload(epoch: int) -> dict:
    """The one payload a `legal_hold.lift_case` approval carries: the case's hold as it stands (its
    epoch, migration case_hold_lift_two_people). The case itself is bound by the hash."""
    return {"epoch": int(epoch)}


def lift_document_payload(document_id: UUID, versions: Mapping[str, int]) -> dict:
    """The one payload a `legal_hold.lift_document` approval carries: the document it was asked for from,
    and the hold epoch of every version under a hold of its own (migration document_hold_lift_two_people).
    A version held, lifted or held again afterwards changes the payload, so the approval cannot be kept
    across a change to what it would release."""
    return {"document_id": str(document_id),
            "versions": {str(k): int(v) for k, v in versions.items()}}


def open_lift_requests(conn: psycopg.Connection, *, viewer_id: UUID, operation: str,
                       case_id: UUID | None, payloads: Mapping) -> dict:
    """The newest open request of a hold lift for each subject, as the hold's own control shows it
    (decision 229): `payloads` maps a subject (an exhibit, the case or a document) to the payload a lift
    of its hold as it stands would carry, and a request is offered only when its hash is that payload's,
    so one raised against an earlier hold is never offered. Open is waiting for a decision, or approved
    and not yet spent, and unexpired. Each answer carries the request's id and state, whether it is the
    viewer's own, who asked and who approved by name, when it expires and the justification, which a
    signer decides on. The caller decides who may see a subject's request; this only reads them."""
    if not payloads:
        return {}
    subjects = {payload_hash(operation, case_id, p): s for s, p in payloads.items()}
    rows = conn.execute(
        """SELECT DISTINCT ON (r.payload_hash)
                  r.payload_hash, r.id, r.state, r.requested_by, r.expires_at,
                  ru.display_name, du.display_name, r.justification
             FROM core.approval_request r
             LEFT JOIN iam.app_user ru ON ru.id = r.requested_by
             LEFT JOIN iam.app_user du ON du.id = r.decided_by
            WHERE r.operation = %s AND r.case_id IS NOT DISTINCT FROM %s
              AND r.payload_hash = ANY(%s) AND r.expires_at > now()
              AND (r.state = 'PENDING'
                   OR (r.state = 'APPROVED' AND r.consumed_at IS NULL))
            ORDER BY r.payload_hash, r.requested_at DESC""",
        (operation, case_id, list(subjects))).fetchall()
    return {subjects[bytes(r[0])]: {
        "id": str(r[1]), "state": r[2], "mine": r[3] == viewer_id,
        "expires_at": r[4].isoformat(), "requested_by_name": r[5],
        "decided_by_name": r[6], "justification": r[7]} for r in rows}


def policy_mode(conn: psycopg.Connection, operation: str) -> str:
    """The deployment's mode for `operation`.

    An operation with one mode is that mode (its floor) and is never read
    from the database. A configurable one reads `iam.dual_control_operation`
    and takes the value only when it is one of the operation's own modes:
    a missing row, an unknown value and a value below the code's floor all
    answer ALWAYS. Failing closed is the point: a row the code does not
    recognise must never be the way a control goes off."""
    op = OPERATIONS.get(operation)
    if op is None:
        return "ALWAYS"
    if not op.configurable:
        return op.modes[0]
    row = conn.execute(
        "SELECT mode FROM iam.dual_control_operation WHERE operation = %s",
        (operation,)).fetchone()
    if row is None or row[0] not in op.modes:
        return "ALWAYS"
    return row[0]


def countersign_block(conn: psycopg.Connection, signer_id: UUID,
                      permission: str, *, as_of: datetime | None = None,
                      proposer_id: UUID | None = None,
                      proposer_permission: str | None = None,
                      lookback_days: int | None = None) -> dict | None:
    """Why `signer_id` may not countersign now, or None.

    The one reader of the seven-day rule: decide, the listing, the overview and the ledger trigger
    all call `iam.countersign_blocked_by`. With a proposer named, it also answers for the reverse
    direction: the signer took over the proposer's account. `lookback_days` widens the window for
    the change card's provenance line, and only for that."""
    row = conn.execute(
        """SELECT b.action, b.occurred_at, b.actor_id, b.subject_id,
                  b.occurred_at + iam.countersigner_seasoning(),
                  u.display_name, s.display_name, r.display_name
             FROM iam.countersign_blocked_by(
                    %s, %s, coalesce(%s::timestamptz, now()), %s, %s,
                    make_interval(days => %s::int)) b
             LEFT JOIN iam.app_user u ON u.id = b.actor_id
             LEFT JOIN iam.app_user s ON s.id = b.subject_id
             LEFT JOIN iam.role r ON r.key = b.role_key""",
        (signer_id, permission, as_of, proposer_id,
         proposer_permission, lookback_days)).fetchone()
    if row is None:
        return None
    return {"action": row[0], "at": row[1], "by": row[2], "subject": row[3],
            "may_sign_after": row[4], "by_name": row[5],
            "subject_name": row[6], "role_name": row[7],
            "own": row[3] == signer_id}


def seasoning_days(conn: psycopg.Connection) -> int:
    """The window, in days, as the database holds it."""
    return int(conn.execute(
        "SELECT extract(day FROM iam.countersigner_seasoning())").fetchone()[0])


def utc_text(moment: datetime) -> str:
    """The console's form of an instant, which a reader sees verbatim."""
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


#: What happened, said to the countersigner, who is its subject.
_OWN_WORDS = {
    "PASSWORD_RESET": "reset your password",
    "TOTP_REENROLLED": "re-enrolled your authenticator",
    "USER_REACTIVATED": "reactivated your account",
    "USER_UNLOCKED": "unlocked your account",
    "USER_CREATED": "created your account",
}

#: What the countersigner did to the proposer's account.
_PROPOSER_WORDS = {
    "PASSWORD_RESET": "you reset the password of {name}, who proposed this",
    "TOTP_REENROLLED": "you re-enrolled the authenticator of {name}, who "
                       "proposed this",
    "USER_REACTIVATED": "you reactivated the account of {name}, who proposed "
                        "this",
    "USER_UNLOCKED": "you unlocked the account of {name}, who proposed this",
    "ROLE_GRANTED": "you gave {name}, who proposed this, a role that proposes",
    "USER_CREATED": "you created the account of {name}, who proposed this",
}


def countersign_block_sentence(block: dict, *, days: int = 7) -> str:
    """The refusal a blocked countersigner reads: when they may sign, and
    who did what when. Times in UTC, and said so."""
    when = utc_text(block["may_sign_after"])
    at = utc_text(block["at"])
    if block["own"]:
        if block["action"] == "ROLE_GRANTED":
            what = ("gave you the role " + block["role_name"]
                    if block.get("role_name") else
                    "gave you a role that countersigns")
        else:
            what = _OWN_WORDS.get(block["action"], "changed your account")
        return (f"You may countersign this from {when}: "
                f"{block['by_name'] or 'another account'} {what} on {at}. For "
                f"{days} days after someone else issues, resets or re-enrols "
                f"an account's credentials, reactivates or unlocks it, or "
                f"gives it a role that countersigns, that account may not "
                f"countersign.")
    what = _PROPOSER_WORDS.get(
        block["action"], "you changed the account of {name}, who proposed this")
    return (f"You may countersign this from {when}: "
            f"{what.format(name=block['subject_name'] or 'the proposer')} on "
            f"{at}. For {days} days after you issue, reset or re-enrol an "
            f"account's credentials, reactivate or unlock it, or give it a "
            f"role that proposes, you may not countersign what that account "
            f"proposes.")


# The second person on a case's merge switch. Turning the requirement off takes a second holder of
# `case.update` on the case, who must have held it for the seasoning window (modelled on the
# deployment-wide policy's seven-day countersigner rule), or an account holding SYS_ADMIN and
# CASE_OWNER could create that person, assign it to the case and approve its own relax within the
# minute. The window is a deployment setting, seven days unless declared, and 0 turns the rule off
# (docs/00 open question 12).
#
# The age is the assignment's own `granted_at`, compared with the database's clock inside one
# statement (`assignment_block`): an API process can neither supply the time that counts nor shorten
# the wait. `_grant` (cases.py) sets `granted_at = now()` on every re-grant, so a role change or a
# repeated grant restarts the clock. That fails safe: the colleague waits a window and reads why,
# and nobody can move the date back.

#: The setting, and the numbers around it.
RELAX_SEASONING_ENV = "NOCTORNAL_RELAX_SEASONING_DAYS"
DEFAULT_RELAX_SEASONING_DAYS = 7
MAX_RELAX_SEASONING_DAYS = 365


def relax_seasoning(env: Mapping[str, str] | None = None
                    ) -> tuple[int, str | None]:
    """The window in days, and why a declared value was not used, or None.

    The one reader (the decide route, the spend check, the policy read, the Two-person controls
    screen and the production boot), so they cannot disagree about what a usable value is. Unset or
    blank is the default. A whole number from 0 to 365 is that number, and 0 is the one way to turn
    the rule off. Anything else (a word, a sign, a fraction, a year and a day) is not 0: it answers
    the default and a sentence, so a typo can never be the way the rule goes off. The value is not
    quoted."""
    source = os.environ if env is None else env
    raw = str(source.get(RELAX_SEASONING_ENV, "")).strip()
    if not raw:
        return DEFAULT_RELAX_SEASONING_DAYS, None
    if re.fullmatch(r"[0-9]{1,3}", raw) and int(raw) <= MAX_RELAX_SEASONING_DAYS:
        return int(raw), None
    return DEFAULT_RELAX_SEASONING_DAYS, (
        f"{RELAX_SEASONING_ENV} is not a whole number of days from 0 to "
        f"{MAX_RELAX_SEASONING_DAYS}, so the second person on a case's merge "
        f"switch is held to the default of "
        f"{count_of(DEFAULT_RELAX_SEASONING_DAYS, 'day', 'days')}. Declare 0 "
        f"to turn the rule off; nothing else does.")


def relax_seasoning_days(env: Mapping[str, str] | None = None) -> int:
    return relax_seasoning(env)[0]


def assignment_block(conn: psycopg.Connection, signer_id: UUID, case_id: UUID,
                     permission: str, *, days: int,
                     as_of: datetime | None = None) -> dict | None:
    """Why `signer_id` may not yet be the second person on a case's change, or None when they may.

    `kind` is "unassigned" when no live assignment of theirs to the case carries `permission`
    (judged at `as_of`), and "seasoning" when one does but was granted less than `days` days before
    `as_of`. `as_of` None is the database's `now()`; a spent approval is judged at its `decided_at`,
    so the question at spend is whether they were seasoned when they signed. The comparison is made
    in SQL, never against a time this process read off its own clock. `days` 0 is never asked:
    callers skip the rule."""
    row = conn.execute(
        """SELECT ca.granted_at,
                  ca.granted_at + make_interval(hours => %(days)s::int * 24),
                  ca.granted_at + make_interval(hours => %(days)s::int * 24)
                      <= coalesce(%(as_of)s::timestamptz, now()),
                  r.display_name
             FROM iam.case_assignment ca
             JOIN iam.role r ON r.key = ca.role_key
            WHERE ca.case_id = %(case)s AND ca.user_id = %(signer)s
              AND (ca.expires_at IS NULL
                   OR ca.expires_at > coalesce(%(as_of)s::timestamptz, now()))
              AND EXISTS (SELECT 1 FROM iam.role_permission rp
                           WHERE rp.role_key = ca.role_key
                             AND rp.permission_key = %(permission)s)""",
        {"days": days, "as_of": as_of, "case": case_id, "signer": signer_id,
         "permission": permission}).fetchone()
    if row is None:
        return {"kind": "unassigned", "permission": permission}
    if row[2]:
        return None
    return {"kind": "seasoning", "permission": permission, "granted_at": row[0],
            "may_sign_after": row[1], "role_name": row[3], "days": days}


def assignment_block_sentence(block: dict, *, days: int,
                              decided_at: datetime | None = None) -> str:
    """The refusal a not-yet-seasoned second person reads: the rule and the
    date they become eligible (UTC). With `decided_at`, the sentence for an
    approval that is being spent, which cannot be used."""
    window = count_of(days, "day", "days")
    permission = block["permission"]
    rule = (f"The second person on a case's merge switch must have held "
            f"{permission} on the case for at least {window}, so that nobody "
            f"can create their own second person and approve at once.")
    if block["kind"] == "unassigned":
        if decided_at is not None:
            return (f"This approval cannot be used: its second person did not "
                    f"hold {permission} on this case when they approved it, "
                    f"or no longer does. {rule} Ask again.")
        return (f"You do not hold {permission} on this case, so you cannot be "
                f"the second person on a change to its merge switch. {rule}")
    when = utc_text(block["may_sign_after"])
    granted = utc_text(block["granted_at"])
    role = block.get("role_name") or "a role that carries it"
    if decided_at is not None:
        if block["granted_at"] > decided_at:
            return (f"This approval cannot be used: its second person was "
                    f"given the role {role} on this case again on {granted}, "
                    f"after they approved it, so their {window} start over. "
                    f"{rule} Ask again once someone who has held it that long "
                    f"can approve.")
        return (f"This approval cannot be used: its second person had held "
                f"{permission} on this case for less than {window} when they "
                f"approved it (given the role {role} on {granted}). {rule} "
                f"Ask again.")
    return (f"You may approve this from {when}: you were given the role "
            f"{role} on this case on {granted}. {rule} You may still reject "
            f"it.")


def _assignment_refusal_detail(op: Operation, block: dict, days: int) -> dict:
    """The audit detail of a refused second person: the rule, the window
    and, for a colleague not yet seasoned, when they were given the role
    and when they become eligible. No names: the row is about an account."""
    detail = {"reason": ("assignment_seasoning" if block["kind"] == "seasoning"
                         else "assignment_missing"),
              "operation": op.key, "permission": block["permission"],
              "window_days": days}
    if block["kind"] == "seasoning":
        detail["granted_at"] = block["granted_at"].isoformat()
        detail["may_sign_after"] = block["may_sign_after"].isoformat()
    return detail


def holds_global_permission(conn: psycopg.Connection, user_id: UUID,
                            permission: str) -> bool:
    """Whether any of the account's global roles carries `permission`,
    active or not: the question is who the person IS, not whether they
    may act today."""
    return conn.execute(
        """SELECT EXISTS (
             SELECT 1 FROM iam.user_role ur
               JOIN iam.role_permission rp ON rp.role_key = ur.role_key
              WHERE ur.user_id = %s AND rp.permission_key = %s)""",
        (user_id, permission)).fetchone()[0]


def eligible_signers_sql(alias: str = "u") -> str:
    """SQL true when `alias` (an iam.app_user row) could sign a deployment-wide request whose signer
    permission is `%(signer)s` and whose requester permission is `%(requester)s`: active, holding
    the signer's permission, and, where the two differ, not holding the requester's
    (`iam.separated_duty` keeps the halves in different roles, this keeps them in different people).
    Shared by the notification, the waiting count and `dual_control.signers`, so the three agree
    about who could sign."""
    return f"""
        {alias}.is_active
        AND EXISTS (SELECT 1 FROM iam.user_role sur
                      JOIN iam.role_permission srp ON srp.role_key = sur.role_key
                     WHERE sur.user_id = {alias}.id
                       AND srp.permission_key = %(signer)s)
        AND (%(signer)s = %(requester)s OR NOT EXISTS (
               SELECT 1 FROM iam.user_role rur
                 JOIN iam.role_permission rrp ON rrp.role_key = rur.role_key
                WHERE rur.user_id = {alias}.id
                  AND rrp.permission_key = %(requester)s))
    """


@dataclass(frozen=True)
class ApprovalRequest:
    id: UUID
    case_id: UUID | None
    operation: str
    payload: dict
    justification: str
    requested_by: UUID
    requested_at: datetime
    expires_at: datetime
    state: str
    decided_by: UUID | None
    decided_at: datetime | None
    decision_note: str | None
    consumed_at: datetime | None
    result_ref: UUID | None
    #: Whether the notification a request or a decision raises reached anyone, on the record
    #: returned by `request()` and `decide()` only.
    #:
    #: `approvers_notified`: 0 means nobody else on the case both holds the operation's permission
    #: and may read the request (or the request has no case); None means the notify write itself
    #: failed after the row committed. `requester_notified`: False means suppressed, None means
    #: failed. Reach is not stored, so a record read back from the table carries None for both,
    #: which is "not recorded", not "failed". The router renders them only on the two writes, so a
    #: listing never claims a failure it cannot know about. (A listing carries a separate, stored
    #: count of the APPROVAL_REQUESTED notifications a request raised; see the router.)
    approvers_notified: int | None = None
    requester_notified: bool | None = None

    def is_expired(self, now: datetime | None = None) -> bool:
        return self.expires_at <= (now or datetime.now(timezone.utc))

    @property
    def is_actionable(self) -> bool:
        """Still awaiting a decision, and still in time to receive one."""
        return self.state == PENDING and not self.is_expired()


def canonical_payload(payload: dict) -> str:
    """The exact bytes the hash is taken over.

    Sorted keys and no whitespace, so two dicts that mean the same thing hash the same however the
    client serialised them. UUIDs and datetimes are stringified because a payload that round-trips
    through JSON must hash identically before and after: otherwise every approval would fail to
    consume, or a later change to the serialiser would silently let mismatched payloads through.
    """
    return json.dumps(payload, sort_keys=True, separators=(",", ":"),
                      default=str)


def payload_hash(operation: str, case_id: UUID | None, payload: dict) -> bytes:
    """Bind the approval to the operation AND the case AND the parameters.

    The case is in the hash because the same two node ids could exist in
    two cases; without it an approval granted in a training case would
    consume in a live one.
    """
    material = f"{operation}\x1f{case_id or '-'}\x1f{canonical_payload(payload)}"
    return hashlib.sha256(material.encode("utf-8")).digest()


#: A well-formed id as text: what `_PAYLOAD_UUID` asks before a cast, and an early purge's ids too.
_UUID_TEXT = "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"

#: An early purge's `evidence_ids`, or an empty array when the payload holds anything else, so a malformed
#: payload names nothing (and so is counted for nobody) rather than failing the read.
_PURGE_IDS = ("(CASE WHEN jsonb_typeof(r.payload -> 'evidence_ids') = 'array' "
              "THEN r.payload -> 'evidence_ids' ELSE '[]'::jsonb END)")

#: A payload key read as a uuid, or NULL when it is not one, so a malformed legacy payload counts as
#: naming nothing rather than failing the read. `{key}` is a literal chosen in this module.
_PAYLOAD_UUID = (
    "(CASE WHEN r.payload->>'{key}' ~* "
    "'^[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}$' "
    "THEN (r.payload->>'{key}')::uuid END)")


class ApprovalService:
    def __init__(self, conn: psycopg.Connection):
        self._c = conn

    # -- lifecycle --------------------------------------------------------

    def request(self, *, operation: str, case_id: UUID | None, payload: dict,
                justification: str, requested_by: UUID,
                # The labels of what the payload names, when it names case elements: the signers'
                # notice quotes the justification, so it is labelled at least this high.
                element_classification: str | None = None,
                element_compartments: frozenset[str] = frozenset(),
                ) -> ApprovalRequest:
        op = self._operation(operation)
        # A case operation raised with no case would be told to nobody and decided by nobody, and a
        # deployment-wide one raised in a case would be hidden behind that case's assignments.
        if op.scope == "case" and case_id is None:
            raise ApprovalError(f"{op.description} is raised in a case")
        if op.scope == "global" and case_id is not None:
            raise ApprovalError(
                f"{op.description} is deployment-wide and takes no case")
        if not justification or not justification.strip():
            raise ApprovalError(
                "a request for a second signature has to say what it is for: "
                "the justification is the only thing the approver has to "
                "work from")
        now = datetime.now(timezone.utc)
        digest = payload_hash(operation, case_id, payload)
        try:
            row = self._c.execute(
                """INSERT INTO core.approval_request
                       (case_id, operation, payload, payload_hash,
                        justification, requested_by, requested_at, expires_at)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                   RETURNING """ + _COLUMNS,
                (case_id, operation, Json(payload), digest,
                 justification.strip(), requested_by, now, now + op.ttl),
            ).fetchone()
        except psycopg.errors.UniqueViolation as exc:
            # The partial unique index on PENDING. Two requests for the same
            # action are two chances at a yes.
            raise ApprovalError(
                "an identical request is already awaiting a decision") from exc
        record = _record(row)
        self._audit(record, "APPROVAL_REQUESTED", requested_by, {
            "operation": operation, "justification": record.justification,
            "expires_at": record.expires_at.isoformat(),
        })
        # An approval nobody is told about is an approval nobody gives, so the reach is counted and
        # returned, not discarded.
        #
        # It runs on an autocommit connection after the row above committed, so a failure here is
        # logged and reported as `None`, never raised: raising would turn a request that exists into
        # a 500, and the retry would be a 409 for an identical pending request the analyst was told
        # was never made.
        reach: int | None = 0
        try:
            if case_id is not None:
                # The signer's permission: the people told are the people the decide route will
                # accept.
                reach = notify_events.approval_requested(
                    self._c, case_id=case_id, request_id=record.id,
                    operation=operation, permission=op.signer_permission,
                    justification=record.justification, actor_id=requested_by,
                    element_classification=element_classification,
                    element_compartments=element_compartments)
            elif operation == LIFT_DOCUMENT:
                # A document's lift is told to those who could sign it and are cleared for every
                # version, at those labels, and names the document; not as a policy change.
                reach = notify_events.document_lift_requested(
                    self._c, request_id=record.id,
                    document_id=(payload or {}).get("document_id"),
                    justification=record.justification, actor_id=requested_by,
                    element_classification=element_classification,
                    element_compartments=element_compartments)
            else:
                reach = notify_events.global_approval_requested(
                    self._c, request_id=record.id, operation=operation,
                    description=op.description,
                    permission=op.signer_permission,
                    requester_permission=op.permission,
                    actor_id=requested_by)
        except Exception:  # noqa: BLE001 - reported on the record, not raised
            log.exception("approval request %s was recorded but its "
                          "notification failed", record.id)
            reach = None
        return replace(record, approvers_notified=reach)

    def decide(self, request_id: UUID, *, decided_by: UUID, approve: bool,
               note: str | None = None) -> ApprovalRequest:
        """Approve or reject. The caller must already have checked that `decided_by` holds the
        operation's permission and a fresh second factor (see the module docstring).

        Self-approval is refused here as well as by the CHECK constraint: the constraint is the
        guarantee, this is the readable error.

        Three refusals are about the person rather than the request, and apply to approving only
        (refusing is the safe direction and is never blocked). Where the signer's permission is a
        different kind of person's (`approver_permission`), an account that also holds the
        requester's permission is not a second person: the first-run account holds both roles and
        could otherwise countersign what a second account it created proposed.
        `countersigner_seasoned` is the seven-day rule, in either direction.
        `signer_assignment_seasoned` is the case-assignment window (`relax_seasoning`). Each comes
        with a sentence saying who and when, and is written out of band: the refusal is the
        detection signal, and a caller's rollback must not take it.

        `decided_at` is the database's `now()`: the approval guard insists on it, because the ledger
        measures the seven-day window back from it and the API's clock is not the database's.
        """
        current = self.get(request_id)
        if current is None:
            raise ApprovalError("no such approval request")
        if current.state != PENDING:
            raise ApprovalError(
                f"this request is already {current.state.lower()}; a decision "
                "cannot be revisited, raise a new request")
        if current.is_expired():
            raise ApprovalError(
                "this request has expired; raise a new one so the approver is "
                "looking at current facts")
        if decided_by == current.requested_by:
            raise ApprovalError(
                "dual control means two distinct humans: you cannot approve "
                "your own request")
        op = OPERATIONS.get(current.operation)
        if approve and op is not None:
            self._refuse_unless_second_person(current, op, decided_by)

        # Guarded on the state we read, so a concurrent decision loses
        # rather than overwrites.
        row = self._c.execute(
            """UPDATE core.approval_request
                  SET state = %s, decided_by = %s, decided_at = now(),
                      decision_note = %s
                WHERE id = %s AND state = 'PENDING'
            RETURNING """ + _COLUMNS,
            (APPROVED if approve else REJECTED, decided_by,
             (note or "").strip() or None, request_id),
        ).fetchone()
        if row is None:
            raise ApprovalError("this request was decided by someone else first")
        record = _record(row)
        self._audit(record, "APPROVAL_GRANTED" if approve else "APPROVAL_REFUSED",
                    decided_by, {
                        "operation": record.operation,
                        "requested_by": str(record.requested_by),
                        "note": record.decision_note,
                    })
        # As in `request()`: the decision is committed, so a failure to tell the requester is a fact
        # on the record, not a 500 that says the decision was not made.
        told: bool | None = False
        try:
            if record.case_id is not None:
                told = notify_events.approval_decided(
                    self._c, case_id=record.case_id, request_id=record.id,
                    operation=record.operation, requested_by=record.requested_by,
                    approved=approve, note=record.decision_note,
                    actor_id=decided_by) is not None
            elif record.operation == LIFT_DOCUMENT:
                classification, labels = self._document_lift_labels(record.payload)
                told = notify_events.document_lift_decided(
                    self._c, request_id=record.id,
                    document_id=(record.payload or {}).get("document_id"),
                    requested_by=record.requested_by, approved=approve,
                    actor_id=decided_by, element_classification=classification,
                    element_compartments=frozenset(labels)) is not None
            else:
                told = notify_events.global_approval_decided(
                    self._c, request_id=record.id,
                    description=op.description if op else record.operation,
                    requested_by=record.requested_by, approved=approve,
                    actor_id=decided_by) is not None
        except Exception:  # noqa: BLE001 - reported on the record, not raised
            log.exception("approval decision on %s was recorded but its "
                          "notification failed", record.id)
            told = None
        return replace(record, requester_notified=told)

    def _document_lift_labels(self, payload) -> tuple[str, list[str]]:
        """The labels of every version of the document a lift names and of its source, as they stand, read
        on a system connection (the decider's row security would hide a version above them, which the
        decide route has refused already). RED when the payload names no document, failing closed."""
        from noctornal_api.db import SystemPurpose, system_connection
        from noctornal_api.retention import RetentionService

        try:
            document_id = UUID(str((payload or {})["document_id"]))
        except (KeyError, TypeError, ValueError, AttributeError):
            return "RED", []
        with system_connection(SystemPurpose.RETENTION, reuse=self._c) as sconn:
            classification, labels = RetentionService(sconn).document_chain_labels(
                document_id)
        return classification or "RED", labels

    def _refuse_unless_second_person(self, current: ApprovalRequest,
                                     op: Operation, decided_by: UUID) -> None:
        """The three person-level refusals of `decide`, each audited out of
        band as DUAL_CONTROL_COUNTERSIGN_REFUSED (DENIED)."""
        if (op.approver_permission is not None
                and holds_global_permission(self._c, decided_by, op.permission)):
            self._record_out_of_band(
                "DUAL_CONTROL_COUNTERSIGN_REFUSED", decided_by, current.id,
                current.case_id,
                {"reason": "countersigner_can_propose",
                 "operation": op.key, "holds": op.permission})
            raise ApprovalError(
                f"You can also propose this ({op.description.lower()}), so "
                f"your countersignature would be the same person twice. It "
                f"has to come from someone who holds {op.signer_permission} "
                f"and not {op.permission}.")
        if op.signer_assignment_seasoned and current.case_id is not None:
            self._refuse_unseasoned_assignment(current, op, decided_by)
        if not op.countersigner_seasoned:
            return
        block = countersign_block(
            self._c, decided_by, op.signer_permission,
            proposer_id=current.requested_by,
            proposer_permission=op.permission)
        if block is None:
            return
        self._record_out_of_band(
            "DUAL_CONTROL_COUNTERSIGN_REFUSED", decided_by, current.id,
            current.case_id,
            {"reason": "countersigner_seasoning", "operation": op.key,
             "event_action": block["action"],
             "event_at": block["at"].isoformat(),
             "event_by": str(block["by"]),
             "event_subject": str(block["subject"]),
             "may_sign_after": block["may_sign_after"].isoformat()})
        raise ApprovalError(countersign_block_sentence(
            block, days=seasoning_days(self._c)))

    def _refuse_unseasoned_assignment(self, current: ApprovalRequest,
                                      op: Operation, decided_by: UUID) -> None:
        """The approver must have held the signer's permission on the case for the window.

        Approving only, like the refusals above: nobody is kept from rejecting. Written out of band
        as DUAL_CONTROL_COUNTERSIGN_REFUSED with its own reason, so one query finds every refusal of
        a second person. With the window at 0 the rule is off and nothing here runs."""
        days = relax_seasoning_days()
        if not days:
            return
        block = assignment_block(self._c, decided_by, current.case_id,
                                 op.signer_permission, days=days)
        if block is None:
            return
        self._record_out_of_band(
            "DUAL_CONTROL_COUNTERSIGN_REFUSED", decided_by, current.id,
            current.case_id, _assignment_refusal_detail(op, block, days))
        raise ApprovalError(assignment_block_sentence(block, days=days))

    def refuse_unseasoned_spend(self, request: ApprovalRequest, *,
                                actor_id: UUID) -> None:
        """The same rule, asked again where a decided approval is spent and judged at `decided_at`:
        was the second person seasoned when they signed.

        It closes what the decide route alone cannot: a window declared after the decision, and an
        assignment granted again or withdrawn between the decision and the spend. Raises
        `ApprovalError` with the sentence after recording it out of band as
        DUAL_CONTROL_APPLY_REFUSED, so call it before the transaction that spends the approval (the
        module's out-of-band rule). Silent for an operation the rule does not cover, for a request
        not yet decided, and with the window at 0.

        `actor_id` is whoever is spending it: the row is about that person's attempt, and the
        requester is not always the one who presents the approval. Naming the requester would
        attribute an act to someone who did not take it, and since migration 0150 the database
        refuses a row that names a user other than the one the connection is bound to. The requester
        stays in the detail."""
        op = OPERATIONS.get(request.operation)
        if (op is None or not op.signer_assignment_seasoned
                or request.case_id is None or request.decided_by is None
                or request.decided_at is None):
            return
        days = relax_seasoning_days()
        if not days:
            return
        block = assignment_block(self._c, request.decided_by, request.case_id,
                                 op.signer_permission, days=days,
                                 as_of=request.decided_at)
        if block is None:
            return
        self._record_out_of_band(
            "DUAL_CONTROL_APPLY_REFUSED", actor_id, request.id,
            request.case_id,
            {**_assignment_refusal_detail(op, block, days),
             "requested_by": str(request.requested_by)})
        raise ApprovalError(assignment_block_sentence(
            block, days=days, decided_at=request.decided_at))

    def signer_block_for(self, request: ApprovalRequest,
                         viewer_id: UUID) -> dict | None:
        """What stops `viewer_id` approving a waiting request yet, for the listing to say before
        they try: the sentence and the instant they become eligible (None when they hold nothing
        that would ever qualify). None when nothing stops them, when the rule does not cover the
        operation, and for the requester, whom the self-approval refusal already answers."""
        op = OPERATIONS.get(request.operation)
        if (op is None or not op.signer_assignment_seasoned
                or request.case_id is None or request.state != PENDING
                or request.is_expired() or viewer_id == request.requested_by):
            return None
        days = relax_seasoning_days()
        if not days:
            return None
        block = assignment_block(self._c, viewer_id, request.case_id,
                                 op.signer_permission, days=days)
        if block is None:
            return None
        return {"reason": assignment_block_sentence(block, days=days),
                "may_sign_after": block.get("may_sign_after")}

    def withdraw(self, request_id: UUID, *, actor_id: UUID,
                 scope: str | None = None,
                 case_id: UUID | None = None) -> ApprovalRequest:
        """The requester changing their mind. Not a decision: a withdrawn request never had one, and
        the distinction matters when reading the history back.

        `scope` binds the withdrawal to the route it came through: "global" matches only a
        deployment-wide request, and "case" only a request raised in `case_id`, so a requester who
        has lost access to one case cannot withdraw its request through a case they still hold. None
        keeps the unscoped form for callers inside the service layer."""
        where = ""
        params: list = [WITHDRAWN, request_id, actor_id]
        if scope == "global":
            where = " AND case_id IS NULL"
        elif scope == "case":
            where = " AND case_id IS NOT NULL AND case_id = %s"
            params.append(case_id)
        elif scope is not None:
            raise ApprovalError(f"unknown scope {scope!r}")
        row = self._c.execute(
            """UPDATE core.approval_request
                  SET state = %s
                WHERE id = %s AND state = 'PENDING' AND requested_by = %s"""
            + where + " RETURNING " + _COLUMNS,
            tuple(params),
        ).fetchone()
        if row is None:
            raise ApprovalError(
                "no pending request of yours with that id")
        record = _record(row)
        self._audit(record, "APPROVAL_WITHDRAWN", actor_id,
                    {"operation": record.operation})
        return record

    def consume(self, request_id: UUID, *, actor_id: UUID, operation: str,
                case_id: UUID | None, payload: dict) -> ApprovalRequest:
        """Spend an approval on the operation it authorises.

        Call this INSIDE the transaction that performs the operation. If the two are not atomic, a
        failure between them either burns an approval without doing the work (annoying) or does the
        work without burning the approval (the control becomes reusable, which is the bad one).

        Every condition is in the WHERE clause rather than checked first, so the whole thing is one
        atomic compare-and-set: two concurrent attempts cannot both find the request APPROVED.
        """
        digest = payload_hash(operation, case_id, payload)
        row = self._c.execute(
            """UPDATE core.approval_request
                  SET state = %s, consumed_at = now()
                WHERE id = %s
                  AND state = 'APPROVED'
                  AND expires_at > now()
                  AND requested_by = %s
                  AND operation = %s
                  AND case_id IS NOT DISTINCT FROM %s
                  AND payload_hash = %s
            RETURNING """ + _COLUMNS,
            (CONSUMED, request_id, actor_id, operation, case_id, digest),
        ).fetchone()
        if row is None:
            # One message for every failure mode, deliberately: which condition failed would tell a
            # caller whether a request id exists, who raised it and whether an approval is
            # outstanding, and the legitimate caller can see all of that in the approvals list
            # anyway.
            raise self._explain_consume_failure(request_id, actor_id, operation,
                                                case_id, digest)
        record = _record(row)
        self._audit(record, "APPROVAL_CONSUMED", actor_id, {
            "operation": record.operation,
            "approved_by": str(record.decided_by),
        })
        return record

    def attach_result(self, request_id: UUID, result_ref: UUID) -> None:
        """Join the approval to what it produced. Best effort and separate from `consume`, so a
        failure to record the link can never roll back the operation itself.

        Failures are caught and logged: the approval guard refuses a second `result_ref`, and a
        refused convenience join raised after the operation succeeded would answer 500 for an
        operation that was done."""
        try:
            self._c.execute(
                "UPDATE core.approval_request SET result_ref = %s WHERE id = %s",
                (result_ref, request_id))
        except psycopg.Error:
            log.exception("could not record the result of approval %s",
                          request_id)

    # -- reads ------------------------------------------------------------

    def get(self, request_id: UUID) -> ApprovalRequest | None:
        row = self._c.execute(
            f"SELECT {_COLUMNS} FROM core.approval_request WHERE id = %s",
            (request_id,)).fetchone()
        return _record(row) if row else None

    def list_for_case(self, case_id: UUID, *, state: str | None = None,
                      limit: int = 100) -> list[ApprovalRequest]:
        if state is None:
            rows = self._c.execute(
                f"""SELECT {_COLUMNS} FROM core.approval_request
                     WHERE case_id = %s ORDER BY requested_at DESC LIMIT %s""",
                (case_id, limit)).fetchall()
        else:
            rows = self._c.execute(
                f"""SELECT {_COLUMNS} FROM core.approval_request
                     WHERE case_id = %s AND state = %s
                     ORDER BY requested_at DESC LIMIT %s""",
                (case_id, state, limit)).fetchall()
        return [_record(r) for r in rows]

    def awaiting_signature(self, user_id: UUID, *, clearance: str,
                           compartments: frozenset[str]) -> dict[str, int]:
        """Undecided, unexpired requests this person could sign, per case.

        This is the set the decide route would accept a signature from, as far as roles go: not the
        requester, and a live assignment on the case whose role carries the operation's own
        permission (the same join `notify_events.approval_requested` uses to choose whom to tell).
        Only over cases whose labels the person dominates; the step-up half is checked when they
        sign. Case operations only, with the signer's permission; the deployment-wide ones are
        `awaiting_global_signature`.

        A merge request is the signer's to count only when they may see both of its entities, as the
        listing shows it. A hold lift only when they hold `retention.manage` through a global role as
        well, which the decide route asks of them, and are cleared for what it releases: the exhibit
        it names, or for a case's lift everything the case's hold governs (`_case_lifts_covered`). An early
        purge only when they are cleared for every exhibit it names, and for nobody when its payload names
        none or carries an id that is not one, as the listing hides it."""
        pairs = [(k, op.signer_permission) for k, op in OPERATIONS.items()
                 if op.scope == "case" and k != LIFT_CASE]
        within = """.classification <= %(clearance)s::core.tlp
                    AND {a}.compartments <@ %(held)s::text[]"""
        rows = self._c.execute(
            """SELECT r.case_id, count(DISTINCT r.id)
                 FROM core.approval_request r
                 JOIN core."case" c ON c.id = r.case_id
                  AND c""" + within.format(a="c") + """
                 JOIN unnest(%(ops)s::text[], %(perms)s::text[]) AS o(operation, permission)
                   ON o.operation = r.operation
                 JOIN iam.case_assignment ca
                   ON ca.case_id = r.case_id AND ca.user_id = %(user)s
                  AND (ca.expires_at IS NULL OR ca.expires_at > now())
                 JOIN iam.role_permission rp
                   ON rp.role_key = ca.role_key
                  AND rp.permission_key = o.permission
                WHERE r.state = 'PENDING' AND r.expires_at > now()
                  AND r.requested_by <> %(user)s
                  AND (r.operation <> 'node.merge' OR (
                       EXISTS (SELECT 1 FROM core.node n
                                WHERE n.id = """ + _PAYLOAD_UUID.format(key="source_node_id") + """
                                  AND n.case_id = r.case_id
                                  AND n""" + within.format(a="n") + """)
                   AND EXISTS (SELECT 1 FROM core.node n
                                WHERE n.id = """ + _PAYLOAD_UUID.format(key="target_node_id") + """
                                  AND n.case_id = r.case_id
                                  AND n""" + within.format(a="n") + """)))
                  AND (r.operation <> %(lift_exhibit)s OR (
                       EXISTS (SELECT 1 FROM iam.element_facts('evidence', """
            + _PAYLOAD_UUID.format(key="evidence_id") + """) f
                                WHERE f.case_id = r.case_id
                                  AND f""" + within.format(a="f") + """)
                   AND EXISTS (SELECT 1 FROM iam.user_role gur
                                 JOIN iam.role_permission grp
                                   ON grp.role_key = gur.role_key
                                WHERE gur.user_id = %(user)s
                                  AND grp.permission_key = 'retention.manage')))
                  AND (r.operation <> %(purge)s OR (
                       jsonb_array_length(""" + _PURGE_IDS + """) > 0
                   AND NOT EXISTS (
                       SELECT 1 FROM jsonb_array_elements_text(""" + _PURGE_IDS + """) x(id)
                        WHERE NOT EXISTS (
                              SELECT 1 FROM iam.element_facts('evidence',
                                       CASE WHEN x.id ~* '""" + _UUID_TEXT + """'
                                            THEN x.id::uuid END) f
                               WHERE f.case_id = r.case_id
                                 AND f""" + within.format(a="f") + """))))
                GROUP BY r.case_id""",
            {"clearance": clearance, "held": sorted(compartments),
             "ops": [p[0] for p in pairs], "perms": [p[1] for p in pairs],
             "user": user_id, "lift_exhibit": LIFT_EXHIBIT,
             "purge": "evidence.purge"},
        ).fetchall()
        counts = {str(r[0]): r[1] for r in rows}
        for case_id, n in self._case_lifts_covered(user_id, clearance, compartments):
            counts[str(case_id)] = counts.get(str(case_id), 0) + n
        return counts

    def _case_lifts_covered(self, user_id: UUID, clearance: str,
                            compartments: frozenset[str]) -> list[tuple[UUID, int]]:
        """(case, waiting case-hold lifts) this person could sign, by role, the global verb and their
        cover of everything the case's hold governs. The cover is asked on a system connection: on the
        caller's own, row security would hide exactly the material above them and every case would look
        covered. Their own labels judge both the case's material and the documents it cites, so a grant
        scoped to the case only ever leaves a request out of the count."""
        rows = self._c.execute(
            """SELECT r.case_id, count(DISTINCT r.id)
                 FROM core.approval_request r
                 JOIN core."case" c ON c.id = r.case_id
                  AND c.classification <= %(clearance)s::core.tlp
                  AND c.compartments <@ %(held)s::text[]
                 JOIN iam.case_assignment ca
                   ON ca.case_id = r.case_id AND ca.user_id = %(user)s
                  AND (ca.expires_at IS NULL OR ca.expires_at > now())
                 JOIN iam.role_permission rp
                   ON rp.role_key = ca.role_key AND rp.permission_key = %(perm)s
                WHERE r.operation = %(op)s AND r.state = 'PENDING'
                  AND r.expires_at > now() AND r.requested_by <> %(user)s
                  AND EXISTS (SELECT 1 FROM iam.user_role gur
                                JOIN iam.role_permission grp ON grp.role_key = gur.role_key
                               WHERE gur.user_id = %(user)s
                                 AND grp.permission_key = %(perm)s)
                GROUP BY r.case_id""",
            {"clearance": clearance, "held": sorted(compartments), "user": user_id,
             "op": LIFT_CASE, "perm": OPERATIONS[LIFT_CASE].signer_permission},
        ).fetchall()
        if not rows:
            return []
        from noctornal_api.db import SystemPurpose, system_connection
        from noctornal_api.retention import RetentionService

        ceiling = (clearance, sorted(compartments))
        with system_connection(SystemPurpose.RETENTION, reuse=self._c) as sconn:
            judge = RetentionService(sconn)
            return [(case_id, n) for case_id, n in rows
                    if judge.ceiling_covers(case_id, ceiling, ceiling)]

    # Deployment-wide requests. Explicit about `case_id IS NULL` in every statement and kept apart
    # from the case reads above, so the row-level security (docs/00 decision 76) can see exactly
    # which reads need a pending global request visible to its would-be signer.

    def awaiting_global_signature(self, user_id: UUID) -> int:
        """Undecided, unexpired deployment-wide requests this person could
        sign: not the requester, and an eligible signer of that operation
        (`eligible_signers_sql`). A request they are blocked from
        countersigning by the seven-day rule still counts: they may refuse
        it. A document hold's lift is not counted: it is the Two-person
        changes figure, and a lift is signed where the hold is."""
        ops = [op for op in OPERATIONS.values()
               if op.scope == "global" and op.key not in LIFT_OPERATIONS]
        total = 0
        for op in ops:
            total += self._c.execute(
                """SELECT count(*) FROM core.approval_request r
                     JOIN iam.app_user u ON u.id = %(user)s
                    WHERE r.case_id IS NULL AND r.operation = %(operation)s
                      AND r.state = 'PENDING' AND r.expires_at > now()
                      AND r.requested_by <> %(user)s
                      AND """ + eligible_signers_sql("u"),
                {"user": user_id, "operation": op.key,
                 "signer": op.signer_permission,
                 "requester": op.permission}).fetchone()[0]
        return total

    def list_global(self, operations: list[str], *, state: str | None = None,
                    limit: int = 100) -> list[ApprovalRequest]:
        """Deployment-wide requests for `operations`, newest first. `state`
        None is every state; "OPEN" is what can still move: PENDING, or
        APPROVED and not yet spent."""
        if not operations:
            return []
        if state is None:
            rows = self._c.execute(
                f"""SELECT {_COLUMNS} FROM core.approval_request
                     WHERE case_id IS NULL AND operation = ANY(%s)
                     ORDER BY requested_at DESC LIMIT %s""",
                (operations, limit)).fetchall()
        elif state == "OPEN":
            rows = self._c.execute(
                f"""SELECT {_COLUMNS} FROM core.approval_request
                     WHERE case_id IS NULL AND operation = ANY(%s)
                       AND (state = 'PENDING'
                            OR (state = 'APPROVED' AND consumed_at IS NULL))
                     ORDER BY requested_at DESC LIMIT %s""",
                (operations, limit)).fetchall()
        else:
            rows = self._c.execute(
                f"""SELECT {_COLUMNS} FROM core.approval_request
                     WHERE case_id IS NULL AND operation = ANY(%s)
                       AND state = %s
                     ORDER BY requested_at DESC LIMIT %s""",
                (operations, state, limit)).fetchall()
        return [_record(r) for r in rows]

    # -- internals --------------------------------------------------------

    def _operation(self, key: str) -> Operation:
        try:
            return OPERATIONS[key]
        except KeyError:
            raise ApprovalError(
                f"unknown operation {key!r}; four-eyes operations are "
                f"registered in approvals.OPERATIONS") from None

    def _explain_consume_failure(self, request_id, actor_id, operation,
                                 case_id, digest) -> ApprovalError:
        """One message out, a specific reason in the log.

        The caller gets a single uninformative refusal so a failed consume is not an oracle for
        whether an approval exists; the server-side audit row says which condition failed, the
        difference between "somebody tried to replay an approval" and "somebody's approval timed
        out".

        The row is written on its own connection. Both production callers (the dual-control merge
        endpoint and the out-of-schedule evidence purge) call `consume()` inside
        `with conn.transaction():` and catch `ApprovalError` outside it, so a row inserted on the
        same connection would be rolled back by the very exception it explains and replay attempts
        would leave no trace. A second connection is the technique `collection.py` uses to keep a
        RUNNING row alive across an unwind. If it cannot be opened the refusal still stands: failing
        to record an attempt must never become a way to make the attempt succeed.
        """
        row = self._c.execute(
            """SELECT state, requested_by, operation, case_id, payload_hash,
                      expires_at <= now()
                 FROM core.approval_request WHERE id = %s""",
            (request_id,)).fetchone()
        if row is None:
            reason = "no_such_request"
        elif row[0] != APPROVED:
            reason = f"state_{row[0].lower()}"
        elif row[5]:
            reason = "expired"
        elif row[1] != actor_id:
            reason = "not_the_requester"
        elif row[2] != operation or row[3] != case_id:
            reason = "wrong_operation_or_case"
        elif bytes(row[4]) != digest:
            # The interesting one: an approval granted for parameters that
            # are not the parameters now being executed.
            reason = "payload_mismatch"
        else:
            reason = "unknown"
        self._audit_refusal_out_of_band(request_id, actor_id, operation,
                                        case_id, reason)
        return ApprovalError(
            "this approval cannot be used for this operation: it may have "
            "expired, already been used, belong to someone else, or have "
            "been granted for different parameters")

    def _audit_refusal_out_of_band(self, request_id, actor_id, operation,
                                   case_id, reason: str) -> None:
        """Record the refusal on a connection the caller cannot roll back.

        See `_explain_consume_failure` for why. The chaining trigger owns
        `prev_hash`/`row_hash`, so a row written here links into the same
        chain as every other event -- there is no second ledger.
        """
        self._record_out_of_band(
            "APPROVAL_CONSUME_REFUSED", actor_id, request_id, case_id,
            {"reason": reason, "operation": operation})

    def _record_out_of_band(self, action: str, actor_id, request_id,
                            case_id, detail: dict) -> None:
        """A DENIED audit row about an approval request, written where the caller's rollback cannot
        take it."""
        record_out_of_band(self._c, action=action, actor_id=actor_id,
                           object_type="approval_request",
                           object_id=request_id, case_id=case_id,
                           detail=detail)

    def _audit(self, record: ApprovalRequest, action: str, actor_id: UUID,
               detail: dict) -> None:
        self._c.execute(
            """INSERT INTO audit.event
                   (actor_id, actor_kind, action, object_type, object_id,
                    case_id, detail)
               VALUES (%s, 'USER', %s, 'approval_request', %s, %s, %s)""",
            (actor_id, action, record.id, record.case_id, Json(detail)))


_COLUMNS = ("id, case_id, operation, payload, justification, requested_by, "
            "requested_at, expires_at, state, decided_by, decided_at, "
            "decision_note, consumed_at, result_ref")


def _record(r) -> ApprovalRequest:
    return ApprovalRequest(
        id=r[0], case_id=r[1], operation=r[2], payload=r[3],
        justification=r[4], requested_by=r[5], requested_at=r[6],
        expires_at=r[7], state=r[8], decided_by=r[9], decided_at=r[10],
        decision_note=r[11], consumed_at=r[12], result_ref=r[13],
    )


def case_requires_dual_control(conn: psycopg.Connection, case_id: UUID,
                               operation: str) -> bool:
    """Whether `operation` needs a second signature in this case.

    The deployment's mode decides first: ALWAYS answers True for every case. Under PER_CASE the
    case's own switch answers, read through one literal statement per operation. The irreversible
    operations docs/05 names have one mode, ALWAYS, because no version of "delete the case" is worth
    doing with one signature."""
    if policy_mode(conn, operation) == "ALWAYS":
        return True
    statement = _PER_CASE_READ.get(operation)
    if statement is None:
        return True
    row = conn.execute(statement, (case_id,)).fetchone()
    # A case the read cannot find requires the second signature. The gate runs first and 404s a case
    # that does not exist, but under row-level security this branch is reachable whenever the gate
    # and the policy disagree, and a two-person control must fail closed then, not switch itself
    # off.
    if row is None:
        return True
    return bool(row[0])


#: The advisory lock `audit.chain_hash` takes on every audit insert, as
#: pg_locks shows a bigint key: the high half in classid, the low half in
#: objid, objsubid 1.
_HOLDS_CHAIN_LOCK = """
    WITH k AS (SELECT hashtextextended('audit.event.chain', 0) AS v)
    SELECT EXISTS (
      SELECT 1 FROM pg_locks l, k
       WHERE l.locktype = 'advisory' AND l.pid = pg_backend_pid()
         AND l.granted AND l.objsubid = 1
         AND l.classid = ((k.v >> 32) & 4294967295)::oid
         AND l.objid = (k.v & 4294967295)::oid)"""

#: How long the side connection waits for the audit chain before giving
#: up and logging: a future caller that breaks the rule fails one request
#: instead of freezing every audited action in the deployment.
_SIDE_LOCK_TIMEOUT = "5s"


def holds_audit_chain_lock(conn: psycopg.Connection) -> bool:
    """Whether `conn` has an open transaction that has already written an
    audit row, and so holds the chain lock until it ends."""
    if conn.info.transaction_status != psycopg.pq.TransactionStatus.INTRANS:
        return False
    return bool(conn.execute(_HOLDS_CHAIN_LOCK).fetchone()[0])


def _claims(actor_id, detail: dict):
    """The attributions `record_out_of_band` tries, in order: as asked, then, when the database will
    not vouch for the actor, the same row demoted as `audit.pin_attribution()` demotes a claim
    nobody can verify (0150): no actor, the claim kept in `detail.unverified_actor_id`. A refusal
    row is the record that an attempt was made, and a writer that named the wrong person is no
    reason to lose it."""
    yield actor_id, detail
    if actor_id is not None:
        yield None, {**detail, "unverified_actor_id": str(actor_id)}


def _write_first_vouched(claims, write, action: str, object_id) -> None:
    """Call `write(claim)` for each claim until one is accepted. Only the
    database's refusal to attribute the row (insufficient_privilege, from the
    audit trigger) moves on to the next claim; the last claim's refusal and
    every other error are the caller's to log."""
    for number, claim in enumerate(claims):
        try:
            write(claim)
            return
        except psycopg.errors.InsufficientPrivilege:
            if number == len(claims) - 1:
                raise
            log.warning(
                "%s for %s names a user its connection is not bound to; "
                "recording it without an actor", action, object_id)


def record_out_of_band(conn: psycopg.Connection, *, action: str, actor_id,
                       object_type: str, object_id, case_id,
                       detail: dict) -> None:
    """Write one DENIED audit row that the caller's rollback cannot take.

    On a second connection, unless `conn` holds the audit chain lock (see the module docstring):
    then a second connection would wait on this very caller, so the row goes on `conn` and a warning
    says it will not survive that caller's rollback. Never raises: the refusal the row records
    stands whether or not it is recorded, and losing the record of an attempt must never become a
    way to make the attempt succeed.

    A request-role connection is bound to one user, and since 0150 the database refuses a row that
    names another. That refusal must not cost the row: it is written again without an actor and with
    the claim in the detail, as the database itself records a claim from a connection bound to
    nobody. On the caller's own connection each attempt runs in a savepoint, so a refused one does
    not abort the caller's transaction."""
    statement = """INSERT INTO audit.event
                       (actor_id, actor_kind, action, object_type, object_id,
                        case_id, outcome, detail)
                   VALUES (%s, 'USER', %s, %s, %s, %s, 'DENIED', %s)"""
    claims = list(_claims(actor_id, detail))

    def params(claim) -> tuple:
        who, body = claim
        return (who, action, object_type, object_id, case_id, Json(body))

    try:
        holding = holds_audit_chain_lock(conn)
    except psycopg.Error:
        log.exception("could not inspect the caller's locks before %s",
                      action)
        holding = False
    if holding:
        log.warning(
            "%s for %s written on the caller's connection: it already "
            "holds the audit chain, so the row goes with its transaction",
            action, object_id)

        def on_caller(claim) -> None:
            with conn.transaction():
                conn.execute(statement, params(claim))

        try:
            _write_first_vouched(claims, on_caller, action, object_id)
        except Exception:  # noqa: BLE001 - see the docstring
            log.exception("could not record %s for %s on the caller's "
                          "connection", action, object_id)
        return
    # A connection of the caller's own kind (0150): the request role for a request, the system role
    # for a system caller. An audit append needs nothing more.
    from noctornal_api.db import bind_like, connect_like

    def on_side_connection(claim) -> None:
        with connect_like(conn) as side:
            # Bound to the caller's own session, so the database can verify the actor this row
            # names; otherwise the audit trigger demotes it to an unverified claim in detail (0150).
            bind_like(side, conn)
            side.execute("SELECT set_config('lock_timeout', %s, false)",
                         (_SIDE_LOCK_TIMEOUT,))
            side.execute(statement, params(claim))

    try:
        _write_first_vouched(claims, on_side_connection, action, object_id)
    except psycopg.errors.LockNotAvailable:
        log.exception("%s for %s was not recorded: the audit chain stayed "
                      "locked for %s", action, object_id, _SIDE_LOCK_TIMEOUT)
    except Exception:  # noqa: BLE001 - see the docstring
        log.exception("could not record %s for %s", action, object_id)
