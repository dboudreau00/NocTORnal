"""A decision on an approval request is written only by the connection of the person who made it
(independent review of Beta 1.6c, 2026-12-03).

## What was wrong

The second signature that lifts a legal hold (decision 229) is the row `decided_by` names: the lift
spends the approval and judges the colleague it names, who never has to be present at the spend. 0074's
`core.guard_approval_request` fixed WHEN a decision is made (once, at the database's `now()`) and what
a request asks for, and bound nobody to the decision. The request role keeps UPDATE on
`core.approval_request` (0123's row policy admits a request in any case, or any deployment-wide
request, its caller may read), so a connection bound to the person who raised a lift request could
write `state = 'APPROVED', decided_by = <colleague>, decided_at = now()` itself, and the lift would be
spent on a signature the colleague never gave. The same row is the countersignature of a two-person
policy change, an early purge, a merge, a key lookup and an integration's activation.

No route does this: both decide routes pass the signed-in user, on the connection bound to that user. It
is SQL as the request role, an injection or a hand-written statement, and `audit.event` (0150) and
`core.evidence_custody` (0151) already answer the same question for their rows: what a connection may
NAME is the user it is bound to.

## What this changes

`core.guard_approval_request()` keeps everything 0074 enforces and adds one rule, on the transition that
records a decision (PENDING to APPROVED or REJECTED), for a caller row security filters:
`decided_by` must be `iam.rls_actor()`, the user the connection is bound to. Another user is refused, and
so is a connection bound to nobody: the request role can unbind itself with `set_config`, so an unbound
claim proves nothing. Unlike an audit row, a decision cannot be demoted to an unattributed one, because an
approval nobody signed is not an approval; and every honest writer is bound (`ApprovalService.decide`
runs on the request connection of the signer on both routes).

A caller that row security exempts (the schema owner, the system role, a superuser) is left as it was,
as 0150 leaves it: the suite and an operator's correction decide for anyone, and the owner can drop the
trigger anyway. What this does not stop is what docs/05 already names as the ceiling of every approval: a
process that holds the proofs of two live sessions, or the owner's credentials, can still sign in two
names. It stops one connection signing in a name it is not bound to.

The function keeps 0074's body and gains a pinned search path, so a temporary object cannot shadow a
catalog one while it asks who the caller is. It stays SECURITY INVOKER: `iam.rls_actor()` and
`iam.rls_caller_exempt()` read the session and the caller's role themselves. Every RAISE is one line.

## Downgrade

Restores 0074's function body, so the rows are untouched and the trigger keeps firing.
"""
from alembic import op

revision = "0201"
down_revision = "0200"
branch_labels = None
depends_on = None


def run(sql: str) -> None:
    op.get_bind().connection.driver_connection.execute(sql)


#: 0074's body, restated whole (frozen text). The one statement this revision adds is `_BINDING`, which
#: follows the decision's timestamp rule; the downgrade formats the same text without it.
_HEAD = """
CREATE OR REPLACE FUNCTION core.guard_approval_request() RETURNS trigger
{language} AS $f$
DECLARE
  deciding boolean;
  consuming boolean;
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.state IS DISTINCT FROM 'PENDING'
       OR NEW.decided_by IS NOT NULL OR NEW.decided_at IS NOT NULL
       OR NEW.decision_note IS NOT NULL OR NEW.consumed_at IS NOT NULL
       OR NEW.result_ref IS NOT NULL THEN
      RAISE EXCEPTION 'an approval request is created pending and undecided';
    END IF;
    RETURN NEW;
  END IF;

  IF (NEW.operation, NEW.case_id, NEW.payload, NEW.payload_hash,
      NEW.justification, NEW.requested_by)
     IS DISTINCT FROM
     (OLD.operation, OLD.case_id, OLD.payload, OLD.payload_hash,
      OLD.justification, OLD.requested_by) THEN
    RAISE EXCEPTION 'what an approval request asks for is fixed when it is raised: raise a new one';
  END IF;

  IF NEW.requested_at > OLD.requested_at OR NEW.expires_at > OLD.expires_at THEN
    RAISE EXCEPTION 'an approval request never gains time: raise a new one';
  END IF;

  IF NEW.state IS DISTINCT FROM OLD.state AND NOT (
       (OLD.state = 'PENDING' AND NEW.state IN ('APPROVED', 'REJECTED', 'WITHDRAWN'))
    OR (OLD.state = 'APPROVED' AND NEW.state = 'CONSUMED')) THEN
    RAISE EXCEPTION 'an approval request moves from pending to decided or withdrawn, and from approved to consumed, and never back';
  END IF;

  deciding := OLD.state = 'PENDING' AND NEW.state IN ('APPROVED', 'REJECTED');
  IF (NEW.decided_by, NEW.decided_at, NEW.decision_note)
     IS DISTINCT FROM (OLD.decided_by, OLD.decided_at, OLD.decision_note)
     AND NOT deciding THEN
    RAISE EXCEPTION 'a decision on an approval request is made once';
  END IF;
  IF deciding AND NEW.decided_at IS DISTINCT FROM now() THEN
    RAISE EXCEPTION 'a decision on an approval request is recorded at the time it is made';
  END IF;
{binding}
  consuming := OLD.state = 'APPROVED' AND NEW.state = 'CONSUMED';
  IF NEW.consumed_at IS DISTINCT FROM OLD.consumed_at AND NOT consuming THEN
    RAISE EXCEPTION 'an approval is spent once';
  END IF;
  IF consuming AND NEW.consumed_at IS DISTINCT FROM now() THEN
    RAISE EXCEPTION 'an approval is spent at the time it is used';
  END IF;

  IF NEW.result_ref IS DISTINCT FROM OLD.result_ref
     AND (OLD.result_ref IS NOT NULL OR NEW.state IS DISTINCT FROM 'CONSUMED') THEN
    RAISE EXCEPTION 'what an approval produced is recorded once, after it is spent';
  END IF;
  RETURN NEW;
END
$f$;
"""

_BINDING = """  IF deciding AND NOT iam.rls_caller_exempt()
     AND NEW.decided_by IS DISTINCT FROM iam.rls_actor() THEN
    RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE =
      'an approval request is decided by the connection of the person who decides it';
  END IF;
"""

_COMMENT = ("COMMENT ON FUNCTION core.guard_approval_request() IS "
            "'An approval request is inserted pending, what it asks for never changes, it is decided "
            "once at now() by the connection of the person who decides it, spent once at now(), and "
            "never gains time (migrations approval_request_frozen and "
            "approval_decision_bound_to_connection).';")

UPGRADE_SQL = (_HEAD.format(language="LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp", binding=_BINDING)
               + _COMMENT)

#: 0074's function as it left that revision: no search path, no binding, its own comment.
DOWNGRADE_SQL = (_HEAD.format(language="LANGUAGE plpgsql", binding="")
                 + "COMMENT ON FUNCTION core.guard_approval_request() IS "
                   "'An approval request is inserted pending, what it asks for never changes, "
                   "it is decided once at now(), spent once at now(), and never gains time "
                   "(migration approval_request_frozen, F9 2026-09-24).';")


def upgrade() -> None:
    run(UPGRADE_SQL)


def downgrade() -> None:
    run(DOWNGRADE_SQL)
