"""A selector reparented, or an entity moved to another case, no longer sheds a label (independent review of
Beta 1.6c, 2026-12-03).

## Why

0184 holds the label columns of case material with `UPDATE OF` triggers, which fire only for a statement that
names the column. Two statements reached the same end without naming one.

A selector takes its owner's classification and compartments in `core.selector_labels_follow_owner` (0134),
a BEFORE trigger on `node_id` as well, and that trigger sorts after the two guards. `UPDATE core.selector SET
node_id = <a lower entity of the case>` therefore filed a RED or compartmented selector at the lower entity's
labels, and every reader cleared to them then read its raw and normalised value. The policy on the table is the
case alone (0134), so the request role passed.

An entity carries the compartments of its case by being in it, not in its own column: a reader of a case holds
the case's compartments (`iam.rls_cases`). The element policy accepts an update when both the old and the new
case are ones the caller holds, and `core.node` keeps table UPDATE for the request role, so `SET case_id =
<another case the caller is on>` moved an entity out of a compartmented case into a plain one, the entity's own
list empty, and its assertions and provenance stayed behind. No route moves an entity. A tie is held already:
`core.validate_edge_endpoints` refuses one whose ends are in another case.

The same statement works on every other table that carries a case and a case policy alone: the request role
holds UPDATE on `case_id` there and the policy's WITH CHECK accepts any case the caller is on. A selector in a
compartmented case moved to a plain one sheds the case's compartments as an entity does. Ten more tables
already freeze `case_id` in their own guards (the key and lookup records, the approval request, the lookup
ledger, the Jira link, the vectors), and `ingest.record` attaches once, from quarantine, which is the one
request-role write of a case there is (`IngestService.attach_record`).

## What

- `core.selector_labels_follow_owner()` is restated with one more rule: for a caller row security does not
  exempt (`iam.rls_caller_exempt()`), an UPDATE whose result is a lower classification or a list that no longer
  holds every compartment the row had is refused, whichever columns the statement named. Attributing a row to
  an entity at the same labels or above, letting it go (`node_id = NULL`, which leaves the labels) and the
  owner's and the system role's writes are as they were.
- `core.case_never_changed()` and a trigger `case_kept` on each table of `CASE_FIXED` refuse a change of
  `case_id` from one case to another (or to none) for a caller row security does not exempt. A row with no case
  may still be given one. No request-role path in `apps/api/src` writes `case_id` on these tables.

## Downgrade

Restores 0134's function and drops the triggers and the function this revision added. No row is written.
"""
from alembic import op

revision = "0202"
down_revision = "0201"
branch_labels = None
depends_on = None

#: Frozen text. 0134's body with the guard before the return.
UPGRADE_SQL = """
CREATE OR REPLACE FUNCTION core.selector_labels_follow_owner() RETURNS trigger
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  owner_class core.tlp;
  owner_comps text[];
BEGIN
  IF NEW.node_id IS NOT NULL THEN
    SELECT n.classification, n.compartments INTO owner_class, owner_comps
      FROM core.node n WHERE n.id = NEW.node_id;
    IF FOUND THEN
      NEW.classification := owner_class;
      NEW.compartments := owner_comps;
    END IF;
  END IF;
  IF TG_OP = 'UPDATE' AND NOT iam.rls_caller_exempt() THEN
    IF NEW.classification < OLD.classification THEN
      RAISE EXCEPTION '%: classification % may not be lowered to %',
        TG_TABLE_NAME, OLD.classification, NEW.classification
        USING ERRCODE = '42501';
    END IF;
    IF NOT (COALESCE(OLD.compartments, '{}') <@ COALESCE(NEW.compartments, '{}')) THEN
      RAISE EXCEPTION '%: compartments % may not be dropped (new %)',
        TG_TABLE_NAME, OLD.compartments, NEW.compartments
        USING ERRCODE = '42501';
    END IF;
  END IF;
  RETURN NEW;
END
$$;

CREATE FUNCTION core.case_never_changed() RETURNS trigger
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $fn$
BEGIN
  IF iam.rls_caller_exempt() THEN
    RETURN NEW;
  END IF;
  RAISE EXCEPTION '%: a row may not change case', TG_TABLE_NAME
    USING ERRCODE = '42501';
END $fn$;

COMMENT ON FUNCTION core.case_never_changed() IS
  'The request role never moves a row to another case: the compartments its first case carries are held by the case, and a second case may not carry them (0202).';
"""

#: Request-role-writable case material whose row policy accepts any case the caller is on and that has no
#: guard of its own on `case_id`. Held by `test_a_row_never_changes_case_pg.py`, which asks the catalog.
CASE_FIXED = (
    "core.node", "core.selector", "core.assumption", "core.hypothesis", "core.node_merge",
    "core.node_set", "core.tag", "analytics.projection", "collect.proposal", "collect.watch",
    "comms.channel_binding", "comms.contact_block", "comms.conversation",
    "comms.device_fingerprint", "comms.service_selector", "deception.call_record",
    "deception.capture", "deception.email_message", "lab.sample", "notify.case_route_block",
    "notify.notification",
)


def _triggers(downgrade: bool) -> str:
    out = []
    for table in CASE_FIXED:
        if downgrade:
            out.append(f"DROP TRIGGER case_kept ON {table};")
        else:
            out.append(
                f"CREATE TRIGGER case_kept BEFORE UPDATE ON {table} FOR EACH ROW "
                f"WHEN (OLD.case_id IS NOT NULL AND OLD.case_id IS DISTINCT FROM NEW.case_id) "
                f"EXECUTE FUNCTION core.case_never_changed();")
    return chr(10).join(out)



DOWNGRADE_SQL = """
DROP FUNCTION core.case_never_changed();

CREATE OR REPLACE FUNCTION core.selector_labels_follow_owner() RETURNS trigger
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  owner_class core.tlp;
  owner_comps text[];
BEGIN
  IF NEW.node_id IS NOT NULL THEN
    SELECT n.classification, n.compartments INTO owner_class, owner_comps
      FROM core.node n WHERE n.id = NEW.node_id;
    IF FOUND THEN
      NEW.classification := owner_class;
      NEW.compartments := owner_comps;
    END IF;
  END IF;
  RETURN NEW;
END
$$;
"""


def run(sql: str) -> None:
    op.get_bind().connection.driver_connection.execute(sql)


def upgrade() -> None:
    run(UPGRADE_SQL + _triggers(downgrade=False))


def downgrade() -> None:
    run(_triggers(downgrade=True) + DOWNGRADE_SQL)
