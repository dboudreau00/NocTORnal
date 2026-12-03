"""A PGP check compares a Matrix localpart as written (independent review, 2026-12-03).

## Why

`comms._normalise_mxid` folds a Matrix ID's server name and keeps its localpart as it was seen, because
historical homeservers kept capitals: `@Alice:example.org` and `@alice:example.org` can be two accounts.
The two verification triggers compared the value a check confirms, and the binding's identifier against
a contact block's SELF line, with `lower()` on both sides, so a VERIFIED row for `@Alice:example.org`
could stand on a block and a signature that named only `@alice:example.org`. The service had the same
comparisons and is fixed beside this revision (`pgp._same_identifier`, `pgp._payload_contains`).

## What

1. `comms.identifier_fold(text)`: the one comparison form of a channel identifier for these checks. A
   value shaped as a Matrix ID (`@localpart:server`, `mxid_norm`'s own test) keeps its localpart and
   lowercases the rest; any other value is lowercased, as before.
2. `comms.pgp_verification_confirms_its_binding()` (0037) and `comms.pgp_verification_is_attributed()`
   (0089) compare through it. Everything else in each is the earlier text; both stay SECURITY DEFINER
   with the search path 0122 pinned, and `CREATE OR REPLACE` keeps their triggers.

No row is rewritten. A CONFIRMED Matrix binding upgraded before this revision on a block or a text naming
another case of its localpart is found by comparing `confirms_value` with `durable_value` on its
verification rows.

## Downgrade

Restores 0037's and 0089's comparisons and drops the function.
"""
from alembic import op

revision = "0203"
down_revision = "0202"
branch_labels = None
depends_on = None

#: 0122's pin for these trigger functions (`pinned_path(None)`).
_DEFINER = "SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp"

FOLD_SQL = """
CREATE FUNCTION comms.identifier_fold(v text) RETURNS text
  LANGUAGE sql IMMUTABLE PARALLEL SAFE
  RETURN CASE
    WHEN v LIKE '@%' AND strpos(v, ':') > 0
      THEN split_part(v, ':', 1) || ':' || lower(substr(v, strpos(v, ':') + 1))
    ELSE lower(v)
  END;

COMMENT ON FUNCTION comms.identifier_fold(text) IS
  'How a PGP check compares a channel identifier: case-blind, except the '
  'localpart of a Matrix ID, which is case-sensitive (two accounts may '
  'differ only by case). The service applies the same rule (pgp.py).';
"""


def _confirms(compare: str) -> str:
    return f"""
CREATE OR REPLACE FUNCTION comms.pgp_verification_confirms_its_binding()
RETURNS trigger LANGUAGE plpgsql {_DEFINER} AS $$
DECLARE
  bound text;
BEGIN
  IF NEW.outcome <> 'VERIFIED' OR NEW.channel_binding_id IS NULL THEN
    RETURN NEW;
  END IF;
  SELECT durable_value INTO bound
    FROM comms.channel_binding WHERE id = NEW.channel_binding_id;
  -- A binding with no durable value has nothing a signature could
  -- confirm; upgrading it would assert control of an identifier this
  -- system has declined to index.
  IF bound IS NULL THEN
    RAISE EXCEPTION 'invariant: cannot confirm a binding that has no '
                    'durable value (verification %)', NEW.id;
  END IF;
  IF NEW.confirms_value IS NULL OR {compare} THEN
    RAISE EXCEPTION 'invariant: a VERIFIED row must confirm the binding''s '
                    'own identifier -- signature covers %, binding holds %',
                    coalesce(NEW.confirms_value, '(null)'), bound;
  END IF;
  RETURN NEW;
END $$;
"""


def _attributed(compare: str) -> str:
    return f"""
CREATE OR REPLACE FUNCTION comms.pgp_verification_is_attributed() RETURNS trigger
  LANGUAGE plpgsql {_DEFINER} AS $$
DECLARE
  cb_cls core.tlp;
  cb_comp text[];
  cb_identity uuid;
  cb_platform text;
  cb_durable text;
  b_cls core.tlp;
  b_comp text[];
  b_publisher uuid;
  a_cls core.tlp;
  a_comp text[];
BEGIN
  IF NEW.outcome <> 'VERIFIED' OR NEW.channel_binding_id IS NULL THEN
    RETURN NEW;
  END IF;
  IF NEW.contact_block_id IS NULL OR NEW.attribution IS NULL THEN
    RAISE EXCEPTION 'a check that confirms a binding cites the contact block that ties the key to the binding''s holder, and says how';
  END IF;
  SELECT classification, compartments, identity_node_id, platform_key,
         durable_value
    INTO cb_cls, cb_comp, cb_identity, cb_platform, cb_durable
    FROM comms.channel_binding WHERE id = NEW.channel_binding_id;
  SELECT classification, compartments, publisher_identity_node_id
    INTO b_cls, b_comp, b_publisher
    FROM comms.contact_block WHERE id = NEW.contact_block_id;
  IF b_cls > cb_cls OR NOT (b_comp <@ cb_comp) THEN
    RAISE EXCEPTION 'the cited contact block is filed above the binding it would confirm';
  END IF;
  IF NEW.pgp_key_id IS NOT NULL THEN
    SELECT a.classification, a.compartments INTO a_cls, a_comp
      FROM comms.pgp_key k
      JOIN comms.pgp_key_acquisition a ON a.id = k.acquisition_id
     WHERE k.id = NEW.pgp_key_id;
    IF a_cls > cb_cls OR NOT (a_comp <@ cb_comp) THEN
      RAISE EXCEPTION 'the key is filed above the binding it would confirm';
    END IF;
  END IF;
  IF NOT EXISTS (
       SELECT 1 FROM comms.contact_block_entry e
        WHERE e.block_id = NEW.contact_block_id
          AND e.role = 'SELF' AND e.selector_type = 'PGP_FPR'
          AND comms.pgp_fingerprint_norm(e.durable_value)
              IN (NEW.claimed_fingerprint,
                  coalesce(NEW.signing_primary_fingerprint,
                           NEW.claimed_fingerprint))) THEN
    RAISE EXCEPTION 'the cited contact block does not list the claimed fingerprint as its publisher''s own';
  END IF;
  IF b_publisher IS NOT NULL AND cb_identity IS NOT NULL
     AND b_publisher <> cb_identity THEN
    RAISE EXCEPTION 'the cited contact block''s publisher and the binding''s identity are different entities';
  END IF;
  IF NEW.attribution = 'SAME_IDENTITY' THEN
    IF b_publisher IS NULL OR cb_identity IS NULL OR b_publisher <> cb_identity THEN
      RAISE EXCEPTION 'SAME_IDENTITY needs the block''s publisher to be the binding''s identity';
    END IF;
  ELSIF NOT EXISTS (
       SELECT 1 FROM comms.contact_block_entry e
        WHERE e.block_id = NEW.contact_block_id AND e.role = 'SELF'
          AND e.platform_key = cb_platform
          AND {compare}) THEN
    RAISE EXCEPTION 'SAME_BLOCK needs the cited contact block to list the binding''s identifier as its publisher''s own';
  END IF;
  RETURN NEW;
END $$;
"""


#: Frozen text: a later revision that changes either function restates it.
UPGRADE_SQL = (
    FOLD_SQL
    + _confirms("comms.identifier_fold(NEW.confirms_value) <> comms.identifier_fold(bound)")
    + _attributed("comms.identifier_fold(e.durable_value) = comms.identifier_fold(cb_durable)"))

#: 0037's and 0089's comparisons.
DOWNGRADE_SQL = (
    _confirms("lower(NEW.confirms_value) <> lower(bound)")
    + _attributed("lower(e.durable_value) = lower(cb_durable)")
    + "\nDROP FUNCTION comms.identifier_fold(text);\n")


def run(sql: str) -> None:
    op.get_bind().connection.driver_connection.execute(sql)


def upgrade() -> None:
    run(UPGRADE_SQL)


def downgrade() -> None:
    run(DOWNGRADE_SQL)
