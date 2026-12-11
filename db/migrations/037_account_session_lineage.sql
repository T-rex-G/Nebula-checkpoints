-- 037: the lineage of an account session (ADR-102).
--
-- A logical session -- one sign-in of one provider session -- is confirmed
-- under a new value every so often, and each confirmation replaces the value
-- before it. The browser may still hold a replaced value: a tab whose cookie
-- was sent before another tab's confirmation reached it, a confirmation whose
-- answer was lost. Signing out with any value of the session must end it,
-- however many confirmations ago that value was replaced.
--
-- So every value carries the lineage of the logical session it belongs to,
-- and the session's row carries the same lineage. A confirmation keeps the
-- lineage and replaces the row; signing out finds the session by the lineage
-- any of its values carries. Nothing is kept per confirmation: a logical
-- session is one row however often it is confirmed, so there is no history
-- to bound and none to run out of. The lineage opens nothing: a session is
-- opened only by the digest of a whole value, as before.
--
-- A row written without a lineage -- by a release before this one, before
-- or after this migration -- is given one of its own, which no value
-- carries: its values are found by their digest, as that release finds them.
-- A row keeps the lineage it was written with.

ALTER TABLE nv_account_sessions
  ADD COLUMN lineage text NOT NULL
    DEFAULT replace(gen_random_uuid()::text || gen_random_uuid()::text, '-', '')
    CONSTRAINT nv_account_sessions_lineage_shape CHECK (lineage ~ '^[0-9a-f]{64}$');

CREATE INDEX nv_account_sessions_lineage_idx ON nv_account_sessions(lineage);

CREATE FUNCTION nv_account_sessions_lineage_kept() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'NV_ACCOUNT_SESSION_LINEAGE: a session keeps the lineage it was written with' USING ERRCODE = 'integrity_constraint_violation';
END $$;
CREATE TRIGGER nv_account_sessions_lineage BEFORE UPDATE OF lineage ON nv_account_sessions
  FOR EACH ROW WHEN (NEW.lineage IS DISTINCT FROM OLD.lineage) EXECUTE FUNCTION nv_account_sessions_lineage_kept();

-- The function reads the schema's own objects whatever the session's search
-- path says, as 035 and 036 made every earlier one do.
DO $pin$
BEGIN
  EXECUTE format('ALTER FUNCTION %s SET search_path = %I, pg_temp', 'nv_account_sessions_lineage_kept()'::regprocedure, current_schema());
END $pin$;
