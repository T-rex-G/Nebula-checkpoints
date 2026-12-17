-- NX-5 closure (ADR-113 §9): a scan's steps and the changes that end what
-- they stand on are ordered, never interleaved; and what the broker released
-- of a scan's source is told apart from what it reserved.
--
-- Additive: one function, two triggers, new columns with defaults and their
-- checks. No row, grant, policy or earlier object changes; nothing here needs
-- a role to hold more than it holds (ADR-111 §4).

-- 1. A principal's standing.
--
-- The asset store reads a scan's requester (its status and its membership)
-- at every step and at publication, in the transaction that then reads
-- source or publishes. It holds SELECT on the identity tables and no more,
-- and a row lock there would need UPDATE. It takes instead, before that read,
-- a transaction-level advisory lock named by the principal, shared; every
-- change of that standing takes the same lock exclusively, here, whichever
-- role makes it. So a change that committed first is what the step reads,
-- and a step that read first commits before the change lands. A TRUNCATE of
-- the membership (the owner's alone, 036) takes no lock per principal: it is
-- an operator's act on the whole table, not a change the service makes.
CREATE FUNCTION nv_principal_standing_lock() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  PERFORM pg_advisory_xact_lock(hashtext('nv.principal-standing'), hashtext(OLD.principal_id::text));
  IF TG_OP = 'DELETE' THEN
    RETURN OLD;
  END IF;
  RETURN NEW;
END $$;
-- It reads the schema's own objects whatever the session's search path says,
-- as 035 and 036 made every earlier one do.
DO $pin$
BEGIN
  EXECUTE format('ALTER FUNCTION %s SET search_path = %I, pg_temp', 'nv_principal_standing_lock()'::regprocedure, current_schema());
END $pin$;
CREATE TRIGGER nv_identity_principals_standing BEFORE UPDATE OF status ON nv_identity_principals
  FOR EACH ROW WHEN (OLD.status IS DISTINCT FROM NEW.status) EXECUTE FUNCTION nv_principal_standing_lock();
CREATE TRIGGER nv_account_workspace_members_standing BEFORE DELETE ON nv_account_workspace_members
  FOR EACH ROW EXECUTE FUNCTION nv_principal_standing_lock();

-- 2. What the broker released of a scan's source.
--
-- `served` (039) is set when a read is reserved: the blob is in the recorded
-- tree and within the budget, and its listed size is charged before GitHub
-- is asked. It says nothing of what came back. `delivery` says that, in the
-- transaction that follows the answer: `released` when the bytes are the
-- blob asked for (git's object id over them is its sha), are text of its
-- listed size, and the scan's authority, standing, lease and cancellation
-- still allowed them then; `not_text`, `too_large` or `unavailable`
-- otherwise, none of them source the worker was given. A release is of one
-- attempt (`released_attempt`, the scan's `attempts` when it was released):
-- a worker that claims the scan again has been given nothing yet, and its
-- publication is held to its own releases. Within an attempt a released
-- path stays released; a reserved path with no delivery was asked for and
-- never answered (the worker or its lease went first). The release counts
-- are the current attempt's (a claim starts them again) and sit beside the
-- reservation counts (`files_served`, `bytes_served`), which are the
-- scan's: the budget bounds them across attempts and nothing refunds them.
ALTER TABLE nv_code_scan_files
  ADD COLUMN delivery text CHECK (delivery IN ('released', 'not_text', 'too_large', 'unavailable')),
  ADD COLUMN released_attempt integer CHECK (released_attempt >= 1),
  ADD CONSTRAINT nv_code_scan_files_delivery_reserved CHECK (delivery IS NULL OR served),
  ADD CONSTRAINT nv_code_scan_files_released_attempt CHECK ((delivery = 'released') = (released_attempt IS NOT NULL));
ALTER TABLE nv_code_scans
  ADD COLUMN files_released integer NOT NULL DEFAULT 0,
  ADD COLUMN bytes_released bigint NOT NULL DEFAULT 0,
  ADD CONSTRAINT nv_code_scans_released_within_reserved
    CHECK (files_released BETWEEN 0 AND files_served AND bytes_released BETWEEN 0 AND bytes_served);
COMMENT ON COLUMN nv_code_scan_files.served IS
  'Reserved: in the recorded tree, within the budget, its listed size charged before the read. Not that it was released (delivery).';
COMMENT ON COLUMN nv_code_scans.files_served IS
  'Distinct blobs reserved against the budget; nothing refunds a reservation.';
COMMENT ON COLUMN nv_code_scans.bytes_served IS
  'Listed bytes charged against the budget, once per reserved read; nothing refunds a reservation.';
