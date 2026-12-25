-- NX-7 (ADR-123): a connected repository is followed because its owner asked.
--
-- 1. A watch is what an owner approved for one repository: look when a push is
-- delivered, scan on a schedule, or both. It lasts ninety days at most. While
-- it stands an owner may change it or approve it for ninety days again: that is
-- the same row, so it forgets nothing of what it was told or has looked at. It
-- ends with the access it stands on, and selecting the repository again brings
-- none back. No repository has one before its owner asks: nobody is followed
-- silently.
--
-- The lower half of its columns is the plane's own: when it next looks at the
-- branch, the one look under way (by a digest, as a scan's lease), and what the
-- last found. A look is charged as it begins, so one that is lost with its
-- plane is already waited out.
CREATE TABLE nv_asset_watches (
  watch_id uuid PRIMARY KEY,
  workspace_id uuid NOT NULL,
  asset_id uuid NOT NULL,
  approved_by uuid NOT NULL REFERENCES nv_identity_principals(principal_id) ON DELETE RESTRICT,
  on_push boolean NOT NULL,
  every_hours integer CHECK (every_hours IN (24, 168)),
  approved_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  paused_at timestamptz,
  ended_at timestamptz,
  ended_reason text CHECK (ended_reason IN ('owner', 'access_ended', 'expired', 'approver_not_owner')),
  next_look_at timestamptz NOT NULL DEFAULT now(),
  -- No push brings a look before this: the pause after a look, a failure's or a bound's.
  not_before timestamptz NOT NULL DEFAULT now(),
  look_digest text CHECK (look_digest ~ '^[0-9a-f]{64}$'),
  look_until timestamptz,
  -- Looks in a row that failed, the one under way among them until it is settled.
  failures integer NOT NULL DEFAULT 0 CHECK (failures >= 0),
  -- When the last look began, and when the last one was answered or failed: only
  -- the second, with what came of it, is anyone's to be told.
  last_look_at timestamptz,
  settled_at timestamptz,
  last_outcome text CHECK (last_outcome ~ '^[a-z][a-z0-9_]{0,63}$'),
  -- Where the branch was at the last look that was answered. The repository's own
  -- head_sha moves whenever anyone asks, so it cannot say what a look found moved.
  seen_sha text CHECK (seen_sha ~ '^([0-9a-f]{40}|[0-9a-f]{64})$'),
  -- When GitHub last answered a look that failed about the connection itself: it
  -- is asked that once a day at most.
  verified_at timestamptz,
  -- Since when it has waited for the files its connection's scans may read in an
  -- hour, and for nothing else: who has waited longest is not passed for ever.
  files_wait_since timestamptz,
  last_scheduled_at timestamptz,
  last_delivery_at timestamptz,
  UNIQUE (watch_id, workspace_id, asset_id),
  FOREIGN KEY (asset_id, workspace_id) REFERENCES nv_asset_repositories(asset_id, workspace_id) ON DELETE CASCADE,
  CHECK (on_push OR every_hours IS NOT NULL),
  CHECK (expires_at > approved_at AND expires_at <= approved_at + interval '90 days'),
  CHECK ((ended_at IS NULL) = (ended_reason IS NULL)),
  CHECK ((look_digest IS NULL) = (look_until IS NULL))
);
-- Plain CREATE INDEX, as in 039 and 048: the runner applies a migration in one
-- transaction, where CONCURRENTLY cannot run.
CREATE UNIQUE INDEX nv_asset_watches_live_idx ON nv_asset_watches(asset_id) WHERE ended_at IS NULL;
CREATE INDEX nv_asset_watches_due_idx ON nv_asset_watches(next_look_at) WHERE ended_at IS NULL AND paused_at IS NULL;
CREATE INDEX nv_asset_watches_workspace_idx ON nv_asset_watches(workspace_id, asset_id, approved_at DESC);

-- 2. An event is a change at a provider as this plane learned of it, in its own
-- terms (version 1): a signed delivery, or a look that found what no delivery
-- told. It names whose it is, the authority it was taken under, its evidence
-- (the delivery's id and the digest of its bytes, never the bytes), the
-- provider's time and ours, and what came of it. It is a reason to look, and
-- never what is read: a scan's commit is the one the provider answers with.
CREATE TABLE nv_asset_events (
  event_id uuid PRIMARY KEY,
  version integer NOT NULL CHECK (version = 1),
  workspace_id uuid NOT NULL,
  asset_id uuid NOT NULL,
  watch_id uuid NOT NULL,
  authority_id uuid NOT NULL,
  authority_epoch bigint NOT NULL CHECK (authority_epoch >= 1),
  issuer_id text NOT NULL REFERENCES nv_asset_issuers(issuer_id),
  source text NOT NULL CHECK (source IN ('delivery', 'look')),
  delivery_id text CHECK (delivery_id ~ '^[A-Za-z0-9-]{1,64}$'),
  payload_digest text CHECK (payload_digest ~ '^[0-9a-f]{64}$'),
  kind text NOT NULL CHECK (kind IN ('branch_moved')),
  branch text NOT NULL CHECK (length(branch) BETWEEN 1 AND 255),
  before_sha text CHECK (before_sha ~ '^([0-9a-f]{40}|[0-9a-f]{64})$'),
  after_sha text CHECK (after_sha ~ '^([0-9a-f]{40}|[0-9a-f]{64})$'),
  -- The provider's own time, as it said it. Nothing is decided by it.
  occurred_at timestamptz,
  -- When it was written down, by the clock and not the transaction's start: a
  -- look covers what was received before it asked.
  received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  state text NOT NULL CHECK (state IN ('pending', 'settled')),
  outcome text CHECK (outcome ~ '^[a-z][a-z0-9_]{0,63}$'),
  settled_at timestamptz,
  scan_id uuid,
  UNIQUE (issuer_id, delivery_id),
  -- A signature covers the body and not the delivery's id: the same bytes under
  -- another id are the same event.
  UNIQUE (watch_id, payload_digest),
  FOREIGN KEY (watch_id, workspace_id, asset_id) REFERENCES nv_asset_watches(watch_id, workspace_id, asset_id) ON DELETE CASCADE,
  FOREIGN KEY (scan_id, workspace_id) REFERENCES nv_code_scans(scan_id, workspace_id) ON DELETE SET NULL (scan_id),
  CHECK ((source = 'delivery') = (delivery_id IS NOT NULL AND payload_digest IS NOT NULL)),
  CHECK ((state = 'settled') = (outcome IS NOT NULL AND settled_at IS NOT NULL)),
  CHECK (state = 'settled' OR scan_id IS NULL)
);
CREATE INDEX nv_asset_events_pending_idx ON nv_asset_events(watch_id, received_at) WHERE state = 'pending';
CREATE INDEX nv_asset_events_received_idx ON nv_asset_events(received_at);
CREATE INDEX nv_asset_events_scan_idx ON nv_asset_events(scan_id) WHERE scan_id IS NOT NULL;

-- 3. A scan says why it exists. Every scan so far was a person's.
--
-- An automatic scan keeps its commit's listing (nv_code_scan_files) while it is
-- one of the asset's two latest that succeeded, which is what "what changed"
-- compares; after that the listing is dropped, a part at a time, and the scan
-- says so before the first of it goes. Its findings stay.
ALTER TABLE nv_code_scans
  ADD COLUMN trigger text NOT NULL DEFAULT 'person' CHECK (trigger IN ('person', 'push', 'schedule', 'catch_up')),
  ADD COLUMN watch_id uuid,
  ADD COLUMN listing text NOT NULL DEFAULT 'kept' CHECK (listing IN ('kept', 'dropping', 'dropped')),
  ADD CONSTRAINT nv_code_scans_watched CHECK ((trigger = 'person') = (watch_id IS NULL)),
  ADD CONSTRAINT nv_code_scans_listing CHECK (listing = 'kept' OR trigger <> 'person'),
  ADD CONSTRAINT nv_code_scans_watch_fkey FOREIGN KEY (watch_id, workspace_id, asset_id)
    REFERENCES nv_asset_watches(watch_id, workspace_id, asset_id);
-- What the bounds on automatic scans count.
CREATE INDEX nv_code_scans_automatic_idx ON nv_code_scans(asset_id, requested_at) WHERE trigger <> 'person';
-- The listings that may be dropped, and those being dropped: few at any time.
CREATE INDEX nv_code_scans_listing_idx ON nv_code_scans(listing, finished_at) WHERE trigger <> 'person' AND listing <> 'dropped';

-- Who may read them is asked once per statement, as 054 has it; who may write
-- them is asked for each row.
ALTER TABLE nv_asset_watches ENABLE ROW LEVEL SECURITY;
ALTER TABLE nv_asset_events ENABLE ROW LEVEL SECURITY;
CREATE POLICY nv_asset_watches_scope ON nv_asset_watches
  USING ((SELECT current_setting('nv.asset_scope', true) = 'system')
         OR workspace_id IN (SELECT m.workspace_id FROM nv_account_workspace_members m WHERE m.principal_id = nv_request_principal()))
  WITH CHECK (nv_asset_scope(workspace_id));
CREATE POLICY nv_asset_events_scope ON nv_asset_events
  USING ((SELECT current_setting('nv.asset_scope', true) = 'system')
         OR workspace_id IN (SELECT m.workspace_id FROM nv_account_workspace_members m WHERE m.principal_id = nv_request_principal()))
  WITH CHECK (nv_asset_scope(workspace_id));

-- The native writer's role holds SELECT, INSERT and UPDATE on the watches,
-- SELECT, INSERT, UPDATE and DELETE on the events, and now DELETE on
-- nv_code_scan_files (role-grants.ts): run its statements after this file and
-- before the plane starts, or the plane refuses to.
--
-- It is not undone by hand: a plane starts only on the record of migrations it
-- was built for, and with the grants it names, so dropping these tables leaves a
-- database that no release accepts. The way back is a backup taken before this
-- file (docs/operations/runbooks/06-failed-deploy-rollback.md).
