-- NX-9 (ADR-127, second addendum): a record of a build may be signed, and is
-- told as that.
--
-- A record is its author's word, and whoever could hand one in could have been
-- its author: who controls the report controls its checksum as well. Now an
-- operator names keys in a file of their own, each for the repositories that it
-- may speak for and for a time. A record that comes in an envelope which such a
-- key signed is told by the signer's name. Whether that signature still counts is
-- looked at again with every review of the repository, by the file as it is then.
--
-- Additive: four tables, a column on two and an index. No row changes. Every
-- record that is there was handed in without a signature, and stays so.

-- 1. The operator's file of signers, as a plane last read it: one row, or none
-- before a deployment first names one. `seq` counts the states of it that were
-- taken; what is judged by one is kept only while it is the one. A file that
-- cannot be read changes nothing but `checked_at` and `problem`. `read_at` is
-- when it was last found as it should be: where that is minutes ago, no signature
-- counts. Nothing here says which keys it names, nor how many.
CREATE TABLE nv_provenance_trust (
  trust boolean PRIMARY KEY DEFAULT true CHECK (trust),
  seq bigint NOT NULL DEFAULT 0 CHECK (seq >= 0),
  digest text CHECK (digest ~ '^[0-9a-f]{64}$'),
  taken_at timestamptz,
  checked_at timestamptz NOT NULL,
  read_at timestamptz,
  problem text CHECK (problem ~ '^[a-z][a-z0-9_]{0,63}$'),
  CHECK ((seq = 0) = (digest IS NULL)),
  CHECK ((seq = 0) = (taken_at IS NULL))
);

-- 2. The keys that it names, by the digest of each. A repository is named by
-- GitHub's number, since a name can be given to another. A key speaks from
-- `valid_from` until before `valid_until`, and not since `revoked_since`.
CREATE TABLE nv_provenance_signers (
  key_id text PRIMARY KEY,
  name text NOT NULL CHECK (length(name) BETWEEN 1 AND 80),
  -- A SubjectPublicKeyInfo: of Ed25519, or of ECDSA on P-256 or P-384 with its point written out.
  key bytea NOT NULL CHECK (octet_length(key) IN (44, 91, 120)),
  repositories bigint[] NOT NULL CHECK (cardinality(repositories) BETWEEN 1 AND 100),
  valid_from timestamptz NOT NULL,
  valid_until timestamptz NOT NULL,
  revoked_since timestamptz,
  revoked_why text CHECK (length(revoked_why) BETWEEN 1 AND 300),
  CHECK (key_id = encode(sha256(key), 'hex')),
  CHECK (valid_from < valid_until),
  CHECK ((revoked_since IS NULL) = (revoked_why IS NULL))
);

-- 3. The envelope that a record came in, as it came: none where it came by
-- itself. `digest` (058) is then that of the text that was signed, so that one
-- text is one record however it is wrapped. What such a record claims says so
-- too, and is found by it: of one check what is signed goes before what is not.
ALTER TABLE nv_assurance_records
  ADD COLUMN envelope text CHECK (octet_length(envelope) BETWEEN 2 AND 65536);
ALTER TABLE nv_assurance_claims
  ADD COLUMN signed boolean NOT NULL DEFAULT false;
CREATE INDEX nv_assurance_claims_signed_idx ON nv_assurance_claims(asset_id, key, observed_at DESC, claim_id) WHERE signed;

-- 4. Each signature on a record that counted when it was received: whose, by the
-- key and by the name that it had then, and the signature itself, so that anybody
-- who has the key can work it out again. One text may be signed again by another
-- key, and is one record still.
CREATE TABLE nv_assurance_signatures (
  record_id uuid NOT NULL,
  key_id text NOT NULL CHECK (key_id ~ '^[0-9a-f]{64}$'),
  workspace_id uuid NOT NULL,
  asset_id uuid NOT NULL,
  signer text NOT NULL CHECK (length(signer) BETWEEN 1 AND 80),
  sig text NOT NULL CHECK (length(sig) BETWEEN 4 AND 200),
  -- By the service's own clock. It decides, and not what the record says of its time.
  received_at timestamptz NOT NULL,
  PRIMARY KEY (record_id, key_id),
  FOREIGN KEY (record_id, asset_id, workspace_id) REFERENCES nv_assurance_records(record_id, asset_id, workspace_id) ON DELETE CASCADE
);
CREATE INDEX nv_assurance_signatures_asset_idx ON nv_assurance_signatures(asset_id);

-- 5. And whether it still counts, as it was last looked at, and since when it is
-- so: `trusted`; `revoked`, with the moment since which the key is taken back and
-- why; or `unlisted`, where the file names the key no more, or not for that
-- repository and that time.
CREATE TABLE nv_assurance_signature_standings (
  record_id uuid NOT NULL,
  key_id text NOT NULL,
  workspace_id uuid NOT NULL,
  standing text NOT NULL CHECK (standing IN ('trusted', 'revoked', 'unlisted')),
  since timestamptz NOT NULL,
  revoked_since timestamptz,
  revoked_why text CHECK (length(revoked_why) BETWEEN 1 AND 300),
  PRIMARY KEY (record_id, key_id),
  CHECK ((standing = 'revoked') = (revoked_since IS NOT NULL)),
  CHECK ((revoked_since IS NULL) = (revoked_why IS NULL)),
  FOREIGN KEY (record_id, key_id) REFERENCES nv_assurance_signatures(record_id, key_id) ON DELETE CASCADE
);

-- 6. Who may read. Which repositories a key is for is of other workspaces as
-- well, so the signers are the service's alone, whatever the statement. What was
-- signed for a workspace is its own.
ALTER TABLE nv_provenance_signers ENABLE ROW LEVEL SECURITY;
CREATE POLICY nv_provenance_signers_system ON nv_provenance_signers
  USING ((SELECT current_setting('nv.asset_scope', true) = 'system')) WITH CHECK ((SELECT current_setting('nv.asset_scope', true) = 'system'));
ALTER TABLE nv_assurance_signatures ENABLE ROW LEVEL SECURITY;
ALTER TABLE nv_assurance_signature_standings ENABLE ROW LEVEL SECURITY;
CREATE POLICY nv_assurance_signatures_scope ON nv_assurance_signatures
  USING ((SELECT current_setting('nv.asset_scope', true) = 'system')
         OR workspace_id IN (SELECT m.workspace_id FROM nv_account_workspace_members m WHERE m.principal_id = nv_request_principal()))
  WITH CHECK (nv_asset_scope(workspace_id));
CREATE POLICY nv_assurance_signature_standings_scope ON nv_assurance_signature_standings
  USING ((SELECT current_setting('nv.asset_scope', true) = 'system')
         OR workspace_id IN (SELECT m.workspace_id FROM nv_account_workspace_members m WHERE m.principal_id = nv_request_principal()))
  WITH CHECK (nv_asset_scope(workspace_id));

-- The native writer's role holds SELECT, INSERT and UPDATE on the state of the
-- file and on whether a signature counts, SELECT, INSERT and DELETE on the
-- signers, and SELECT and INSERT on the signatures: one that was received is never
-- rewritten (role-grants.ts). Run its statements after this file and before the
-- plane starts, or the plane refuses to. The runtime role holds nothing on them.
--
-- It is not undone by hand: a plane starts only on the record of migrations it
-- was built for. The way back is a backup taken before this file
-- (docs/operations/runbooks/06-failed-deploy-rollback.md).
