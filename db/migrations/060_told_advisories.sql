-- NX-9 (ADR-125, second addendum; ADR-129): what a workspace is told of a feed
-- of advisories rests on what that workspace has, and on nothing that another
-- one has.
--
-- A feed is made for the packages that somebody here names. So that it covers a
-- package, or has an advisory, says something of whoever named it. Every
-- workspace was judged by all of it. One that guessed the name of another's
-- private package learnt from the answer that somebody uses it. One whose
-- advisory was corrected to name another's package was told what became of it.
--
-- Now a list of packages that is given out remembers which workspace named
-- which. A feed says for which list it was made, and speaks to a workspace of
-- what that one had in the list, or of an ecosystem that it has whole, which is
-- public. What a workspace was told is kept with the workspace, in the words
-- that it was told in, and its own pages read that and never the feed.
--
-- Additive: seven tables, columns on five, row security on three that had none,
-- and two foreign keys, two primary keys and two indexes that take the place of
-- others. No row is removed and no text is changed. A feed that was taken before
-- names no list: it covers nothing for anybody until one that does is taken.

-- 1. The lists that were given out. A package has its turn in each workspace
-- that names it: the first of every workspace, then the second of each. Where
-- there is no room for all, the list ends before a turn (`cut`), so that no
-- part of a turn tells what another workspace has in it. A package counts once
-- for every workspace that has it: where the list ends would else say that
-- another one has it too. How much there is in all is an operator's to know.
CREATE TABLE nv_advisory_lists (
  list_id uuid PRIMARY KEY,
  made_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  packages integer NOT NULL CHECK (packages >= 0),
  cut integer CHECK (cut >= 1)
);
-- Which packages of an ecosystem a workspace has in a list, each by the key
-- that all spellings of its name share, and at which turns.
CREATE TABLE nv_advisory_list_names (
  list_id uuid NOT NULL REFERENCES nv_advisory_lists(list_id) ON DELETE CASCADE,
  workspace_id uuid NOT NULL REFERENCES nv_account_workspaces(workspace_id) ON DELETE CASCADE,
  ecosystem text NOT NULL CHECK (ecosystem IN ('npm', 'pypi', 'go', 'maven', 'packagist', 'rubygems', 'cargo', 'nuget')),
  names text[] NOT NULL,
  turns integer[] NOT NULL,
  PRIMARY KEY (list_id, workspace_id, ecosystem),
  CHECK (cardinality(names) BETWEEN 1 AND 50000 AND cardinality(names) = cardinality(turns))
);
CREATE INDEX nv_advisory_list_names_workspace_idx ON nv_advisory_list_names(workspace_id);

-- 2. The list that the feed was made for, and from where on it had no room: a
-- package is in it for a workspace while its turn there and its `shares`
-- together are less than this. Several sources may have a part in one feed;
-- `source` (059) names the first of them.
ALTER TABLE nv_advisory_feed
  ADD COLUMN list_id uuid REFERENCES nv_advisory_lists(list_id) ON DELETE RESTRICT,
  ADD COLUMN cut integer CHECK (cut >= 1);

-- 3. Which source covers a package. `complete` is whether the feed has every
-- advisory that the source had of it; where not, what there is is told, and
-- that is no word of the rest. `shares` is how much of a feed it takes.
ALTER TABLE nv_advisory_coverage
  ADD COLUMN source text CHECK (source ~ '^[a-z][a-z0-9-]{0,31}$'),
  ADD COLUMN complete boolean NOT NULL DEFAULT true,
  ADD COLUMN shares integer NOT NULL DEFAULT 0 CHECK (shares >= 0);
-- Of what a feed covered before nobody knows whether it had all of it: its
-- archives were not compared with their source's own list.
UPDATE nv_advisory_coverage SET complete = false, source = COALESCE((SELECT f.source FROM nv_advisory_feed f), 'unnamed');
ALTER TABLE nv_advisory_coverage
  DROP CONSTRAINT nv_advisory_coverage_pkey,
  ADD PRIMARY KEY (ecosystem, name, source);

-- 4. What each source's part was last made from, by ecosystem: its own date,
-- which never goes back; the digest and size of what was read; how many records
-- that held, and how many about a package that was asked for could not be read;
-- and the digest of the source's own index, by which it was found to be all
-- that the source had at that date. Without an index it is not `complete`, and
-- nothing is covered by it. `absent` is how many records that index has of
-- which there was nothing, each changed after the date: whether one of them is
-- new or was lost, nobody can tell.
CREATE TABLE nv_advisory_snapshots (
  source text NOT NULL CHECK (source ~ '^[a-z][a-z0-9-]{0,31}$'),
  ecosystem text NOT NULL CHECK (ecosystem IN ('npm', 'pypi', 'go', 'maven', 'packagist', 'rubygems', 'cargo', 'nuget')),
  as_of timestamptz NOT NULL,
  sha256 text NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
  bytes bigint NOT NULL CHECK (bytes >= 0),
  records bigint NOT NULL CHECK (records >= 0),
  left_out bigint NOT NULL CHECK (left_out >= 0),
  index_sha256 text CHECK (index_sha256 ~ '^[0-9a-f]{64}$'),
  complete boolean NOT NULL CHECK (NOT complete OR index_sha256 IS NOT NULL),
  absent bigint NOT NULL DEFAULT 0 CHECK (absent >= 0),
  -- The state of the feed that it was last in.
  seq bigint NOT NULL CHECK (seq >= 1),
  PRIMARY KEY (source, ecosystem)
);

-- 5. From here on an advisory that names its source is the word of the feed as
-- it is now, in the words of that one: what a source states no more goes with
-- the feed that leaves it out, and each workspace that was told of it keeps what
-- it was told (6). One of a file that names no source stays as before (057), and
-- beside what a source has of it: a source's is there since somebody here names
-- a package of it, and everybody would see it in the place of the other. So
-- whose text one is belongs to its key (6a), `''` for a file that names none.
--
-- And the records that a source's own list has and its archives do not have as
-- they are listed: of when the text is that they have, or missing where they
-- have nothing. All of them, whatever they are about, so that none says what
-- anybody here uses. Whoever was told a later text of one knows by it that the
-- record was lost, and was not corrected.
CREATE TABLE nv_advisory_lacks (
  source text NOT NULL CHECK (source ~ '^[a-z][a-z0-9-]{0,31}$'),
  advisory_id text NOT NULL CHECK (advisory_id ~ '^[A-Za-z][A-Za-z0-9._-]{2,63}$'),
  has timestamptz,
  PRIMARY KEY (source, advisory_id)
);

-- 6. An advisory as a workspace was last told of it: the text that was judged
-- by, which of its packages that was about, by which state of the feed (none,
-- 0, before this file) and of what date. It is written where the service judges
-- or decides, and an owner's pages read nothing else of an advisory. `revision`
-- is missing where only the id is known. `known_since` is when the workspace
-- first heard of it, and `since` when it was first told in this text, which is
-- missing where that was before this file: then other texts may have been told
-- before it, and are not kept.
CREATE TABLE nv_workspace_advisories (
  workspace_id uuid NOT NULL REFERENCES nv_account_workspaces(workspace_id) ON DELETE CASCADE,
  advisory_id text NOT NULL CHECK (advisory_id ~ '^[A-Za-z][A-Za-z0-9._-]{2,63}$'),
  revision text CHECK (revision ~ '^[0-9a-f]{64}$'),
  modified timestamptz,
  withdrawn timestamptz,
  severity text CHECK (severity IN ('critical', 'high', 'moderate', 'low')),
  summary text NOT NULL DEFAULT '' CHECK (length(summary) <= 300),
  aliases text[] NOT NULL DEFAULT '{}' CHECK (cardinality(aliases) <= 64),
  source text CHECK (source ~ '^[a-z][a-z0-9-]{0,31}$'),
  -- `ecosystem/name`, by the key that all spellings of the name share.
  about text[] NOT NULL DEFAULT '{}',
  told_seq bigint NOT NULL DEFAULT 0 CHECK (told_seq >= 0),
  told_as_of timestamptz,
  known_since timestamptz NOT NULL,
  since timestamptz CHECK (since >= known_since),
  PRIMARY KEY (workspace_id, advisory_id),
  CHECK ((revision IS NULL) = (modified IS NULL))
);
-- The texts that it was told in before, each until the next.
CREATE TABLE nv_workspace_advisory_texts (
  workspace_id uuid NOT NULL,
  advisory_id text NOT NULL,
  since timestamptz,
  until timestamptz NOT NULL,
  revision text NOT NULL CHECK (revision ~ '^[0-9a-f]{64}$'),
  modified timestamptz NOT NULL,
  withdrawn timestamptz,
  severity text CHECK (severity IN ('critical', 'high', 'moderate', 'low')),
  summary text NOT NULL CHECK (length(summary) <= 300),
  aliases text[] NOT NULL CHECK (cardinality(aliases) <= 64),
  PRIMARY KEY (workspace_id, advisory_id, until),
  CHECK (until >= since),
  FOREIGN KEY (workspace_id, advisory_id) REFERENCES nv_workspace_advisories(workspace_id, advisory_id) ON DELETE CASCADE
);
-- Which claims an advisory was ever among the reasons of. They are asked for by
-- repository, and one advisory may have been a reason in each of thousands.
CREATE TABLE nv_assurance_doubts (
  workspace_id uuid NOT NULL,
  advisory_id text NOT NULL,
  claim_id uuid NOT NULL,
  asset_id uuid NOT NULL,
  PRIMARY KEY (workspace_id, advisory_id, asset_id, claim_id),
  FOREIGN KEY (workspace_id, advisory_id) REFERENCES nv_workspace_advisories(workspace_id, advisory_id) ON DELETE CASCADE,
  FOREIGN KEY (claim_id, asset_id, workspace_id) REFERENCES nv_assurance_claims(claim_id, asset_id, workspace_id) ON DELETE CASCADE
);
CREATE INDEX nv_assurance_doubts_claim_idx ON nv_assurance_doubts(claim_id);

-- 7. What was told before this file. The text that is kept is taken for what a
-- workspace was told only where something of its own was judged by that very
-- text. Where not, the feed may have another by now for somebody else's sake:
-- the id is kept, and the next judgement tells the rest.
INSERT INTO nv_workspace_advisories(workspace_id, advisory_id, revision, modified, withdrawn, severity, summary, aliases, source, about, known_since)
SELECT told.workspace_id, told.advisory_id, a.revision, a.modified, a.withdrawn, a.severity, COALESCE(a.summary, ''), COALESCE(a.aliases, '{}'), a.source,
       told.about, told.known_since
  FROM (SELECT o.workspace_id, o.advisory_id, min(o.since) AS known_since, array_agg(DISTINCT o.revision) AS revisions,
               array_agg(DISTINCT o.ecosystem || '/' || CASE WHEN o.ecosystem = 'pypi' THEN regexp_replace(lower(o.name COLLATE "C"), '[-_.]+', '-', 'g')
                                                            ELSE lower(o.name COLLATE "C") END) AS about
          FROM nv_asset_advisories o GROUP BY o.workspace_id, o.advisory_id) told
  LEFT JOIN nv_advisories a ON a.advisory_id = told.advisory_id AND a.revision = ANY(told.revisions);
INSERT INTO nv_workspace_advisories AS w (workspace_id, advisory_id, known_since)
SELECT h.workspace_id, b.reason ->> 'advisory', min(h.at)
  FROM nv_assurance_changes h CROSS JOIN LATERAL jsonb_array_elements(h.because) AS b(reason)
 WHERE b.reason ->> 'advisory' IS NOT NULL
 GROUP BY 1, 2
    ON CONFLICT (workspace_id, advisory_id) DO UPDATE SET known_since = LEAST(w.known_since, EXCLUDED.known_since);
INSERT INTO nv_assurance_doubts(workspace_id, advisory_id, claim_id, asset_id)
SELECT DISTINCT h.workspace_id, b.reason ->> 'advisory', h.claim_id, h.asset_id
  FROM nv_assurance_changes h CROSS JOIN LATERAL jsonb_array_elements(h.because) AS b(reason)
 WHERE b.reason ->> 'advisory' IS NOT NULL;

-- A match is of what its own workspace was told, and is looked up there: how
-- many of others an advisory has is no part of the way to it.
ALTER TABLE nv_asset_advisories
  DROP CONSTRAINT nv_asset_advisories_advisory_id_fkey,
  ADD FOREIGN KEY (workspace_id, advisory_id) REFERENCES nv_workspace_advisories(workspace_id, advisory_id) ON DELETE CASCADE;
CREATE INDEX nv_asset_advisories_told_idx ON nv_asset_advisories(workspace_id, advisory_id, asset_id);
DROP INDEX nv_asset_advisories_advisory_idx;

-- 6a. Nothing of a workspace refers to an advisory of the feed any more, so that
-- two may state one, each in its own words (5).
ALTER TABLE nv_advisories ADD COLUMN of_source text GENERATED ALWAYS AS (COALESCE(source, '')) STORED NOT NULL;
ALTER TABLE nv_advisory_packages
  ADD COLUMN of_source text NOT NULL DEFAULT '',
  DROP CONSTRAINT nv_advisory_packages_advisory_id_fkey,
  DROP CONSTRAINT nv_advisory_packages_pkey;
UPDATE nv_advisory_packages p SET of_source = a.source FROM nv_advisories a WHERE a.advisory_id = p.advisory_id AND a.source IS NOT NULL;
ALTER TABLE nv_advisories DROP CONSTRAINT nv_advisories_pkey, ADD PRIMARY KEY (advisory_id, of_source);
DROP INDEX nv_advisory_packages_advisory_idx;
CREATE INDEX nv_advisory_packages_advisory_idx ON nv_advisory_packages(advisory_id, of_source);
ALTER TABLE nv_advisory_packages
  ADD PRIMARY KEY (ecosystem, name, advisory_id, of_source),
  ADD FOREIGN KEY (advisory_id, of_source) REFERENCES nv_advisories(advisory_id, of_source) ON DELETE CASCADE;

-- A match may end since its source says nothing of it any more (`silent`),
-- which is not that its advisory was corrected. And of one it may only be known
-- in which release it was mended, and not since which there was something to
-- mend (`begins`).
ALTER TABLE nv_asset_advisories
  DROP CONSTRAINT nv_asset_advisories_ended_reason_check,
  ADD CONSTRAINT nv_asset_advisories_ended_reason_check CHECK (ended_reason IN ('withdrawn', 'corrected', 'silent', 'restated', 'not_declared', 'not_kept')),
  DROP CONSTRAINT nv_asset_advisories_uncertain_check,
  ADD CONSTRAINT nv_asset_advisories_uncertain_check CHECK (uncertain IN ('declared', 'unread', 'begins'));

-- 8. What the feed that a repository was judged by was made from, as far as it
-- had something of that repository's packages for its workspace: which others
-- the feed holds says what others here use. Its date (`as_of`) is the oldest of
-- those, and is missing where the feed had nothing of them.
ALTER TABLE nv_asset_advisory_judgements
  ALTER COLUMN as_of DROP NOT NULL,
  ADD COLUMN sources jsonb CHECK (jsonb_typeof(sources) = 'array' AND octet_length(sources::text) <= 16384);
-- What was covered until here was covered for everybody at once, and the date
-- was of what was read for anybody. Both are taken back: nothing is known to
-- have been compared until a feed is taken that was made for a list.
UPDATE nv_asset_advisory_judgements
   SET uncovered = ARRAY(SELECT generate_series(0, components - 1)), as_of = NULL WHERE uncovered IS NOT NULL;

-- 9. Who may read. The feed's own tables are the service's alone, whatever the
-- statement: only the state of the feed as a whole (`nv_advisory_feed`) is
-- everybody's. What a workspace was told is its owners'.
ALTER TABLE nv_advisories ENABLE ROW LEVEL SECURITY;
ALTER TABLE nv_advisory_packages ENABLE ROW LEVEL SECURITY;
ALTER TABLE nv_advisory_feed_history ENABLE ROW LEVEL SECURITY;
ALTER TABLE nv_advisory_snapshots ENABLE ROW LEVEL SECURITY;
ALTER TABLE nv_advisory_lacks ENABLE ROW LEVEL SECURITY;
ALTER TABLE nv_advisory_lists ENABLE ROW LEVEL SECURITY;
ALTER TABLE nv_advisory_list_names ENABLE ROW LEVEL SECURITY;
CREATE POLICY nv_advisories_system ON nv_advisories
  USING ((SELECT current_setting('nv.asset_scope', true) = 'system')) WITH CHECK ((SELECT current_setting('nv.asset_scope', true) = 'system'));
CREATE POLICY nv_advisory_packages_system ON nv_advisory_packages
  USING ((SELECT current_setting('nv.asset_scope', true) = 'system')) WITH CHECK ((SELECT current_setting('nv.asset_scope', true) = 'system'));
CREATE POLICY nv_advisory_feed_history_system ON nv_advisory_feed_history
  USING ((SELECT current_setting('nv.asset_scope', true) = 'system')) WITH CHECK ((SELECT current_setting('nv.asset_scope', true) = 'system'));
CREATE POLICY nv_advisory_snapshots_system ON nv_advisory_snapshots
  USING ((SELECT current_setting('nv.asset_scope', true) = 'system')) WITH CHECK ((SELECT current_setting('nv.asset_scope', true) = 'system'));
CREATE POLICY nv_advisory_lacks_system ON nv_advisory_lacks
  USING ((SELECT current_setting('nv.asset_scope', true) = 'system')) WITH CHECK ((SELECT current_setting('nv.asset_scope', true) = 'system'));
CREATE POLICY nv_advisory_lists_system ON nv_advisory_lists
  USING ((SELECT current_setting('nv.asset_scope', true) = 'system')) WITH CHECK ((SELECT current_setting('nv.asset_scope', true) = 'system'));
CREATE POLICY nv_advisory_list_names_system ON nv_advisory_list_names
  USING ((SELECT current_setting('nv.asset_scope', true) = 'system')) WITH CHECK ((SELECT current_setting('nv.asset_scope', true) = 'system'));

ALTER TABLE nv_workspace_advisories ENABLE ROW LEVEL SECURITY;
ALTER TABLE nv_workspace_advisory_texts ENABLE ROW LEVEL SECURITY;
ALTER TABLE nv_assurance_doubts ENABLE ROW LEVEL SECURITY;
CREATE POLICY nv_workspace_advisories_scope ON nv_workspace_advisories
  USING ((SELECT current_setting('nv.asset_scope', true) = 'system')
         OR workspace_id IN (SELECT m.workspace_id FROM nv_account_workspace_members m WHERE m.principal_id = nv_request_principal()))
  WITH CHECK (nv_asset_scope(workspace_id));
CREATE POLICY nv_workspace_advisory_texts_scope ON nv_workspace_advisory_texts
  USING ((SELECT current_setting('nv.asset_scope', true) = 'system')
         OR workspace_id IN (SELECT m.workspace_id FROM nv_account_workspace_members m WHERE m.principal_id = nv_request_principal()))
  WITH CHECK (nv_asset_scope(workspace_id));
CREATE POLICY nv_assurance_doubts_scope ON nv_assurance_doubts
  USING ((SELECT current_setting('nv.asset_scope', true) = 'system')
         OR workspace_id IN (SELECT m.workspace_id FROM nv_account_workspace_members m WHERE m.principal_id = nv_request_principal()))
  WITH CHECK (nv_asset_scope(workspace_id));

-- The native writer's role holds SELECT, INSERT and UPDATE on what a workspace
-- was told and on the snapshots; SELECT and INSERT on its earlier texts, on the
-- doubts and on the names of a list; SELECT, INSERT and DELETE on what the
-- archives lack; and SELECT, INSERT, UPDATE and DELETE on the lists
-- (role-grants.ts): run its statements after this file and before the plane
-- starts, or the plane refuses to. The runtime role holds nothing on them.
--
-- It is not undone by hand: a plane starts only on the record of migrations it
-- was built for. The way back is a backup taken before this file
-- (docs/operations/runbooks/06-failed-deploy-rollback.md).
