-- NX-8 (ADR-125, addendum): a feed of advisories says where it is from and
-- which packages it covers.
--
-- A feed is silent of what it does not hold. While it did not say what that is,
-- an empty one, or one of another ecosystem, read as if nothing named what a
-- repository uses. Now it says which packages it holds every advisory of, that
-- its source had; a judgement keeps which of an inventory's are not among them;
-- and each state of it that was taken stays known for as long as a judgement
-- names it, so that what was said can be traced to what it was said by.
--
-- Additive: two tables, two columns of the feed's row, one of the advisories
-- and one of the judgements, and their checks. No row or earlier object
-- changes. A feed that was taken before says neither, and what rests on it is
-- not known to hold until one that does is taken.

-- 1. When the feed's file was made, by which of two of one date the later is
-- known, and the id of its source. A file of the first form says neither, and
-- neither does it say what it covers.
ALTER TABLE nv_advisory_feed
  ADD COLUMN made_at timestamptz,
  ADD COLUMN source text CHECK (source ~ '^[a-z][a-z0-9-]{0,31}$'),
  ADD CHECK ((made_at IS NULL) = (source IS NULL));

-- 2. What the feed as it is now covers: each package by the key that every
-- spelling of its name shares, or `*` for all of an ecosystem. It is written
-- with the feed that says it, and holds nothing where that does not say.
--
-- The list is made of what every workspace here names. So no owner's read may
-- see it, whatever the statement: the service's own work alone does, and tells
-- an owner of their own packages.
CREATE TABLE nv_advisory_coverage (
  ecosystem text NOT NULL CHECK (ecosystem IN ('npm', 'pypi', 'go', 'maven', 'packagist', 'rubygems', 'cargo', 'nuget')),
  name text NOT NULL CHECK (length(name) BETWEEN 1 AND 256),
  PRIMARY KEY (ecosystem, name)
);
ALTER TABLE nv_advisory_coverage ENABLE ROW LEVEL SECURITY;
CREATE POLICY nv_advisory_coverage_system ON nv_advisory_coverage
  USING ((SELECT current_setting('nv.asset_scope', true) = 'system'))
  WITH CHECK ((SELECT current_setting('nv.asset_scope', true) = 'system'));

-- 3. The source of the file that stated an advisory last; none where that did
-- not say. Of a package that a feed covers its silence is an answer: an advisory
-- of the same source that it leaves out names the package no more, and its row
-- of `nv_advisory_packages` goes, unless it was changed after the feed's own
-- date. One from elsewhere, or of a package that is not covered, stays as before
-- (057). Where more would be kept than may be, what the same source stated
-- before and does not now goes whole, but for what stands in a repository or is
-- about a part of a record; what an ended match was of keeps its row alone.
ALTER TABLE nv_advisories ADD COLUMN source text CHECK (source ~ '^[a-z][a-z0-9-]{0,31}$');

-- 4. The states of the feed that were taken, by the number that a judgement
-- names (`seq`): the file's digest, and for each ecosystem the digest and the
-- size of what it was made from, how many records that held, and how many about
-- a package that was asked for could not be read. The latest thousand stay, and
-- any other that a judgement still names.
CREATE TABLE nv_advisory_feed_history (
  seq bigint PRIMARY KEY CHECK (seq >= 1),
  name text NOT NULL CHECK (name ~ '^[!-~]([ -~]{0,78}[!-~])?$'),
  source text CHECK (source ~ '^[a-z][a-z0-9-]{0,31}$'),
  as_of timestamptz NOT NULL,
  made_at timestamptz,
  digest text NOT NULL CHECK (digest ~ '^[0-9a-f]{64}$'),
  taken_at timestamptz NOT NULL,
  snapshots jsonb NOT NULL CHECK (jsonb_typeof(snapshots) = 'array' AND octet_length(snapshots::text) <= 8192),
  -- How many advisories the file held, and how many of them were new or changed, or stated as they were before.
  advisories integer NOT NULL CHECK (advisories >= 0),
  changed integer NOT NULL CHECK (changed BETWEEN 0 AND advisories),
  older integer NOT NULL CHECK (older BETWEEN 0 AND advisories),
  -- How many packages it said that it covers, an ecosystem taken whole counted as one.
  packages integer CHECK (packages >= 0),
  CHECK ((made_at IS NULL) = (source IS NULL) AND (packages IS NULL) = (source IS NULL))
);

-- 5. The places in the inventory (`nv_code_scan_components.ordinal`) of the
-- packages that the feed does not cover. None where it does not say: then no
-- package is known to be covered.
ALTER TABLE nv_asset_advisory_judgements
  ADD COLUMN uncovered integer[],
  ADD CHECK (cardinality(uncovered) <= components);

-- The native writer's role holds SELECT, INSERT and DELETE on both tables, and
-- now DELETE on `nv_advisories` too (role-grants.ts): run its statements after
-- this file and before the plane starts, or the plane refuses to. The runtime
-- role holds nothing on them.
--
-- It is not undone by hand: a plane starts only on the record of migrations it
-- was built for. The way back is a backup taken before this file
-- (docs/operations/runbooks/06-failed-deploy-rollback.md).
