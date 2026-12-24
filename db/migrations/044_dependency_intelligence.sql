-- NX-6: governed dependency intelligence (ADR-114).
--
-- The worker publishes the component inventory Uranus computes; the owner of
-- an asset consents, per asset and per source, to the control plane asking
-- third parties about the package identifiers in it; the plane asks, caches
-- each answer with its provenance and charges every question to the scan;
-- and a dependency finding's advisory and CVE identifiers are kept only when
-- the plane's own answers for that scan named them.
--
-- Additive: six tables, their indexes and policies. No row, grant or earlier
-- object changes. The native asset store is the only writer, under its own
-- role, given by the operator (ADR-111 §4): SELECT and INSERT on the
-- inventories, the components, the consents and the finding advisories;
-- SELECT, INSERT and UPDATE on the scan's lookups; SELECT, INSERT, UPDATE
-- and DELETE on the cache, which it evicts once stale. The runtime
-- role holds nothing on them (ADR-112, ADR-113). No source text is kept:
-- names, versions and the paths of files the broker released, and the third
-- parties' answers. To undo: drop the six tables; nothing else refers to them.

-- 1. The inventory a scan published.
--
-- One per attempt that published one: how many components the engine listed
-- (`listed`, before any bound) and how many are kept (`kept`, at most
-- 5,000). An attempt with no row published no inventory; one with `kept` 0
-- found no dependency. Rows belong to the attempt that published them, so a
-- scan whose attempt lapsed after publishing is read by the attempt that
-- succeeded.
CREATE TABLE nv_code_scan_inventories (
  scan_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  attempt integer NOT NULL CHECK (attempt >= 1),
  listed integer NOT NULL CHECK (listed >= 0),
  kept integer NOT NULL CHECK (kept BETWEEN 0 AND 5000),
  published_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (scan_id, attempt),
  FOREIGN KEY (scan_id, workspace_id) REFERENCES nv_code_scans(scan_id, workspace_id) ON DELETE CASCADE,
  CHECK (kept <= listed)
);

-- Each package version a manifest or lockfile of the commit names, as the
-- engine listed it, numbered in the engine's order. `path` is the manifest
-- or lockfile that declared it: a file of the scan's tree that the broker
-- released to the publishing attempt (the store checks it as it writes).
-- Lengths are checked apart from the patterns: PostgreSQL bounds a
-- pattern's repetition count at 255.
CREATE TABLE nv_code_scan_components (
  scan_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  attempt integer NOT NULL,
  ordinal integer NOT NULL CHECK (ordinal BETWEEN 0 AND 4999),
  ecosystem text NOT NULL CHECK (ecosystem IN ('npm', 'pypi', 'go', 'maven', 'packagist', 'rubygems', 'cargo', 'nuget')),
  name text NOT NULL CHECK (name ~ '^[!-~]+$' AND length(name) <= 256),
  version text NOT NULL CHECK (version ~ '^[!-~]([ -~]{0,126}[!-~])?$'),
  purl text CHECK (purl ~ '^pkg:[!-~]+$' AND length(purl) <= 604),
  source text NOT NULL CHECK (source IN ('lock', 'pin', 'range')),
  direct boolean NOT NULL,
  dev boolean NOT NULL,
  path text NOT NULL CHECK (length(path) BETWEEN 1 AND 4096),
  PRIMARY KEY (scan_id, attempt, ordinal),
  FOREIGN KEY (scan_id, attempt) REFERENCES nv_code_scan_inventories(scan_id, attempt) ON DELETE CASCADE,
  FOREIGN KEY (scan_id, workspace_id) REFERENCES nv_code_scans(scan_id, workspace_id) ON DELETE CASCADE
);

-- 2. What the owner of an asset consented to disclose, and to whom.
--
-- Looking a package up tells its source the package's name, a private one
-- included. An owner names the sources the plane may ask about this asset's
-- packages: OSV (advisories), deps.dev (licences), FIRST EPSS and CISA KEV
-- (exploitation, asked only about CVEs the plane's own OSV answers named);
-- and, separately, whether the public registries (npm, PyPI) may be asked
-- whether each declared name exists. Consents are only added: the latest is
-- the asset's, with who gave it and when, and a withdrawal is a consent to
-- nothing. Nothing is asked without one.
CREATE TABLE nv_asset_dependency_consents (
  consent_id uuid PRIMARY KEY,
  workspace_id uuid NOT NULL,
  asset_id uuid NOT NULL,
  sources text[] NOT NULL CHECK (sources <@ ARRAY['osv', 'deps_dev', 'epss', 'kev']::text[] AND cardinality(sources) <= 4),
  registry boolean NOT NULL,
  decided_by uuid NOT NULL REFERENCES nv_identity_principals(principal_id) ON DELETE RESTRICT,
  decided_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (asset_id, workspace_id) REFERENCES nv_asset_repositories(asset_id, workspace_id) ON DELETE CASCADE
);
-- Plain CREATE INDEX, as in 039: the runner applies a migration in one
-- transaction, where CONCURRENTLY cannot run, and the tables are new.
CREATE INDEX nv_asset_dependency_consents_asset_idx ON nv_asset_dependency_consents(workspace_id, asset_id, decided_at DESC);

-- 3. The answers the plane was given, per workspace.
--
-- A source's answer to one request, kept while it is fresh: when it was
-- fetched, until when it is fresh, the HTTP status and the body (at most
-- 8 MiB, the KEV catalogue's bound) with its SHA-256. Only a definite answer
-- is kept (the source answered, or said it has no record); a failure, a
-- refusal or a rate limit is not. A later answer to the same request
-- replaces it, and each answer kept removes up to 100 of the workspace's
-- stale answers from the same source. The cache only spares asking again:
-- what a scan's own lookups answered is kept on them (4). The request is
-- known by the SHA-256 of what was sent, never by the names in it. Kept per
-- workspace: a cache shared between workspaces would tell one that another
-- had asked.
CREATE TABLE nv_dependency_lookup_cache (
  workspace_id uuid NOT NULL REFERENCES nv_account_workspaces(workspace_id) ON DELETE CASCADE,
  source text NOT NULL CHECK (source IN ('osv', 'deps_dev', 'epss', 'kev', 'registry')),
  request_key text NOT NULL CHECK (request_key ~ '^[0-9a-f]{64}$'),
  fetched_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  http_status integer NOT NULL CHECK (http_status BETWEEN 100 AND 599),
  body text NOT NULL CHECK (octet_length(body) <= 8388608),
  body_sha256 text NOT NULL CHECK (body_sha256 ~ '^[0-9a-f]{64}$'),
  PRIMARY KEY (workspace_id, source, request_key),
  CHECK (expires_at > fetched_at)
);

-- 4. Every question a scan's worker asked, charged before it was asked.
--
-- A row is the charge (the scan's quota per kind is its rows, never
-- refunded) and the provenance: what was asked about (`subjects`: the
-- package versions, names, advisory ids or CVEs), how it ended, whether it
-- was answered from the cache, when the source answered, the answer's
-- SHA-256, which subjects its answer left incomplete, and which advisory ids
-- and aliases it named. An OSV batch answer also keeps, per subject in
-- order, the advisory ids it named (`advisories`): the scan's answer,
-- whatever the cache later holds; none when the answer did not hold one
-- result per subject. 'asking' is a charge whose answer was never recorded.
CREATE TABLE nv_code_scan_lookups (
  lookup_id uuid PRIMARY KEY,
  scan_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  kind text NOT NULL CHECK (kind IN ('osv_query', 'osv_record', 'licence', 'epss', 'kev', 'registry')),
  source text NOT NULL CHECK (source IN ('osv', 'deps_dev', 'epss', 'kev', 'registry')),
  request_key text NOT NULL CHECK (request_key ~ '^[0-9a-f]{64}$'),
  subjects text[] NOT NULL CHECK (cardinality(subjects) <= 250),
  status text NOT NULL CHECK (status IN ('asking', 'checked', 'unknown', 'unavailable', 'rate_limited')),
  from_cache boolean,
  fetched_at timestamptz,
  http_status integer CHECK (http_status BETWEEN 100 AND 599),
  body_sha256 text CHECK (body_sha256 ~ '^[0-9a-f]{64}$'),
  incomplete text[] NOT NULL DEFAULT '{}' CHECK (cardinality(incomplete) <= 250),
  answered text[] NOT NULL DEFAULT '{}' CHECK (cardinality(answered) <= 8192),
  advisories jsonb CHECK (CASE WHEN jsonb_typeof(advisories) = 'array'
                               THEN kind = 'osv_query' AND status = 'checked' AND jsonb_array_length(advisories) = cardinality(subjects)
                               ELSE advisories IS NULL END),
  asked_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  FOREIGN KEY (scan_id, workspace_id) REFERENCES nv_code_scans(scan_id, workspace_id) ON DELETE CASCADE,
  CHECK ((status = 'asking') = (from_cache IS NULL))
);
CREATE INDEX nv_code_scan_lookups_scan_idx ON nv_code_scan_lookups(scan_id, kind);

-- 5. The advisories a dependency finding names.
--
-- Evidence v1 (041) is unchanged: a finding's advisory and CVE identifiers
-- join it here, and only those the plane's own answers for the scan named.
CREATE TABLE nv_code_scan_finding_advisories (
  scan_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  finding_id text NOT NULL,
  advisory_id text NOT NULL CHECK (advisory_id ~ '^[A-Za-z][A-Za-z0-9._-]{2,63}$'),
  cve text CHECK (cve ~ '^CVE-[0-9]{4}-[0-9]{4,7}$'),
  PRIMARY KEY (scan_id, finding_id, advisory_id),
  FOREIGN KEY (scan_id, finding_id) REFERENCES nv_code_scan_findings(scan_id, finding_id) ON DELETE CASCADE,
  FOREIGN KEY (scan_id, workspace_id) REFERENCES nv_code_scans(scan_id, workspace_id) ON DELETE CASCADE
);

ALTER TABLE nv_code_scan_inventories ENABLE ROW LEVEL SECURITY;
ALTER TABLE nv_code_scan_components ENABLE ROW LEVEL SECURITY;
ALTER TABLE nv_asset_dependency_consents ENABLE ROW LEVEL SECURITY;
ALTER TABLE nv_dependency_lookup_cache ENABLE ROW LEVEL SECURITY;
ALTER TABLE nv_code_scan_lookups ENABLE ROW LEVEL SECURITY;
ALTER TABLE nv_code_scan_finding_advisories ENABLE ROW LEVEL SECURITY;
CREATE POLICY nv_code_scan_inventories_scope ON nv_code_scan_inventories USING (nv_asset_scope(workspace_id)) WITH CHECK (nv_asset_scope(workspace_id));
CREATE POLICY nv_code_scan_components_scope ON nv_code_scan_components USING (nv_asset_scope(workspace_id)) WITH CHECK (nv_asset_scope(workspace_id));
CREATE POLICY nv_asset_dependency_consents_scope ON nv_asset_dependency_consents USING (nv_asset_scope(workspace_id)) WITH CHECK (nv_asset_scope(workspace_id));
CREATE POLICY nv_dependency_lookup_cache_scope ON nv_dependency_lookup_cache USING (nv_asset_scope(workspace_id)) WITH CHECK (nv_asset_scope(workspace_id));
CREATE POLICY nv_code_scan_lookups_scope ON nv_code_scan_lookups USING (nv_asset_scope(workspace_id)) WITH CHECK (nv_asset_scope(workspace_id));
CREATE POLICY nv_code_scan_finding_advisories_scope ON nv_code_scan_finding_advisories USING (nv_asset_scope(workspace_id)) WITH CHECK (nv_asset_scope(workspace_id));
