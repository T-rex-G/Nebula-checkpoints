# Uranus 3.0.x candidate: HYG-003, HYG-009 and Quasar path rules

Status: **proposal only, not applied.** The qualified engine stays Uranus 3.0.0, ruleset
`5d8fdeabfc802efca7a5dff4f33aa5ffceef1dfe446e21f0f123ed913d1fcf7a`. The owner must approve this
change before it goes into the frozen qualified ruleset (mission line 52).

- Base: `6610b935` (branch `claude/genesis-nx6-179747154726538`).
- Built and measured in a separate worktree at that commit, removed afterwards. Nothing in the engine or its pin
  changes until the owner approves: this file only records the proposal.
- The exact patch is Appendix A (9 files, +141/-15). `git apply --check` passes against `6610b935` and against
  this candidate's head.
- Proposed version: **3.0.1**. Candidate digest from `node scripts/uranus-ruleset.js --write` in the scratch tree:
  - with `ENGINE.version = '3.0.1'`: `1c8c552987a092f15484ef0a9ebfb992a65543a5fc703a12c83a8dd941845a84`
  - with the same engine changes but the version left at `3.0.0`: `57e00eea0e31677a88e678a3daa816ada049e2f25b86440dace819bae19faee4`.
    This digest is for reference only. The version string is part of the digest input, because `audit-catalog.ts` is in the graph.
- Motivation: the hosted adjudication of 20 December (NX6_GENESIS.md §13.9) and the review of Quasar's path rules.

## 1. Proposed engine changes (exact)

### 1.1 HYG-003: check every manifest against its nearest ancestor lock or workspace root

Current behaviour (`code-audit.ts:453-456` at 6610b935): the rule checks only the first `package.json` that has
dependencies, in read order. The finding fires only when that manifest has no lock beside it and no lock sits at the
repository root. Locks in intermediate directories are ignored, which gives false positives. The other manifests are
never checked, which gives false negatives.

Change in `apps/api/src/modules/uranus/domain/code-audit.ts`:
- `ScanContext` and `Scan` gain `dependencyManifests: string[]`, which holds every non-fixture `package.json` with
  dependencies, and `workspaceRoots: string[]`, which holds the directories of manifests whose text matches `"workspaces"\s*:`.
  `scanFile` fills both. `scanRules` returns them. `mergeScans` concatenates them. Both fields are optional on `Scan`,
  so a rules-only pass from an older worker still merges.
- A `pnpm-workspace.yaml` anywhere in the tree also marks its directory as a workspace root. This check uses the path only.
- For each dependency manifest, the rule walks its directory and every ancestor up to the root. Any `LOCKFILES` entry
  in one of those directories counts as locked. A lock that is in the tree but was not read still counts, as before.
- An unlocked manifest under a workspace root is reported once, at that root's `package.json`, or at its
  `pnpm-workspace.yaml` when the root has no `package.json`. Any other unlocked manifest is reported at its own path.
  Paths are deduplicated and sorted.
- HYG-004 (several lockfiles) is **unchanged**. It still uses the first manifest (`packageJsonWithDependencies`), so the
  differential stays limited to the three requested rules.
- Knock-on effect, not measured: the ledger control `lockfile` (`audit-ledger.ts:247`, `!has('HYG-003')`) now drops
  whenever any manifest is unlocked, not only when the first one is.

### 1.2 HYG-009: recognise more test layouts and stop counting HTML as source

Current behaviour (`code-audit.ts:460-461`): `SOURCE_EXT` (html and htm included) counts as source, and only
`isTestPath` counts as test evidence.

Change, limited to HYG-009. `isTestPath` in `packages/contracts/src/audit-paths.ts` is **not** widened, because
widening it would also change secret skipping, advisory usage, database rules and file-read priority:
- `MARKUP_EXT = {html, htm}` no longer counts toward the 5-file source threshold.
- `TEST_EVIDENCE = /(^|\/)tests\.py$|(^|\/)[^/]+\.Tests(\/|\.csproj$)|(^|\/)testing\//`. It matches Django `tests.py`,
  .NET `*.Tests/` directories and `*.Tests.csproj` files, and `testing/` directories. It rejects `Api.Testsuite/` and `mytesting/`.
- Rust inline tests: `scanFile` sets `inlineTests` when a read `.rs` file contains `#[cfg(test)]`. The flag also travels
  through `Scan` and `mergeScans`. While `inlineTests` is set, HYG-009 does not fire.

### 1.3 Quasar path rules: keystore and password-database files as SCR-001

Current behaviour: Uranus runs only Quasar's text detectors (`detectSecrets`). Quasar's `PATH_RULES`
(`quasar/domain/exposure-rules.ts:372`) are never applied: `keystore-file` covers p12, pfx, jks, keystore and bks, and
`password-database-file` covers kdbx and kdb.

Change:
- `audit-secrets.ts`: `SecretPorts` gains `pathRuleOf(path) => rule | undefined`. New
  `pathSecretFindings(paths, ports)` emits one `SCR-001` per matching tree path, with `line: null`, the narration's
  severity (`serious` for both rules), and `detail.credential` from the existing `credentialKind`. Examples:
  "Keystore file (PKCS#12, Java or BouncyCastle)" and "Password database (KeePass)". The file is never read.
  Paths under `EXCLUDED_DIR` or `isFixturePath` are skipped, the same way the text detectors skip test paths.
- `application/audit-engine.ts`: `AUDIT_PORTS.pathRuleOf` = first `PATH_RULES` entry whose extensions include
  `extensionOf(path)`, which is lower-cased.
- `code-audit.ts`: `raw.push(...pathSecretFindings(allPaths, ports))` runs with the repository-level rules, over every tree path.
- No new rule id, catalog entry or ledger partition. `SCR-001` is already in the `secrets` class. Its published id
  (`scan-secret-ids.ts`) is rule + path + credential kind + ordinal, and that already handles `line: null`.
- Difference from Quasar: Quasar identifies these files by blob sha, so a re-committed changed file becomes a new
  finding. Uranus identifies by path, so the finding is the same until the file moves or is removed.

### 1.4 Version, tests and registers changed in the patch
- `audit-catalog.ts`: `ENGINE.version` changes from `3.0.0` to `3.0.1`. `uranus-ruleset.ts` is regenerated with `--write`.
- Version pins changed to `3.0.1`: `test/scan-worker.test.js:99,102`, `test/uranus-cfamily.test.js:699` and
  `test/code-audit-ui.test.js:132,181`. With the version left at 3.0.0, scan-worker, uranus-cfamily and uranus-ruleset
  pass unchanged (3/3). Pins in fixture data (standing-model, data-architecture, uranus-coverage-proof) stay as they
  are, because they describe recorded scans.
- New `test/code-audit-hygiene.test.js` (5 tests): nested lock, root lock, per-manifest checking, workspace roots
  (npm and pnpm), each new test layout, the `Api.Testsuite` reject, HTML-only repositories, and keystore / kdbx
  detection with test, fixture and node_modules exclusion. It is a plain unit test, so no RUN_ELSEWHERE entry is needed.
  No new module or `.md` file, so no OWNERSHIP_MAP or DOCUMENTATION_MANIFEST change.

## 2. Same-input differential

Before = scratch tree at 6610b935, unchanged. After = the same tree with the patch. Inputs were identical in both runs.

### 2.1 Juice Shop 266448a, whole-repository audit (offline transport)
Driver: `scripts/uranus-repository-benchmark.js` `auditCorpus` on both trees, findings compared by rule, path and line.

| rule | added | removed |
|---|---|---|
| SCR-001 | 1: `ftp/incident-support.kdbx` (serious, confirmed) | 0 |
| HYG-003 | 1: `package.json` (warning, confirmed) | 0 |
| all others | 0 | 0 |

Total findings: 139 before, 141 after. HYG-003 `frontend/package.json` is kept. Juice Shop commits no lockfile at
all, so both manifests are unlocked. The root manifest was a false negative under 3.0.0 because only the first manifest
was checked. The kdbx file is a KeePass database that Juice Shop commits on purpose, as challenge material under `ftp/`.
It is a true exposure by the rule's definition.

### 2.2 Expected set (`node scripts/uranus-expected-set.js <juice-shop>`)

| | inScope | located | classified | confirmed | missed | unadjudicated (confirmed / needs-validation) |
|---|---|---|---|---|---|---|
| before | 17 | 8 | 7 | 4 | 9 | 132 (24 / 108) |
| after | 17 | 8 | 7 | 4 | 9 | 134 (26 / 108) |

The adjudicated recall does not change. The two new findings lie on no `vuln-code-snippet` marker, so they appear as
unadjudicated and are not counted as false. In both runs, `coverage.complete` is false with the offline transport. The
input is the same, so the comparison holds.

### 2.3 Repository benchmark fixtures (`node scripts/uranus-benchmark.js --json`)
- The JSON output is byte-identical before and after (`cmp`): 337 cases, 132 safe, tp 208, fn 0, fp 17,
  precision 0.9244, recall 1.
- All-rule dump over every fixture case: 640 findings before and 640 after. No
  finding was added or removed for any rule, including the 36 HYG-003 fixture findings. The benchmark measures only
  SEC/ACC rules, and its fixtures contain no case for the changed behaviour.

### 2.4 Targeted probes (same synthetic input against both engines)

| probe | 3.0.0 | candidate |
|---|---|---|
| lock in intermediate dir (`SOURCE/package-lock.json`, `SOURCE/motion-primitives/package.json`) | HYG-003 @ manifest (FP) | none |
| two independent unlocked manifests | HYG-003 @ a only | HYG-003 @ a, b |
| a locked, b unlocked | none (FN) | HYG-003 @ b |
| npm workspace, no lock, 2 members | HYG-003 @ packages/p | HYG-003 @ package.json (root) |
| npm workspace with root lock | none | none |
| pnpm-workspace.yaml in web/, no lock | HYG-003 @ web/app/package.json | HYG-003 @ web/pnpm-workspace.yaml |
| root lock, deep manifest | none | none |
| 6 .py files, no tests | HYG-009 | HYG-009 |
| + app/tests.py / Api.Tests/ / lib.rs #[cfg(test)] / testing/ | HYG-009 (FP) each | none each |
| 6 .html + 1 .js | HYG-009 (FP) | none |
| + Api.Testsuite/ (not a test project) | HYG-009 | HYG-009 |
| release.jks, server.p12, team.kdbx outside tests | none | SCR-001 x3 |
| test/fixtures/client.p12, node_modules/pkg/key.pfx, src/fixtures/a.jks | none | none |
| Signing/Release.KEYSTORE (upper case) | none | SCR-001 |

## 3. Checks run on the candidate (scratch tree)
- `npx tsc -p apps/api --noEmit`: exit 0. `npm run typecheck` (all five projects): exit 0.
- `npx eslint` on the 6 changed source and test files: exit 0. `test/code-audit-ui.test.js` was edited afterwards and was not re-linted. The repository-wide `npm run lint` was not run.
- `node --test` on test/code-audit-hygiene, code-audit, code-audit-accuracy, code-audit-coverage, uranus,
  uranus-ruleset, scan-worker, uranus-finding-ids, uranus-cfamily, exposure-rules and module-boundaries:
  15/15 files pass.
- `npm run test:unit` on the candidate tree: see section 6.
- Not run: native cargo tests (no Rust change), PG tests (no SQL or grant change), and the fullstack harness.

## 4. Compatibility plan (if approved)
1. Apply the patch as one engine commit. Bump to 3.0.1 and regenerate the digest. Update the version pins in the tests.
2. Update the qualified-ruleset references: `docs/architecture/mission/NX0_RECONCILIATION.md` (the only tracked text pin
   of `5d8fdeab…`). Add a 3.0.1 qualification record next to `docs/qualification/uranus-3.0-results.json` that carries
   this differential.
3. The broker binds a scan to the engine and ruleset the worker declares at claim time (`scan-worker.test.js:102`).
   Old scans keep 3.0.0 and their digest. New scans carry 3.0.1. Each publication names its engine version and
   ruleset (`scan-worker.test.js:99-102`). How the standing model compares findings across a version change was not
   checked. Expect fingerprint churn only for HYG-003 findings whose reported path moves: from a workspace member to the
   workspace root, or from a manifest to `pnpm-workspace.yaml`. Expect new SCR-001 and HYG-003 rows on rescans.
   HYG-009 rows on repositories with the newly recognised layouts disappear on rescan.
4. Hosted adjudication: T-rex-G/Form-Atlas-Atelier `SOURCE/motion-primitives/package.json`. If a lock exists at `SOURCE/`,
   the candidate drops the finding. If `SOURCE/` declares workspaces, the candidate moves it to the root. Otherwise the
   finding stays. That HYG-009 finding stays unless the pinned tree has one of the new test layouts. Ad-hoc `check_*.cjs`
   scripts are deliberately not counted as tests. The pinned source was not read, so this is unverified.

## 5. Known limits of the candidate
- Rust `#[cfg(test)]` is seen only in `.rs` files the audit read (traced set or rules-only pass). An unread file cannot clear HYG-009.
- `"workspaces"` is detected by a text match, not a JSON parse. A key with that name elsewhere in the manifest would
  mark a false root. The only effect is where an unlocked finding is reported.
- `*_spec.rb` outside `spec/` (r5.json) is not added. It was not part of the request.
- Uranus skips keystores in fixture and test paths. Quasar still reports them.

## 6. Full unit run on the candidate tree
`npm run test:unit` in the scratch tree finished with 21 of 445 programs failed in 344 s (`d1c/test-unit.log`).
The checks that live in `scripts/verify.js` passed, including `uranus-expected-set: ok` and the finding-id record
(262 findings in 337 cases).
- 19 of the 21 failed only because the scratch tree had no `dist/web` build ("The browser application is not built").
  With the main checkout's `dist` symlinked in, all 19 pass when re-run one by one.
- `test/code-audit-ui.test.js` failed on two `Uranus 3.0.0` pins. After the pins were updated in the patch, it passes (exit 0).
- `test/package-release.test.js` fails in the scratch tree ("packager must reject an output directory inside the
  source root") and passes on the main checkout (exit 0). The packager is not touched by the patch. The cause is
  probably the worktree's location under /tmp or its symlinked `node_modules`/`dist`. This was not investigated.
- `test/documentation-architecture.test.js` did not fail here. The scratch tree has no untracked `.claude/worktrees`.
- The complete suite was not re-run after the code-audit-ui pin fix. Only that file was re-run.

## Appendix A: the exact patch

Apply with `git apply` at the repository root after approval; then run `node scripts/uranus-ruleset.js --write`
and the full unit gate.

```diff
diff --git a/apps/api/src/modules/uranus/application/audit-engine.ts b/apps/api/src/modules/uranus/application/audit-engine.ts
index 7e581765..8b3c0d56 100644
--- a/apps/api/src/modules/uranus/application/audit-engine.ts
+++ b/apps/api/src/modules/uranus/application/audit-engine.ts
@@ -1,7 +1,7 @@
 import { POLICY_PATH, readAuditPolicy } from '../../kepler/domain.ts';
-import { detectInText, RULE_NARRATION } from '../../quasar/domain.ts';
+import { detectInText, PATH_RULES, RULE_NARRATION } from '../../quasar/domain.ts';
 import { ownEntry } from '../../../platform/values/fields.ts';
-import { LIMITS, selectFiles as selectWith, type AuditLimits, type Selection, type ReaderSkip, type TreeEntry } from '../domain/audit-files.ts';
+import { LIMITS, extensionOf, selectFiles as selectWith, type AuditLimits, type Selection, type ReaderSkip, type TreeEntry } from '../domain/audit-files.ts';
 import { analyse as analyseWith, scanRules as scanWith, type AnalyseInput, type AuditFile, type AuditPorts, type Scan } from '../domain/code-audit.ts';
 
 /*
@@ -14,6 +14,7 @@ import { analyse as analyseWith, scanRules as scanWith, type AnalyseInput, type
 export const AUDIT_PORTS: AuditPorts = Object.freeze({
   detectSecrets: (text: string) => detectInText({ text }).candidates,
   narrationOf: (rule: string) => ownEntry(RULE_NARRATION, rule),
+  pathRuleOf: (path: string) => PATH_RULES.find(rule => rule.extensions.includes(extensionOf(path)))?.rule,
   readAuditPolicy
 });
 
diff --git a/apps/api/src/modules/uranus/domain/audit-catalog.ts b/apps/api/src/modules/uranus/domain/audit-catalog.ts
index 8c81b8d1..128a9857 100644
--- a/apps/api/src/modules/uranus/domain/audit-catalog.ts
+++ b/apps/api/src/modules/uranus/domain/audit-catalog.ts
@@ -23,7 +23,7 @@ export interface RuleDefinition {
 }
 
 /* The engine's name and version, carried in every result and export. */
-export const ENGINE = Object.freeze({ name: 'Uranus', version: '3.0.0', ruleset: RULESET_DIGEST });
+export const ENGINE = Object.freeze({ name: 'Uranus', version: '3.0.1', ruleset: RULESET_DIGEST });
 
 export const CATEGORIES: readonly Category[] = Object.freeze([
   Object.freeze({ id: 'supply-chain', label: 'Supply chain', weight: 0.15 }),
diff --git a/apps/api/src/modules/uranus/domain/audit-secrets.ts b/apps/api/src/modules/uranus/domain/audit-secrets.ts
index 49a0e450..0bbe1e8a 100644
--- a/apps/api/src/modules/uranus/domain/audit-secrets.ts
+++ b/apps/api/src/modules/uranus/domain/audit-secrets.ts
@@ -1,11 +1,13 @@
 import type { DetectedCandidate, RuleNarration } from '../../quasar/domain.ts';
-import { isTestPath } from './audit-files.ts';
+import { EXCLUDED_DIR, isFixturePath, isTestPath } from './audit-files.ts';
 import type { RuleFile, RuleHit } from './line-rules.ts';
 
 /* Exposure's detectors and what it says of each, as the audit is handed them: the module's wiring passes Quasar's own. */
 export interface SecretPorts {
   readonly detectSecrets: (text: string) => readonly DetectedCandidate[];
   readonly narrationOf: (rule: string) => RuleNarration | undefined;
+  /* Exposure's path rule for a file that is a credential store whatever it holds (a keystore, a password database). */
+  readonly pathRuleOf: (path: string) => string | undefined;
 }
 
 /* A committed credential: the detector's kind of credential in words, never its value. */
@@ -61,3 +63,26 @@ export function secretFindings(file: RuleFile, { detectSecrets, narrationOf }: S
   }
   return out;
 }
+
+/* A file-level secret hit: a path, no line. */
+export interface PathSecretHit extends Omit<SecretHit, 'line'> {
+  readonly path: string;
+  readonly line: null;
+}
+
+/*
+ * A committed keystore or password database, named by its path and never read: it is binary, and its contents are the
+ * exposure. One finding per file, on no line. Tests, fixtures and vendored or built trees are left to Exposure, as the
+ * text detectors leave them.
+ */
+export function pathSecretFindings(paths: readonly string[], { pathRuleOf, narrationOf }: SecretPorts): PathSecretHit[] {
+  const out: PathSecretHit[] = [];
+  for (const path of paths) {
+    if (EXCLUDED_DIR.test(path) || isFixturePath(path)) continue;
+    const rule = pathRuleOf(path);
+    if (!rule) continue;
+    const narration = narrationOf(rule);
+    out.push({ rule: 'SCR-001', path, line: null, severity: narration ? narration.severity : 'serious', detail: { credential: credentialKind(rule, narrationOf) } });
+  }
+  return out;
+}
diff --git a/apps/api/src/modules/uranus/domain/code-audit.ts b/apps/api/src/modules/uranus/domain/code-audit.ts
index 471336d3..4482d192 100644
--- a/apps/api/src/modules/uranus/domain/code-audit.ts
+++ b/apps/api/src/modules/uranus/domain/code-audit.ts
@@ -82,7 +82,15 @@ import {
 import { fingerprint, lineOf, suppression, type Suppression } from './audit-text.ts';
 import { LINE_RULES, WORKFLOW, codeOf, fileRules, lexical, type RuleFile } from './line-rules.ts';
 import { clientFile, firebaseFindings, serviceRoleFindings, sqlEvents, sqlFindings, type SqlEvent } from './audit-database.ts';
-import { secretFindings, type SecretPorts } from './audit-secrets.ts';
+import { pathSecretFindings, secretFindings, type SecretPorts } from './audit-secrets.ts';
+/* Markup counted as source by the readers, but not code a test would exercise. */
+const MARKUP_EXT: ReadonlySet<string> = new Set(['html', 'htm']);
+/*
+ * Test layouts isTestPath does not name, for HYG-009 only: Django's tests.py, a .NET *.Tests project, a testing/
+ * directory. Matches: app/tests.py, src/Api.Tests/Foo.cs, Api.Tests.csproj, pkg/testing/x.go.
+ * Rejects: app/tests_util.txt, src/Api.Testsuite/Foo.cs, mytesting/x.go.
+ */
+const TEST_EVIDENCE = /(^|\/)tests\.py$|(^|\/)[^/]+\.Tests(\/|\.csproj$)|(^|\/)testing\//;
 import { dockerfileFindings, manifestFindings, terraformFindings } from './audit-infrastructure.ts';
 import { advisoryKey, dedupePackages, lookAlike, nameKey, packageJsonFindings, packageKey, readDependencies, requirementsPackages, type DependencyReading, type InventoryEntry } from './dependencies.ts';
 import { advisoryFindings, assessDependencyRisk, type AdvisoryAnswer, type ExploitAnswer } from './advisories.ts';
@@ -113,6 +121,11 @@ interface ScanContext {
   rateLimited: boolean;
   authRoute: { readonly path: string; readonly line: number } | null;
   packageJsonWithDependencies: string | null;
+  /* Every package.json that declares registry packages, and the directories of those that declare workspaces. */
+  readonly dependencyManifests: string[];
+  readonly workspaceRoots: string[];
+  /* A Rust file carries its unit tests inline, behind #[cfg(test)]. */
+  inlineTests: boolean;
 }
 /* A rules-only pass over files beyond the traced set: rules, places, packages and flags -- never text. */
 export interface Scan {
@@ -122,6 +135,9 @@ export interface Scan {
   readonly rateLimited: boolean;
   readonly authRoute: ScanContext['authRoute'];
   readonly packageJsonWithDependencies: string | null;
+  readonly dependencyManifests?: readonly string[];
+  readonly workspaceRoots?: readonly string[];
+  readonly inlineTests?: boolean;
   readonly controls: Readonly<Record<string, string>>;
   readonly extensions: Readonly<Record<string, number>>;
   readonly aiUsed: boolean;
@@ -284,7 +300,7 @@ export function score(findings: readonly ScoredFinding[]): ScoreReading {
  * declares packages -- goes on the context.
  */
 function scanContext(): ScanContext {
-  return { raw: [], packages: [], usesEnvironment: false, rateLimited: false, authRoute: null, packageJsonWithDependencies: null };
+  return { raw: [], packages: [], usesEnvironment: false, rateLimited: false, authRoute: null, packageJsonWithDependencies: null, dependencyManifests: [], workspaceRoots: [], inlineTests: false };
 }
 function scanFile(file: RuleFile, context: ScanContext, ports: SecretPorts): void {
   secretFindings(file, ports).forEach(finding => context.raw.push({ ...finding, path: file.path }));
@@ -304,7 +320,10 @@ function scanFile(file: RuleFile, context: ScanContext, ports: SecretPorts): voi
     manifest.out.forEach(finding => context.raw.push({ ...finding, path: file.path }));
     context.packages.push(...manifest.packages);
     if (manifest.hasDependencies && !context.packageJsonWithDependencies) context.packageJsonWithDependencies = file.path;
+    if (manifest.hasDependencies) context.dependencyManifests.push(file.path);
+    if (/"workspaces"\s*:/.test(file.text)) context.workspaceRoots.push(dirName(file.path));
   }
+  if (!context.inlineTests && file.ext === 'rs' && /#\[cfg\(test\)\]/.test(file.text)) context.inlineTests = true;
   if (isRequirements(file.base) && !isFixturePath(file.path)) context.packages.push(...requirementsPackages(file));
   if (isDockerfile(file.path)) context.raw.push(...dockerfileFindings(file).map(finding => ({ ...finding, path: file.path })));
   if (file.ext === 'tf') context.raw.push(...terraformFindings(file).map(finding => ({ ...finding, path: file.path })));
@@ -391,6 +410,7 @@ export function scanRules(files: readonly AuditFile[] | null | undefined, ports:
   return {
     raw: context.raw, packages: context.packages, usesEnvironment: context.usesEnvironment, rateLimited: context.rateLimited,
     authRoute: context.authRoute, packageJsonWithDependencies: context.packageJsonWithDependencies,
+    dependencyManifests: context.dependencyManifests, workspaceRoots: context.workspaceRoots, inlineTests: context.inlineTests,
     controls: controlsFound, extensions, aiUsed, files: read, database, databasePaths
   };
 }
@@ -404,6 +424,8 @@ export function mergeScans(a: Scan | null | undefined, b: Scan | null | undefine
     raw: [...a.raw, ...b.raw], packages: [...a.packages, ...b.packages],
     usesEnvironment: a.usesEnvironment || b.usesEnvironment, rateLimited: a.rateLimited || b.rateLimited,
     authRoute: a.authRoute || b.authRoute, packageJsonWithDependencies: a.packageJsonWithDependencies || b.packageJsonWithDependencies,
+    dependencyManifests: [...(a.dependencyManifests || []), ...(b.dependencyManifests || [])],
+    workspaceRoots: [...(a.workspaceRoots || []), ...(b.workspaceRoots || [])], inlineTests: Boolean(a.inlineTests || b.inlineTests),
     controls: { ...b.controls, ...a.controls }, extensions, aiUsed: a.aiUsed || b.aiUsed, files: (a.files || 0) + (b.files || 0),
     database: [...(a.database || []), ...(b.database || [])], databasePaths: [...(a.databasePaths || []), ...(b.databasePaths || [])]
   };
@@ -453,12 +475,34 @@ export function analyse({ files, paths, registry = new Map(), advisories = new M
   if (packageJsonWithDependencies) {
     const dir = dirName(packageJsonWithDependencies);
     const locks = LOCKFILES.filter(lock => pathSet.has(dir ? `${dir}/${lock}` : lock));
-    if (!locks.length && !LOCKFILES.some(lock => pathSet.has(lock))) raw.push({ rule: 'HYG-003', path: packageJsonWithDependencies, line: null });
     if (locks.filter(lock => lock !== 'npm-shrinkwrap.json').length > 1) raw.push({ rule: 'HYG-004', path: packageJsonWithDependencies, line: null });
   }
+  /*
+   * Every manifest that declares packages, judged by the nearest lock at or above it: npm, yarn and pnpm all resolve a
+   * workspace member from the lock at the workspace root. A member of a workspace with no lock is reported once, at
+   * the workspace root's manifest; any other unlocked manifest at its own path.
+   */
+  const workspaceRoots = new Set([...context.workspaceRoots, ...((beyond && beyond.workspaceRoots) || [])]);
+  for (const filePath of allPaths) if (baseName(filePath) === 'pnpm-workspace.yaml') workspaceRoots.add(dirName(filePath));
+  const unlocked = new Set<string>();
+  for (const manifest of new Set([...context.dependencyManifests, ...((beyond && beyond.dependencyManifests) || [])])) {
+    const ancestors: string[] = [];
+    for (let dir = dirName(manifest); ; dir = dirName(dir)) {
+      ancestors.push(dir);
+      if (!dir) break;
+    }
+    if (ancestors.some(dir => LOCKFILES.some(lock => pathSet.has(dir ? `${dir}/${lock}` : lock)))) continue;
+    const root = ancestors.find(dir => workspaceRoots.has(dir));
+    const rootFile = root === undefined ? undefined : ['package.json', 'pnpm-workspace.yaml'].map(base => (root ? `${root}/${base}` : base)).find(file => pathSet.has(file));
+    unlocked.add(rootFile ?? manifest);
+  }
+  for (const manifest of [...unlocked].sort()) raw.push({ rule: 'HYG-003', path: manifest, line: null });
   if (!allPaths.some(filePath => /^readme(\.[a-z]+)?$/i.test(filePath))) raw.push({ rule: 'HYG-008', path: null, line: null });
-  const sourceCount = allPaths.filter(filePath => SOURCE_EXT.has(extensionOf(filePath)) && !EXCLUDED_DIR.test(filePath)).length;
-  if (sourceCount >= 5 && !allPaths.some(filePath => isTestPath(filePath))) raw.push({ rule: 'HYG-009', path: null, line: null });
+  /* Markup is not code a test exercises; HTML does not make a repository one that needs tests. */
+  const sourceCount = allPaths.filter(filePath => SOURCE_EXT.has(extensionOf(filePath)) && !MARKUP_EXT.has(extensionOf(filePath)) && !EXCLUDED_DIR.test(filePath)).length;
+  const inlineTests = context.inlineTests || Boolean(beyond && beyond.inlineTests);
+  if (sourceCount >= 5 && !inlineTests && !allPaths.some(filePath => isTestPath(filePath) || TEST_EVIDENCE.test(filePath))) raw.push({ rule: 'HYG-009', path: null, line: null });
+  raw.push(...pathSecretFindings(allPaths, ports));
   if (authRoute && !rateLimited) raw.push({ rule: 'SEC-012', path: authRoute.path, line: authRoute.line });
   raw.push(...sqlFindings([...sqlEvents(prepared), ...((beyond && beyond.database) || [])], supabase));
 
diff --git a/apps/api/src/modules/uranus/domain/uranus-ruleset.ts b/apps/api/src/modules/uranus/domain/uranus-ruleset.ts
index 29709e6e..97ecb651 100644
--- a/apps/api/src/modules/uranus/domain/uranus-ruleset.ts
+++ b/apps/api/src/modules/uranus/domain/uranus-ruleset.ts
@@ -1,2 +1,2 @@
 // Generated by node scripts/uranus-ruleset.js --write
-export const RULESET_DIGEST = '5d8fdeabfc802efca7a5dff4f33aa5ffceef1dfe446e21f0f123ed913d1fcf7a';
+export const RULESET_DIGEST = '1c8c552987a092f15484ef0a9ebfb992a65543a5fc703a12c83a8dd941845a84';
diff --git a/test/code-audit-hygiene.test.js b/test/code-audit-hygiene.test.js
new file mode 100644
index 00000000..b12cb936
--- /dev/null
+++ b/test/code-audit-hygiene.test.js
@@ -0,0 +1,56 @@
+'use strict';
+
+/*
+ * Uranus 3.0.1: HYG-003 judges every manifest by its nearest lock or workspace root, HYG-009 knows more test layouts
+ * and no longer counts markup as source, and a committed keystore or password database is a committed credential.
+ */
+const test = require('node:test');
+const assert = require('node:assert');
+const { analyse } = require('../apps/api/src/modules/uranus/index.ts');
+
+const deps = JSON.stringify({ name: 'x', dependencies: { express: '^4.0.0' } });
+const workspace = JSON.stringify({ name: 'root', private: true, workspaces: ['packages/*'] });
+const code = count => Array.from({ length: count }, (_, i) => ({ path: `src/m${i}.py`, text: 'x = 1\n' }));
+const hits = (files, rule) => analyse({ files, paths: files.map(file => file.path) }).findings
+  .filter(finding => finding.rule === rule).map(finding => finding.path).sort();
+
+test('HYG-003 judges each manifest by the nearest lock at or above it', () => {
+  assert.deepEqual(hits([{ path: 'SOURCE/package-lock.json', text: '{}' }, { path: 'SOURCE/lib/package.json', text: deps }], 'HYG-003'), []);
+  assert.deepEqual(hits([{ path: 'package-lock.json', text: '{}' }, { path: 'deep/x/package.json', text: deps }], 'HYG-003'), []);
+  assert.deepEqual(hits([{ path: 'a/package.json', text: deps }, { path: 'a/yarn.lock', text: '' }, { path: 'b/package.json', text: deps }], 'HYG-003'), ['b/package.json']);
+  assert.deepEqual(hits([{ path: 'a/package.json', text: deps }, { path: 'b/package.json', text: deps }], 'HYG-003'), ['a/package.json', 'b/package.json']);
+});
+
+test('HYG-003 reports an unlocked workspace once, at its root', () => {
+  const members = [{ path: 'packages/p/package.json', text: deps }, { path: 'packages/q/package.json', text: deps }];
+  assert.deepEqual(hits([{ path: 'package.json', text: workspace }, ...members], 'HYG-003'), ['package.json']);
+  assert.deepEqual(hits([{ path: 'package.json', text: workspace }, { path: 'pnpm-lock.yaml', text: '' }, ...members], 'HYG-003'), []);
+  assert.deepEqual(hits([{ path: 'web/pnpm-workspace.yaml', text: 'packages: ["*"]' }, { path: 'web/app/package.json', text: deps }], 'HYG-003'), ['web/pnpm-workspace.yaml']);
+});
+
+test('HYG-009 recognises tests.py, *.Tests projects, Rust inline tests and testing/ directories', () => {
+  assert.deepEqual(hits(code(6), 'HYG-009'), [null]);
+  for (const evidence of [
+    { path: 'app/tests.py', text: 'def test_x(): pass\n' },
+    { path: 'src/Api.Tests/UnitTest1.cs', text: 'class T {}\n' },
+    { path: 'Api.Tests.csproj', text: '<Project />\n' },
+    { path: 'src/lib.rs', text: 'pub fn f() {}\n#[cfg(test)]\nmod tests {}\n' },
+    { path: 'pkg/testing/helpers.go', text: 'package testing\n' }
+  ]) assert.deepEqual(hits([...code(6), evidence], 'HYG-009'), [], evidence.path);
+  assert.deepEqual(hits([...code(6), { path: 'src/Api.Testsuite/Foo.cs', text: 'class F {}\n' }], 'HYG-009'), [null]);
+});
+
+test('HYG-009 does not count markup as source', () => {
+  const site = [...Array.from({ length: 6 }, (_, i) => ({ path: `site/p${i}.html`, text: '<p>x</p>\n' })), { path: 'site/a.js', text: 'let a = 1;\n' }];
+  assert.deepEqual(hits(site, 'HYG-009'), []);
+});
+
+test('a committed keystore or password database is a committed credential, never read', () => {
+  const files = [{ path: 'android/app/release.jks' }, { path: 'vault/team.kdbx' }, { path: 'Signing/Release.KEYSTORE' },
+    { path: 'test/fixtures/client.p12' }, { path: 'node_modules/pkg/key.pfx' }, { path: 'src/fixtures/a.jks' }];
+  const found = analyse({ files, paths: files.map(file => file.path) }).findings.filter(finding => finding.rule === 'SCR-001');
+  assert.deepEqual(found.map(finding => finding.path).sort(), ['Signing/Release.KEYSTORE', 'android/app/release.jks', 'vault/team.kdbx']);
+  assert.ok(found.every(finding => finding.line === null && finding.severity === 'serious'));
+  assert.deepEqual(found.map(finding => finding.detail.credential).sort(),
+    ['Keystore file (PKCS#12, Java or BouncyCastle)', 'Keystore file (PKCS#12, Java or BouncyCastle)', 'Password database (KeePass)']);
+});
diff --git a/test/code-audit-ui.test.js b/test/code-audit-ui.test.js
index d3cf5e27..09698565 100644
--- a/test/code-audit-ui.test.js
+++ b/test/code-audit-ui.test.js
@@ -129,7 +129,7 @@ const terms = require('../apps/web/src/features/uranus/audit-terms.ts');
   assert.match(waivedBrief, /\*\*What is unknown\.\*\* .+\n\n\*\*How to confirm\.\*\* /);
   assert.match(waivedBrief, /## Coverage\n\n\| Class \| Status \| What was read \|/);
   assert.match(waivedBrief, /\| Business logic \| Not assessed \|/);
-  assert.match(waivedBrief, /by Uranus 3\.0\.0\.\n\d+ confirmed, \d+ to confirm\./);
+  assert.match(waivedBrief, /by Uranus 3\.0\.1\.\n\d+ confirmed, \d+ to confirm\./);
   assert.match(waivedBrief, /\| SEC-005 \| .+ \| `src\/nonce\.js:1` \| display nonce \\\| not a secret \|/, 'a pipe in the reason cannot break the table');
 
   /* SARIF 2.1.0: rules once each, tagged with their CWE; results at file and line; a waiver as an in-source suppression. */
@@ -178,7 +178,7 @@ const terms = require('../apps/web/src/features/uranus/audit-terms.ts');
   assert.strictEqual(lead.properties.verdict, 'needs-validation');
   assert(lead.properties.howToConfirm.length > 20);
   assert(!lead.codeFlows);
-  assert.strictEqual(repoRun.properties.engine, 'Uranus 3.0.0');
+  assert.strictEqual(repoRun.properties.engine, 'Uranus 3.0.1');
   assert(repoRun.properties.coverage.some(entry => entry.class === 'logic' && entry.status === 'not-assessed'));
   assert.strictEqual(repoRun.tool.driver.rules[sqlResult.ruleIndex].id, 'SEC-001', 'ruleIndex points at its rule');
   assert(sqlResult.partialFingerprints['nebulaverseFinding/v1']);
diff --git a/test/scan-worker.test.js b/test/scan-worker.test.js
index 42ea9b40..90c5e43f 100644
--- a/test/scan-worker.test.js
+++ b/test/scan-worker.test.js
@@ -96,10 +96,10 @@ function broker({ treeStatus = 200, heartbeat = 200, heartbeatBody = null, blobD
   assert.deepEqual(plain.calls[inventoried].body, { listed: 1, components: [
     { ecosystem: 'npm', name: 'express', version: '4.17.1', purl: 'pkg:npm/express@4.17.1', source: 'pin', direct: true, dev: false, path: 'package.json' }
   ] });
-  assert.equal(published.engine.version, '3.0.0', 'Uranus 3.0.0, unchanged');
+  assert.equal(published.engine.version, '3.0.1', 'Uranus 3.0.1');
   assert.match(RULESET_DIGEST, /^[0-9a-f]{64}$/);
   assert.equal(published.engine.ruleset, RULESET_DIGEST, 'the publication names the ruleset it ran');
-  assert.deepEqual(plain.calls.find(call => call.path.endsWith('/claim')).body.engine, { name: 'Uranus', version: '3.0.0', ruleset: RULESET_DIGEST },
+  assert.deepEqual(plain.calls.find(call => call.path.endsWith('/claim')).body.engine, { name: 'Uranus', version: '3.0.1', ruleset: RULESET_DIGEST },
     'the claim declares the engine and ruleset the broker binds the scan to');
   assert(published.findings.some(finding => finding.path === 'src/server.js' && ['critical', 'serious'].includes(finding.severity)),
     `a command built from the request is found: ${JSON.stringify(published.findings.map(f => [f.ruleId, f.severity, f.path]))}`);
diff --git a/test/uranus-cfamily.test.js b/test/uranus-cfamily.test.js
index 6af2c40b..ff7b6342 100644
--- a/test/uranus-cfamily.test.js
+++ b/test/uranus-cfamily.test.js
@@ -696,7 +696,7 @@ func user(w http.ResponseWriter, r *http.Request) {
     { path: 'go.mod', text: 'module example.com/app\n\ngo 1.22\n' }
   ];
   const result = audit.analyse({ files, paths: files.map(file => file.path) });
-  assert.strictEqual(result.engine.version, '3.0.0');
+  assert.strictEqual(result.engine.version, '3.0.1');
   assert.strictEqual(result.engine.traced.go, 1);
   assert.strictEqual(result.engine.traced.java, 1);
   assert.strictEqual(result.engine.traced.php, 1);
```
