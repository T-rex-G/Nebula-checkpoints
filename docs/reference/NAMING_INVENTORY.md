# Naming inventory: Nebulavisory

The product is **Nebulavisory** (ADR-098, cased by ADR-109). Its name is written once, in
`packages/contracts/src/product.ts`, and read from there by the server, the
page, the build and the tooling. This inventory lists what changed with the
name and what kept the earlier one, **Nebulaverse-X**, and why.
The table of what was renamed is as it was written then: some of what it names,
and some of the tests, went with the earlier product (NX-9).
`config/legacy-names.json` is its machine-readable form, and
`test/product-naming.test.js` holds the tree to it: a new mention of the
earlier name fails until it is classified here.

Environment variables keep their neutral `NV_` prefix, so none is renamed and
no deprecated key is introduced. Cookies, browser storage keys and service
worker caches already used neutral `nv_` and `nv-` names and are unchanged.

## The casing: Nebulavisory (ADR-109)

The owner cased the name **Nebulavisory**. The tables below record the rename
from Nebulaverse-X as it was applied, under the casing of the time,
NebulaVisory. Everything they list as renamed now reads Nebulavisory, because
each reads the one name in `packages/contracts/src/product.ts`, now version 2:

- the interface, its titles and messages;
- the web manifest's name and short name;
- the release archive, `Nebulavisory-v<version>.zip`, and the qualification
  record and closeout file names derived from it;
- the qualification record's `product` and `/api/version`'s `product`;
- the user agents the product sends;
- the commit messages it writes;
- the SBOM's tool name;
- the CI and alpha.17 workflow names and the release artifact's name;
- the project name in `WORK_CONTINUITY.json` and the documentation manifest;
- the present documents.

Nothing that something outside the product reads depends on the casing. The
package name, `PRODUCT_SLUG`, the protocol agent, the download names and
every kept identifier below are lower case and unchanged. Required checks are
named by job, and no job is renamed. The Uranus detector provenance digest
covers the product contract, so it moved and was recorded again with
`node scripts/uranus-ruleset.js --write`.

A deployment built before ADR-109 answers `/api/version` with
`"product": "NebulaVisory"`. A candidate is compared with its own build, so
the gates are unaffected; an operator comparing by hand should expect the
earlier casing from an earlier build.

The earlier casing stays where something was done under it: the historical
paths, these naming records, and the dated mission records that
`config/legacy-names.json` lists under `formerCasing`. `test/product-naming.test.js`
fails if a present file writes it.

## Renamed

| Current value | Consumer | Proposed value | Compatibility action | Test | Owner decision |
|---|---|---|---|---|---|
| Nebulaverse-X, in the interface: landing, sign-in, titles, settings, dialogs and notices | Readers | NebulaVisory | Read from the product contract; the markup through `__NV_PRODUCT_NAME__` | `test/product-naming.test.js`, `test/e2e/semantic.js` | None |
| Nebulaverse-X, in the web manifest's name and short name | Installed web apps | NebulaVisory | Renamed; the manifest's `id` is kept, so installed copies keep updating | `test/product-naming.test.js` | None |
| `nebulaverse-x`, the package name | npm and the release tooling | `nebulavisory` | Renamed in package.json and in the lockfile's root, nothing else in the lockfile | `test/product-naming.test.js`, `test/release-contract.test.js` | None |
| `Nebulaverse-X-v<version>.zip`, the release archive | CI and the qualification | `NebulaVisory-v<version>.zip` | Derived from the product name; the workflows follow | `test/package-release.test.js` | None |
| The qualification record and closeout file names | The qualification | `NebulaVisory-v<version>-Public-Alpha-*` | Derived from the product name | `test/public-alpha-gate-cli.test.js` | None |
| The qualification record's `product` | The gate that writes it and the verifier | NebulaVisory | Both read the contract. A record is verified only against its own version, so an earlier record is never read with the new name | `test/public-alpha-qualification-contract.test.js` | None |
| `/api/version`'s `product` | The hosted gates and operators | NebulaVisory | Read from the contract; a candidate is compared with its own build | `test/server-smoke.test.js` | None |
| User agents to GitHub, OSV, deps.dev, the exploit feeds, credential verification and checked sites | Those services | `NebulaVisory`, `NebulaVisory-Audit/1.0`, `NebulaVisory-Exposure-Reader/1.0` and so on | Renamed. The site check still obeys robots.txt groups written for its earlier token | `test/product-naming.test.js`, `test/exposure-reader.test.js` | None |
| `agent=nebulaverse/4.6.0`, the native push's protocol agent | GitHub's receive-pack | `agent=nebulavisory/<version>` | Renamed, with the product's real version | `test/workbench-collaboration-routes.test.js` | None |
| "via Nebulaverse-X" in commit messages the product writes | Repositories' histories | "via NebulaVisory" | Renamed; earlier commits are history | `test/workbench-repository-routes.test.js`, `test/corona-routes.test.js` | None |
| `nebulaverse-governance-<id>.json` and `nebulaverse-emergency-...json`, downloaded file names | Readers | `nebulavisory-...` | Renamed; the files' `kind` and `format` are kept | `test/kepler-governance-routes.test.js`, `test/corona-emergency.test.js` | None |
| The SBOM's tool name | SBOM consumers (informational) | NebulaVisory Uranus | Renamed; the property names are kept | `test/code-audit-ui.test.js` | None |
| The CI and alpha.17 workflow names and the release artifact's name | GitHub Actions' display | NebulaVisory CI, NebulaVisory alpha.17 qualification, NebulaVisory-release | Renamed. Required checks are named by job, and no job is renamed | None | None |
| Lint configuration names, build plugin names, CI keyring files | Tooling | `nebulavisory/...` | Renamed | `test/lint-erasable-syntax.test.js`, the build check | None |
| The project name in `WORK_CONTINUITY.json` and the documentation manifest | Continuity tooling | NebulaVisory | Renamed, and the continuity documents generated again | `test/work-continuity.test.js`, `test/documentation-architecture.test.js` | None |
| The present documents: README, architecture, operations, reference, vision, release and the accessibility audit template | Readers and operators | NebulaVisory | Renamed. The Render service and the identifiers below keep their names where these documents give them | `test/product-naming.test.js`, `test/public-alpha-documentation.test.js` | None |

## Kept

| Value | Consumer | Why it is kept | Test |
|---|---|---|---|
| `NEBULAVERSE-GOVERNANCE-GENESIS-V1` | Governance history that earlier releases wrote, and the applied migration 015 | As history. Kept history starts from it and the applied migration names it. Nothing here reads that history: the file is an input of the engine's digest and stays byte for byte. | `test/uranus-ruleset.test.js` |
| `nebulaverse-x/` | Key derivation from `SESSION_SECRET`: the HKDF salt and info prefix | Every derived key is bound to these labels. With others, the rate limit would take the session values already given out for strangers', and every staging cookie would end. | `test/key-derivation.test.js` |
| `nebulaverse-x.release-tree.v1` | The release tree fingerprint's hash domain | Recorded fingerprints of earlier releases must stay reproducible from their trees. | `test/product-naming.test.js` |
| `nebulaverse-control-catalog` | Control mappings that earlier releases recorded | As history. Recorded mappings name the catalogue they were mapped against. Nothing here maps controls: the file is an input of the engine's digest. | `test/uranus-ruleset.test.js` |
| `nebulaverse-policy-template-catalog` | Policies that earlier releases recorded | As history, like the control catalogue: recorded policies name the catalogue they came from. | `test/uranus-ruleset.test.js` |
| `x-nebulaverse-correlation-id` | The page, API clients and operators' logs | Requests and logs are correlated by this header name. | `test/public-errors-server-contract.test.js` |
| `.nebulaverse/audit.json` | A customer repository's own audit policy | Repositories already hold policy at this path. A second path would need precedence and ambiguity rules first. Accepting `.nebulavisory/` beside it is the owner's to schedule. | `test/code-audit-policy.test.js` |
| `.nebulaverse/licences.json` | A customer repository's own licence policy | As `.nebulaverse/audit.json`. | `test/licences.test.js` |
| `.nebulaverse/licenses.json` | The same, in the American spelling | As `.nebulaverse/audit.json`. | `test/licences.test.js` |
| `'nebulaverse'` | The offline commit queue (IndexedDB) that the earlier application left in a browser | It may hold commits that somebody never sent. The account page counts it by that name, without opening a database the browser does not list, and removes it when asked. | `test/legacy-browser-data.test.js` |
| `Nebulaverse-X governance history is append-only` | Applied migrations 007 and 015 | As history. Applied migrations are not edited. | None |
| `Nebulaverse-X alpha privacy evidence is immutable` | Applied migration 015 | As history. Applied migrations are not edited. | None |
| `Nebulaverse runtime enforcement supports at most 100 active policies per repository scope` | Applied migration 011 | As history. Applied migrations are not edited. | None |
| `Nebulaverse-X-v5.3.0-alpha.16` | Recorded subjects and archives of the alpha.16 candidates | As history. Earlier candidates were released under these names. | None |
| `# Deploy Nebulaverse-X 5\.2\.1` | The documentation check's list of stale headings | It keeps the 5.2.1 deployment guide's heading, from before the rename, out of the present documents. | `test/documentation-architecture.test.js` |

## Kept until NX-9

What was kept while the earlier product was in the tree, as it was written then.
NX-9 deleted the code that wrote and read most of these names, and the tests named
beside them; `7635a76f` is the last commit that holds both. The names themselves
are still on what people keep: exported files and snapshots, alerts at GitHub code
scanning, receivers of governance webhooks, sites' robots.txt files, an installed
web app, a service at Render.

| Current value | Consumer | Proposed value | Compatibility action | Test | Owner decision |
|---|---|---|---|---|---|
| `NEBULAVERSE-EVIDENCE-GENESIS-V2` | Corona's evidence hash chain: the previous-hash of every chain's first record | Unchanged | Kept. Every kept chain is verified from it; another value fails each one. | `test/corona-evidence-chain.test.js` | None |
| `NEBULAVERSE-GOVERNANCE-GENESIS-V1` | Kepler's governance audit chain, in the server and in migration 015 | Unchanged | Kept. Kept governance history is verified from it, and the applied migration names it. | `test/alpha-privacy-store.test.js` | None |
| `nebulaverse-x/` | Key derivation for stored secrets and sessions: the HKDF salt and info prefix | Unchanged | Kept. Every derived key is bound to these labels; others derive other keys, so stored provider tokens become unreadable and every session ends. | `test/key-derivation.test.js` | None |
| `nebulaverse-x.provider-write.operation-id.v1` | The mutation gateway's provider-write operation ids (ADR record of the field set) | Unchanged | Kept. Recorded operation ids are recomputed from this domain to match retries and evidence. | `test/product-naming.test.js` | None |
| `nebulaverse-x.release-tree.v1` | The release tree fingerprint's hash domain | Unchanged | Kept. Recorded fingerprints of earlier releases must stay reproducible from their trees. | `test/product-naming.test.js` | None |
| `nebulaverse-control-catalog` | Kepler's control catalogue id, carried in recorded control mappings | Unchanged | Kept. Recorded mappings name the catalogue they were mapped against. | `test/control-mapping.test.js` | None |
| `nebulaverse-policy-template-catalog` | Kepler's policy template catalogue id | Unchanged | Kept. As the control catalogue: recorded policies name the catalogue they came from. | `test/product-naming.test.js` | None |
| `nebulaverse-snapshot` | Corona's snapshot file, which a reader downloads and uploads back to restore | Unchanged | Kept. A snapshot kept from any earlier version must still restore. | `test/corona-recovery.test.js` | None |
| `nebulaverse-emergency-manifest` | Corona's emergency manifest, restorable as a snapshot | Unchanged | Kept. As the snapshot. | `test/corona-recovery.test.js` | None |
| `nebulaverse-restore-authorization` | Corona's signed restore authorization | Unchanged | Kept. A signed payload's kind is part of what is signed and checked. | `test/corona-recovery.test.js` | None |
| `nebulaverse-snapshot-comparison` | Corona's snapshot comparison export | Unchanged | Kept. An exported format's kind is what a reader's tooling recognises it by. | `test/product-naming.test.js` | None |
| `nebulaverse-restore-preview` | Corona's restore preview export | Unchanged | Kept. As the comparison. | `test/corona-recovery.test.js` | None |
| `nebulaverse-evidence` | Corona's evidence export | Unchanged | Kept. As the comparison. | `test/corona-routes.test.js` | None |
| `nebulaverse-activity` | Pulsar's activity export | Unchanged | Kept. As the comparison. | `test/product-naming.test.js` | None |
| `nebulaverse-audit` | The dependency audit export, and the prefix of Uranus's SARIF automation categories | Unchanged | Kept. As the comparison; for SARIF, GitHub code scanning keys a run's alerts by its category. | `test/code-audit-ui.test.js` | None |
| `nebulaverse-governance-evidence-export` | Kepler's governance evidence export (ADR-052) | Unchanged | Kept. Signed evidence is the stable boundary: its format is part of what verifiers check. | `test/product-naming.test.js` | None |
| `nebulaverse-governance-evidence-envelope` | Kepler's signed governance evidence envelope (ADR-052) | Unchanged | Kept. As the export; kept envelopes are verified by their format. | `test/governance-delivery-api.test.js` | None |
| `application/vnd.nebulaverse.governance` | The media types of governance exports, events and envelopes | Unchanged | Kept. Receivers negotiate and route on media types. | `test/product-naming.test.js` | None |
| `nebulaverse-emergency-containment-report` | The Neural map's emergency containment report | Unchanged | Kept. A downloaded report's kind is what tooling recognises it by. | `test/product-naming.test.js` | None |
| `X-Nebulaverse-Delivery` | Governance webhook receivers | Unchanged | Kept. Receivers read the delivery, event, hash, timestamp and signature by these header names and verify the signature over them. | `test/governance-webhook-worker.test.js` | A webhook contract v2 under new header names, sent beside these for a stated period, is the owner's to schedule. |
| `X-Nebulaverse-Event` | Governance webhook receivers | Unchanged | Kept. As X-Nebulaverse-Delivery. | `test/governance-webhook-worker.test.js` | None |
| `X-Nebulaverse-Timestamp` | Governance webhook receivers | Unchanged | Kept. As X-Nebulaverse-Delivery. | `test/governance-webhook-worker.test.js` | None |
| `X-Nebulaverse-Signature` | Governance webhook receivers | Unchanged | Kept. As X-Nebulaverse-Delivery. | `test/governance-webhook-worker.test.js` | None |
| `Nebulaverse-X-Governance-Webhook/1.0` | Governance webhook receivers that filter by user agent | Unchanged | Kept. Part of the same delivery contract as the headers. | `test/product-naming.test.js` | None |
| `X-Nebulaverse-Policy-` | API clients reading the mutation gateway's outcome, mode, decision and warnings | Unchanged | Kept. Clients read these response headers by name. | `test/mutation-context.test.js` | None |
| `x-nebulaverse-correlation-id` | The page, API clients and operators' logs | Unchanged | Kept. Requests and logs are correlated by this header name. | `test/transport.test.js` | None |
| `.nebulaverse/audit.json` | A customer repository's own audit policy | Unchanged | Kept. Repositories already hold policy at this path. A second path would need precedence and ambiguity rules first. | `test/code-audit-policy.test.js` | Accepting .nebulavisory/ beside .nebulaverse/, with which wins and refusal of a disagreeing pair, is the owner's to schedule. |
| `.nebulaverse/licences.json` | A customer repository's own licence policy | Unchanged | Kept. As .nebulaverse/audit.json. | `test/licences.test.js` | None |
| `.nebulaverse/licenses.json` | A customer repository's own licence policy, American spelling | Unchanged | Kept. As .nebulaverse/audit.json. | `test/licences.test.js` | None |
| `Nebulaverse-X Uranus` | GitHub code scanning: the SARIF tool name | Unchanged | Kept. Code scanning tracks alerts by tool name; another name opens every alert again as another tool's and leaves the old ones open. | `test/code-audit-ui.test.js` | Moving code scanning to a new tool name, with guidance for closing the old tool's alerts, is the owner's to schedule. |
| `Nebulaverse-X Exposure` | GitHub code scanning: the exposure scan's SARIF tool name | Unchanged | Kept. As Nebulaverse-X Uranus. | `test/code-audit-ui.test.js` | None |
| `nebulaverseFinding/v1` | GitHub code scanning: the partial fingerprint that keeps an alert's identity across runs | Unchanged | Kept. Another key makes every alert a new one. | `test/code-audit-ui.test.js` | None |
| `nebulaverseExposure/v1` | GitHub code scanning: the exposure scan's partial fingerprint | Unchanged | Kept. As nebulaverseFinding/v1. | `test/code-audit-ui.test.js` | None |
| `nebulaverse-site/` | GitHub code scanning: the site check's SARIF automation category | Unchanged | Kept. Code scanning replaces a run's alerts by category. | `test/code-audit-ui.test.js` | None |
| `nebulaverse-exposure/` | GitHub code scanning: the exposure scan's SARIF automation category | Unchanged | Kept. As nebulaverse-site/. | `test/code-audit-ui.test.js` | None |
| `nebulaverse:` | The SBOM's property names (CycloneDX) | Unchanged | Kept. Consumers query and set policy on properties by name. | `test/code-audit-ui.test.js` | None |
| `'nebulaverse'` | The browser's offline commit queue (IndexedDB) | Unchanged | Kept. It holds a reader's unsent commits. Another name strands them, and moving them across databases cannot be done in one transaction, nor undone by a rollback. | `test/page-offline-queue.test.js` | None |
| `"id": "nebulaverse"` | The installed web app's identity (web manifest id) | Unchanged | Kept. A browser treats a manifest with another id as another app: installed copies would stop updating. Its name and short name change. | `test/product-naming.test.js` | None |
| `nebulaverse-x-public-alpha` | The Render service, by name, in the Blueprint and the deployment guides | Unchanged | Kept. Renaming a service is a provider change, outside this authorization. | `test/render-public-alpha-contract.test.js` | Renaming the Render service is the owner's provider change. |
| `nebulaverse-x-sitecheck` | Sites' robots.txt groups written for the site check's earlier product token | Unchanged | Kept. A group a site wrote for the earlier token is still obeyed; the check also answers to its new token. | `test/product-naming.test.js` | None |
| `Nebulaverse-X-SiteCheck` | The comment that explains the earlier robots token | Unchanged | Kept. Names the earlier token it keeps honouring. | `test/product-naming.test.js` | None |
| `Nebulaverse-X governance history is append-only` | Applied migrations 007 and 015: the database's refusal of a governance history change | Unchanged | Kept as history. Applied migrations are not edited; tests read the database's refusal as it is. | None | None |
| `Nebulaverse-X alpha privacy evidence is immutable` | Applied migration 015: the database's refusal of a privacy evidence change | Unchanged | Kept as history. As the governance refusal. | None | None |
| `Nebulaverse runtime enforcement supports at most 100 active policies per repository scope` | Applied migration 011: the database's refusal of a 101st active policy | Unchanged | Kept as history. As the governance refusal. | None | None |
| `Nebulaverse-X-v5.3.0-alpha.16` | Recorded subjects and archives of the alpha.16 candidates | Unchanged | Kept as history. Earlier candidates were released under these names. | None | None |
| `# Deploy Nebulaverse-X 5\.2\.1` | The documentation check's list of stale headings | Unchanged | Kept as history. It keeps the 5.2.1 deployment guide's heading, from before the rename, out of the present documents. | `test/documentation-architecture.test.js` | None |

## Historical records

Records of what was done under the earlier name, kept as written: immutable history, approved development records, applied migrations, the changelog's earlier entries, the architecture mission's ledger, report and recorded inventories, the decision log's earlier decisions, the evidence and qualification records of earlier candidates, and the patches of engine candidates that quote code deleted since. They keep the earlier name as written:

- `docs/history/`
- `docs/superpowers/`
- `db/migrations/`
- `CHANGELOG.md`
- `docs/architecture/ARCHITECTURE_DECISIONS.md`
- `docs/architecture/mission/LEDGER.md`
- `docs/architecture/mission/BASELINE.md`
- `docs/architecture/mission/REPORT.md`
- `docs/architecture/mission/FRONTEND_SURFACE.json`
- `docs/architecture/mission/NX0_LEDGER.json`
- `docs/architecture/mission/uranus-3.0.1.patch`
- `docs/architecture/mission/uranus-3.2.0.patch`
- `docs/qualification/URANUS_2_5.md`
- `docs/qualification/URANUS_3_0.md`
- `docs/qualification/URANUS_INTEGRATION_HANDOFF.md`
- `docs/qualification/uranus-3.0-results.json`
- `docs/release/EVIDENCE_INDEX.md`
- `PUBLIC_ALPHA_PROVENANCE.json`
- `test/public-alpha-provenance.test.js`

The naming decision's own files name the earlier name on purpose:

- `config/legacy-names.json`
- `docs/reference/NAMING_INVENTORY.md`
- `test/product-naming.test.js`

## Outside this change

The repository's name, the GitHub App's name and identifiers, OAuth callbacks,
webhook endpoints, the Render service's name, DNS for nebulavisory.com and
every provider account are external, and the owner changes them. Nothing here
implies a registered company, a registered trademark or a publicly deployed
product.
