# NebulaVisory Architecture Decisions

This file records durable decisions that future tasks and conversations must preserve unless an explicit, reviewed replacement decision is approved.

ADR-086 is the current GitHub-only provider decision. Earlier references to
other repository integrations record superseded compatibility requirements.

## ADR-001 — Product identity

**Decision:** The official product name is **Nebulaverse-X**.

**Reason:** Release metadata, package identity, UI and project communications must remain consistent.

**Superseded** by ADR-098 (5 December 2026): the product is **NebulaVisory**. The decisions below keep the name they were written under.

## ADR-002 — Cost-conscious deployment

**Decision:** The supported deployment remains one Render Free web service with an optional existing Neon PostgreSQL database. No Render database resource or paid AI API is required.

**Consequence:** Durable governance features require Neon when used, while unrelated product capabilities continue without it. Governance must not pretend to be durable through process memory or cookies.

## ADR-003 — Authentication compatibility

**Provider scope superseded by ADR-086.** The text below records the earlier decision.

**Decision:** GitHub PAT, GitHub OAuth, GitLab token and Gitea token connectivity remain first-class. GitHub App authentication remains optional.

**Consequence:** New architecture must use capability/credential boundaries rather than hard-code GitHub App assumptions.

## ADR-004 — Request security foundation

**Decision:** Unsafe authenticated requests require application/same-origin checks and session/identity-bound CSRF. Critical actions require short-lived, single-use, action-and-scope-bound step-up grants.

**Consequence:** Later policy approval does not replace Task 1 request security; both layers are required.

## ADR-005 — Server-only GitHub App credentials

**Decision:** The App private key and installation tokens remain server-side. Installation tokens are short-lived, scoped, authorizer-isolated and never returned to browser JavaScript or audit details.

## ADR-006 — Repository-scoped governance

**Decision:** Governance policy identity is provider authority + repository owner/path + repository name, not the current login identity.

**Reason:** Multiple distinct people must be able to author, review and activate policy for the same repository. Self-hosted provider authority prevents cross-instance collisions.

## ADR-007 — Immutable governance history

**Decision:** Policy versions, reviewer decisions, activation/rollback events and audit records are append-only. Rollback creates a new event; it never rewrites history.

**Consequence:** PostgreSQL triggers reject update/delete/truncate on history tables. One mutable policy-head pointer uses optimistic revisions.

## ADR-008 — Separation of duties

**Decision:** The version author cannot self-approve by default, reviewer decisions are immutable, any rejection blocks activation and decisions freeze after a version has ever been activated.

## ADR-009 — Central Mutation Gateway

**Decision:** Every outbound repository-changing provider operation must execute inside one immutable mutation context and must be asserted again at the provider helper/transport boundary.

**Reason:** Route middleware alone can be forgotten; helper assertions fail closed. Helper assertions alone lack user/action intent; route descriptors provide it. Both are required.

## ADR-010 — Action-to-operation binding

**Decision:** A gateway context is authorized only for the lower-level provider operation classes registered to its exact action.

**Reason:** Provider/repository scope matching alone would let a lower-risk context authorize a different write on the same repository.

## ADR-011 — Policy-neutral Task 4 boundary

**Decision:** Task 4 records and validates mutation intent but does not yet allow, warn or deny based on policy.

**Consequence:** Task 5 resolves permissions and roles; later tasks add policy evaluation at the gateway without rewriting all mutation routes.

## ADR-012 — Credential-free descriptors and evidence

**Decision:** Mutation descriptors, governance documents, audit details, exports and continuity records must never contain credentials, cookies, authorization headers, private keys, raw file content or unbounded user-controlled strings.

## ADR-013 — Fail-closed unknowns

**Decision:** Unknown actions, unknown provider write operations, unresolved repository targets, identity/scope mismatches, missing step-up proof and unavailable durable governance state fail closed.

## ADR-014 — Test-first and independent review

**Decision:** Security- and governance-sensitive behavior requires a failing test first, focused green proof, full regression checks where the environment permits, independent read-only review and clean-package validation.

## ADR-015 — File-based continuity

**Decision:** Versioned ZIP packages and embedded checkpoint documents are the source of truth across conversations; chat history and shared links are supporting context only.

**Consequence:** Every meaningful release checkpoint updates project state, roadmap, decisions, report, checksum and continuation prompt.

## ADR-016 — Server-derived authorization snapshots

**Decision:** Provider repository permissions and governance roles are resolved only from authenticated server/provider evidence and normalized into one deeply immutable, credential-free snapshot before mutation descriptor creation.

**Consequence:** Browser-supplied roles, access levels, installation permissions and provider response bodies are never trusted as authorization inputs.

## ADR-017 — Execution principal and governance actor separation

**Decision:** A GitHub App installation is the execution principal, while the human who authorized it is a separately identified governance actor whose current repository role must be revalidated.

**Reason:** Installation capability does not prove that a human may author, review, activate or administer governance policy.

## ADR-018 — Conservative governance-role derivation

**Decision:** Governance roles derive deterministically from normalized base access: read grants reader, write/Developer grants author, maintain/Maintainer grants reviewer, and repository Admin/Owner grants activator and administrator. Unknown, incomplete, stale or contradictory evidence grants no governance role.

**Consequence:** GitLab Maintainer remains distinct from Owner, custom provider roles cannot elevate above their base access, and role booleans cannot be supplied independently of normalized access.

## ADR-019 — Authorization evidence compatibility boundary

**Decision:** Task 5 attaches authorization evidence to every mutation but does not yet block existing repository operations when provider-role evidence is unavailable. Governance APIs introduced in Task 6 must fail closed on missing, stale or insufficient evidence.

**Reason:** Permission discovery must not regress established PAT/OAuth/GitHub App/GitLab/Gitea workflows before a dedicated governance authorization boundary exists.

## ADR-020 — One governance API authorization boundary

**Decision:** Every governance API operation is authorized server-side against a fresh Task 5 snapshot, exact provider authority/repository scope and one required governance role before the governance store is called.

**Consequence:** Browser roles, actor identities, access levels and installation capabilities are never accepted as authority. Governance fails closed when PostgreSQL or resolved permission evidence is unavailable.

## ADR-021 — Durable mutable drafts, immutable submitted versions

**Decision:** Policy drafts are durable, author-owned and optimistically revisioned. Submission atomically creates an immutable ordered version, removes the draft and appends audit evidence.

**Reason:** Authors need safe iterative editing, while reviewer and activation workflows require a stable immutable artifact.

## ADR-022 — Human attribution for GitHub App governance writes

**Decision:** Governance mutation descriptors and ownership bind to the verified human governance actor, not the GitHub App installation execution principal.

**Consequence:** Installation capability can execute authentication without being mistaken for a human author, reviewer or administrator.

## ADR-023 — Transactional hashed idempotency

**Decision:** Governance writes may use a bounded idempotency key that is hashed and isolated by repository scope, human actor and operation. Reservation, write, audit and response capture share one PostgreSQL transaction.

**Consequence:** Exact retries replay the original result, conflicting reuse fails, raw keys never enter persistence or evidence, and cleanup after 24 hours bounds storage.

## ADR-024 — Reviewer assignment by verified self-claim

**Decision:** Task 8 reviewer assignment is a self-claim by the currently authenticated, server-verified human governance actor. The browser cannot nominate another identity or supply reviewer authority.

**Reason:** Self-claim behaves consistently across PAT, OAuth, optional GitHub App, GitLab and Gitea without ambiguous third-party identity lookup or browser-trusted identity claims. Administrator-directed assignment may be designed later only with a separate server-side identity-resolution contract.

## ADR-025 — Immutable assigned decisions and deterministic finality

**Decision:** A Task 8 decision is accepted only from an immutable reviewer assignment for the same human and version. One rejection makes the review rejected; otherwise the configured number of distinct approvals makes it approved. Approved and rejected states are terminal for Task 8.

**Consequence:** Legacy approval primitives without Task 8 assignments cannot satisfy review or activation. Task 8 computes review readiness but never activates policy.

## ADR-026 — Review and activation serialization boundary

**Decision:** Reviewer claims and decisions acquire the same per-policy advisory lock used by activation, plus a per-version review lock.

**Reason:** A decision, rejection or new assignment must not race with policy activation. State is always re-read after locks and before append-only writes.


## ADR-027 — Simulations are pure, deterministic and non-persistent

**Decision:** Tasks 9–10 use a pure evaluator over immutable policy documents and bounded normalized scenarios. Simulation reads the current active version only for comparison and performs no provider call, mutation-gateway write, database write or audit append.

**Reasoning:** Simulation must be safely repeatable before activation. Persisting results or treating them as enforcement would prematurely couple Tasks 9–10 to activation and runtime policy evaluation.

## ADR-028 — Gateway action vocabulary and deterministic precedence

**Decision:** Simulation accepts only exact actions registered by the Central Mutation Gateway. Matching effects resolve deterministically as `deny` over `require-approval` over `allow`, while all conflicting matched rules remain visible in evidence. No matching rule simulates the explicit no-policy behavior `allow`.

**Reasoning:** One action taxonomy prevents drift between design-time policy evidence and later runtime enforcement. Conflict visibility avoids hiding ambiguous policy intent.

## ADR-029 — Hashes bind scope, scenarios and results

**Decision:** Simulation evidence contains normalized repository scope, immutable policy hashes, scenario-set hash, per-policy evaluation hashes, result hash and an overall simulation hash. Stored policy document hashes are recomputed before evaluation.

**Reasoning:** Later activation can bind approval to exact deterministic evidence without storing credentials or claiming that simulation proves provider behavior. Proposed conflicts, unsupported policy actions and supported proposed rules not exercised by any scenario make `activationReadiness` ineligible and must block Task 11 activation.

## ADR-030 — Server-recomputed activation evidence

**Decision:** Activation and rollback accept a reviewed simulation hash plus the bounded simulation request, then recompute Task 9–10 evidence server-side against the current immutable target and active baseline. Browser-provided reports are never authoritative.

**Reason:** A hash alone cannot prove current baseline, rule coverage or blocker state. Recalculation and store-level binding reject stale or forged evidence.

## ADR-031 — Lock-time activator revalidation

**Decision:** Policy activation and rollback require repository access level 50 and revalidate its expiry after acquiring the shared policy and review locks.

**Reason:** A request must not wait behind PostgreSQL contention and write after its provider-derived authority expires.

## ADR-032 — One-to-one immutable activation evidence

**Decision:** Every Task 11 activation or rollback appends a separate immutable evidence row bound by composite foreign keys to the same policy, activation, target version, baseline and optional rollback source.

**Consequence:** Existing activation history remains compatible, while Task 11 events prove exact simulation and authorization provenance without rewriting historical rows.

## ADR-033 — Rollback is a new evidence-backed head transition

**Decision:** Rollback is permitted only to a version with a prior Task 11 evidence-backed activation. It recomputes current impact evidence, records the source activation and advances the optimistic head revision.

**Consequence:** Rollback never restores state by editing history and cannot cross policy boundaries or silently reuse stale evidence.

## ADR-034 — Runtime policy evaluation belongs only at the Central Mutation Gateway

**Decision:** Routes, browsers and provider helpers cannot provide policy decisions, rollout modes or control mappings. The gateway evaluates the exact normalized mutation descriptor before provider execution.

## ADR-035 — Legacy policy versions default to observe without hash migration

**Decision:** `enforcement.mode` is optional in schema version 1. Absence means `observe` and remains absent during canonicalization so historical immutable document hashes do not change during upgrade.

## ADR-036 — Repository active-policy sets use shared/exclusive scope locking

**Decision:** Runtime evaluations take a transaction-scoped shared advisory lock for the repository scope before reading active heads. Activation and rollback take the matching exclusive lock before changing a head. This permits concurrent mutation evaluation while preventing active-set phantoms.

## ADR-037 — Runtime policy decisions use a separate immutable evidence chain

**Decision:** Attempted mutation evaluations are stored in an append-only repository-scope ledger separate from lifecycle audit history. Each record binds the normalized descriptor, active policy heads, control mapping, previous hash and HMAC record hash before provider execution.

## ADR-038 — Versioned control mapping is non-authoritative evidence

**Decision:** Compliance-control mapping is server-derived after evaluation from a versioned canonical catalog, uses relationship `supports`, is deterministically hashed, and can never modify allow, warn or block behavior. Unknown mappings remain explicit. Any catalog version referenced by immutable decision evidence must remain supported permanently; new versions are additive and cannot reinterpret historical mappings.

## ADR-039 — Runtime evaluator failure mode is explicit and recovery-safe

**Decision:** Deployments choose validated `warn` or `block` behavior through `NV_GOVERNANCE_RUNTIME_FAILURE_MODE`; Render starts at `warn`. Active policies and evaluator failure cannot block governance recovery/control-plane actions, whose existing authorization, approval, simulation, database and audit controls remain in force.

## ADR-040 — Runtime active-policy sets are explicitly bounded

**Decision:** A repository scope may have at most 100 simultaneously active policies. Activation rejects a 101st policy, runtime loading detects overflow before evaluation, and migration 011 aborts when existing data violates the bound.

**Consequence:** Decision evidence remains bounded and deployment cannot silently enter evaluator-unavailable mode because an earlier version accumulated an unsupported active set.

## ADR-041 — Customer-controlled evidence storage is S3-compatible and integrity-preserving

**Decision:** Customers may configure their own S3-compatible object storage as the durable sink for signed governance evidence and audit exports. One S3-compatible client serves all targets (AWS S3, Cloudflare R2, Backblaze B2, MinIO, S3-compatible NAS gateways) through endpoint/region/path-style configuration; providers are not special-cased in code.

**Binding constraints:**
- **Server-only credentials.** Customer storage credentials are held server-side only. They never appear in browser responses, mutation descriptors, the audit chain, logs, or any evidence export. (Extends ADR-012.)
- **Integrity survives the round-trip.** The HMAC-linked evidence chain's tamper-evidence must be independently verifiable *after* write to and read from customer storage. Storing evidence externally must never weaken the integrity guarantee that makes it audit-grade.
- **Fail-closed without evidence loss.** If customer storage is unreachable, evidence is not silently dropped: it remains durably queued in Neon and syncs on recovery, or the operation surfaces an explicit degraded state. Evidence integrity outranks availability.
- **SSRF-guarded endpoint.** A customer-supplied storage endpoint is a customer-supplied fetch target. It is validated (https, no private/internal/link-local addresses, no embedded credentials) using the same discipline as custom provider base URLs.
- **Retention/WORM awareness.** Where the target supports it (S3 Object Lock, B2 equivalent), immutable/WORM retention is offered so evidence cannot be deleted before the audit window closes.
- **Credential-free evidence.** Objects written to customer storage remain bounded and credential-free, consistent with ADR-012.

**Reason:** Compliance buyers need a full audit window of tamper-evident evidence under their own keys, region and retention control — a data-residency and retention requirement that operator-hosted storage alone cannot satisfy. This is a compliance-trust capability, not merely a storage feature.

**Consequence:** Depends on the Task 19 signed-export format as its input contract; built as its own versioned checkpoint after Task 19, not folded into it.

## ADR-042 — Bitbucket is intentionally out of scope pending demand

**Provider scope superseded by ADR-086.**

**Historical decision:** Supported providers remain GitHub, GitLab and Gitea. Bitbucket is deliberately unsupported; governance scope normalization rejects it with `GOVERNANCE_SCOPE_INVALID`.

**Reason:** A fourth provider multiplies the per-provider surface across the mutation gateway, permission resolver, simulation engine and enforcement layer. Until a paying customer requires Bitbucket specifically, the integration is cost without validated demand.

**Consequence:** The clean rejection is the correct posture — no partial Bitbucket support. Revisit only on concrete customer demand, at which point it is scoped as its own phase.


## ADR-043 — Exceptions are exact-scope, two-person and time-bounded

**Decision:** A policy exception or waiver is an immutable request bound to one provider authority, repository, policy, active version, exact policy-head revision, document hash, verified human requester, registered gateway action, bounded canonical mutation-target fingerprint and bounded rule set. A verified author may request it; a different verified administrator must approve or reject it; an administrator may revoke it. Runtime expiry is synchronous and does not depend on a background worker.

**Consequence:** Exceptions never edit policy documents or heads, cannot become permanent, and any head transition supersedes them even if the same version is later reactivated. They cannot cross scope, version, human-actor or normalized-target boundaries, and cannot bypass provider authorization, step-up, mutation classification or governance identity checks. Optional GitHub App execution remains bound to the verified human governance actor rather than the installation principal.

## ADR-044 — Historical policy decisions retain their original engine and control catalog

**Decision:** Task 14 policy decisions use engine version 2 and control catalog `1.1.0`. Engine version 1 and the exact control catalog `1.0.0` remain supported for historical alpha.10 records. Normalization and chain verification use the version recorded in each immutable decision.

**Reason:** Adding gateway actions changes catalog coverage and therefore its deterministic hash. Replacing catalog `1.0.0` in place would invalidate previously signed evidence. Historical evidence must never be reinterpreted through a later catalog.

## ADR-045 — Active exceptions are bounded and evaluated at one operation timestamp

**Decision:** At most 100 approved, unexpired and unrevoked exceptions may apply to one repository scope and gateway action. Approval is serialized by a repository/action advisory lock, runtime loading detects overflow, and revocation remains available as the recovery path. Approval and revocation applicability are both evaluated against the same post-lock operation timestamp.

**Consequence:** Concurrent administrators cannot create an unsupported 101st active exception, and events committed after evaluation begins cannot retroactively change an earlier runtime decision. Overflow never silently grants a bypass and follows the configured evaluator failure mode.

## ADR-046 — Policy templates and baselines are immutable, provenance-bound and non-activating

**Decision:** Built-in policy templates live in a source-controlled, immutable and versioned catalog. Repository baselines are generated deterministically from one selected template plus bounded server-resolved repository facts, and preserve the catalog ID, catalog version, catalog hash, template ID, template hash, repository-facts hash, policy-document hash and baseline hash. Generated documents default to `observe` and baseline generation never creates a draft, submits a version, changes a policy head or activates enforcement.

**Consequence:** A baseline is a reproducible recommendation rather than an authority-changing operation. Browser-supplied repository facts cannot influence it, existing immutable policy versions are never rewritten, and future catalog revisions must use a new version instead of reinterpreting prior provenance.

## ADR-047 — The Policy Digital Twin is a repeatable-read derived projection

**Decision:** The Policy Digital Twin read model is not stored as a second mutable source of truth. It is derived from authoritative governance tables inside one PostgreSQL `REPEATABLE READ READ ONLY` transaction and returned as a deterministic, credential-free, repository-scoped projection with explicit freshness, completeness, pagination and source-evidence hashes.

**Consequence:** Current policy heads, active drafts, proposed versions, reviews, activation evidence, active exceptions and histories cannot be combined from contradictory database moments. Partial or truncated inputs remain visible, and Task 17 may build the interface on this contract without duplicating governance state or adding write paths.

## ADR-048 — The governance interface is live, permission-projected and non-persistent

**Decision:** The Policy Digital Twin interface consumes the repeatable-read server projection plus a bounded server-derived access envelope. It does not persist governance state in browser storage or offline API caches, does not infer authority from visible controls, and disables controls when authorization evidence expires. Every lifecycle write continues through the existing authenticated governance API and Central Mutation Gateway.

**Consequence:** Browser state is a disposable view and workflow coordinator, not a governance source of truth. Repository/account transitions and authoritative read-model changes invalidate in-memory evidence; DOM tampering cannot grant authority; optional GitHub App execution remains visibly separate from the verified human governance actor.

## ADR-049 — Mutation coverage is machine-verifiable and execution-bounded

**Decision:** Every registered repository/provider mutation action has one immutable route inventory entry and one immutable execution contract describing mode, item bound, payload bound, provider-write bound, atomicity and partial-failure semantics. The Central Mutation Gateway enforces the provider-write bound and derives deterministic operation IDs before provider transport. Static package contracts fail when a mutating route, provider helper or registered action drifts outside the inventory.

**Consequence:** Mutation coverage is a build invariant rather than a manually maintained assurance statement. Adding a provider write requires an explicit action, route/helper classification, execution bound and regression contract before the package can pass.

## ADR-050 — Aggregate mutations are exact-item-bound and explicit about atomicity

**Decision:** Aggregate mutations bind deterministic item IDs and a batch hash into the gateway descriptor before policy and exception evaluation. File batches, path restoration and directory moves require optimistic branch-head evidence and use all-or-nothing single-provider-commit semantics. Recovery reference restoration is a bounded sequential partial-success workflow whose sealed branch-action authorization is at-most-once and whose per-item results carry deterministic provider operation IDs.

**Consequence:** A policy or exception decision cannot authorize an unspecified bulk target, partial provider success is never hidden, and automatic replay cannot repeat already-applied recovery actions. Task 19 may notify or export this evidence later but does not define its mutation semantics.

## ADR-051 — Governance delivery uses an immutable outbox and failure-isolated worker

**Decision:** Governance lifecycle and runtime decisions append bounded immutable event references in the same authoritative database boundary. Notification and webhook delivery is performed asynchronously from leased outbox records. Delivery failure, retry or dead-letter state cannot roll back or rewrite governance evidence. The HTTPS worker resolves and pins a validated public address, sends directly to that destination, never follows redirects, and treats every 3xx response as a terminal failure rather than re-resolving a `Location` target.

**Consequence:** Events survive process restarts and temporary provider outages without coupling governance availability to third-party endpoints. Duplicate attempts remain observable and idempotent; response bodies and credentials are never retained.

## ADR-052 — Signed evidence envelopes are the stable boundary before external storage

**Decision:** Task 19 defines deterministic, versioned, credential-free JSON/CSV evidence envelopes with bounded event count/size, formula-safe CSV, source-hash linkage and HMAC verification. This format is the only approved future input to customer-controlled evidence storage.

**Consequence:** Historical exports remain independently verifiable and Phase 5 can persist envelopes without redesigning governance records. Task 19 does not implement S3-compatible storage, customer credentials, retention/WORM controls or external synchronization.

## ADR-053 — Staging readiness is an expiring evidence gate, not a release assertion

**Decision:** Task 20 readiness is evaluated from a versioned immutable catalog of required checks and canonical evidence records. Missing, blocked, failed, stale, duplicated or malformed evidence keeps the gate closed. Live provider, Neon, browser and destructive checks cannot be replaced by source-level mocks or narrative confirmation.

**Consequence:** Alpha.16 may deliver the validation harness while Task 20 remains incomplete. Task 21 and stable v5.3 release readiness cannot begin until every required Task 20 record is a fresh verified pass. Optional GitHub App evidence may be absent only when the feature is not configured.

## ADR-054 — Staging evidence is candidate-, catalog-, command-, and artifact-bound

**Decision:** Task 20 evidence schema `1.2.0` binds every validation record to the exact release-candidate SHA-256, immutable validation-catalog hash, prescribed command or canonical procedure ID, and at least one verified non-secret artifact file for a pass or fail. The verifier requires the expected candidate hash out of band, rejects mixed or synthetic command evidence, reopens bounded regular artifact files under `staging/evidence/` and recomputes their hashes, and computes a report hash that is stable across verification times while the evidence remains fresh.

**Reason:** Shape-valid JSON alone is not proof that the intended candidate or procedure was tested. Alpha.16 could be opened by manually constructed pass records and its report hash changed merely because verification ran at a different time.

**Consequence:** Evidence created for another candidate, another catalog, or another command cannot open the gate. The all-zero committed template is blocked by design and must be regenerated for each exact candidate. This strengthens ADR-053 without changing the rule that live provider, Neon, browser, destructive, and delivery evidence cannot be replaced by mocks or narrative confirmation.

## ADR-055 — Controlled hosted alpha access is independent from provider authorization

**Status:** Accepted

An invitation proves cohort access only. It never grants repository access. Provider authorization remains a separate boundary, and every repository request is additionally constrained by the tester's exact canonical repository allowlist.

## ADR-056 — Provider and deployment capability truth is server-owned and release-evidence-bound

**Status:** Accepted

One validated server-owned registry defines whether a feature is Supported, Experimental or Unavailable for a provider and deployment. The browser consumes a read-only projection, while the server rejects unavailable operations before provider transport. A Supported public-alpha claim remains release-blocked until Plan 6 binds applicable live evidence to the exact candidate.

## ADR-057 — Alpha invitation secrets are one-time, digest-only and managed outside the public web surface

**Status:** Accepted

The first cohort uses operator-issued high-entropy invitation codes. PostgreSQL stores only a keyed digest. Redemptions are single-use, transactional, rate-limited and enumeration-resistant. Cohort administration remains a local CLI so privileged invite operations do not enlarge the hosted web attack surface.

## ADR-058 — Provider cleanup is a verified lifecycle and deletion fails closed while cleanup is pending

**Status:** Accepted

Provider disconnect removes token-bearing application state, but it does not falsely claim provider-side PAT/OAuth/App revocation. Alpha-created webhooks and temporary resources must be deleted or verified absent. A failed cleanup creates a non-secret pending task and blocks completed data deletion and cohort close.

## ADR-059 — Public-alpha success is verification-gated and every conclusion carries an evidence state

**Status:** Accepted

The interface distinguishes provider-verified, deterministic, inferred, stale and unavailable evidence. A mutation does not display success until readback and required cleanup are complete. Tester-facing failures describe provider-change uncertainty, current safe state, next action and a correlation ID without exposing credentials or payloads.

## ADR-060 — Hosted-alpha migrations are backup-gated and verified by the web process

**Status:** Accepted

The hosted web process does not silently apply unknown migrations. An operator
creates and verifies an encrypted external backup, applies migrations with the
dedicated CLI, and rehearses restore into an isolated Neon branch. Readiness
fails on schema mismatch. Rollback requires a recorded compatibility decision
or maintenance mode plus database restore.

## ADR-061 — Live qualification is exact-job and exact-target authorized

**Status:** Accepted

Every secret-bearing alpha.17 qualification activation uses authorization
schema `1.2.0`. Its Ed25519-signed envelope binds the exact selected job set and
one canonical SHA-256 target identity per job in addition to the workflow,
source parent, source commit, candidate archive hash, event, authorization ID,
and expiry. Provider target identities include the pre-created disposable
repository and canonical API URL. Hosted target identity includes the service
origin; exact Render service; cohort and restore Neon project/branch
identifiers; the `isolated-neon-branch` classification; and the out-of-band
reviewed restore-target fingerprint.

Provider repositories are created before dispatch, must use the
`nvx-alpha17-` prefix, and are never deleted by the qualification harness. Only
the per-run `nvx-alpha17-<run-id>-...` branch and bounded proof files are
created and removed. Each live job verifies its signed target without secrets
before its credential-bearing step, and each harness rechecks the same binding
before its first network request. A changed, absent, malformed, or extra target
or job fails closed and produces no provider/hosted request.

## ADR-062 — Documentation lifecycle and generated continuity are release contracts

**Status:** Accepted

Repository documentation is physically separated by lifecycle and completely
classified in `docs/DOCUMENTATION_MANIFEST.json`. Root Markdown is limited to
the README and changelog. `WORK_CONTINUITY.json` is the sole authored source for
operational continuity, and the project-state and continuation-prompt views are
deterministically generated from it. Repository validation, packaging, and CI
must reject manifest gaps, invalid lifecycle placement, broken current links,
changed approved-plan bytes, stale current-release claims, or generated drift.

**Consequence:** Current instructions, vision, operations, qualification
evidence, and immutable history remain distinguishable in both source and
release archives. A documentation-only change can block release when it makes
the candidate's operational truth ambiguous or irreproducible.

## ADR-063 — Release archives cannot self-attest exact candidate identity

**Status:** Accepted

A file contained in a release archive cannot truthfully embed that archive's
final SHA-256 without changing the bytes being identified. In-repository
continuity therefore records the last immutable qualified baseline, the current
gate states, and the next authorized action, but never claims the current
archive's commit, tree, hash, run IDs, or evidence hashes. Those identifiers are
recorded as external, content-addressed qualification evidence after the exact
candidate is frozen and packaged.

**Consequence:** Candidate identity has one non-circular authority boundary.
Archives remain resumable without self-attestation, while promotion and live
dispatch continue to require externally verified exact-candidate evidence.

## ADR-064 — Provider operation IDs use a versioned canonical preimage

**Status:** Accepted

Provider-write operation IDs use the domain
`nebulaverse-x.provider-write.operation-id.v1` and a fixed ordered field set:
domain, mutation ID, one-based provider-write index, method, classified
operation, canonical repository scope key, transport, and the complete request
path. Every field is UTF-8 encoded and preceded by unsigned 32-bit big-endian
byte lengths for its field name and value before the complete stream is hashed
with SHA-256.

The target path is never silently truncated. A target outside the explicit
64-KiB safety bound is rejected before a provider write rather than mapped to a
colliding prefix. This contract replaces the historical pipe-delimited,
1,000-character target representation without rewriting the immutable Task 18
specification that recorded the earlier design state.

**Consequence:** Operation IDs are stable for the same authorized write,
distinct across field boundaries and full targets, and versioned for any future
canonicalization migration.

## ADR-065 — Destructive database restore requires an exact isolated-target fingerprint

**Status:** Accepted

Before `pg_restore --clean`, the operator CLI requires a reviewed SHA-256
fingerprint over a versioned record containing each database host, port, name,
role, pooling mode, and explicit `sslmode=verify-full`; the cohort and restore
Neon project and branch IDs; and the exact `isolated-neon-branch` classification.
The cohort and restore branch identities must differ. A credential-free preview
prints only the sanitized identity and fingerprint; operators verify its project
and branch values against Neon out of band before authorizing restore.

**Consequence:** Merely changing a hostname or database name cannot authorize a
destructive restore. Stale URLs, wrong branches, missing isolation context, and
unreviewed targets fail before decryption or `pg_restore` begins.

## ADR-066 — Recovery snapshots use an independently rotatable signing keyring

**Status:** Accepted

Snapshots and emergency manifests are signed with a dedicated HMAC-SHA256 key,
not `SESSION_SECRET`. Every new signature carries a version and non-secret key
ID. Verification accepts the active key and a bounded explicit retired-key map;
an optional bounded legacy key list verifies pre-migration bare signatures only
for the remaining snapshot-retention window.

Production requires the active snapshot secret to differ from the session
secret. Rotation creates a new key ID, retains the old pair until its signed
snapshots expire, and then removes it. Existing database rows need no migration
because the version and key ID are encoded in the signature text.

**Consequence:** Session rotation can invalidate sessions and encrypted webhook
material without destroying retained recovery evidence, while retired signing
authority has an explicit, time-bounded removal path.

## ADR-067 — Hosted evidence observes the deployed release tree

**Status:** Accepted

The release packager and runtime share one path-inclusion contract. Both the
deployed process and the hosted qualification harness compute a versioned,
length-delimited SHA-256 over the sorted releasable paths, byte lengths, and
exact file bytes. Dependency directories, runtime logs, environment files, and
qualification evidence are excluded by the same release boundary used for
packaging. Releasable symbolic links, special files, unsafe paths, unstable
reads, and bounded-size violations fail closed.

Before any hosted smoke, load, or mutation step, the harness independently
computes the digest from the frozen candidate and compares it with the digest
served by the deployed process at `/api/version`. Hosted evidence records that
observed digest as `deploymentSha256`; it cannot substitute a value derived
from the authorized target identity or candidate archive hash.

**Consequence:** A healthy service at the authorized Render origin is not
accepted as the candidate merely because its target metadata is correct. An
old, partial, or otherwise different deployed release stops qualification
before credential-bearing traffic or mutations.

## ADR-068 — Provider delete qualification is negative-and-positive head-bound proof

**Status:** Accepted

Provider `file.delete` qualification first attempts deletion with a stale
expected head and proves both zero branch advancement and file retention. A
subsequent valid deletion must return a commit that equals the independently
observed post-delete branch head, advance that head, and leave the file absent.
Cleanup absence remains a separate final prerequisite.

**Consequence:** A successful HTTP status cannot by itself create a delete
claim. Stale-head enforcement, provider result integrity, observable state
change, and cleanup are all bound into the capability evidence.

## ADR-069 — Destructive Neon restore requires control-plane and live-session ownership proof

**Status:** Accepted

ADR-065's reviewed fingerprint remains necessary but is not sufficient. Before
printing a restore preview and again immediately before decryption or
`pg_restore --clean`, the operator CLI uses the official Neon connection-URI
endpoint to bind both declared project/branch IDs to the configured source and
target connection identities. It then opens the target and verifies
`current_database()` and `current_user`. Requests use a fixed HTTPS origin,
bounded responses, no redirects, and a timeout. The transient `NEON_API_KEY`
is never passed to database child processes or written to evidence.

**Consequence:** Operator labels, URL fingerprints, or hostname assumptions
cannot authorize destructive work against a misdeclared branch. Control-plane
failure, connection-identity mismatch, and live-session mismatch all fail
before backup decryption and destructive restore execution.

## ADR-070 — Production snapshot compatibility is an explicit operator keyring

**Status:** Accepted

Production never adds `SESSION_SECRET` implicitly to legacy snapshot
verification. Only secrets deliberately present in
`NV_SNAPSHOT_LEGACY_KEYS_JSON` may verify pre-keyring bare signatures. Local
development may retain its compatibility fallback, and production still
compares the active snapshot secret with `SESSION_SECRET` to prevent key reuse.

**Consequence:** Rotating the session secret cannot silently preserve snapshot
signing authority. Operators must stage and later remove any genuinely needed
legacy key, making compatibility bounded, reviewable, and auditable.

## ADR-071 — Continuity accepts exact transport-specific commits paired to one tree

**Status:** Superseded by ADR-083

Qualification publication can create a local source commit and a different
published pull-request commit with identical trees. Continuity schema 4 records
both exact commit IDs and their one accepted tree. Resume validation accepts
only an ancestry entry whose commit is one of those two IDs and whose tree is
the recorded tree. It also records the independent-review gate separately from
automated qualification.

**Consequence:** Local and published histories can both prove the same accepted
bytes without treating every commit that recreates those bytes as trusted. An
unrelated ancestor with the accepted tree fails the boundary, and a green
automated run cannot hide a failed independent review.

## ADR-072 — Deployed release identity remains runtime-observed and non-circular

**Status:** Accepted

ADR-063 and ADR-067 remain the release-identity authority. The server computes
the release-tree fingerprint synchronously from deployed bytes at process
startup and serves that observation from `/api/version`. It does not trust a
precomputed digest embedded in the same release tree, because that digest would
either exclude itself or circularly claim bytes it cannot represent.

**Consequence:** Startup performs one bounded filesystem observation, while
requests reuse the computed value. Build metadata cannot substitute for the
hosted harness's independent comparison against the frozen candidate.

## ADR-073 — Activation and rollback require idempotency before persistence access

**Status:** Accepted

Activation and rollback reject a missing or malformed `Idempotency-Key` after
request authentication/shape validation but before any governance-store read.
The browser generates a fresh bounded key for every Policy Digital Twin write;
accepted keys retain ADR-023's scoped hashing and transactional replay rules.

**Consequence:** A transport retry cannot create a second active-head
transition, and an unkeyed request cannot learn governance state through a
store-side failure. This current boundary supersedes the immutable historical
Task 11 text that described the key as optional without rewriting that record.

## ADR-074 — Unsupported active rules are evaluator failures, never implicit allows

**Status:** Accepted

If any rule in an active policy set is outside the deployed evaluator contract,
evaluation throws `POLICY_UNSUPPORTED_ACTIVE_RULES`. Ordinary mutations then
block before provider transport regardless of the general runtime failure mode.
Governance recovery mutations retain the separately authorized recovery-safe
behavior in ADR-039.

**Consequence:** Adding or corrupting an unknown active rule cannot weaken the
effective policy to allow. The unsupported state remains visible and can be
recovered without turning the control plane into a policy bypass.

## ADR-075 — Governance advisory locks have one nested acquisition order

**Status:** Accepted

When a transaction needs more than one governance advisory lock, it preserves
this relative order: repository active-policy-set lock, policy lock,
version/review lock, exception lock, then repository/action active-exception
lock. An operation that needs only a subset keeps that subset in the same order;
serialization locks for audit/export chains are acquired only inside their
separate append boundary.

**Consequence:** Review, activation, runtime loading, exception decisions, and
revocation do not form opposing nested-lock cycles. This records the current
implementation contract that supersedes ambiguous historical Task 8 prose.

## ADR-076 — Governance webhook delivery is at-least-once and receiver-deduplicated

**Status:** Accepted

Retries preserve the immutable delivery UUID in both
`X-Nebulaverse-Delivery` and `Idempotency-Key`. Receivers verify the signature
over delivery ID, timestamp, and exact body, enforce a narrow timestamp window,
and deduplicate the delivery ID for at least the retry/dead-letter horizon.
Redirects remain terminal under ADR-051.

**Consequence:** A successful transport attempt is not misrepresented as
exactly-once side-effect execution. Receiver replay duties are explicit without
rewriting the immutable Task 19 design checkpoint.

## ADR-077 — Private offline responses require server-confirmed cache bindings

**Status:** Accepted

Private API caching is opt-in for bounded text/JSON read routes. The server
recomputes the HMAC session/identity scope and canonical provider/repository key
after authentication, echoes both only on an exact request match, and keeps all
other API responses `no-store`. The service worker rejects a response whose
echoed scope or repository differs from its request decision. Identity changes
also broadcast a purge/reload boundary to every same-origin tab.

**Consequence:** A stale tab cannot authenticate as a newly selected account
and place that account's response in the prior account's cache, even if its old
request headers survive long enough to reach the service worker.

## ADR-078 — Exact-archive qualification uses an allowlisted process environment

**Status:** Accepted

Candidate qualification creates isolated home, temporary, and npm-cache roots;
inherits only the explicit runtime/locale/certificate/browser allowlist;
disables npm lifecycle scripts during clean install; and invokes the reviewed
vendor-copy step explicitly. Candidate tests do not inherit ambient CI tokens,
npm credentials, `NODE_OPTIONS`, or unrelated operator variables. Matrix output
is snapshotted before browser execution so a later candidate process cannot
rewrite an earlier pass.

**Consequence:** Install hooks and ambient environment variables cannot silently
expand the qualification authority. This is process/env isolation, not an
egress sandbox for deliberately hostile candidate code.

## ADR-079 — Hosted operational claims retain signed-attestation provenance

**Status:** Accepted

Console/database checks that cannot safely run in the GitHub-hosted job use a
fresh exact-candidate Ed25519-signed operational record. Isolated restore is a
separate workflow-runner claim: after exact-target authorization, the reviewed
candidate runner creates and removes a fresh encrypted backup, verifies the
control-plane and live target, restores through the expected migration, and
emits a bounded credential-free record. That record binds nonzero hashes for
the encrypted backup and manifest, reviewed target fingerprint, sanitized
restore evidence, and distinct source/target identities. The final hosted
envelope retains both complete records and independently recomputed SHA-256
digests; only the operator record has an operator key ID and signature.

**Consequence:** Hosted evidence cannot relabel a human observation as a
workflow execution or reduce either provenance to `status: pass`. The operator
record cannot claim restore, and a hosted restore claim is accepted only when
the exact workflow-runner record is present, bound, complete, and cleanup-safe.

## ADR-080 — Live qualification credentials assume an independently reviewed candidate

**Status:** Accepted

Each live job binds the exact source/archive and target through the signed
activation envelope, uses repository-scoped disposable credentials, and runs
behind the protected qualification environment. Because the frozen candidate
contains the provider harness that receives those credentials, dispatch also
requires a passing independent review of those exact bytes. Arbitrary untrusted
candidate execution requires a separately trusted harness or egress-isolated
runner and is outside this workflow's claim.

**Consequence:** Exact target authorization limits accidental and reviewed
behavior but is not described as a sandbox against malicious candidate code.
The residual authority is explicit and credentials have no production reach.

## ADR-081 — Provider claims equal the proof-bearing qualification subset

**Status:** Accepted

The provider evidence catalog contains only registry capabilities marked both
`Supported` and `Provider-verified` that the disposable harness proves. Each
provider envelope has an exact capability/claim set and eleven ordered checks
for repository/default-branch reads, disposable branch creation, expected-head
write, UTF-8 hash readback, an accepted conditional update, stale-write
zero-commit, permission denial, stale-delete file retention, head-bound valid
deletion/file absence, and final cleanup. The conditional update and the
stale-write refusal carry the SAME concurrency token: accepted while current,
refused once a write has landed under it.

**Consequence:** A broad `Supported` UI claim cannot inherit provider evidence
from a narrower mutation test, and an HTTP success without state-change and
cleanup proof cannot qualify `file.write` or `file.delete`.

## ADR-082 — Credential-bearing outbound requests never follow redirects

**Status:** Accepted

Provider API, OAuth token exchange, Git LFS batch, webhook, and authenticated
archive-discovery requests treat redirects as errors or manually validate one
credential-free destination. GitHub archives permit only an exact same-repository
`https://codeload.github.com/.../legacy.zip/...` hop; the follow-up request
contains no provider authorization and itself rejects redirects.

**Consequence:** Provider credentials cannot be replayed to a redirect target,
while the one documented GitHub API-to-codeload transition remains usable under
an exact origin/path/repository constraint.

## ADR-083 — Continuity records a state, not one frozen position

**Status:** Accepted

Supersedes ADR-071. Schema 5 keeps that decision's insight — one accepted tree,
reached through more than one commit identity — and drops the two assumptions
that made it unusable.

The first was arity. ADR-071 named exactly two identities, `sourceCommit` and
`publishedCommit`, and required them to differ. That described one transport
pair: a local source commit and its published counterpart. It could not describe
a branch head and the pull-request merge commit that carries the same tree into
a workflow checkout, nor a single identity when work happens directly in the
repository of record. Schema 5 records `commits` as a set of role-tagged
identities, each resolving to the accepted tree, and resume validation accepts
any of them.

The second was that the validator encoded the project's position as the schema.
The review gate had to read `failed`, the actionable count had to exceed zero,
and the candidate had to be `not-qualified`. Advancing a gate therefore required
editing the validator, so the record could not track the work it exists to
describe, and the documents generated from it stated a position the project had
already left. Schema 5 validates shape, format and cross-field agreement, plus
two policy rules: a gate never reports `passed` without an evidence run behind
it, and final release never reports `passed` while any preceding gate has not.

Public-alpha position is derived from the final-release gate rather than stored,
so no document can assert GO while a gate is outstanding.

**Consequence:** Continuity can record progress and regression alike without a
code change, while an unrelated ancestor carrying the accepted tree still fails
the boundary and a green automated run still cannot hide a failed independent
review. The cost is that the record no longer proves by construction which
position the project is in; that now rests on the evidence run identifiers each
gate carries.

## ADR-084 — A governed mutation declares its whole path set, or declares that it cannot

**Status:** Accepted

**Decision:** Every mutation action that can change repository content reports
the complete set of paths it touches, together with how completely that set is
known at the moment the gateway decides: `exact` when it is all of them,
`subtree` when only the root is knowable, and `unbounded` when the action can
rewrite any path. A set that cannot be completed is never narrowed to the part
that is understood — an unnormalisable path downgrades the whole set to
`unbounded`, and a set too large for the metadata envelope is refused rather
than trimmed.

**Reason:** A policy rule reaches only the paths a mutation reports about
itself. Before this, `file.write`, `file.delete` and `file.upload` reported a
path and the remaining content actions did not, so a rule protecting a path
stopped a direct write and permitted a rename, a directory move, a batch or a
restore of the same file. Each of those recorded a truthful allow for a decision
the rule was never given the chance to make, which is worse than an absent rule:
the evidence chain reads as though the path were checked.

**Consequence:** A path condition covers every route to the path it names, and
an action that cannot be narrowed says so where an operator and a policy can
both see it, instead of being silently exempt. The cost is that a change naming
more path text than the governance envelope holds is refused and must be split,
and that protecting one path gates the whole of `commit.revert`,
`commit.restore` and `branch.reset` for that scope unless the operator
explicitly declines and accepts the stated gap.

## ADR-085 — A refusal that has a compliant route offers it, and the route is verified against the same policy

**Status:** Accepted

**Decision:** When the central mutation gateway refuses a change because the
active policy requires approval, the refusal carries a compliant route: a
derived branch, the same commit, and a pull request into the branch that
refused it. The route is offered only after every step has been evaluated
against the same active policy set that refused the original, using the pure
evaluator over a read-only resolution of that set, and only when the policy
allows every step. The offer commits to the refused content by hash and carries
none of it. Taking the route is an explicit act by the caller, performed through
the ordinary governed endpoints rather than a new privileged one.

**Reason:** A policy that answers "this needs approval" and returns 403 has told
the truth and discarded the work. The person then rebuilds the compliant route
by hand, and that cost is why enforcement is configured and left in observe
mode. The gateway is the only place still holding the whole attempt at the
moment of refusal.

**Consequence:** A refusal stops costing the work that provoked it, which is
what makes turning enforcement on affordable. A deny is never routed around: it
has no permitted route by construction, and this is verified rather than
promised. The route cannot become a bypass because it is judged by the same
policy and executed through the same governed endpoints. The costs are that
only actions whose whole payload is in hand at refusal can be routed —
`file.write` today, not a streamed upload or a native push — and that a refusal
carrying a route performs one extra read-only resolution of the active policy
set, which is why the resolver never writes and a failure to build an offer
leaves the refusal exactly as it was.

## ADR-086 — GitHub-only product and golden qualification

**Status:** Accepted owner scope, 7 October 2026; implementation remains under PR review.

**Decision:** GitHub is the only repository provider in the product and golden
qualification. GitHub PAT, OAuth and optional configured GitHub App connections
remain. GitLab and Gitea login/account/API integrations, capability entries,
transport adapters, interface controls and live-qualification jobs are removed.
This replaces the multi-provider scope in ADR-003 and earlier provider-compatibility
decisions; those entries remain a historical record.

**Consequence:** Unsupported input and legacy connections fail closed before
credential use or provider requests. Legacy account removal is local and cannot
revoke remote credentials; the owner must revoke those in the original provider
settings. Existing historical audit records retain their retention and explicit
cleanup policies. Secret-detection coverage remains separate from repository
provider support. GitHub, hosted, manual accessibility and independent review
gates still require evidence for the exact candidate. No gate is waived, and
this PR must stay open and unmerged for another AI review.

## ADR-087 — One modular monolith: React and strict TypeScript in the browser, Express and strict TypeScript on the server

**Status:** Accepted owner decision, 18 October 2026 (architecture foundation mission, Revision 2).

**Decision:** Nebulaverse-X stays one Node.js service with one PostgreSQL database. The browser application is React 19 with strict TypeScript, built by Vite. The server is Express 4 with strict TypeScript. The six systems (Pulsar, Kepler, Quasar, Uranus, Parallax, Corona) and the shared platform are modules of that one service, each reached only through its public index.

**Reason:** The interface's cost was one mutable state object shared by four hundred functions, more than a hundred HTML string sinks and thirty order-dependent classic scripts. The server's cost was one 8,900-line file that registered every route and owned two of the six systems outright. Both are problems of structure, not of runtime: a component model with typed props, one typed store and typed module boundaries address them, while a framework change (NestJS, Fastify, Next.js) would re-prove an ordered fourteen-step security pipeline, a raw-body webhook, hand-managed SSE back-pressure and process isolation for no gain.

**Consequence:** Express, CodeMirror 5 and the hosting (Render free plan with Neon) are unchanged. React owns the application chrome; the WebGL and canvas engines keep their imperative internals behind typed adapters.

**Owner decision, 5 December 2026: deferred, not fulfilled.** React owns the screens rebuilt as components, not the chrome. The rail, the workbench's header, its sections, sheets and dialogs remain `apps/web/index.html` markup, driven by the typed controllers composed in `apps/web/src/app/` (Gate E). The owner accepted deferring this consequence to the planned enterprise interface redesign, so the chrome is rebuilt once, in the new design. This decision is therefore recorded as deferred, and is not fulfilled until React owns the chrome. Until then, the browser suite, the DOM contract (ADR-093) and the page rules keep holding the chrome's keyboard and focus behaviour, phone layout, protected actions, route history, state isolation and contrast.

## ADR-088 — Server TypeScript runs natively in scoped ES-module folders, with a compiled runtime proven continuously

**Status:** Accepted owner decision, 18 October 2026.

**Decision:** Server TypeScript runs on Node 22.23.1's built-in type stripping. The root `package.json` stays `"type": "commonjs"`. `apps/package.json` and `packages/package.json` each contain only `{"type":"module"}`, so everything under them is an ES module while every test, script, CI tool and configuration keeps running as CommonJS. Rules:

- Erasable syntax only (`erasableSyntaxOnly`).
- No top-level `await` in `apps/` or `packages/`, because a CommonJS caller cannot `require()` a graph that has one.
- Worker and child-process entry files are named only through `apps/api/src/entrypoint.ts`.
- A `tsc`-compiled build of the same source runs the same server checks in CI on every commit and must give the same results. `/api/version` reports which runtime is serving.

The compiled tree is `dist/server`, built by `npm run build:server`. It mirrors the release tree as deployed: the server's modules are emitted as JavaScript, every other releasable file is copied except TypeScript source, and the browser build is copied in. `/api/version` reports `serverRuntime` (`native-ts` or `compiled`). A compiled server also reports `serverBuildSha256`, a digest of its tree read at startup. `releaseTreeSha256` stays the source tree's in both runtimes. The `server-compiled` CI job builds twice and requires the same digest. It then runs every test that starts the server against the compiled tree, against PostgreSQL. Those tests are found by how they start the server, not listed.

**Reason:** The release fingerprint keeps meaning "the tracked tree", and tests run exactly the code production runs. A root module-type change would have broken about 373 CommonJS files at once. The compiled fallback was found broken on first trial: worker paths written as strings are not rewritten by `tsc`. So the fallback is proven, not documented.

**Consequence:** Native type stripping costs 0.1–0.17 s per process start. Switching to the compiled runtime is triggered by a Node upgrade, any loader regression or a cold-start budget breach.

## ADR-089 — One package: apps/api, apps/web and packages/contracts; tests, tooling, migrations and documents stay where they are

**Status:** Accepted owner decision, 18 October 2026.

**Decision:** One `package.json`, one lockfile, one `npm ci`; no npm workspaces.

- **`apps/api`:** the server.
- **`apps/web`:** the browser application. Its static files live in `apps/web/public`.
- **`packages/contracts`:** what the server, the page and the service worker share — identifiers, error codes, guards, the offline cache policy, upload planning and CODEOWNERS matching.
- **`test/`, `scripts/`, `ci/`, `db/` and `docs/`** keep their locations.

**Reason:** Isolation between the parts comes from project references, lint boundaries and an import-graph test, which workspaces would not add to. Moving 499 test files and the tooling would break dozens of source-reading tests, 238 hard-coded verification paths, the documentation manifest and the workflows for no runtime value.

**Consequence:** A browser file used by the server moves to `packages/contracts`, never into `apps/api`.

## ADR-090 — Contracts are the qualified validators, ported as typed guards

**Status:** Accepted owner decision, 18 October 2026.

**Decision:** Every trust-boundary shape is a TypeScript type in `packages/contracts` with a hand-written guard ported from the existing validator, behaviour unchanged, plus an explicit schema version. No schema library is added.

**Reason:** The existing validators carry precise error codes that tests and clients assert. Re-expressing them in a library risks moving those semantics silently.

**Consequence:** A schema library may be adopted for a new boundary later; it does not replace a qualified one in passing.

## ADR-091 — The served bytes are built and attested beside the source fingerprint

**Status:** Accepted owner decision, 18 October 2026.

**Decision:** `npm run build` writes the browser application to `dist/web`. The build:

- names every script, stylesheet, font and chunk by its content;
- removes source commentary but keeps bundled libraries' licence notices, and writes `licenses.txt`;
- ships the stylesheet as written, less comments: no CSS minifier rewrites the cascade the stylesheet's rules reason about;
- writes the service worker's shell list and cache version from what it produced.

`dist/` is never committed and never part of `releaseTreeSha256`. The server refuses to start without the build. It reports `servedAssetsSha256`, a digest of every built file, in `/api/version` beside the release fingerprint. CI builds twice and requires the same digest.

The run-time comment stripper, the `?v=` asset stamp derived from the version, the hand-kept precache list and the vendored copies of npm packages are retired by this decision.

**Reason:** A visitor's browser runs built bytes. Attesting only the source left what was served unnamed, and every hand-kept mechanism (stamps, lists, copies) was a place for the page and the shell to disagree.

**Consequence:** The hosting build command becomes `npm ci && npm run build && npm prune --omit=dev`. That is a deployment change the owner applies, ahead of the merge, in a form that works for the code being replaced. Qualification compares both digests with the candidate's.

**Amended, 8 December 2026:** The command is `npm ci --include=dev && npm run build && npm prune --omit=dev`. The hosted service builds under `NODE_ENV=production`, and under it a plain `npm ci` installs no build tool, so the command as first written failed on staging at the build's first import. Nothing else of the decision changes: the tools are still pruned from what runs.

## ADR-092 — The interface keeps today's URLs and publishes nothing on window

**Status:** Accepted owner decision, 18 October 2026.

**Decision:**

- **Navigation:** a small typed hash router keeps every `#/owner/repo@branch/tab` address byte for byte.
- **State:** one typed external store (`useSyncExternalStore`) replaces the shared state object. No router, state or data library is added.
- **No globals:** in production the application defines no globals of its own. An end-to-end test compares the page's own `window` properties after boot with a blank page's.
- **Test probe:** tests read non-secret interface state through a read-only probe. It is defined only when the test harness sets a marker before the page's first script runs, the application deletes the marker at boot, and the probe returns frozen copies of an allowlist.
- **Transitional names:** until the probe lands, the workbench publishes twelve functions the browser suite calls by name. They are listed in one place, `apps/web/src/legacy/app.js`. The page state is not among them. Four browser tests reach it through the same harness marker the probe will use, until those tests become real interactions.

**Reason:** As classic scripts, all 418 of the workbench's functions and 22 library objects (including mutators) were reachable by any script on the page, beside a live CSRF token and step-up credentials held in plain variables. ES modules end that by construction; the probe gives tests what they need and nothing an injected script could use.

**Consequence:** Tests and production run the same bundle with the same `servedAssetsSha256`. No test-only build or server switch exists.

**Implemented, 9 November 2026 (Phase E, E1).** The probe has landed (`apps/web/src/platform/probe.ts`): it reads and deletes the marker before any other module of the page runs, and answers frozen copies of the fields its allowlist names. The twelve transitional names and the live page state under the marker are gone; the four browser tests that reached that state are real interactions, and every module imports what it uses. `test/e2e/no-globals.spec.js` holds the page to no globals of its own.

**Implemented, 9 November 2026 (Phase E, E2).** The router has landed (`apps/web/src/platform/router.ts`): every address is read and written in one place, as a typed route, and is the address the workbench wrote before, byte for byte (`test/router.test.js`). The store has landed (`apps/web/src/platform/store.ts`, `apps/web/src/platform/page-state.ts`): the workbench's `state` is a sealed view of it, each slice counts its changes, and a component renders again through `useSyncExternalStore` when, and only when, a slice it reads changes. A rule over the page's syntax tree (`test/page-rules.test.js`) refuses any in-place change of a slice outside the store's `mutate`, and holds every slice handed to another module to a reviewed list.

## ADR-093 — The DOM contract is held while the interface is rebuilt

**Status:** Accepted owner decision, 18 October 2026.

**Decision:** React components render the same element IDs, classes, ARIA roles, `data-*` attributes and accessible labels as the interface they replace. The contract was recorded from the baseline for 19 views on desktop and mobile (`test/oracles/dom-contract/`). It is compared on every run of the browser suite. A deviation passes only when it is listed with its reason in `test/oracles/dom-contract-deviations.json`.

**Reason:** That contract is what the 9,342-line stylesheet, both visual presets and the browser tests are written against. Holding it keeps all three valid oracles while every line of the interface changes beneath them.

**Consequence:** Restyling or restructuring the markup is a separate, later decision; this mission changes how the page is built, not what it is.

**Implemented, Phase E (recorded in Phase G).** The browser suite compared the contract on every run, and no deviation was ever listed: `test/oracles/dom-contract-deviations.json` was never created. Five changes the interface made on purpose re-recorded the contract instead, each in the commit that made it, which names the change:

- the file tree's notes (66b5553);
- the files drawer's name (16f56ac);
- the code search field's name, with the tree's own name now carried only while it has rows (362224c);
- the pull request list's rows as buttons (69310e3);
- the upload's Browse control's name (5ab8293).

Each change added a class, a role or an accessible name. The one token removed is the tree's name, which the tree now carries only while it has rows. A re-recording carries its reason in its commit rather than in the deviations file this decision names, and the [mission report](mission/REPORT.md) records that as a departure from the decision's letter.

**Reviewed, 5 December 2026, at the owner's request.** Each re-recording added one token across the views it touched, and 362224c also removed one; nothing else in any recorded view moved:
- `.tree-note` added (66b5553);
- `[aria-label=Files]` added (16f56ac);
- `[aria-label=Repository files]` gave way to `[aria-label=Search code]` (362224c), because the tree now carries its name only while it has rows;
- `[role=button]` added (69310e3);
- `[aria-label=Browse for files to upload]` added (5ab8293).

None of them touches a protected action, a capability gate, a route, a form's target or an external resource, and the contract's walk still fails on any Content-Security-Policy violation. The behaviour each one adds is held by its own spec:
- `test/e2e/code-search.spec.js` and `test/e2e/file-tree-keyboard.spec.js`: the tree's notes, names and keys;
- `test/e2e/pull-list.spec.js`: the rows as buttons;
- `test/e2e/upload-panel.spec.js`: the Browse control's name.

## ADR-094 — Module boundaries, cycles and the route surface are enforced, not described

**Status:** Accepted owner decision, 18 October 2026.

**Decision:** The following are tests that fail the build:

- modules import each other only through their index;
- domain code imports no transport or persistence package;
- no dependency cycle;
- the browser application imports only `packages/contracts` from shared code;
- the route policy (every middleware and route in order, each route's guard chain) and the negative-request matrix (1,011 answers across 8 caller contexts) equal their recorded baseline, except for changes listed with their reasons.

They are enforced through ESLint, an import-graph test built on the TypeScript compiler, and `test/architecture-oracles.test.js`.

**Reason:** An extraction that moves a protected route ahead of the alpha access boundary, or a guard below a handler, parses, type-checks and passes every functional test written for the happy path. Only a recorded surface compared mechanically catches it.

**Consequence:** Every intended change to the security surface is written down beside the oracle that would otherwise refuse it.

## ADR-095 — Node 22 stays the qualified runtime; Node 24 LTS is the next production target

**Status:** Proposed for the owner's decision before final qualification, 18 October 2026. Amended 25 October 2026: the mission's runtime moves to Node 22.23.4, the October security release on the same line (see *Amendment* below). Amended 12 November 2026: it moves to Node 22.23.5, the November security release (see the second amendment). Node 24 remains the next production target, as recommended. Amended 14 December 2026: the founder set Node 26.15.0 LTS as the target, with no Node 24 step (see the last amendment).

**Question:** Is Node 24 LTS a better long-term production target than Node 22?

**Findings:**

- **Support windows** (Node.js release schedule):
  - Node 22 is supported until 30 April 2027, about six months away.
  - Node 24 enters maintenance on 20 October 2026 and is supported until 30 April 2028.
  - Node 26 becomes LTS on 28 October 2026 and is supported until 30 April 2029.
- **A security gap in the pin:** 22.23.1 predates the security release 22.23.2 (28 July 2026), which fixes ten CVEs:
  - three high: two in http2 and one in the permission model, neither of which the service uses;
  - medium: HTTPS identity checks on session reuse, DNS `resolveAny` replies and a zlib out-of-bounds write. The first two sit under the outbound provider transport.

  The current Node 22 release is 22.23.3.
- **What can test a runtime:**
  - *Workspace:* Node 22.23.1 and 24.22.0 side by side (checksum-verified), PostgreSQL 16 and Chromium. There is no WebKit.
  - *GitHub Actions:* `setup-node` installs any published version, and the runners already run JavaScript actions on Node 24. A Node 24 run of the full workflow, WebKit included, is a matrix entry. It has not been added.
  - *Render staging:* Render installs the exact version `.nvmrc` names at build time (staging build log: "Installing Node.js version 22.23.1"), so a staging service can run any published version. Running it there is a staging deploy, a Phase R action that needs the owner's word. Both staging services still build with `npm ci --omit=dev`; any deploy of this branch needs ADR-091's build command first.
- **Measured on Node 24.22.0** (npm 11.19.1) at `e09bfcc`, in a separate worktree:
  - `npm ci` installs from the existing lockfile and changes nothing;
  - the browser build is byte-identical: the same `servedAssetsSha256`;
  - lint and every type check pass;
  - the route policy (195 routes) and the negative matrix (1,011 answers) are equal;
  - 245 of 246 unit programs pass. The one failure is the deliberate pin: "candidate qualification requires Node v22.23.1";
  - the server starts and serves with no deprecation or runtime warning;
  - 117 desktop browser tests pass, covering the DOM contract's 19 views, the offline shell, uploads, Exposure, Parallax, the golden path and runtime limits.
- **What a move changes besides the runtime:** the version is pinned on purpose in seven places:
  - `.nvmrc`;
  - `engines.node`;
  - ten workflow steps;
  - the candidate qualifier;
  - the qualification-evidence validator;
  - two contract tests.

  They move together in one reviewed commit, with new qualification evidence.

**Recommendation:**

1. Keep 22.23.1 for this mission, as directed.
2. Before final qualification, the owner decides on 22.23.1 → 22.23.3. It is a patch release on the same line and carries the July security fixes. Measured the same way, it passes the same gates and fails only the deliberate pin. It still changes the qualified baseline (pins and evidence move with it), so it waits for that decision.
3. Make Node 24 LTS the next production runtime. Node 22 cannot be a long-term target: it ends in April 2027. Node 24 has a year of LTS fixes behind it and passes every gate here. Do it as its own change after this mission merges and before the end of the first quarter of 2027, in this order:
   - the pins and the evidence rules, in one commit;
   - the full CI on Node 24, WebKit included;
   - a staging rehearsal on Render with `.nvmrc` at 24.
4. Re-assess Node 26 once it has six months of LTS behind it, around April 2027, well ahead of Node 24's end in April 2028.

**Not chosen:**

- *Node 24 inside this mission:* it would change the qualified runtime mid-mission and mix two causes in one qualification.
- *Node 26 now:* it is not LTS until 28 October, and a new LTS line takes the most fixes in its first months.

**Amendment, 25 October 2026 — Node 22.23.4.** On 25 October the owner asked that newly disclosed runtime vulnerabilities be weighed across the migrated architecture. Node 22.23.4 (21 October) is a security release, and it moves the question past the choice between 22.23.1 and 22.23.3 recommended above:

- **What 22.23.1 is missing.** It lacks the ten July fixes listed above, and also those of 22.23.4:
  - CVE-2026-105481, the HTTP agent's data guard;
  - CVE-2026-105482, null bytes in DNS resolve inputs;
  - CVE-2026-106069, TLS accepting non-canonical IP addresses;
  - CVE-2026-106073, `realpathSync` and the permission model;
  - CVE-2026-106074, random caches across snapshots;
  - CVE-2026-111497, the brotli decoder.

  22.23.4 also brings OpenSSL 3.5.9, c-ares 1.34.9, undici 6.29.1 and the NSS 3.131.1 root certificates.
- **Where they meet this service:**
  - *The guarded outbound transport.* Its keep-alive HTTPS agent pools pin each name to a validated address, look names up through `dns.promises.lookup`, ask `resolveTxt` for a site's mail policy, and verify certificates on reused sessions. This is CVE-2026-105481, CVE-2026-105482, CVE-2026-106069, and the July session-reuse fix (CVE-2026-58040).
  - *Decompression of content an attacker writes.* Exposure inflates archives found in a repository; the rendered audit decodes gzip, deflate and brotli responses. This is CVE-2026-58045 and CVE-2026-111497.
  - *Inbound requests.* CVE-2026-58044, the request header count.
  - Not used: http2, the permission model, snapshots.
- **Measured on 22.23.4** (npm 10.9.9), from a clean `npm ci` of the unchanged lockfile:
  - the full unit gate and every verify-job gate, the PostgreSQL suites among them;
  - the deterministic browser build;
  - lint and the type checks;
  - the production audit;
  - all 28 server tests on the compiled runtime.

  The only changes are the pins.
- **What moved, in one commit:**
  - `.nvmrc` and `engines.node`;
  - the eleven workflow steps;
  - the candidate qualifier;
  - the qualification-evidence validator;
  - the contract tests, which now also refuse 22.23.1 and 22.23.3 by name.

  No committed evidence is re-validated against the new pin. The final qualification produces new evidence on 22.23.4.
- **What it does not change:**
  - The production service runs the merged `3bf017a` on Node 22.23.1 until a deploy the owner approves.
  - Recommendation 3 stands: Node 24 LTS after this mission, before the end of the first quarter of 2027.

**Amendment, 12 November 2026 — Node 22.23.5.** Node 22.23.5 (11 November) is the next security release on the line. Each of its fixes was weighed against this service, from the project's advisory and the release's changelog:

- **What the advisory fixes on 22.x:**
  - CVE-2026-123864 (high): a zero-length TLS write re-enters the HTTP parser, and an HTTPS server copies its own heap into a request body;
  - CVE-2026-123865 and CVE-2026-123866 (high), CVE-2026-123875 (medium): HTTP/2 sessions and streams;
  - CVE-2026-123872 (high) and CVE-2026-123867 (medium): TLS servers that renegotiate or carry per-host client-certificate authorities;
  - CVE-2026-123877 (medium): the HTTPS agent gave a request with no `ca` and one with `ca: []` the same session-cache key;
  - CVE-2026-123871 (medium): proxy credentials in the errors for an invalid proxy URL;
  - CVE-2026-123862 (low): zlib's `params()` after `destroy()`;
  - CVE-2026-123829 and CVE-2026-106071 (low): the permission model.

  22.23.5 also carries the fixes for four HTTP/2 issues the advisory lists for 24.x and 26.x only (CVE-2026-123863, CVE-2026-123874, CVE-2026-123828, CVE-2026-123868) and, by its changelog, for CVE-2026-123873 (low, the permission model), with llhttp 9.4.4 and SQLite 3.54.1. The advisory names llhttp among the dependencies updated for public vulnerabilities, with no CVE of its own; its update came through the project's private security repository.
- **Where they meet this service:**
  - *Inbound requests.* The service listens on plain HTTP behind Render's TLS edge, so the HTTPS re-entrancy needs a server it does not run; the advisory says cleartext `node:http` is not affected. llhttp parses every request the service receives. Asked the same 1,853 requests -- every byte value inside a header value, a Transfer-Encoding, a Content-Length, a chunk extension and a trailer, and the ways a proxy and a server are made to disagree on a request's length -- 22.23.4 and 22.23.5 answer each alike, so what 9.4.4 changes lies outside these shapes. The shapes that matter are now held on the real server (*The framing test*, below).
  - *The guarded outbound transport.* Its keep-alive HTTPS agent never sets `ca`, and no request does, so every request shares one trust policy and CVE-2026-123877 has no second policy to confuse; the fix is in the agent's own keying, which the pool uses on every request.
  - *Proxies.* Node's own proxy support is not turned on in the server; the candidate qualifier hands a proxy only to the package manager, and only a credential-free origin.
  - *Decompression of content an attacker writes.* The service inflates gzip, deflate and brotli, but never calls `params()`.
  - Not used: http2, TLS servers, the permission model, heap snapshots, `node:sqlite`.
- **The framing test.** `test/http-framing-server.test.js` starts the real server, natively and compiled, and sends it 23 requests framed so that a proxy and a server could read their length two ways:
  - a length given both as chunks and as a Content-Length, two different Content-Lengths, a signed or a negative one;
  - chunked that is not the last coding, or is followed by a second Transfer-Encoding; an empty Transfer-Encoding, one that ends in a comma, one folded onto the line before, one with whitespace before its colon;
  - lines ended by a bare line feed, a bare carriage return, a NUL or a control character in a header, a NUL in the path, an HTTP/1.1 request without a Host;
  - seven malformed chunked bodies.

  Each is followed, in the same write, by a request for `/healthz`. Each is refused, the connection is closed, and the request hidden behind it is never answered; the same requests framed correctly are answered, and so is the request after them. Node's lenient parser, turned on by its flag or by the server's option, and a server that no longer requires a Host, are each caught.
- **The dependencies, asked again on 12 November.** npm's audit and an OSV query over all 296 locked versions agree: no production dependency has an advisory. The one advisory is still minimatch's (GHSA-g3hv-75wg-m249, moderate), in development tools only, on this repository's own patterns (S3). Its fix is still only in minimatch 11: readdir-glob 4.0.0 (9 November) is the first dependent to accept it, and the newest archiver (8.0.0, which requires readdir-glob 3), ESLint (10.14.0) and typescript-eslint (8.72.2) do not. Node's bundled undici (6.29.1, as in 22.23.4) and llhttp 9.4.4 have no published advisory.
- **Verified:** the Linux archive's SHA-256 against the release's checksum list, and that list's signature against the Node.js release keys.
- **Measured on 22.23.5** (npm 10.9.9), from a clean `npm ci` of the unchanged lockfile:
  - the full unit gate and every verify-job gate, the PostgreSQL suites among them;
  - the deterministic browser build;
  - lint and the type checks;
  - the production audit;
  - all 36 server tests on the compiled runtime;
  - the whole browser suite (1,092 tests: 1,034 run, 58 for the other project) on desktop and mobile.
- **What moved, in one commit:**
  - `.nvmrc` and `engines.node`, with the lockfile's root `engines`;
  - the eleven workflow steps;
  - the candidate qualifier;
  - the qualification-evidence validator;
  - the contract tests, which now also refuse 22.23.4 by name;
  - the framing test, in the unit gate and on both runtimes.

  No committed evidence is re-validated against the new pin. The final qualification produces new evidence on 22.23.5.
- **What it does not change:**
  - The production service runs `5326d2b` on Node 22.23.1 until a deploy the owner approves: without the July, October and November fixes.
  - Recommendation 3 stands: Node 24 LTS after this mission, before the end of the first quarter of 2027.

**Amendment, 14 December 2026 — Node 26.15.0 LTS (founder decision).** The founder set the target to the current, security-patched Node 26 LTS directly, with no Node 24 step in between. This replaces recommendations 3 and 4.

- **The release:** 26.15.0 "Lithium" (nodejs.org release index, 7 December 2026), an LTS security release.
  - Its checksum file is clear-signed by release key `5BE8A3F6C8A5C01D106C0AD820B1A390B168D356`, and the Linux x64 tarball matches it.
  - It carries the December fixes listed for 22.24.0 (HTTP/2, TLS renegotiation, IPv6 SAN matching, PEM headers; llhttp, OpenSSL 3.5.10, undici, zstd).
  - Node 26 is supported until 30 April 2029.
- **What moved, in one commit:**
  - `.nvmrc`, `engines.node` and the lockfile root;
  - every `setup-node` step, the native job's included, which the package contract now holds to `.nvmrc`;
  - the candidate qualifier and the qualification validator;
  - the contract tests, which also refuse 22.23.5, 22.24.0 and 26.14.0 by name;
  - the Uranus ruleset digest, whose provenance names `.nvmrc` (`scripts/uranus-ruleset.js --write`). The 22.24.0 fallback branch still lacks this refresh, so `test/uranus-ruleset.test.js` and `test/uranus-finding-ids.test.js` fail there until it is made.
- **Compatibility:**
  - The only native addons in the tree, rolldown and lightningcss, are Node-API builds.
  - Node 26 exposes a `localStorage` global that warns when read. `test/code-audit-ui.test.js` now gives its "no storage" case no storage of its own, the same on both runtimes.
  - The evidence of this change is in the delivery's ledger entry.
- **The fallback:** `nx1r/node-22.24.0` (`04a47694`) stays as the patched Node 22 fallback. It is used only on a recorded Node 26 blocker.
- **Not changed:**
  - No production runtime moves until the owner approves a deploy.
  - Express stays 4.x (ADR-096) and TypeScript stays 5.9.3.

**Amendment, 22 December 2026 — Node 26.15.1 (owner's instruction).** It fixes CVE-2026-143945, critical: a malformed, deeply nested document given to `JSON.parse()` corrupts memory, and catching the error does not help. Node 26.0.0 to 26.15.0 have it; 24 and 22 do not ([the project's notice](https://nodejs.org/en/blog/vulnerability/december-2026-json-parse-vulnerability), 17 December 2026).

- **The release:** 26.15.1 (17 December 2026), the same V8 14.6 with the fix. The Linux x64 tarball matches the project's checksum file, whose signature by `890C08DB8579162FEE0DF9DB8BEAB4DFCF555EF4` verifies. The image is `node:26.15.1-bookworm-slim`, by digest.
- **What moved, in one commit:** what moved on 14 December, and the three images, which the package contract now holds to `.nvmrc` as well. A digest decides what an image runs and its tag only says so, so the main image does not build on another Node than the pinned one.
- **The ruleset digest** goes from `5d8fdeab…` to `fe842418…`, approved by the owner on 22 December. The engine is still 3.0.0, without a changed line. On 26.15.0 and 26.15.1 it gives the same result for the 337 programs of the benchmark and for 1,588 files of this repository. Scans under the old digest are not compared with new ones.
- **Why no gate had said it:** `npm audit` reads the lockfile, and no lockfile names Node. The last CI run passed on 21 December, four days after the notice. `scripts/audit-production.js`, the step that already runs, now asks about the pinned runtime too, of the registry's advisories and of the project's release index. It needs both. The index does not mark 26.15.1 as a security release, and the registry says nothing of what 26.15.0 itself fixed. No answer fails the build, as for the packages. An npm that asks nobody (`npm audit --offline`) says zero for 26.15.0 too, so the gate asks about that version first and believes only an npm that finds its advisory.
- **What is still not asked about:** the Debian packages in the images, PostgreSQL, Caddy and the Rust toolchain. And nothing asks between pushes (`CI_PROPOSALS.md`, the owner's list, 6).
- **Reach in this product.** Where the access boundary is on, an anonymous caller is refused before Node parses any JSON of theirs. Without it, a sign-in token is parsed before its signature is checked. The scan worker parses the JSON files of the repositories it reads, in a process of its own that holds no credential.

**Amendment, 28 December 2026 — the packages (NX-9).** Node stays at 26.15.1. What the retirement of ADR-130 left was brought up to date, each step with the tests that would show a fault in it, and in a commit of its own: Express 5.3.0 (ADR-096), the types of Node 26, React 19.3.1, pg 8.23.1, Vite 8.4.5, PostCSS 8.5.35, ESLint 10.17.0 with typescript-eslint 8.76.0. The lock file was resolved as of a week before, so that nothing in it was published only hours ago. The youngest package that changed was seven days old, and none runs a script when it is installed.

**What stays, why, and when it is looked at again:**

- **TypeScript 5.9.3.** The compiler is a part of the engine: 19 of its files use the compiler's own programming interface, and the ruleset digest names this version. TypeScript 7 no longer exports that interface. Its new one speaks to a second process, which none of the engine's bounds on time and memory would cover. Version 6 keeps the interface, and moves the digest. So 6.0.3 is first compared on a candidate, over the same inputs, and is taken only where no finding differs without a reason. No advisory names 5.9.3. Next look: 31 March 2027, or an advisory, or the day that the interface of 7 is called stable.
- **Playwright 1.61.1,** and with it the Chromium of the browser tests, which is eleven major versions old. A newer one cannot be tried where this was made, since its browser cannot be fetched there. It is a change of its own, with the whole browser suite in CI.
- **The Rust toolchain 1.100.1 and its crates.** No advisory names any of them. 1.101.0 is out, and there was no image of it.
- **Debian 12 in the images.** It has had long-term support alone since July 2026. The builder and the image that runs have to move to Debian 13 together, with a rehearsal of the deployment.
- **`postgres:17` and `caddy:2` in the VPS profile.** They are named by tag on purpose. Whoever deploys resolves each to the digest of that day, which has the newest fixes (`DEPLOY_VPS.md`).
- **`minimatch` 10.2.5 under `archiver`,** a development tool, with two moderate advisories. It reads our own patterns alone. The fix needs an `archiver` that is not out.

## ADR-096 — Express 4 stays the HTTP foundation of this mission; Express 5 follows it

**Status:** Proposed for the owner's decision, 18 October 2026. Express 4.22.3 remains the qualified baseline of this mission.

**Question:** Is Express 5 a better long-term foundation for the new HTTP architecture?

**Findings:** measured with Express 5.3.0 on Node 22.23.1 at `e09bfcc`, in a separate worktree. Express 5 brings router 2.2, body-parser 2.3, path-to-regexp 8.4, send 1.2 and serve-static 2.2.

- **Support:** both lines are supported with no end date set.
  - 4.22.3 (14 September 2026) is maintained on the `latest-4` tag.
  - Express 5 is `latest` (5.3.0, 9 October 2026), is where new work lands, and needs Node 18 or later.
- **Routing:** 2 of the 174 distinct route paths need the new syntax:
  - `/vendor/*` becomes `/vendor/*asset`, and the parameter is an array of segments. Phase G retires that route regardless.
  - `*` becomes `/{*page}`.

  No route uses a regular-expression path, an optional `?` parameter or an unnamed group.
- **Middleware order and guards:** the route-policy oracle, run against the Express 5 tree, differs only in those two spellings. Every middleware, every route's guard chain and their order are identical.
- **Security invariants:** the negative-request matrix is identical under Express 5. That is 1,011 answers, across 8 caller contexts, to callers who should be refused or limited.
- **Removed APIs:** none in use:
  - `req.param`;
  - `res.redirect('back')`;
  - `app.del`;
  - `res.sendfile`;
  - numeric status arguments to `res.send` and `res.json`;
  - writes to `req.query`.

  The 11 dynamic `res.status(...)` arguments are provider or job status numbers.
- **Error handling:** Express 5 sends a rejected async handler to the error handler. Under Express 4 the rejection escapes to the process, and with no process-level handler, Node 22 ends the process.
  - All 166 async handlers keep their awaits inside `try`.
  - 27 run some code before their first `try`. It is mostly headers and guarded reads. The rest are calls whose inputs a guard has already established: a session lookup behind `accountAuth`, and the audit-job and live-stream registries.

  The exposure is theoretical today. Express 5 removes it by construction.
- **Query parsing:** Express 5 defaults to the simple parser, which builds no nested objects from `a[b]=`. The page sends no such parameter and the server reads none, so behaviour is unchanged, and nested-object type confusion through the query string is no longer possible.
- **Served surface:** one change. Static JavaScript is served as `text/javascript` rather than `application/javascript`, the RFC 9239 type. `test/server-smoke.test.js` pins the old value.
- **Dependencies:** the production tree goes from 101 to 98 packages, and both trees audit clean. The legacy path-to-regexp 0.1 line, with its regular-expression denial-of-service history (CVE-2024-45296, CVE-2024-52798), leaves the tree.
- **Tests:** 244 of 246 unit programs pass unchanged. The two that differ are the route-policy oracle (the two spellings) and the smoke test (the MIME type). The same 117 desktop browser tests pass, the DOM contract's 19 views among them.

**Recommendation:**

- **Keep Express 4.22.3 for this mission.** Its security surface is the one the oracles recorded. Phase D moves every route into modules, and changing the framework under that extraction would put two causes behind every oracle difference.
- **Adopt Express 5 as its own change after this mission merges.** It is demonstrably compatible here, and its gains are worth one more qualification, not a mid-mission swap:
  - async errors handled by construction;
  - a stricter query parser;
  - a smaller tree;
  - the line where development happens.

  The change, in order:
  1. the version;
  2. the catch-all spelling (the vendor route is gone by then);
  3. `text/javascript` accepted in the smoke test and recorded in the route-policy oracle's intended changes;
  4. both oracles and the full browser suite;
  5. a staging rehearsal.
- **Phase D's route builder avoids Express 4-only constructs:** no unnamed `*`, no `req.params[0]`, no nested `req.query` objects. The later move then stays a version change.

**Blockers:** none technical. Procedurally it needs its own qualification and the owner's word, like any change to the qualified runtime.

**Addendum, 28 December 2026 (NX-9): the change is made on the NX-9 candidate, at Express 5.3.0.** The owner asked for it after the retirement of ADR-130, and approves it with the pull request. What the findings above did not have:

- **A port that is taken.** Express 5 gives the failure to the callback of `listen`, where Express 4 let it end the process. Ignored, the server would say that it listens and go on without a port. It is thrown.
- **A status written as text.** `res.status` throws at anything but a whole number, so a failure is answered with its status as one.
- **Compressed bodies.** Express 5 opens brotli and zstd as well as gzip, before anyone is known. No caller of this server compresses a body, so none is opened any more: 415, as the webhook always answered.
- **A second address with a wildcard,** `/workspace/*`, newer than this decision.
- **`res.sendFile` with a whole path** answers 404 where any folder on the way begins with a dot. The home-screen icon is named from the web root.
- **Both lines have an end now:** Express 4 is supported until 31 December 2027.

The route record differs in the two spellings and in nothing else. The lock file has 276 packages where it had 292, and 82 of them ship where 85 did. The staging rehearsal of step 5 has not been held: nothing is deployed. **Held by tests:** `test/server-smoke.test.js`, `test/public-errors.test.js`, `test/request-body-decompression-server.test.js`, `test/platform-routes.test.js`, `test/account-route-policy-server.test.js`, `test/architecture-oracles.test.js`.

## ADR-097 — A module's decisions are reached alone; the analysis worker holds no secret and loads no server surface

**Status:** Accepted engineering decision, 5 December 2026, under the owner's authorization to integrate Uranus 3.0 (PR #84 at `03d132e`) and to improve its architecture with measured evidence.

**Context:** the integration found three faults that the merged tree inherited from both sides.

- **What the worker loaded.** The thread that reads a customer's source loaded 206 files, 2.89 MB of source, when it started:
  - the engine, which needed one pure function each from Quasar, Kepler and Posture;
  - with it, through those modules' indexes, every route, session, store and provider client of Identity and access, Corona, Kepler, Posture and Quasar, 17 route files among them.
- **What the worker could read.** The thread was started with a copy of the server's environment, so the code that parses a repository could read the database URL, the session secrets and the GitHub App key. The roadmap's worker contract (section 6A.3) asks that analysis workers share no identity or credential state.
- **What moved the digest.** The ruleset digest was taken over the same graph, 213 files. It moved with:
  - any route or session edit;
  - the product version, which reached it through Corona's recovery routes;
  - any comment;
  - any package upgraded anywhere in package-lock.json.

  Every move retires each kept audit from the merge gate and from coverage proofs.

**Decision:**

- **A surface for decisions.** A module may offer `domain.ts` beside `index.ts`. It re-exports the module's domain layer and nothing else, and `index.ts` re-exports it whole. Quasar, Kepler, Posture, and Identity and access have one.
- **Domain code reaches decisions only.** A domain file reaches another module only through that module's `domain.ts`. Other layers may use either surface.
- **The worker starts empty.** The analysis thread is started with an empty environment.
- **The worker's contract.** Everything the worker loads, from its entry and through the semantic layer it resolves on demand, is held to the contract:
  - no module index;
  - no route, store, session or provider client;
  - only nine named packages, each with its reason.
- **The digest covers the analyzer.** The ruleset digest keeps the compiler graph from the same four roots (engine, repository reader, worker and exposure reader), type imports included. Within it:
  - each source is read as the compiler prints it without comments;
  - `.nvmrc` counts;
  - from the lockfile, only the entries of the packages that code imports to run count, with their own dependencies.

These are tests: `test/module-boundaries.test.js`, `test/code-audit-worker.test.js` and `test/uranus-ruleset.test.js`.

**Evidence:** measured on the merge (`fc63150`) and on this change, in the same tree.

- **The worker's load.**
  - Files: 206 before, 99 after.
  - Source: 2.89 MB before, 1.52 MB after.
  - Route files: 17 before, none after.
  - `node:dns`, `node:http`, `node:https`, `node:net` and `node:async_hooks` are no longer loaded.
- **The digest's inputs.** 213 sources before, 112 after, plus `.nvmrc` and the lock entry of TypeScript. No route, module index, composition or package.json remains.
- **Nine mutants, all caught:**
  - the environment inherited;
  - one variable passed;
  - the engine reaching Quasar or Kepler through its index (two mutants);
  - a domain file reaching Posture, or Identity and access, through its index (two mutants);
  - a surface re-exporting an application file;
  - `node:os` in the semantic layer;
  - the engine loading its own module's store.
- **The digest's properties.**
  - These leave it unchanged: a comment, a reflow, a route edit, a session module edit, the product version and a tool upgraded in the lockfile.
  - These move it: the engine's code, a bound of the semantic layer, a limit of the compiler project, a type the decisions depend on, another module's decision, `.nvmrc`, and TypeScript's locked version or integrity.
- **Findings.** Identical before and after on:
  - the internal corpus: 262 findings in 337 cases, held to the record;
  - OWASP Benchmark Java and Python;
  - the Juice Shop and DOM-policy cohorts;
  - the whole-repository replay;
  - the nine compositional panels.

  The measured costs are in `docs/qualification/URANUS_3_0_INTEGRATION.md`.

**Consequence:**

- The digest moves once, now. No kept audit carries a Uranus 3.0 digest yet: the engine on this branch is not deployed, and migration 033, which stores the digest, has been applied only to isolated test databases.
- After this change, comment edits, route changes and tool upgrades leave the digest unchanged.
- A module whose decisions another module's domain layer needs gains a `domain.ts`.
- A package added to the worker is named here, with its reason, or the build fails.

**Considered:** moving each index's routes into an `http.ts` that only the composition root reads. It would change every composition import. The worker would still load stores and sessions, through the indexes' application exports. `domain.ts` takes both out of the worker and the digest with four files.

## ADR-098 — The product is NebulaVisory; identifiers that outlived the earlier name keep it

**Status:** Accepted owner decision, 5 December 2026 (roadmap section 1.4). It supersedes ADR-001's name. This record says how the decision is applied.

**Decision:**

- **One name, written once.** The product's name is written once, in `packages/contracts/src/product.ts`: `PRODUCT_NAME` is `NebulaVisory`, and `PRODUCT_SLUG` is `nebulavisory`.
  - The server's release identity, the page, the build and the tooling read it from there.
  - The page's markup takes it through `__NV_PRODUCT_NAME__`, which the build fills.
  - The web manifest, the package and the project records are held to it by a test.
- **What carries the new name:** the interface, its messages and titles, the user agents the product sends, the native push's protocol agent, the commit messages it writes, the names of the files it offers to download, the release archive and qualification files, the CI display names, the package and the present documents.
- **What keeps the earlier name.** Where a consumer outside this code depends on it, the earlier name stays, as a compatibility contract:
  - hash and signature domains and chain genesis values;
  - signed and exported formats, and their media types;
  - the webhook and policy headers that receivers read, the webhook's user agent, and the correlation header;
  - the policy paths in a customer's repository;
  - the SARIF names by which GitHub code scanning tracks alerts;
  - the SBOM's property names;
  - the offline queue's browser database and the web manifest's id;
  - the Render service's name.

  Applied migrations and the records of earlier work keep it as history. `config/legacy-names.json` lists each with its consumer and its reason, and `docs/reference/NAMING_INVENTORY.md` is the table.
- **The site check's robots tokens.** The site check announces itself as `NebulaVisory-SiteCheck/2.0`, and obeys robots.txt groups written for its new token or its earlier one.
- **The environment.** Environment variables keep the neutral `NV_` prefix. No key is renamed and none is deprecated.

**Reason:** A reader should meet one name. An identifier that a signature, a receiver, a repository, GitHub or a browser already holds is a contract rather than a word. Renaming it would break stored evidence, a customer's integrations, or a reader's unsent work. In-place migration would gain nothing a reader sees.

**Consequence:**

- **Unclassified mentions fail.** `test/product-naming.test.js` fails on any mention of the earlier name that the inventory does not account for, and on a kept identifier in a file the inventory does not record as keeping, testing or quoting it. It also fails when an identifier the inventory keeps moves from where the inventory says.
- **A retired identifier takes its migration with it.** One leaves the inventory only together with its migration: a period of sending both values, or an accepted second path with precedence and refusal of a disagreeing pair.
- **The owner's decisions.** Moving the SARIF identity, a second webhook contract, a `.nebulavisory/` policy path, and renaming the Render service, the repository or the GitHub App are the owner's to schedule.

## ADR-099 — One design system: black and white, two appearances, material by distance

**Status:** Accepted owner decision, 6 December 2026. It retires the Nebula preset and the choice between presets. It changes the contract ADR-093 holds, in the way that record allows, and it leaves ADR-087 as it stands.

**Decision:**

- **One system, named once.** `apps/web/src/styles/tokens.css` names every colour, type size, radius, shadow and duration the interface uses. The rules of the page read those names and write out no colour that is not a grey.
- **Two appearances and the device's own.** Dark is declared on the root and light redeclares what differs. "System" is the default: it is resolved to one of the two before first paint and follows the device.
- **Black and white.** The interface is ink on its ground. Its accent is its own ink. Hue is kept for meaning: a state, where the keyboard is, danger, and a repository that is public. Type is Geist.
- **The lens.** An instrument or a picture stands on a black plate in either appearance: the trust core, the Neural map and the landing's picture of it. The map has one palette, with hue only for risk.
- **Material by distance.**
  - What rests on the page is solid.
  - What floats over still content for a moment is glass: the section sheet, the command palette and the floating action's menu. Glass is made of tokens, and is the solid overlay where it cannot be drawn or a reader has asked for less transparency.
  - A dialog is solid, over a page that is dimmed and blurred.
  - Nothing blurs what moves beneath it, and no surface of data or of a decision is seen through.
- **The shell uses the viewport.** There is no plate round the application and no margin round the plate. On a phone the floating action stands in the bottom navigation's band, beside it, so no control of the page is under it.
- **Settings are sections**, each reached on its own.
- **Names are kept.** The engines' names and the product's vocabulary stay as they are; the owner reconsiders them with the navigation, during the enterprise work.

**Reason:** Two presets were two products to keep legible, and the first of them spent colour on decoration that the security screens need for meaning. One system with its values in one place is what lets a rule be checked: a hue that is not a token fails a test, and so does a surface that blurs.

**Reconciled with ADR-087.** This changes the stylesheet, its tokens, classes in the markup and the typed modules that draw the map, the shell and the settings. It moves no rendering into React and claims none: what that record defers is still deferred.

**Reconciled with ADR-093.** The contract is re-recorded in the commit that makes the change, as that record provides. Across the 38 recorded views:

- removed: `#nebula` (the animated ground) and `#shellPlate` (the plate round the application);
- added: `#lightWaves` with its `[data-orientation]` and `[data-wave-state]` (the still ground, now seen), and `.lens`.

No id, role, accessible name or data attribute of any control changed. The walk still fails on any Content-Security-Policy violation.

**Consequence:**

- **Held by tests.**
  - `test/design-tokens.test.js`: the file's three scopes; the two appearances say the same things; what is not a hue kept for meaning is a grey; text, ink, focus and edges measured as contrast on every surface; the glass fallbacks; no hue in a rule or in the markup; no name from before the tokens, read or mentioned.
  - `test/overlay-motion.test.js`: what rests is solid, what floats is glass, a dialog is solid over a page that steps back, and the layers that may blur are named.
  - `test/e2e/design-system.spec.js` and `test/e2e/shell-chrome.spec.js`: the appearances, the shell's edges, and the floating action in the navigation's band on the sections where it lay over a control.
- **What is left.** The stylesheet still carries a later layer of rules, scoped to the root, that restate component surfaces over their first rules. They read tokens only, which the checks above hold. Each is folded into its first rule when its component is next changed.
- **The roadmap's `#171717`.** A flat near-black was tried and withdrawn by the owner on review. The canvas is `#0A0A0A`, with the artwork and motion kept on it.

## ADR-100 — An account is a principal's, and kept state belongs to a scope the database issues

**Status:** Accepted owner decision, 7 December 2026. It builds the principal and external identity of the data architecture's D1 and the alias of D2 ([DATA_ARCHITECTURE.md](mission/DATA_ARCHITECTURE.md)), ahead of the order that document proposed, and corrects D2 in one respect.

**Context:** With invitations off, an account's identity key was a digest of its login. A login is a name an account holds for a while: it can be renamed, and another account can then take it. Whoever held the login read what had been kept under it. With invitations on the key was already a digest of the provider's own account id.

**Decision:**

- **A principal** is the application's own subject: a generated id, a status (active, suspended, closed) and a session epoch.
- **An external identity** binds a provider's immutable subject, `(provider, authority, subject)`, to one principal. The login is kept beside it to be shown. It identifies nobody and decides nothing.
- **A scope** is the unit that owns kept state: the 64-character identity key every kept row already carries. A scope is owned by one principal, held by nobody, or retired. No kept row is rewritten (D2).
- **Signing in** resolves the provider's subject to its principal in one transaction and uses the scope that principal owns. A provider answer without an id signs nobody in. No key is worked out from a login.
- **Two things refuse a sign-in:** a principal that is not active, and a scope an operator holds for review. A refusal keeps the principal the sign-in established, so the operator decides about someone who exists, and it is recorded once an hour.
- **Retiring a scope ends its history, not its account.** Where the key an account's provider id derives is retired, or an operator gave it to another principal, the principal is issued a key of the directory's own, with nothing kept under it. Whether a person may sign in is their principal's status.
- **Every read of a session** is answered with the directory's standing of its scopes. An account is served only while its scope is owned by its principal, the principal is active, and the session was issued in the principal's current epoch.
- **History kept before this decision is held.** The migration cannot tell a key of the login from a key of the id, so it registers every key in use as held. A held key that the signing-in account's own provider id derives is that account's by construction and is released to it. A key that only a login reaches stays held: whoever signs in under the login is recorded as claiming it, and only an operator's recorded decision releases it.
- **Held history restricts the account that claims it.** While a key somebody's sign-in claims is still held, that account is read-only and its sync is frozen, and the person cannot switch that off. The safeguards kept under the held key may have been stricter than the ones a new scope starts with, and nothing shows they were not this person's. An operator's decision about the held key, release or retire, lifts it.
- **A decision about a finding is kept under the key of whoever made it,** in a column of its own name. It is held with the rest of that key's history, so the findings it covered read as open until the history is released, and it is removed with the rest.
- **A key can be named without owning anything.** A governance record names the key of whoever asked, reviewed or decided. The migration registers those keys too. The rule that nobody decides their own request or reviews their own version holds across a person's earlier key and their present one. That reading refuses and never grants.
- **The database holds the rules**, whatever code runs against it:
  - a provider subject stays with its principal;
  - a scope does not pass from one owner to another without being held between;
  - closed and retired are final, and the record of decisions is append only;
  - a standard session row names the active principal that owns each scope it carries, so a release that knows no principals can write none;
  - an invitation session carries no scope a decision stands against: none retired, none an operator holds, none of a principal that is not active;
  - when a scope stops being owned, or its principal's sessions are revoked, the sessions of both kinds that carry it are removed.
- **The invitation alpha keeps its own bindings.** Its accounts are their testers', through its own tables, which keep no login. A session of one access mode is not read in the other.

**Correction to D2.** D2 mapped each existing key to its principal. A surviving session shows who holds a login now. It does not show who wrote the rows kept under that login, so it cannot map them. The mapping exists only where the provider's id proves it or an operator has established it.

**Reason:** The provider's account id is the only thing a provider never reassigns. Ownership decided by anything else is ownership a rename can move. Held history costs its owner a wait and an operator a decision; history given to the wrong account cannot be taken back.

**Instead of:** deriving the key from the provider's id with no row behind it, which closes the rename and leaves no place for suspension, revocation, a second way to sign in, or history that has no proven owner; or binding each earlier key to the account its last session named, which gives history to whoever holds the name.

**Consequence:**

- **Held by tests.**
  - `test/identity-directory-postgres.test.js`: the migration over an earlier release's database and interrupted part-way; sign-ins racing for one subject; claims by one account and by two; every operator decision and its refusals; a release to the wrong principal undone, before and after its rightful account first signs in; a refusal kept with its principal, once an hour; each database rule, including a session written while its scope is being held; a session of either kind against each state of a scope, and the row an earlier release would write; a key a record only names; one person under two keys; and the removal of a retired scope's rows.
  - `test/identity-isolation-server.test.js`: the same from outside, against the server: two accounts that hold one login in turn, a rename, release, suspension, revocation, a session whose row was left behind, an account whose scope is retired, a provider that gives no id or fails, and a directory that cannot be read; held history's read-only state and its lifting; and an invitation session read with invitations off.
  - `test/provider-sessions.test.js`, `test/account-lifecycle.test.js`, `test/account-identity.test.js`: the rules one at a time, with and without a database, and in the alpha.
  - `test/identity-security-routes.test.js` and `test/alpha-ui.test.js`: each refusal named on the way back from the provider, and worded on the page.
  - `test/alpha-disconnect-replay-server.test.js`: a session written with invitations off, sent beside a tester's access with invitations on, serves no account.
- **Deploying it ends every standard session**, because each was issued to an account no principal is bound to. Everybody signs in again once.
- **An earlier release cannot run on this schema.** Where it verifies migrations it never becomes ready. Where it applies them it starts, and every sign-in fails, because the database refuses the session it would write.
- **The way back is the database from before the migration, and it is served only in maintenance.** That database is the one the defect applies to. `NV_MAINTENANCE_MODE=1` closes every `/api` route in the earlier release as in this one.
- **A retired scope's rows are removed by a decision of their own.** It takes only a retired scope, names the backup that holds what it removes, and records the count by table, taken before anything is removed and including what hangs from a kept row by reference. A record that belongs to a repository and only names the key stays.
- **One digest of a name is still read:** an account of a retired provider in an old session, so that it can be listed and removed. Nobody can sign in with those providers, and no request acts through such an account.
- **What it leaves.** Workspaces, memberships and roles (D1), which attach to a scope; and a second sign-in provider and the linking of its subjects, which the table allows. The role the service runs as is ADR-101.

## ADR-101 — The service runs as a role that owns nothing, and the database knows a decision from a sign-in

**Status:** Accepted owner decision, 7 December 2026. It is Step 2 of the data architecture ([DATA_ARCHITECTURE.md](mission/DATA_ARCHITECTURE.md)), brought forward, and narrower than that step proposed: what it does not take from the service is listed below.

**Context:** One role owned the tables, applied migrations, served requests and made an operator's decisions. A fault that let somebody run statements as the service could drop a table, disable the trigger a rule stands on, or release held history to an account of its choosing. Giving the service a role with rows only is not enough by itself: releasing held history is an update of a row, and so is suspending a principal.

**Decision:**

- **Two roles.** The owner defines the schema, migrates and decides. The runtime role is the service's: it reads and changes rows and owns nothing.
- **Privileges say what may be done to a table at all.** The runtime role defines, alters, drops and empties nothing. It reads the record of migrations and never writes it. It appends to the evidence chain and to the identity record and rewrites neither. It creates no temporary table.
- **Rules in the schema say what privileges cannot** (migration 035). They hold whatever was granted:
  - a principal is suspended, restored, closed or signed out by the owner;
  - a scope is held, retired or released by the owner. The service issues a scope to the account that signs in, and takes a held key only where the account's own provider id derives it. The database works that key out for itself;
  - the service writes the identity record as itself, so it cannot write an operator's decision into it;
  - the removal of a retired scope's rows is run by the owner alone, and the function says so itself: a restore gives the call back to every role;
  - the record of migrations and the evidence chain are changed by the owner alone.
- **The rules cannot be taken away by the role they bind.** It owns no table and no function, may not switch triggers off for its session, and every function of the schema reads the schema's own tables whatever a session's search path says.
- **Where one role does both, nothing changes.** The owner passes every rule.
- **The statements and the check** are `scripts/db-role-grants.js`. The check connects with the service's own credential and fails for anything it may do that the runtime role must not: among them what an owner's default privileges give everybody, the setting that switches triggers off, and PostgreSQL 17's `MAINTAIN`. It fails too where the role lacks what the service needs or, since 24 December 2026, has not its own settings, which no backup carries; the server logs a difference in those (`database-session-settings`) and goes on. A production server reads the same when it becomes ready: in verify mode an excess keeps it from being ready, and in apply mode, where it is the owner, the counts are logged and refuse nothing.

**Reason:** The identity rules are worth what the least trusted writer can do to them. A privilege cannot tell a sign-in's update from a decision's; a rule that asks who owns the table can.

**Instead of:** functions that run with their owner's privileges for every decision, which moves the rule into who may call a function and widens what a mistake in one of them gives away; or a separate decisions table the service cannot write, which is a redesign of the directory.

**Consequence:**

- **Held by tests.** `test/runtime-role-postgres.test.js`: both roles on a real PostgreSQL, the directory and the real server as the runtime role, every decision refused to it and made by the owner, the rules refusing also when the privilege is granted on purpose, a temporary table in front of the directory's own, and the database's derivation of a key held equal to the service's. `test/role-grants.test.js`: the statements and the account given of a credential.
- **The two derivations of a key must change together.** `providerIdentityKey` and `nv_identity_derived_key` compute the same digest. The test holds them equal.
- **A function a later migration adds pins its search path**, or the check reports it.
- **After a restore the statements are run again.** A backup carries no privileges, so the runtime role comes back holding a new table's on every table. The rules come back with the schema and hold meanwhile; the check names what is to be taken away.
- **What it leaves.**
  - A service that is compromised can still sign in as anyone, because it is what asks the provider who somebody is. What it cannot do is decide: history that no provider id derives stays out of its reach.
  - In invitation mode the service itself carries out a tester's deletion, including the governance records that deletion authorises inside its own transaction. That path is the alpha's and goes with it.
  - Rows the service keeps for a person it may still change or delete: they are the service's work. Evidence that is append-only by rule stays so for every role.

## ADR-102 — An account signs in with Clerk, holds a session of its own and owns one personal workspace

**Status:** Accepted owner decision, 9 December 2026 (G1a approved). Development instance only; nothing here is deployed by being merged.

**Context:** ADR-100 made an account a principal of the directory, bound to a provider's immutable subject, and left workspaces and a second sign-in provider to come. G1a is the first: a person signs in with Clerk, is one principal however often they sign in, and has exactly one personal workspace nobody else can read. A Clerk session token is a short-lived JWT that the provider signs; the server has to decide what it accepts, for how long, and what ends it.

**Decision:**

- **Off unless named.** `NV_IDENTITY_PROVIDER=clerk` turns it on; otherwise no route, table read or key exists for it. It requires PostgreSQL, refuses to run with the invitation alpha, and accepts only a development instance (`https://<instance>.clerk.accounts.dev`). A production instance is a later gate's decision, not a setting.
- **The token is verified without asking anybody** (`domain/clerk-session-token.ts`). RS256 only; a header that names another algorithm, carries a key or a key URL, or a critical extension is refused before a key is touched. The key is the one its `kid` names among the configured keys (`NV_CLERK_JWKS`, the instance's JSON Web Key Set), RSA of at least 2048 bits. The issuer is the instance's exactly; the authorized party (`azp`) is required and must be one of the deployment's origins. The token is inside its lifetime with five seconds' allowance and claims no more than five minutes. It names a `user_` and a `sess_`; a pending session or an impersonated one (`act`) is refused. It is a session token and no other kind the instance signs with the same key (RFC 8725, explicit typing): its header is typed `JWT` or not at all, so an access token typed `at+jwt` is refused; it says it is version 2 of the session token (`v`), which a JWT template cannot; and it carries no `aud`, `client_id` or `scope`, as an OAuth access token does. A JWT template's token names no session and is refused for that too.
- **Signing-key rotation** is a configuration change, never a fetch: the key set holds the current key and, while the provider rotates, the next or the last one too. A `kid` not configured is refused. Nothing a request carries makes the server fetch anything. `node scripts/clerk-keys.js print` writes the instance's current set for `NV_CLERK_JWKS`; `check` compares a configured set with what the instance serves and reports one status, worst first. Keys are compared by their RFC 7638 thumbprints, computed from the key itself, so another order or spelling of the same key is no alarm and the same `kid` with other material is `mismatch`. `missing` is a key the instance signs with that the configuration lacks; `retired` a configured key the instance no longer serves, which fails the check unless the owner approved an overlap for that rotation (`--overlap-until`, at most thirty days, after which it is `overlap-expired`). `invalid` and `unreachable` are an unknown state, exit 2, told apart from unhealthy, exit 1. The report names keys by `kid` and thumbprint and never prints their material. Emergency retirement does not wait for an overlap: removing a key from `NV_CLERK_JWKS` and redeploying refuses every token it signed from that moment.
- **Key monitoring, daily.** The deployment says which keys it trusts: `GET /api/account/keys` answers each by `kid` and RFC 7638 thumbprint, with the instance they are trusted for -- public metadata of public keys the provider publishes itself, no key material -- so the trust set compared is the one actually deployed, not an operator's copy of it. `node scripts/clerk-keys.js monitor` reads that and what the instance serves, and reports the statuses above plus `unconfigured` and `deployment-unreachable` (exit 2) and `issuer-mismatch` (exit 1: the deployment trusts keys for another instance than the one the monitor names): a rotation not yet deployed, a retired key still trusted, a key swapped under its `kid`, a deployment bound to the wrong instance, or either side not answering. It reports and changes nothing: trusting or dropping a key stays a redeploy the operator makes. `.github/workflows/identity-key-monitor.yml` runs it once a day and on demand, with `contents: read` only, actions pinned by digest, no credentials kept and nothing installed. GitHub runs a scheduled workflow from the default branch only, so the schedule starts once the file is on `main`; it sends a failed scheduled run's notice to whoever last changed the cron line or re-enabled the workflow, so the owner re-enables it once; and it neither fails nor notifies for a run it delays or skips, or a schedule it disables after 60 days without repository activity -- the monitor is operational only while its runs keep appearing (runbook). The repository is public and so are its logs: the target and the issuer are repository secrets, masked, and the job prints one line of status and counts with `--public`, never a `kid`, thumbprint, issuer or address. Neither value is a credential, and the job holds none.
- **Replay.** A token is exchanged once. Its digest is spent in the single-use guard (`account-token`, migration 036) before anything else is done with it, until two minutes after it expires. Each of its three segments must be in its one canonical base64url spelling: a 2048-bit signature leaves spare bits in its last character, and another spelling of the same signature would otherwise pass as a new token (found in review; a 3072-bit key, as the development instance has, leaves none). The page asks the provider for a fresh token for each exchange.
- **The binding** is the directory's (ADR-100): provider `clerk`, authority the instance's host, subject the Clerk user id. Nothing is linked by a username or an address, verified or not. The same user id under another instance is another account. The account's scope key is derived in a domain of its own, so no GitHub key and no earlier release's key can equal it.
- **The internal session** is a row of `nv_account_sessions`, found by the digest of a random value the browser holds in an HTTP-only, same-site Strict cookie of its own: `__Host-nv_account` in production, which a sibling subdomain cannot plant, and `nv_account` over plain HTTP in development. It names its principal, the epoch it was issued in, its workspace and the provider session it was verified against. It is used while the principal is active in that epoch and until its end, twelve hours after it was made; its end never moves later. The database's clock decides, and the database refuses a row for a principal that is not active or not in that epoch.
- **One logical session per provider session.** A principal's sign-ins, confirmations and sign-outs are serialized by a transaction lock of the principal's own, on any number of instances. A provider session has at most one live row: a confirmation writes the session's new value with the same start and end, and every earlier value of that provider session stops opening it, so two confirmations at once -- two tabs, two instances, a retry after a lost answer -- leave one live value, the last, and never a second lifetime.
- **The lineage of a logical session** (migration 037). A browser can send a value a confirmation replaced -- a tab's cookie sent before another tab's confirmation reached it, a confirmation whose answer was lost -- and its sign-out must end the session all the same, however many confirmations ago it was replaced. So a value is the logical session's lineage (32 random bytes, hex), a full stop and a secret of its own (32 random bytes, base64url), and the session's one row carries the same lineage. A confirmation keeps the lineage, writes the session under the new value and removes the row of the value it replaced; signing out finds the session by the lineage any of its values names. Nothing is kept per confirmation: a logical session is one row however long it lives and however often it is confirmed, so there is no history to bound and none to run out of. The lineage opens nothing; a session is opened only by the digest of a whole value, and a row keeps the lineage it was written with (a trigger). A request that carries a replaced value while its session lives is answered `ACCOUNT_REVERIFY` and its cookie is left alone, so a request sent before another tab's confirmation answered never makes the browser forget the value that replaced it; only a value that opens nothing at all is cleared. A value of a release before lineage (the secret alone) is still read, and still signs its session out until the session's next confirmation gives it a lineage. A row written without a lineage -- by that release, before or after 037 -- is given one of its own. *Instead of:* keeping the replaced values as rows (the first form of this decision, the newest sixteen of each session): a count, however large, is a history a long enough life exhausts, and then a sign-out with the oldest value ends nothing; a lineage derived from a server secret, which couples the session table to the session secret's rotation.
- **External revocation.** The session must be confirmed every ten minutes: past `verified_until` it answers `ACCOUNT_REVERIFY`, and the page exchanges a fresh token of the same provider session to confirm it. A confirmed session gets a **new value** and keeps its start and its end, so a copy of the cookie stops working at the next confirmation, not when the session ends, however active its owner is. A provider session ended at the provider can no longer mint a token, so it stops this one within ten minutes. A sign-in as someone else ends the session the browser held.
- **Revocation bounds.** Signing out here is immediate (below). An operator's suspension or sign-out is immediate, in the same transaction. A provider session ended at the provider stops this one at its next confirmation: at most ten minutes after the last accepted exchange, which itself took a token no older than its five-minute bound plus five seconds of clock allowance -- so at most 905 seconds after the last token the provider issued (665 with the one-minute tokens Clerk issues). A compromised signing key is removed from the configuration: no token it signed is accepted from the redeploy on, and a session it opened cannot be confirmed again, so it ends within ten minutes; an operator who cannot wait signs the affected principals out. There is no idle limit shorter than the confirmation, and a confirmation is not a fresh authentication: the twelve-hour end is absolute. Step-up before a privileged action and an idle policy are decisions for the gate that brings customer data; the GitHub session's step-up does not apply to account sessions.
- **Internal revocation.** Suspension, closure and an operator's sign-out end every account session of the principal in the same transaction (a trigger on the principal, as 034 does for provider sessions). Restoring a principal brings no session back.
- **Signing out** ends the logical session -- every row of its provider session, whichever value the browser presented, live or replaced -- and records that the provider session was signed out here, as a single-use guard that outlives every token of it (425 seconds). A token issued before the sign-out, or within the five seconds of clock allowance after it, opens nothing, on any instance: an exchange already on its way when the person signed out cannot reopen the session. A token the provider issues later is a new sign-in with a lifetime of its own. The page says the person is signed out only once both the server (a 2xx answer) and the provider confirm it -- the provider's part by the provider's own list of the sessions signed in on this browser, read again after the sign-out and empty: Clerk forgets its session in the page even when its sign-out call failed, and the provider would then sign the page in again on its next load; otherwise it says which did not finish and offers to try again, and the attempt survives a reload of the tab. While a sign-out is unresolved the page sends no exchange.
- **What the provider says, only when it could say it.** A Clerk that loaded without reading its client -- its Frontend API failed, throttled or timed out -- has no session and no word on whether there is one. The page takes nobody to be signed in at the provider only when Clerk's status is `ready` and its client lists no session signed in on this browser; anything else is the provider unavailable, never a sign-out: the page neither ends the server's session nor keeps an intent to, and the server's own verification window bounds that session meanwhile. When Clerk reads its client again the page acts on what it says. A sign-out the person asked for still runs and reports the provider's part as not finished.
- **The tabs of one browser take turns.** Clerk gives one token a second for a session, and the server spends a token once, so two tabs confirming in the same second would have the second refused. The page's exchanges run under a lock of the browser's (the Web Locks API: Chrome and Edge 69, Firefox 96, Safari 15.4), and each mints only once 1.1 seconds have passed since the last mint any tab of the browser made (recorded in local storage: a time, the minting tab's random name and the Clerk session id it minted for; no token and no session value). A tab whose turn comes after another tab minted asks the server what the shared cookie holds, and relies on it without minting when the server shows it verified for this very Clerk session (the account answer names the provider session) and this user, with more than the confirmation margin left: twenty tabs opened at once make one exchange, not twenty. A tab whose own Clerk reads an empty client while another tab of the browser minted for the session the server holds, within the verification window, does not end that session from its load: its Clerk speaks for itself, and the page says the provider is unavailable (a live sign-out, the person's own sign-out and the verification window are unchanged). Neither is needed for safety: a browser without the lock, a lock that cannot be had within 20 seconds (a tab frozen or stopped holding it), or storage that fails leaves each tab exchanging on its own. A token the server says was spent is not sent again; the page mints another after that second, three times in all, and then says the provider is unavailable. The server's single use is unchanged.
- **Workspace isolation.** A principal has exactly one personal workspace, made by its first sign-in; a unique index makes one of any number made at once. A personal workspace's only member is its owner: the membership's reference to the workspace's owner says so, whoever writes the row. Every read names the request's principal in the query, and again to the database for a row-level rule that reads nothing for a query that forgot, or for one made outside a request. The rule binds the service's role; the owner's role is not subject to it, and it is no defence against a service that names another principal. A workspace that is not the account's reads exactly as one that does not exist. The service makes workspaces and memberships and changes or ends none.
- **The provider boundary.** An account session is not a GitHub session and reaches nothing a GitHub session reaches. Connecting GitHub to an account is a later step.
- **GitHub sign-in is closed where accounts sign in.** A deployment that names Clerk has one sign-in. No GitHub session is begun -- by a token (`POST /api/login` answers `403 LEGACY_SIGN_IN_CLOSED` before GitHub is asked anything), by GitHub's OAuth app or by the GitHub App (neither is served there, whatever the environment names for them, and the configuration says so) -- and no GitHub session is read: one a deployment with GitHub sign-in wrote on the same database opens nothing, so every route behind a GitHub session answers `401 AUTH_REQUIRED`. It is the server's refusal (`provider-sessions.ts` reads and writes no provider session), not the page's: the landing page's GitHub form is the account-first onboarding of G1b, and hiding it would not have closed anything.
- **The legacy transition.** Existing GitHub principals, their scopes and held history are untouched. A Clerk account is a new principal; joining it to earlier history is an operator's decision through the directory, never a sign-in's.
- **The account page** is `/account`, a page of its own beside the application (`apps/web/account.html`, `src/account/`), served only where the deployment signs accounts in and never by its file name. It is the one page the provider's scripts run on, so it carries a policy of its own and the application's is unchanged: the policy is the set Clerk documents and nothing wider -- the instance's Frontend API, `img.clerk.com`, Cloudflare's bot challenge, and Clerk's abuse and fraud screening, which runs on hosts and ports Clerk chooses under `protect.clerk.com`, the only wildcard. No inline script and no evaluation. The provider's two scripts are loaded from the instance at an exact version with their integrity pinned (`clerk-scripts.ts`), so a change to either is a change to this repository. The instance's publishable key, public by design and checked against the issuer by the configuration, is written into the page when it is served (`NV_CLERK_PUBLISHABLE_KEY`). The page shows only what the provider or the server answered: a workspace once the server names it, a refusal in the words its code means. Every visit with a provider session exchanges a fresh token, so the page never shows one person's workspace under another's sign-in; a change of provider session is exchanged afresh. Each change of the provider's session starts a new generation: one exchange runs at a time, a token minted for an earlier generation is never sent, an answer for an earlier generation is never shown, and an answer is shown only when its subject is the provider's current user. Signing out fences the page first: an exchange in flight is waited for, then the server's session is ended and then the provider's, and the page returns to itself. A server answer that the account is signed out while the provider's session lives asks the person to sign in again rather than show a form the provider would skip.

**Reason:** The provider says who someone is for a minute at a time. The server holds its own session so a request does not depend on the provider being reachable, and bounds how long that session outlives the provider's: ten minutes for the provider's word, the epoch for the operator's.

- **Rate identity** (ADR-105). An account session is counted as its principal once the database found it live and confirmed, one allowance of 300 API requests a minute whichever of its values a request carries and whichever instance serves it; a sign-in is counted as the subject its verified token names; a value the server did not issue, or one that opens nothing, is counted as the network it came from. Users behind one address no longer share an allowance; the network they share is bounded as a whole (3,000 a minute).
- **The connection's principal** is set for one transaction and cleared by its commit or rollback. A connection whose rollback failed may still be inside the transaction, its principal set, and is closed rather than given back to the pool.

**Instead of:** Clerk's backend SDK, which fetches keys and needs the secret key on the server for what a configured key set does; verifying the provider's token on every request, which ties every request to a one-minute token and to the page refreshing it; webhooks for revocation, which need a public endpoint and a shared secret and are worth adding when the bound of ten minutes is too long.

**Consequence:**

- **Held by tests.** `test/clerk-session-token.test.js`: every refusal of the verifier, rotation, and the keys and configuration it refuses. `test/account-workspaces-postgres.test.js`: migration 036 as the runtime role on PostgreSQL 16 and 17: the exchange, the binding, one workspace under eight sign-ins at once, isolation through the store and through a query that forgets whose rows it wants, the session's rules, suspension and sign-out. `test/account-session-server.test.js`: the real server as the runtime role, two accounts, the routes absent without the setting, the two sign-in surfaces kept apart both ways, every account answer `no-store` and the interim rate identity. `test/account-session-lifecycle-postgres.test.js`: the logical session under concurrent confirmation on two instances in either order, a lost answer, two tabs, sign-out with a replaced value and with the value a retry presented, sign-out and confirmation racing on the principal's lock in either order, one row and a sign-out with the first value after forty confirmations on two instances, a cookie-less tab joining the lineage, values only shaped like one, values of a release before lineage, sign-out against an exchange in flight, replay across instances and a restart, and the upkeep as the runtime role. `test/account-workspaces-postgres.test.js` also applies 037 over sessions a release before it wrote. `test/account-exchange-lock.test.js`: the tabs' turns, the lock's bound and every way it can fail. `test/provider-sessions.test.js`, `test/identity-account-routes.test.js` and the server test: GitHub sign-in closed where accounts sign in. `test/account-flow-lifecycle.test.js`: the page's generations, its sign-out fence and every way a sign-out can half-fail, including the provider forgetting its session in the page while keeping it. `test/clerk-keys-cli.test.js`: thumbprints, every status of the key check and of the monitor against a deployment's trust set, the public line naming nothing, and a removed key refusing its tokens. The route oracle pins the seven routes and their guards (`test/oracles/intended-changes.js`). `test/account-flow.test.js`: the page's states against a stand-in for the provider and the server. `test/account-session-routes.test.js` and the server test: the page's key, its policy, and the file refused under every spelling.
- **Qualified in a real browser** against the development instance by `scripts/qualify-accounts.js`: two synthetic accounts (`+clerk_test` addresses, which a development instance verifies with its fixed test code; the provider's bot screening stands in front of sign-up, so they are created beforehand) sign in through the page, and the run checks the page and its policy, the cookie's attributes, replay, the new value at confirmation, that the provider's token is a version-2 session token with no audience, that two confirmations at once leave one live value and one end, isolation both ways, sign-out ending both sessions, that a token issued before the sign-out opens nothing after it, the binding across sign-ins, and two tabs: a sign-out sent with a value another tab's confirmation replaced ends the session. It prints no token and no cookie value. It runs against a local server or a hosted one alike.
- **The runtime role** holds SELECT and INSERT on the workspace tables and nothing more (`role-grants.ts`).
- **Ended sessions** are removed by the principal's next sign-in, and the database upkeep (`retention.ts`, every twelve hours, in batches that pass over held rows) removes every account session past its end and every single-use guard past its own. The rate limiter's closed counters go every ten minutes: a stranger can leave one for each webhook number they invent (added 23 December 2026).
- **A backup role** that is not the owner needs BYPASSRLS, or `pg_dump` refuses the tables row-level security protects.
- **What it leaves.** Immediate revocation by webhook; a validated per-principal rate quota (above); an idle limit and step-up for account sessions; public registration, multi-factor and the session lifetime at the provider, which stay as the development instance has them until the Beta gate decides them; a production instance; workspaces for several people, which loosen the membership's reference on purpose; connecting GitHub to an account.

## ADR-103 — A development deployment that runs accounts admits only operators, and the API answers only while its database is ready

**Status:** Accepted owner decision, 10 December 2026 (engineering preparation of an independent staging access boundary and a protected qualification service approved). Temporary development control; retired by the conditions below. Nothing here is deployed by being merged.

**Context:** Accounts sign in with the provider's development instance (ADR-102). Its registration can be restricted, but nothing about a development instance restricts who reaches the deployment, and the free hosting plan offers no inbound address rule, private service or maintenance page. A deployment on the platform's public address is reachable by anyone, including while it is being qualified. Separately, readiness was something `/readyz` reported and nothing acted on: a release whose migration state differed from its database's answered 503 there and went on serving every API route against that database -- a release older than the schema kept signing accounts in, and one newer than it failed part-way through a write.

**Decision -- the staging access boundary:**

- **Server-enforced, before everything.** `stagingAccess` (`http/pipeline/staging-access.ts`) is installed directly after the security headers: before every route, probe, public file, webhook, page and static file, including paths no route serves. The only exception is the platform's liveness probe, `GET`/`HEAD /healthz`, which reads nothing. A path that differs from it by case, a trailing or doubled slash or an encoded character is refused.
- **Credentials.** `nvst.<key id>.<43 base64url>`: 256 bits from the operating system's generator, issued on the operator's machine by `scripts/staging-access.js`, which writes the credential to a new 0600 file and prints only the deployment's entry. `NV_STAGING_ACCESS` holds up to four entries -- key id, scope, SHA-256 digest, expiry -- and never a credential. A presented value is matched to the entry its key id names, by digest, in constant time.
- **Two scopes.** `full` admits everything the boundary guards. `monitor` admits `GET`/`HEAD /api/account/keys` -- the trust set the signing-key monitor reads, kids and thumbprints of public keys -- and nothing else (403 `STAGING_ACCESS_SCOPE`).
- **Bounded lifetime.** A `full` entry may expire at most 14 days after the process starts, a `monitor` entry 35; a longer one refuses startup. An entry past its expiry stays configured and admits nothing, so a restart after the window closes stays closed rather than failing to start.
- **Two channels, nothing else.** The `x-nv-staging-token` header, for an operator's tools, the monitor and a qualification harness whose egress proxy injects it for this host only; and, for a browser, `POST /__staging/unlock` (a form with no script, from the same host) which exchanges a `full` credential for a cookie: HTTP-only, Lax, the whole site and this host only, `__Host-` and Secure wherever the session cookie is Secure, a MAC (key derived for this purpose alone from `SESSION_SECRET`) over the key id, its own expiry and the entry's digest, at most eight hours and never past the credential. `POST /__staging/lock` clears it. The query string, the `Authorization` header and any other cookie are never read, so a credential cannot arrive in a URL a browser, proxy or log keeps.
- **Uniform refusal.** 401 `STAGING_ACCESS_REQUIRED`, `no-store`, no challenge header, the same whatever was wrong -- missing, unknown key id, wrong value, expired, removed -- so a caller learns nothing about which keys exist. A browser asking for a page gets a minimal page linking to the unlock form.
- **No credential anywhere it could leak.** The header is removed from the request once read, so nothing after the boundary can see or log it. The startup log names key ids, scopes and expiries; refusals are counted and logged at most once a minute by reason; an unlock is logged with its key id and cookie expiry. No credential, digest or cookie value is written. The credential never reaches the identity provider or any other host: the header is injected per host and the cookie is host-only.
- **Fail-closed configuration.** Required -- the process refuses to start without it -- wherever accounts are enabled on a hosted deployment (`NV_DEPLOYMENT_PROFILE=hosted-alpha`, `NODE_ENV=production`, or the platform's own `RENDER` variable, so forgetting the profile does not open it). A present value is read strictly: a malformed entry, a repeated key id or digest, more than four entries, or an over-long lifetime refuses startup.
- **Containment and rotation.** `NV_STAGING_ACCESS=closed` keeps the boundary and admits no one. Removing an entry revokes its credential and every cookie it unlocked; rotating is adding the new entry, moving every holder to it, then removing the old one. Suspending the service remains the stronger containment.
- **Isolated from production authentication.** It is not required, and not consulted, where accounts are off; it reads no account, session or provider state, and no account or session reads it. It is a development control, not an identity.

**Decision -- database readiness at the API boundary:**

- `apiDatabaseReadiness` (`http/pipeline/database-readiness.ts`) is installed on `/api` after maintenance. Where a database is configured, each API request waits at most eight seconds for the lifecycle's readiness -- connected, and the migration state verified equal to the release's -- and is otherwise refused 503 with nothing behind it run: `DATABASE_SCHEMA_MISMATCH` (Retry-After 60) when the migrations differ, `DATABASE_NOT_READY` (Retry-After 15) when the database is waking, unreachable or still being checked. The lifecycle checks again every fifteen seconds, so applying the right migration, or deploying the release that matches, recovers it without a restart.
- Liveness (`/healthz`) and readiness (`/readyz`) stand before it and keep answering. Two reads that touch no database stay open: `GET /api/version` and `GET /api/account/keys`. The rate admission before it still counts each request, as it must during an outage; where its counter is in the same database and cannot be reached, it refuses first (`RATE_LIMIT_UNAVAILABLE`).
- **The hosted health check stays `/healthz`.** `/readyz` was evaluated as the platform's health check and not adopted: the platform's probe carries no credential, so `/readyz` would have to be opened past the access boundary and would disclose the database state and migration to anyone; a free database that scales to zero answers "waking" for seconds at a time, and an instance that fails its check for 60 seconds is restarted, which cannot fix a schema and turns a migration window into a restart loop; and a first deploy onto a database one migration behind would be cancelled after 15 minutes instead of waiting, ready, for the migration. With the boundary in the application, a release on the wrong schema is live but refuses every API request, which is the property the health check would have given, without its costs. An operator reads `/readyz` with a credential.

**Threat model (summary):** Protected: everything the deployment serves, against anyone without an issued credential, including during qualification. Not protected: liveness (`ok`, maintenance flag, an opaque boot id) and the platform's own pages (its spin-up page, and `robots.txt` while asleep). Assumed: TLS to the platform's edge; the operator's machine and secret store; the environment's egress proxy, which injects the header for one host. Residual: a credential holder can do anything an anonymous caller could do without the boundary, for the credential's life -- the boundary restricts *who*, not *what*; anything a page or the application does is still authorized by its own controls. A stolen cookie works until it expires (eight hours at most) or its entry is removed. Brute force is not a concern at 256 bits; volume is bounded only by the platform.

**Retirement conditions:** retired when the deployment that runs accounts is no longer a development instance on a public address -- that is, when production identity (a production issuer, restricted registration, multi-factor, session and idle policy, step-up) and an inbound control the plan provides are in place -- or when the qualification service it protects is deleted. Until then it is required by startup wherever accounts run hosted.

**Instead of:** HTTP Basic authentication, which the browser caches and resends without expiry and which would collide with the `Authorization` header; a header alone, which a browser cannot add to a navigation without extensions that also leak it to other hosts; the platform's inbound address rules, private services or a protected edge in front of the public address, each unavailable on the free plans or not protecting the platform's own address; suspension alone, which does not protect a qualification window while the service runs; mutual TLS, which the free plan does not terminate.

**Consequence:**

- **Held by tests.** `test/staging-access.test.js`: the configuration's parsing and bounds, matching, the cookie's attributes, lifetime and forgery, scopes, unlock's refusals, liveness alone open, the log, and the issuing script. `test/staging-access-server.test.js`: on the running server, every recorded route under its methods and every other path refused without a credential, the monitor scope refused everywhere but the trust set, the full credential and cookie passing everywhere, startup refused without or with a malformed variable where accounts run hosted, `closed`, and no secret in the server's output. `test/database-readiness.test.js` and `test/database-readiness-server.test.js` (PostgreSQL): a release newer and one older than its database refused with nothing written and recovered without a restart, an unreachable database refused, liveness answering throughout. The architecture oracle holds both steps' places.
- **The monitor** (`scripts/clerk-keys.js monitor`) presents a `monitor` credential from `NV_KEY_MONITOR_STAGING_CREDENTIAL` to the target only, reports `deployment-refused` when it is refused, and honours a planned suspension (`NV_KEY_MONITOR_SUSPENDED_UNTIL`, at most 35 days): the provider is still checked, a deployment that answers fails, and silence fails again once it ends.
- **What it leaves.** It does not restrict what a credential holder does; it does not replace any production control; liveness stays public.

## ADR-104 — A connection whose transaction cannot be shown ended is closed, never given back to the pool

**Status:** Accepted owner decision (A4: platform-wide failed-ROLLBACK connection isolation, mandatory before G1b). Implemented in `platform/persistence/transactions.ts`. Amended after an independent review (A4-R1): an error answering COMMIT is read as a rollback only where PostgreSQL's semantics prove one, a connection with a statement still outstanding is never given back, and callers are told when an outcome is unknown.

**Context:** PostgreSQL keeps a transaction on the connection, not on the request: its uncommitted writes, its locks and its transaction-local settings, among them the principal row-level security reads (`nv.request_principal`, ADR-102). Thirteen stores opened their own transactions on the request and background pools and, when ROLLBACK failed, swallowed the failure and gave the connection back. The pinned driver does not make that safe (pg 8.22, pg-pool 3.14): a statement that outlives `query_timeout` is rejected on the client while the server is still running it, and the connection still counts as usable; a ROLLBACK queued behind it is rejected the same way and never sent; the pool keeps whatever it is given back unless told to close it. Reproduced against a real PostgreSQL through a relay that stalls the network (`test/connection-isolation-postgres.test.js`): after one stalled request the next was given the same session -- still inside the failed request's transaction, acting for its principal -- and that request's COMMIT committed a write whose owner had been told it failed; a read that named no principal, as a role row-level security applies to, saw the failed request's tenant's workspace; and a failed migration left the migrations' session-level advisory lock held by a pooled connection, so the next migration run could not make the store ready.

**Decision:**

- **One owner of a checkout.** `withTransaction(pool, work, options)` runs every transaction and `withConnection(pool, work, options)` every multi-statement checkout without one. Nothing else in the server checks a connection out, gives one back, or runs BEGIN, COMMIT, ROLLBACK or SAVEPOINT; the migrations run their own per-migration transactions on a connection the lifecycle closes.
- **Given back only when shown clean.** A connection goes back to the pool only after an answered COMMIT or ROLLBACK, with nothing it was sent still unanswered, and when the server's last word (`getTransactionStatus()`) is idle. pg records that status at each ReadyForQuery and keeps it while a statement is outstanding -- one whose `query_timeout` fired is still running on the server, and anything sent after it waits behind it -- so a status read while pg's `readyForQuery` is false is not trusted; a client that gives no status cannot show its session idle either. A ROLLBACK that fails or goes unanswered, a session still in a transaction, a status that cannot be read, or a failed plain checkout closes it (`release(true)`), and the pool opens a fresh one. Closing costs one new connection; keeping a doubtful one can cost another tenant's data. The start-up connection is one of these: its read of the session's settings is a diagnostic that may time out and be let pass, and the store is still ready, but that connection is closed rather than handed to a request that would wait behind the unanswered read.
- **Each ending by its own semantics.** Connecting fails: thrown, nothing to give back. BEGIN or the work fails: ROLLBACK, the original failure thrown -- never a cleanup's. PostgreSQL commits at the commit record (`xact.c`, `CommitTransaction`); an error raised after it is, in its own words, "too late to abort the transaction", and a pooler or proxy can answer for the server -- so an error answering COMMIT is not by itself proof that nothing was written. A COMMIT failure is read as a rollback only for what PostgreSQL raises before the commit record and nothing after it (`commitRolledBack`): class 23 (deferred constraints and constraint triggers), P0001 (a trigger's RAISE), 40001 (the serializable check), 40P01 and 55P03 (a trigger statement's lock wait), each at severity ERROR. Such a failure is thrown and the connection kept once a ROLLBACK is answered, because the driver delivers a failure before the server's next status. Every other COMMIT failure -- unanswered, FATAL, or an ERROR such as 08007 (transaction resolution unknown), 40003 (statement completion unknown), class 08, class 57, XX or 58 -- may have committed: the failure is marked (`commitOutcomeUnknown`), nothing more is sent, the connection is closed, and nothing reads it as proof that nothing was written. A transaction PostgreSQL had already failed -- a body that swallowed a statement's error, whose COMMIT PostgreSQL answers with ROLLBACK -- is thrown as `25P02`, never returned as committed. A read-only transaction may finish with ROLLBACK; what it read stands whatever that ROLLBACK does.
- **No retry.** Nothing is retried automatically: an unanswered COMMIT may have committed, and only the caller knows whether doing the work again is safe.
- **Exactly once.** Each checkout is given back or closed once, on every path.
- **Observable without disclosure.** A closed connection is logged as `database-connection-discarded` with a reason (`rollback-failed`, `transaction-open`, `commit-outcome-unknown`, `checkout-failed`, `status-unknown`), the operation's name and a code -- a SQLSTATE, a system code, or a driver kind such as `query-timeout` -- and never a message, a parameter or a statement.
- **Migrations and direct clients.** The database lifecycle closes the connection the migrations ran on (`afterwards: 'close'`), which releases their session-level advisory lock and anything a failed migration left; a verification only reads and keeps its connection when idle. The operator CLI closes its migration connection the same way. Scripts that open a direct client end it, which discards the session; they are unchanged.
- **Both pools.** The request pool and the background pool are the same pools (`database-pool.ts`) under the same rule; nothing about it depends on which a store was given.
- **Held against regression.** `test/transaction-safety-guard.test.js` reads the server's syntax tree and refuses any reference to `release` (called, taken off the client, destructured or reached by name in brackets), a `connect()` -- or its callback form, or the method taken off the pool -- that is not a pool adapter handing its checkout on, a pool or driver client made outside `database-pool.ts`, a transaction statement outside `transactions.ts` and the migrations, a `withTransaction` begin that is more than BEGIN and its modes, a query method reached through call, apply or bind, and session-level state a later checkout would inherit (SET or RESET without LOCAL, `set_config` unless its third argument is true, DISCARD, LISTEN, LOAD, PREPARE, DEALLOCATE, a cursor WITH HOLD, a named prepared statement, a session-level advisory lock or unlock outside the migrations, a temporary table). A statement is read through consts bound in the same file, concatenation, either branch of a choice and a query config's text, with comments removed and each of several statements on its own. It finds every site this decision removed (87, before it) and none after. It is an engineering regression guard, not a security boundary: SQL assembled at run time, code outside `apps/api/src`, and names computed at run time are beyond it, as one of its own examples shows; what holds at run time is the custody above and PostgreSQL's own limits.

**Consequence:**

- **Held by tests.** `test/transactions.test.js`: every path above against a client that answers as the driver does, including each COMMIT code read as a rollback or as unknown, a client with no status, and a statement left outstanding. `test/transaction-outcome-postgres.test.js` (PostgreSQL): the server commits and the client hears 08007, 40003 or XX000; a real serialization failure at COMMIT; the start-up connection whose settings read times out, on the service's own pool; a statement a body let time out; and a partition the server never hears of, ended by `idle_in_transaction_session_timeout` with nothing committed -- 14 checks that fail on A4's first candidate and pass after this amendment. `test/commit-outcome-answers.test.js`: what each caller below is told. `test/connection-isolation-postgres.test.js` (PostgreSQL): the stores' own transactions under a stalled network, and the migrations' connection -- 19 checks that fail before this decision and pass after it. `test/transaction-safety-postgres.test.js` (PostgreSQL): normal, failed and cancelled transactions keep their session; a refused COMMIT; an unanswered COMMIT whose row is there; terminated and cut sessions; pool exhaustion; both production pools; and 60 concurrent transactions across six tenants with failures, stalls and cuts, each seeing only its own principal.
- **Error contracts.** Each store keeps its own mapping (governance's translation, the exposure store's and the safety controls' unavailable answers), and says when a COMMIT's outcome is unknown rather than that the work failed: governance `GOVERNANCE_OUTCOME_UNKNOWN`, the safety controls `SAFETY_STATE_UNCONFIRMED` (with the controls to be read again before another change), the exposure store `EXPOSURE_OUTCOME_UNKNOWN` -- each a 500, not a 503 that invites a retry. A transaction a body had already failed now fails, where before its COMMIT quietly rolled back and its value was returned.
- **What it leaves.** A plain checkout's failure closes its connection even when the failure was the application's own (a not-found), at the cost of one reconnection. A client-side timeout on a single `pool.query` is closed by the pool itself (it releases with the error). Whether a caller repeats work after an unknown commit stays the caller's decision; nothing repeats it automatically. Where a repetition converges, it was traced to the store, not assumed: the evidence chain deduplicates by repository, kind and record (so GitHub's redelivery of a webhook converges); migrations are recorded in the transaction that applies them; account sign-in renews the provider session's one live session and its tokens are single-use; sign-out, the safety controls' patch, audit triage and audit history are idempotent; the identity directory's admission upserts. Governance replays the first answer to a request repeated with the same Idempotency-Key (ADR-023) -- but the page mints a fresh key for each click, so a person's retry is protected only where an operation is revision-guarded or unique-constrained; a creation repeated under a new key (a webhook, an exception request, an export) can be made twice. A legacy alpha invite redeemed by a COMMIT whose outcome is unknown stays spent, and the session it made was never delivered: fail-closed, and the operator issues another.
- **Outside what this proves.** Transaction-mode pooling (Neon's PgBouncer-based pooler) drops startup parameters and session state between transactions: the role's own settings (`db-role-settings.js`) carry the budgets there, and the migrations' session-level advisory lock needs the direct host, as the deployment guide says. Whether a hosted pooler answers for a lost server with ERROR rather than FATAL is not verified here; either is read as unknown. A partition the server never hears of keeps its session -- its locks and uncommitted writes, invisible to others -- until `idle_in_transaction_session_timeout` ends it (15 s by the budgets), and nothing of it commits.

## ADR-105 — A request is counted as who it can be shown to be, and a network as everything it admitted

**Status:** Accepted owner decision (A1: authenticated rate-limit security and shared-network fairness, required before account sessions reach repositories or a Beta opens sign-up). Implemented in `http/pipeline/rate-admission.ts`, `composition/rate-attribution.ts` and `platform/rate-limit/`. Replaces ADR-102's interim rate identity. No schema change: both counters live in `nv_rate_limit_buckets` (021) under the namespaces it already allows.

**Context:** The API limit, 300 requests a minute, was keyed on the unsealed GitHub session or else the request's address. An account signed in with the identity provider was not read, so everyone behind one address -- an office, a university, a carrier's NAT -- shared one allowance, and an anonymous flood from that address refused all of them, sign-in included. The shared counter read an answer without a usable count (`Number(...) || 0`) as zero, which is always within the limit: an answer with no row, a null or text from a driver, pooler or proxy admitted the request, at the API and at webhook intake. Where accounts sign in, a sealed GitHub cookie opens nothing, yet each one still bought an allowance of its own. Addresses were counted as written: an IPv4 client was two callers as `a.b.c.d` and `::ffff:a.b.c.d`, and every address of an IPv6 /64 -- a single host is routinely given the whole /64 -- was a fresh caller, each costing a counter write. The webhook limiter keyed its counters on an unkeyed digest of the sender's address, which enumerates back to the address, also per /128. `test/rate-admission-server.test.js` holds one of its thirty checks on the commit before this decision.

**Decision -- who a request is counted as (`composition/rate-attribution.ts`):**

- **A principal, validated.** Where accounts sign in, an account session value the server issued is counted as its principal once the database finds the session live -- not expired, not replaced, its principal active in its epoch -- and its provider session confirmed within the window. One read, made once per request and shared with the route's guard (`accountSessionLookup`), so attribution costs an account route no read it would not have made. A principal is one allowance across its sessions, browser tabs, confirmations and new sign-ins, and across every instance.
- **Issued, told without a read.** A value the server issues carries a tag (A1): its secret is sixteen random bytes and the first sixteen of an HMAC over the lineage and those bytes, under a key derived for this alone (`ACCOUNT_SESSION_VALUE_TAG`). The value reads exactly as before and the database keeps its digest as before. A value without a valid tag -- invented, of another key, a second spelling of an issued one, or issued before tags -- is never looked up for attribution: it is its network. The guard still reads it as before, so sessions issued before this release keep working and are counted as their network until their next confirmation.
- **A value that opens nothing** -- replaced, signed out, expired, waiting for confirmation, its principal suspended -- is its network, and is remembered for a window as opening nothing, since none of these ever opens anything again. Only the database says a session lives; nothing remembers that it did.
- **A sign-in** is counted as the provider subject its verified token names. Its body is not read before the limit, so its route takes the turn (`admitDeferred`) once the token verified -- signature, issuer, party, times -- and before anything is asked of the database. The route takes it however the request was spelled, framed or classified, and a request the admission step never let through is refused (`RATE_LIMIT_UNAVAILABLE`), never admitted. A token that does not verify is refused with nothing asked of anyone. The route is recognised in every spelling the router answers (any letter case, one trailing slash); a request declaring a body over 16 KB, or none, is also counted as its network on arrival, before its body is read.
- **A sign-out** with an issued value is counted as the logical session it ends (its lineage), with no read, so a person can sign out from an address an anonymous flood has spent.
- **A sealed GitHub session** is counted as itself where GitHub signs people in, as before; where accounts sign in it opens nothing and is its network.
- **A network** is an IPv4 address however it was spelled (dotted, mapped `::ffff:0:0/96`, NAT64 `64:ff9b::/96`) or an IPv6 /64 (`rate-limit-network.ts`); a request without an address shares one bucket with every other such request.
- **Nothing raw leaves.** Every key is an HMAC under the rate limit's derived key, length-prefixed by kind; the table holds SHA-256 digests of those. No address, cookie, token, lineage or principal id is a key, a log field or part of a refusal.

**Decision -- two stages (`http/pipeline/rate-admission.ts`, at its recorded place before the body is read):**

- **Stage one asks nothing.** Each request is counted in this process first: the network's anonymous traffic (330 a minute), or -- for a credential the server can recognise without a read -- the network's credentialed traffic (3,300) and that credential's own bucket (330), or the network's sign-in attempts (3,300). These bound work per instance before any validation or database statement, and keep a stranger's anonymous traffic apart from what a signed-in caller at the same address needs. A refusal the shared counter gave is remembered here until its window closes, by the database's clock, so a throttled caller costs no queries.
- **Stage two is the limit.** The validated caller and its network are counted in one statement (`RateLimitStore.countAdmission`): the caller's row, then -- only when it is within its 300 -- the network's aggregate. Both row locks are taken in that order by every statement, so cross traffic never waits in a circle. A request its own caller's limit refused is not counted in the aggregate, so traffic over one caller's limit, or a stranger's beyond the anonymous 300, cannot spend what the network's callers share.
- **Fail closed.** A counter that fails, times out (`lock_timeout`, `statement_timeout`), overflows, or answers in a shape the statement cannot have -- no row, several, null, text, zero, a fraction, an unsafe integer, an aggregate where there should be none -- is the store unavailable: 503 `RATE_LIMIT_UNAVAILABLE`, never admission, never a local count instead. So is a session lookup that fails. Where a database is configured the deployment is `distributed`, and a missing counter refuses too. Only without a database, where this process is the only counter there is, are its own buckets the limit -- 300 a caller and 3,000 a network, as with one.
- **Refusals say when.** A 429 carries `Retry-After`: the window's remainder, by the database's clock.

**Decision -- webhooks:** each sender keeps 120 deliveries a minute per hook, its address read as above and kept whole, so the provider's delivery hosts each keep the allowance they had; all the senders of one network, across every hook, share 1,200, counted in the same statement on the webhook's own window rule. Keys are keyed digests. **Added 23 December 2026 for the native plane's deliveries:** a network has 32 under way at most, from before one is counted until the work on it ends, whether or not its sender is still there. One more is refused at once. One whose body has not come in ten seconds is dropped, and so is one that would take what all of them hold past 64 MiB. Before this, one address could have the server hold 1 MiB for every delivery it began and never finished. What stays: many networks that send whole bodies as fast as they are dropped can still keep GitHub's out. That is volume, and for the platform's edge. A delivery refused is caught by the day-long proof.

**Thresholds:** 300 a caller is unchanged. A network's 3,000 is ten callers at their whole allowance: the account page makes a handful of requests on load and confirms about every eight and a half minutes, so far more people than ten share a network before it binds. It holds one network's admitted traffic to 50 requests a second -- about a fifth of what one instance's three-connection request pool sustains at the five to seven statements an account request costs -- and nothing unauthenticated can spend it. The local bounds sit a tenth above what they stand in front of. Each is a named constant; raising the aggregate for a customer known to sit behind one egress is an owner's decision.

**Threat model (summary):** Protected: a principal's allowance against everyone without its session, including everyone on its network; the database against reads driven by values the server never issued; the limit against a counter that answers wrongly. Not protected: anonymous callers who share a network share its 300, as before; a fresh sign-in from a network whose sign-in attempts are being flooded past 3,300 a minute on an instance waits for the window; an attacker with many networks (an IPv6 /48 holds 65,536 /64s) or many hosts is a volumetric attack for the platform's edge, not this limit. Assumed: `NV_TRUSTED_PROXIES` (or the platform's one hop) names the only route in, so `req.ip` is the address the edge saw.

**Instead of:** keeping the address limit before a per-principal quota, as ADR-102 first planned -- the shared address would still refuse everyone behind it; validating every presented cookie before any bound -- every forged value a database read; a cache of validated sessions -- a revoked session would keep its allowance until it expired; counting sign-ins as their network -- a stranger at the same address could keep people from signing in or confirming; a separate migration for new namespaces -- the existing table and constraint suffice.

**Consequence:**

- **Held by tests.** `test/rate-admission-server.test.js` (PostgreSQL, two instances, synthetic accounts and addresses): 35 checks, one of the first thirty holding before this decision. `test/rate-limit-store-postgres.test.js` (PostgreSQL): exact limits under 600 and 1,000 concurrent requests from two pools, 2,000 requests of cross traffic without a deadlock or a lost count, the aggregate counting only what callers admitted, windows on the database's clock, overflow and a held row refusing. `test/rate-limit-server-contract.test.js`: the step's ordering, memory, deferral and failures with a recording counter. `test/rate-attribution.test.js`, `test/rate-limit-network.test.js`, `test/rate-limit-store.test.js`, `test/rate-limit-identity.test.js`, `test/pulsar-webhook-intake.test.js`, `test/account-session-routes.test.js`, `test/account-session-server.test.js`.
- **Cost.** One statement a request as before; an account request on an account route seven statements as before, one more read on other routes; a sign-in attempt whose token does not verify none, where it cost one. Measured locally, a fraction of a millisecond at the median.
- **What it leaves.** Where GitHub signs people in, a sealed session is counted as itself even after its database row is gone, and each new GitHub sign-in is a new session, so a GitHub account with several sessions has several allowances -- bounded by its network's aggregate, closed where accounts sign in, and left for that sign-in's retirement. The local bounds are per instance by design; the limits are not.

## ADR-106 — Native code earns a behaviour by differential proof beside its TypeScript reference, and holds no authority until the owner moves it

**Status:** Genesis NX-1. A local candidate only: it is not pushed, not deployed, and grants nothing. The workflow has a `native` job (NX-1R), but no hosted runner has run it. The owner decides where it is published, whether and where CI runs it, and any later move of authority. Recorded with the NX-0 reconciliation in `docs/architecture/mission/NX0_RECONCILIATION.md` and `NX0_LEDGER.json`.

**Context:** The constitution places new authority in Rust, but only after a behaviour is proven, and only one behaviour at a time. The TypeScript service stays the reference: a port is right only when it gives the reference's answer to the same input.

The first slice is CODEOWNERS evaluation (`packages/contracts/src/codeowners.ts`), because it is:
- read-only, with no clock and no provider call;
- already a contract shared by the server and the page;
- exposed to hostile input.

The reference matches with backtracking regular expressions. A 256 KiB file of stars or question marks costs it seconds, or more than two minutes.

**Decision -- the workspace:**

- **One virtual Cargo workspace** at the repository root, with members under `native/`:
  - `nv-contracts`: the public error envelope (version 2) and identifier formats.
  - `nv-codeowners`: the slice.
  - `nv-control-plane`: a loopback service.
- **The build.**
  - The compiler is pinned in `rust-toolchain.toml` (Rust 1.100.1, edition 2024, resolver 3).
  - Every dependency is an exact `=` version from crates.io, `Cargo.lock` is committed, and every gate runs `--locked`.
  - Crates are `publish = false` and declare no licence; licensing is the owner's decision.
- **The lints.** `unsafe_code` is forbidden. Clippy denies `all`, `unwrap_used`, `expect_used`, `panic`, `indexing_slicing`, `arithmetic_side_effects` and `as_conversions`.
- **The dependency policy** (`deny.toml`):
  - admits only permissive licences and crates.io sources;
  - fails on yanked versions and reports unmaintained crates across the whole graph;
  - bans `openssl`, `openssl-sys` and `native-tls`, so rustls is the only TLS stack.

**Decision -- the slice (`nv-codeowners`):**

- **Same answers as the reference.** It parses, serializes, revives and answers owners exactly as the reference does: the last matching rule wins, and anchoring, directories, `*`, `**`, `?`, escapes and skipped lines all follow the reference. Whitespace, trimming and line splitting count UTF-16 code units, as JavaScript does.
- **Linear-time matching.** A pattern compiles to a bit-parallel automaton. Its cost, words × path units, is known before any work. A required-literal and minimum-length prefilter answers most non-matches at once.
- **The reference's bounds:** 2,000 rules, 512 UTF-16 units a pattern, 20 owners a rule.
- **One named divergence.** Reviving a pattern longer than 512 units is refused (`PatternTooLong`), where the reference would compile it.
- **Malformed input.** A text with a lone UTF-16 surrogate cannot cross the native JSON boundary and is refused as malformed.
- **The contract version stays 1**, because the wire shape is unchanged. The TypeScript constant is read nowhere else. The native service checks each request against its own copy.

**Decision -- the reference was wrong once, and was fixed first:**

- In the reference, an escaped `\*` or `\?` became a regular-expression quantifier. `\*.js` threw "Nothing to repeat", and the whole evaluate endpoint failed.
- `escapeRegex` now escapes both characters, and `test/codeowners.test.js` pins the fix.
- The native port was then held to the corrected reference.

**Decision -- the service (`nv-control-plane`):**

- **Loopback only.** `NV_NATIVE_LISTEN` must be a loopback address; any other is refused at start.
- **Routes:** `GET /healthz`, `GET /api/native/v1/version` and `POST /api/native/v1/codeowners/evaluate`.
- **Bounds, each refused with its own status and code** (`Limits::DEFAULT` and the route's constants):
  - a 2 MiB body (413 `PAYLOAD_TOO_LARGE`, whether `Content-Length` declares it or the stream exceeds it);
  - 256 KiB of CODEOWNERS text;
  - 100 paths;
  - 1,024 units a path;
  - an unsupported contract version;
  - unknown fields (400 `INVALID_REQUEST`, the code malformed JSON also gets);
  - an evaluation budget of 2^26 word-steps, refused before any work;
  - 2 evaluation slots, waited for at most 2 s (503 `EVALUATION_BUSY`);
  - 16 requests in flight across all connections, waited for on the request's own clock;
  - a 10 s timeout (408 `REQUEST_TIMEOUT`);
  - a method a route does not answer (405 `METHOD_NOT_ALLOWED`, with `Allow`).
- **Below HTTP** (hyper's HTTP/1 connection with its timer):
  - at most 64 connections open, and at most 64 more held by the kernel in the listen backlog (NX-1R); beyond the backlog the kernel takes no more, and a client's connect retries until it gives up;
  - 10 s for a request head, and for an idle connection;
  - a head of at most 16 KiB (431);
  - a connection is used for 30 s (NX-1R). The next answer on it then says that it closes, and an idle one closes by its own 10 s; what is open after both is dropped if it has not closed within 10 s more. A client that never reads its answer gives its place back within 50 s. Until 24 December (NX-7) it was closed at 30 s even between two requests, and a request sent in that moment was lost: under a steady load of 12 connections, 16 of 256,388, each a 503 for whoever asked. With the last answer saying so, none of 654,695. Two closes are still not said beforehand, and neither is how the server asks: after an answer that began before the 30 s and was read past them, and to an HTTP/1.0 client that keeps its connection, which is told both to close it and to keep it;
  - Shutdown stops accepting, lets answered requests finish, and returns within 15 s.
- **Time, stage by stage.** No single clock bounds a request from connect to answer; each stage has its own:
  - in the backlog, until a place frees: at most 50 s, the longest a place is held;
  - then the head: at most 10 s;
  - then the request, its wait for one of the 16 places, its body and its evaluation together: at most 10 s (408);
  - the evaluation itself is bounded by its cost budget, and its slot by a 2 s wait (503);
  - writing the answer: within the connection's lifetime.

  So a request the service accepts is answered or refused within about 70 s, plus the client's own connect retries. That figure is the sum of the configured bounds, not a measurement, and no single clock enforces it. Measured once: with 100 clients each holding a 2 MiB body one byte short, request 101 was answered in 16.1 s, at 39.5 MB resident. How those 16.1 s divide between the stages is inferred from the bounds above; the service records no per-stage times.
- **A client that closes its sending side** once its request is complete still gets its answer (`half_close`, set in the NX-2 delivery). Before, hyper closed such a connection on the end of input and the answer was lost while the evaluation ran on. `tests/serve.rs` pins it, and the test fails without the setting.
- **Refusals the service writes** use the ported public error body, the ones middleware and routing write included. A body that cannot be read at all is 400 `BODY_UNREADABLE`, not 413.
  - Two refusals happen before the service sees a request, and they have an empty body: hyper answers a head it cannot parse with 400, and a head over 16 KiB with 431.
- **Hardened after review.** An adversarial review found five bounds weaker than this record said:
  - the request limit was one per connection, because axum re-applies route layers per connection;
  - no request head had a deadline, so a stalled client also held SIGTERM;
  - the declared-length 413 and the 405 and 408 refusals carried no public body;
  - the slots queued instead of refusing.
  Rerunning its probes found a sixth: tower's limit waits in `poll_ready`, which no timeout measures, so a request waited 56 s. `tests/serve.rs` pins each bound over real sockets, and each test fails on the earlier code.
- **Requalified in NX-1R.** A second independent review found the bounds stopped at the request:
  - a client that never read its answer held its connection forever;
  - the accept queue was the kernel's default;
  - the paths were held in full before their count was checked;
  - a non-UTF-8 listen address was read as absent;
  - an unreadable body was called too large.

  It also found two weaknesses in the differentials: a lost carry between the matcher's 64-unit words, and a whitespace table missing ten units, each passing every gate as a mutant. Each is fixed and pinned by a test, and each mutant now fails the differential and `cargo test`.
- **No authority.** The service holds no session, tenant, provider or database write authority, and no TypeScript route calls it.

**Decision -- proof:**

- **CODEOWNERS** (`native/differential/codeowners.cjs`):
  - A seeded synthetic corpus plus 30 handmade cases goes to the reference and to the native evaluator. The answers are compared as canonical JSON.
  - On each of three seeds: 0 differences over 50,030 cases and 300,114 paths.
  - 148 cases are kept as an ASCII golden file that `cargo test` replays. The harness also checks that file against the reference.
- **Contracts** (`native/differential/contracts.cjs`), the same comparison for `publicErrorBody` and every identifier format:
  - On each of three seeds: 0 differences over 100,000 cases.
  - One named divergence is counted: a 300-unit cut inside a surrogate pair. The reference keeps a lone high surrogate; native keeps neither half.
  - Twelve malformed or unsupported inputs must each be refused explicitly.
  - Five deliberate mutations of the port were each caught: the text bound, a credential pattern and three whitespace characters.
  - The named divergence is recognised only when the id and the answer's shape match exactly. A run that compares no case fails.
- **Other tests.** Property tests run 3 × 2,000 cases. HTTP tests cover every bound and the refusal of malformed input.

**Measurements** (4 vCPU, local; reproduced by `native/differential/codeowners-bench.cjs` and `control-plane-load.cjs`):

- **A typical file** (200 rules, 100 paths): native parses in about 0.25 ms, against 0.8–1.5 ms for the reference. It uses 2.4 MB resident, against about 62 MB. Matching is comparable.
- **Hostile files:**
  - A 256 KiB file of stars takes the reference more than 120 s; native answers in under 1 ms (prefilter).
  - Question marks take the reference about 1.1 s; native takes about 1 ms.
  - The unfiltered worst case is bounded by the 2^26 budget, about 0.8 s.
- **The service:** it starts in 14–17 ms and idles at about 4 MB. It answers a typical request in 1.5 ms at the median with one client. It exits 0 on SIGTERM within its 15 s shutdown grace, even with a client stalled mid-request (measured 9.7 s with a stall in the head or the body; a head that completes late can use the whole grace). One hundred connections each holding a 2 MiB body keep it under 40 MB resident.
  - Answers are a different case: the largest a request can ask for is a few megabytes (the rules echoed back, and up to 20 owners for each of 100 paths). 64 clients that never read such answers can hold a few hundred megabytes, about 384 MB as measured in NX-1R, until their connections' 50 s run out. Memory is bounded by the connection count, the answer size and the lifetime together, not by the body limit alone.

**Instead of:**

- **A regular-expression engine for patterns.** It passed the differential, but parsed ten times slower and used 276 MB on a hostile file.
- **Wiring the service into the TypeScript request path now.** That would create a second authority before parity exists for sessions, tenancy or admission.
- **Copying the TypeScript bounds silently.** The divergences are named instead.

**Consequence:**

- **Held by:**
  - `cargo fmt --all --check`;
  - `cargo clippy --locked --workspace --all-targets -- -D warnings`;
  - `cargo test --locked --workspace`;
  - `cargo deny --locked check`;
  - both differential scripts.

  The `native` job of `.github/workflows/ci.yml` runs them, with the locked release builds, and prints the digests of what it built.
  - `ci-gate` waits for it, and `ci/aggregate-gate.js` fails the run unless it succeeded.
  - `ci/install-rust.sh` provisions it: rustup-init pinned by SHA-256, the toolchain `rust-toolchain.toml` names, and cargo-deny 0.22.3 built `--locked`.
  - `test/native-ci-contract.test.js` holds both files to this, and shows each weakening is refused.
  - No hosted runner has run the job. Where native CI runs, and at what cost, is the owner's decision.
- **What it leaves:**
  - The TypeScript reference still answers every product request.
  - Moving CODEOWNERS evaluation behind the native service is a later, owner-gated step. It needs its own shadow comparison on real traffic shapes.
  - Changing the toolchain pin is a reviewed change, recorded here.

## ADR-107 — Account mode has a front door of its own: the session's workspace, a route policy that refuses by default, and the account page as the way in

**Status:** Accepted for the NX-2 first slice (S1), 14 December 2026. The owner's review of the pull request decides its merge.

**Context:** Where accounts sign in (ADR-102), the account had a session and a personal workspace. But:

- the application's page was still the way in, and its boot reads a GitHub session and flushes queued commits;
- 177 `/api` routes behind a GitHub session, the App flow and token sign-in answered only by accident of their own guards, after the body was read;
- the workspace routes read a workspace the path named, through the principal's membership, rather than the one the session's row names.

**Decision:** Where `NV_IDENTITY_PROVIDER=clerk`:

- **The workspace context.** `workspaceContext` (exported by `identity-access`) admits the account session as `accountSession` does. It then reads the membership of the workspace the session's own row names, once, and leaves `{principalId, workspaceId, kind, role}` on the request.
  - It reads no header, query, path or body.
  - `/api/workspaces/:workspaceId` answers only the session's own id. Any other answers exactly as one that does not exist.
  - Membership generation is not stored yet (N3.1), so the guard fences by the principal's status and epoch, which the session read already joins.
- **The route policy.** `accountRoutePolicy` stands on `/api` directly after rate admission, before the body parser, any guard or the database.
  - `composition/account-route-table.ts` decides each of the 189 routes the server registers. Twelve are allowed: the account's six routes, configuration, capabilities, version, alpha status, the inert OAuth callback and alpha end.
  - Each refusal is the answer the route gave in account mode before the policy existed, recorded through the real server (`test/oracles/account-negative-matrix.json`):
    - 167 routes answer 401 `AUTH_REQUIRED`;
    - the App flow answers 404 `GITHUB_APP_DISABLED`;
    - token sign-in answers 403 `LEGACY_SIGN_IN_CLOSED`;
    - OAuth login and the alpha routes answer 404.
  - A path or method the table does not name is the API's 404. `OPTIONS` on `/api` is now 404 too.
  - The rules are registered in the table's order, which is the order the server registers its routes. A parameterised allow therefore cannot answer for a literal route the server reaches first. A test holds the two orders equal, and checks each of the 189 routes against a copy of the server's own dispatch.
  - Where accounts are off, the step is open.
- **The entry.** `/`, `/index.html` and every page route answer 302 `/account`, `no-store`. The static step treats `index.html` as a routed page in account mode, so no other spelling of it serves the application. Files stay files.
- **The page** says what the workspace holds: no assets, no integration, no repository access, no security check. It promises no release and offers no capability.
  - When the session is confirmed again, only the session's end changes: the page is not rebuilt and focus does not move. The end names its day when it is not today.

**What is preserved:**

- **GitHub mode** is unchanged: the route oracles move only by the step and the workspace routes' guard.
- **A1.** Refused traffic is still counted, and a flood on a refused route reaches 429. The guard's reads are the two the routes made before.
- **A4.** No new statement, transaction or write.
- **G1a.** The verifier, the single-use token, the cookie, sign-out (unguarded, counted by its lineage) and suspension at the next read are unchanged.
- **CSRF.** The same-origin rule still answers first, and no unsafe route is added.

**What stays open (not closed by S1):**

- **Legacy webhooks.** `/hooks/github/:hookId` is outside `/api`. It still accepts deliveries for hooks registered in GitHub mode on the same database (N4.5). A1-V3 is unverified.
- **Old browsers.** The account page registers no service worker, and the server refuses every queued write with 401. An old client's service worker, its caches and its IndexedDB queue are not purged (N2.5). Retirement is not claimed.
- **Provider state.** Provider sessions, their sealed tokens in `nv_sessions` and the App user token kept in the provider session (`github-app-routes.ts:297-303`) stay as GitHub mode uses them. They are refused in account mode, and none is retired.
- **Retire rows.** The 81 rows are denied in account mode only. None closes, and the 410 `ROUTE_RETIRED` pin (N2.4) is recorded but not implemented.
- **Ledger rows touched:**
  - the three workspace and account reads (guard changed);
  - CL-UI-03 and CL-UI-04 (partial).

**NX-2 nodes, as built:**

| Node | Status |
|---|---|
| N2.1 | Done |
| N2.3 | Partly done: the entry and the truthful empty workspace. The manual accessibility audit (B8) is not run, though the automated checks are. |
| N2.4 | Partly done: account-mode denial with pinned answers; retirement statuses are pinned only in the record |
| N2.2 | Not started |
| N2.5 | Not started |

**Held by tests:**

| Test | What it holds |
|---|---|
| `test/account-route-policy.test.js` | Totality, each of a dropped, invented and repeated decision caught, matching, refusal before the parser, the open step, an empty table; the table in registration order, a shadowing case, and agreement with the server's dispatch on all 189 routes |
| `test/account-route-policy-server.test.js` | The pinned matrix; 177 refused routes under six more contexts; early denial and the not-ready database; workspace ids and hints; lapsed, superseded, signed-out and suspended values; the entry, and no other spelling of `index.html`; the flood; no provider request, row or cookie |
| `test/account-view.test.js`, `test/e2e/account-workspace.spec.js` | The page, axe, keyboard, 320 px reflow and reduced motion on desktop and phone; a confirmed session keeps the page and focus |
| `test/account-session-server.test.js` | Passes unedited |

## ADR-108 — The signed-in workspace is one shell over the workspace contract, and what the product no longer has answers as retired

**Status:** Accepted for NX-2, on a draft pull request. The owner decides the merge.

**Context.** ADR-107 gave account mode a front door: the session's workspace, a default-deny route policy and `/account`. NX-2 still needed four things:

- the workspace contract (N2.2);
- a signed-in workspace a person can move around in (N2.3);
- retirement of what the product no longer offers (N2.4);
- a way off the application's page for a browser that kept it (N2.5).

**Decision.**

1. **The contract.** `GET /api/workspaces/current/contract`, version 1, behind `workspaceContext` and never stored.
   - It is built from the session's row, the membership's role and the features the deployment serves.
   - It names 17 capabilities in five families. Each is in one of five states: available, not configured, unknown, unavailable or denied.
   - A workspace kind or role it does not recognise leaves only the session.
   - The TypeScript reference (`packages/contracts/src/workspace-contract.ts`) has a Rust twin (`native/crates/nv-contracts/src/workspace.rs`) held to it by the differential.
2. **One shell, one router.** The account page draws the workspace shell in its panel's place once the server opens a workspace.
   - One table, `apps/web/src/account/workspace-routes.ts`, is the only router.
   - The server serves the same entry at `/workspace` and at lower-case paths under it. That grants nothing: what any address may show is the API's answer.
   - No capability is shown before the contract answers.
   - A page whose capability is not available says so, and says that nothing was checked there. No page shows an empty result that reads as a clean one, and no page shows counts or scores.
   - Links, back, forward, refresh and direct addresses land on the page they name. The page heading takes focus.
   - A closed workspace moves its address to `/account`. A refused session goes back to the account flow, once.
   - React and the shell load only when a workspace opens.
3. **Retired, not refused.** Where accounts sign in, the 25 workbench and Pulsar routes the NX-0 ledger retires answer 410 `ROUTE_RETIRED` as problem details, to every caller.
   - The answer comes after admission and before the body is read.
   - The route table's `retired` decision is held to the ledger.
   - GitHub's deliveries to the application's hooks (`/hooks`) are refused the same way, by a step that runs before the raw body parser.
   - `docs/architecture/mission/NX2_RETIREMENT_DELTA.json` states, for each of the 81 retire rows, where it stands, what is open and which test holds it.
4. **Stale clients.** Where accounts sign in, `/sw.js` is a worker that takes over and deletes the application's `nv-` caches. It then unregisters and reloads its tabs, and answers no request.
   - The account page removes the application's cached identity (`nv_me`).
   - Commits the application queued in IndexedDB are kept where they are, unread and unsent. An old page that tries to send one meets 410, marks it failed and never sends it again.
   - Deleting the queue is an owner's decision: it is a person's unsent work.

**What stays open.**

- **The GitHub profile.** A deployment without an identity provider is unchanged. It still serves the retired routes and its page still offers editing.
  - Only one of the 81 retire rows is retired in every profile.
  - The read-only rewrite of that page (the CL-UI rows) is open.
- **The capability document.** `/api/capabilities` still describes features by deployment profile, not by account mode.
- **Browser storage at rest.** The IndexedDB queue and the editor drafts in localStorage are not deleted.
- **Worker replacement in a real browser.** It is not automated, because Playwright cannot answer the browser's own update request for a service worker. The worker is held by a test against stand-in worker globals and by the server test.
- **Manual accessibility review (B8).** It is flagged for a person. The automated checks pass: axe, keyboard and visible focus, 320 px reflow and reduced motion, on desktop and phone.

**NX-2 nodes, as built:**

| Node | Status |
|---|---|
| N2.1 | Done (ADR-107) |
| N2.2 | Done: version 1, schema-valid fixtures, TypeScript against Rust, unknown never available, `no-store`, the session's own workspace only |
| N2.3 | Done except the manual review (B8): truthful workspace, nothing shown before the contract, no cached identity read |
| N2.4 | Done where accounts sign in: 25 routes answer 410 `ROUTE_RETIRED`, and the rest keep their pinned S1 answers. Not done in the GitHub profile. |
| N2.5 | Partly done: caches, worker, `nv_me` and no replay are done. The IndexedDB queue is deliberately not purged, pending an owner decision. |

**Held by tests:**

| Test | What it holds |
|---|---|
| `test/workspace-contract.test.js`, `native/differential/contracts.cjs` | The contract's fixtures and refusals, and its Rust twin |
| `test/workspace-routes.test.js` | The page table, its addresses against the server's, the contract reader, and every state's words |
| `test/e2e/account-workspace.spec.js` | The built shell in Chromium on desktop and phone: axe, keyboard, the menu, deep links, back and forward, the server's answers, 320 px and reduced motion |
| `test/account-route-policy.test.js`, `test/account-route-policy-server.test.js` | The retired routes are the ledger's; 410 before the body; the pinned matrix |
| `test/account-session-server.test.js` | `/workspace` served and file-like addresses not; the retiring worker; the refused hook delivery |
| `test/retiring-service-worker.test.js`, `test/page-offline-queue.test.js` | The worker against stand-in globals; a 410 is never replayed |
| `test/retirement-delta.test.js` | The delta against the ledger and the route table |

## ADR-109 — The product is cased Nebulavisory

**Status:** Accepted owner decision, 15 December 2026 (NX-2 closure mission, A1). It changes ADR-098's casing and nothing else in it.

**Decision.**

1. **The casing.** `PRODUCT_NAME` is `Nebulavisory`. The product contract moves to version 2; `PRODUCT_SLUG` stays `nebulavisory`.
2. **What follows from it.** Everything that reads the contract reads the new casing:
   - the interface, the web manifest, the release archive and the qualification file names;
   - the qualification record's and `/api/version`'s `product`;
   - the user agents, the commit messages the product writes, the SBOM's tool name;
   - the workflow names, the project records and the present documents.
3. **What does not.** No identifier depends on the casing. The slug, the download names, the protocol agent and every identifier `config/legacy-names.json` keeps are lower case. Required checks are named by job, and no job is renamed.
4. **The Uranus provenance digest.** It covers the product contract, so it moves. It is recorded again with `node scripts/uranus-ruleset.js --write`. Audits kept under the earlier digest are read as an earlier analyzer's, as for any other move.
5. **History.** The earlier casing stays in the historical paths, the naming records and the dated mission records listed under `formerCasing`. `test/product-naming.test.js` fails if a present file writes it.

**Reason.** The owner's chosen casing. Records of what was done under the earlier casing are kept as written, so the evidence stays the evidence of its time.

**Consequence.** A build from before this decision answers `/api/version` with `"product": "NebulaVisory"`. Gates compare a candidate with its own build, so they are unaffected; an operator comparing by hand meets the earlier casing only from an earlier build.

## ADR-110 — What is retired is retired in every profile, and the capability document served is the release's with what is gone withdrawn

**Status:** Accepted for the NX-2 closure (A2, A3), on draft pull request #89. The owner decides the merge.

**Context.** ADR-108 retired the NX-0 ledger's 25 routes where accounts sign in. Two contradictions remained:

- the GitHub profile (`NV_IDENTITY_PROVIDER=off`) still served every one of them;
- `/api/capabilities` described every write as Supported in both modes, because it projected the alpha.17 release document as qualified.

**Decision.**

1. **Retired everywhere.** The route policy applies the account route table's retirements in every profile. Where accounts sign in it decides every route, as before. Elsewhere (`retired-only`) a retired route answers 410 `ROUTE_RETIRED` before its body or any guard, every other request goes on to its own guards, and `OPTIONS` never enters the step. The same ordered table decides both, so no pattern shadows a route it did not shadow before.
2. **The served capability document.** Every deployment serves the release document with the product's withdrawn features marked Unavailable (`apps/api/src/composition/withdrawn-capabilities.ts`). The projection, the route guards and an older page's caps all read it. `config/public-alpha-capabilities.json` stays as alpha.17 qualified it.
   - Withdrawn as retired: the 17 capability rows of the delta whose every gated route is retired.
   - Not withdrawn: `lfs`. It also gates reading LFS objects through the raw route; the upload that checks it is retired.
3. **Held repository writes.** Restore, restore-paths, reset, restore-refs and revert write to a repository, and the ledger defers them to the owner. They check `recovery.write`, which is withdrawn, so each refuses with 409 before its mutation context, the provider's authorization or any provider call. Reading, comparing and signing snapshots stay under `recovery`.
4. **Account mode.** Where accounts sign in no GitHub account is connected. `/api/capabilities` describes every feature withdrawn as not connected, and `/api/config` offers neither GitHub sign-in nor the App. What a workspace offers is its contract.
5. **Retained, read-only, fenced.** The GitHub profile stays for read-only compatibility until NX-4's workspace-bound GitHub App replaces it: reads, its own sign-in, governance and the audits.
   - Its webhook intake still hears hooks created before the creating route was retired. It can be retired once those hooks are removed from GitHub, a provider-side action not taken here, and the profile with it.
   - The upload scanner's status is refused there by its withdrawn guard.

**Consequences.**

- The alpha.17 live GitHub qualification exercises write routes. Dispatched against this candidate it would fail by design; its write claims belong to the release record, and rescoping or retiring it before any dispatch is the owner's.
- An older GitHub-profile page hides a control whose capability is withdrawn; any other write control it still draws is answered 410 with the retired message. Its read-only rewrite (the CL-UI rows) stays open.
- Handlers stay registered and tested where they are registered directly. Full-server tests assert the retirement instead.

**Held by tests:**

| Test | What it holds |
|---|---|
| `test/account-route-policy.test.js` | Both scopes over the real table, by the same ordering; `OPTIONS` untouched; the hook intake per mode |
| `test/withdrawn-capabilities.test.js` | Withdrawn features against the delta, the routes that check them and the ledger's deferred writes; the served document; account mode |
| `test/architecture-oracles.test.js`, `test/oracles/intended-changes.js` | The recorded surface with the retirements, the renamed guard and the changed answers stated |
| `test/retirement-delta.test.js` | Every retired route closed in every profile; every withdrawn row a withdrawn feature |
| `test/account-session-server.test.js` | Account mode's configuration and capability document, on PostgreSQL |

## ADR-111 — The native authority decides from one read-only snapshot, under a role that can only read, and stays a shadow

**Status:** Accepted for NX-3 on the milestone draft pull request. The TypeScript server stays the only authority. Moving any decision to the native path is the owner's cutover, not this decision's.

**Context.** ADR-106 lets native code earn a behaviour by differential proof beside its TypeScript reference. NX-3 asks for the first behaviour that reads the database: who a request is, which workspace it acts in, and, later, what it may do to an asset. Three questions were mixed in the reference's guards, and the reads that answer them were two round trips, each with its own clock.

**Decision.**

1. **Decisions apart from reads.** `native/crates/nv-authority` decides over typed facts. It does no I/O and reads no clock, and refuses whatever is missing, unknown or malformed. Its three questions are answered in order, each only when the one before admitted:
   - authentication (`session`): does the value open a live session of an active principal in its current epoch?
   - membership (`workspace`): is that principal a member of the workspace its own session row names?
   - asset authority (`asset`, below).

   An admission carries a `Stamp` of the facts it rested on. `recheck` holds a later step to the same facts read again, and refuses a suspension, a sign-out everywhere, a moved workspace or a changed role.
2. **One snapshot.** `native/crates/nv-authority-pg` reads in one `REPEATABLE READ READ ONLY` transaction:
   - the session by the value's digest, with its principal's standing;
   - the rows of its lineage, when the value names one;
   - only when the session admits, the membership, after setting the request principal for row security. The query also names that principal and workspace itself.

   The database's `now()` is the clock. Every statement is parameterised and static. Nothing from the request but the digest and the lineage reaches the database.
3. **Custody.** A connection returns to the pool only after its `COMMIT` was seen to complete. A read that fails, outruns its bound or is dropped (a cancelled caller) closes its connection, so no later read meets an open transaction or a request principal left behind. This is the native counterpart of the TypeScript quarantine. The bounds:
   - pool size and acquire wait;
   - `statement_timeout`, `lock_timeout` and `idle_in_transaction_session_timeout` on every connection;
   - a wall-clock bound on the whole read;
   - every connection defaults to read-only transactions.
4. **A role that can only read.** `verify_role` runs before the store serves and refuses a role that:
   - is a superuser, bypasses row security, creates roles or databases, or replicates;
   - may create in any schema, create schemas in the database, or create temporary tables (`TEMPORARY`, which PostgreSQL grants to `PUBLIC` unless revoked);
   - owns any object (large objects included), holds any privilege on another relation or sequence (PostgreSQL 17 `MAINTAIN` and `PUBLIC` grants included), or may call a `SECURITY DEFINER` function;
   - cannot read one of the four tables or call `nv_request_principal()`;
   - may write, truncate, reference, trigger or (PostgreSQL 17) maintain one of them, by a grant on the table or on any of its columns;
   - owns one, or is a member of its owner, inherited or not;
   - is a member of any other role, since it could act as that role (`SET ROLE`) beyond what this check reads.

   It also refuses when row security is off on the workspace tables. The least privilege is `SELECT` on `nv_account_sessions`, `nv_identity_principals`, `nv_account_workspaces` and `nv_account_workspace_members`, and since the NX-6 completion on `nv_schema_migrations` too (§8). No migration grants it: the role is the operator's, and the tests create it. Row security stays a second wall.

   Since NX-4 (`role.rs`, shared with the asset store): every connection starts with `search_path` set to the store's schema and `pg_temp` last, from its startup options, which win over `ALTER ROLE … SET`; the check names each table in that schema and asks nothing of `current_schema()`. The pool runs the same check on every connection it opens (`after_connect`), so a grant given or a membership added after start refuses the next connection. A grant given while a connection is open takes effect at once and is not seen until the pool replaces that connection: connections live at most five minutes. Provisioning must `REVOKE TEMPORARY ON DATABASE … FROM PUBLIC` (and grant it back to the roles that need it); a role without it cannot create the temporary schema, which is also why nothing asks for `current_schema()`.
5. **The route, a shadow.** `GET /api/native/v1/workspaces/current/contract` exists only when `NV_NATIVE_AUTHORITY_DATABASE_URL` names a database. `nv-control-plane` refuses to start when that role fails the check, and never logs the address. The route:
   - reads the cookie as `readCookie` does: repeated headers joined, the first part named wins, JS `trim`;
   - answers the reference's status and body for the same rows;
   - never writes a cookie, never writes the database, and answers 503 where it could not read (the reference's unknown failure is a 500);
   - is never cached.

   Nothing consumes it.
6. **Asset authority, designed, not active.** `asset.rs` (version 2) states what NX-4 must prove before any assessment:
   - the asset, its workspace and grantee;
   - basis, proof method, purposes, actions and validity;
   - state and fence, delegation, and revocation progress;
   - a proof whose method can establish its basis over that kind of asset, vouched for by an issuer the deployment trusts for that method, and no older than the method allows;
   - an approval by someone other than the grantee and the delegator, bound to the authority, its epoch and a well-formed reference;
   - for a delegation, the delegator's own authority, which must pass the same check now and which the delegation never exceeds.

   It decides at admission, before each action and before publication. Active assessment and probing need consent and approval. No store supplies these facts, so in service every asset question is refused; only synthetic tests exercise it.
7. **Edges held by Cargo.** `ci/native-dependency-policy.js` reads `cargo metadata` and enforces three edges: the decision crates reach no driver, runtime, network or HTTP crate; the store reaches no HTTP crate; and nothing depends on the control plane. sqlx is taken only by the store, without its defaults, as PostgreSQL over tokio: no macros, no migrate. *Amended at NX-4/5:* TLS over rustls, ring and the platform's roots (`tls-rustls-ring-native-roots`), the stack `nv-github` already runs; the store still reaches no OpenSSL binding and no server crate. *Amended at NX-7 (ADR-125):* the store also reaches `nv-manifests`, whose matcher says what an advisory means for a version. The judgement is written in the transaction that read the versions, as an authority's decisions are, and the matcher is held to no driver, runtime or network itself.
8. **The schema gate (NX-6 completion).** A store built for one schema must not write another, and `pg_stat_activity` alone cannot say that nothing will. Three things hold it, each for what the others cannot reach:
   - *A plane of this release.* The migration runner holds an advisory lock for as long as it applies. Every write of the asset store takes that lock shared first, without waiting (a webhook's event waits its bound), and in the same transaction reads the record of migrations: its newest id, and a digest over every id and checksum in order, against the two compiled into the build (`schema.rs`; a test recomputes them from `db/migrations`). A write under a running migration is refused and may be asked again; one that finds another schema is refused and stops the plane, which exits as failed. The plane asks the same before it serves and every 30 seconds after, for its reader too. Reads are not gated: each is one snapshot.
   - *A plane built before the gate.* It never takes the lock. It does check its role on every connection it opens (§4), and refuses one that reaches a relation outside its profile, which `nv_schema_migrations` is. So the runner refuses pending migrations while a login role may update `nv_code_scans` without holding `SELECT` on that table: once it holds it, the old plane cannot connect again. Its open connections and live leases are what the runner then counts and refuses.
   - *What the migrations make.* The runner refuses while the migrating role's default privileges would give another role more than `SELECT` on a new table or sequence, and lists the statements that take them back. A new table is nobody's but the owner's until its named grants run.

   The runner also refuses a record that is not its own release's before it applies anything: a changed checksum, an id it does not know, or a gap. Each migration commits with its record, so a run cut off keeps what it finished and is run again. The server looks at the record once a minute and refuses its API when it has moved (ADR-103). The operator's order is NX0 12.6 item 4.

   The limit: the owner's role, or a superuser, can still write whatever it likes while the runner works. The gate orders the service's own roles, not its operator.

**Consequences.**

- TLS to the database is built at NX-4/5: a database beyond this host is opened only with `sslmode=verify-full`, and any other mode is refused before the pool exists (`StoreError::Transport`); a loopback address or local socket may go without. A deployed least-privileged role and the owner's decision remain cutover prerequisites.
- The native read writes no `last_seen_at`. The reference's staleness note stays the reference's.
- An instant that is not finite (none is written by the server) reads as an absent row, so the native path refuses where the reference might admit, never the reverse.
- A session naming a workspace its principal is no member of cannot be written (the foreign key), so `WORKSPACE_NOT_FOUND` is held by the decision tests, not by rows.

**Held by tests:**

| Test | What it holds |
|---|---|
| `native/crates/nv-authority` (unit) | Value shape and digest, authentication, membership, recheck, asset decisions and every denial |
| `native/crates/nv-authority-pg/tests/postgres.rs` | On PostgreSQL 16 and 17: decisions on real rows; cross-tenant reads and row security as the reader; revocations racing reads; the role check; pool exhaustion; statement and lock bounds; a cancelled read closing its connection; clean reuse; an unreachable database |
| `native/differential/authority.cjs` | 23 cases against the server's own persistence, guards and route on one database: same status and body; no cookie, no write, never cached; the control plane refusing the runtime role and the owner |
| `native/apps/nv-control-plane` (unit) | The cookie read as the reference reads it; every answer uncached and cookie-free |
| `test/native-dependency-policy.test.js` | Each dependency weakening refused |
| `test/native-ci-contract.test.js` | The native job's database, dependency policy and differential required |

## ADR-112 — A workspace connects a GitHub App installation through the native control plane, and an authority over a repository rests on what GitHub says

**Status:** Accepted for NX-4 on the milestone draft pull request. Local development only: no app is registered, no live GitHub is called, and the TypeScript server stays the deployed authority. A live verification on an owner-approved synthetic repository is an owner gate. ADR-123 amends §5 (who may extend an authority) and §6 (a push is taken, and widens nothing).

**Context.** NX-3's asset contract (`asset.rs` v2, ADR-111 §6) said what must be proven before any asset work and activated nothing. NX-4 supplies the facts for the first kind: a repository a GitHub App installation reaches, read only. The legacy TypeScript GitHub App code is reference only.

**Decision.**

1. **One native path.** The control plane serves `/api/assets/v1/*` (overview, start, setup, callback, verify, disconnect, select, deselect, signed webhooks) only when the asset database, the app and the public origin are all configured. The session decides who asks (the read-only authority store); the asset store decides, in its own transaction, that the principal is an active owner of the workspace and writes; `nv_authority::connection` decides what GitHub's answers must say; `asset.rs` v2 decides each later use.
2. **Connection proof.** Start records a one-time install state (a digest; 10 minutes; bound to principal, workspace and the session's lineage). GitHub's setup redirect consumes it atomically and starts an authorize state carrying the claimed installation id and a server-held PKCE verifier. The callback consumes that state, exchanges the code with the verifier, asks GitHub which installations the user reaches (`GET /user/installations`), and only then asks the app's view (`GET /app/installations/{id}`). The installation binds when it is this app's, the one the flow named, on the connecting user's own account, not suspended, selected-repositories only, and holds exactly `contents: read` and `metadata: read`; otherwise it is recorded `failed` with its reason and grants nothing. Reaching an installation is not administering it: GitHub lists one to any user with explicit access to one of its repositories, a collaborator's read included, so an installation on another account, an organization's among them, is refused and nothing is recorded that would hold it. Organizations wait for a proof of the user's role there. The user token lives for that request only. GitHub returns the browser from its own site, and a browser leaves the `SameSite=Strict` session cookie out of a navigation another site began: the setup and callback addresses answer a request without the cookie with a page of this origin (no script, `no-referrer`, `no-store`) that loads the same address again, marked `resumed`, which carries the cookie; a request that names `resumed` at all, however spelled, and still has no cookie lands refused, so the page never loops. The state's binding to the session is what admits the request, the cookie only names the session.
3. **Least privilege and custody.** Installation tokens are minted with explicit permissions (and repositories when a repository is read) and the returned scope and expiry are held to exactly what was asked (`token_holds`). The app key, secrets and tokens stay in `nv-github`: no accessor returns them, `Debug` redacts them, they are never logged or stored. TLS is rustls with the platform's roots; plain HTTP only to a loopback address when `NV_GITHUB_ALLOW_LOOPBACK_HTTP=1`, refused in production. Secrets are read from files the operator's secret store mounts.
4. **Data (038).** Provider ids are the identity; names are shown, never trusted. One live connection per installation across all workspaces (partial unique index); repositories are never deleted (`presence`); an authority row is `asset.rs` v2's facts with an epoch. The asset store is the only writer, under `ASSET_WRITER` (checked like the reader, ADR-111 §4); the server's runtime role holds nothing on these tables. Row security keys on the request principal's membership or an explicit system scope: a second wall, not the first.
5. **Freshness and epochs.** Every write to a connection moves its `revision`, every applied event included (a removal that only revokes too). A verification, and a connect callback for an installation the workspace already holds, read the revision before they ask GitHub and record its answer only if it is unchanged, under the connection's row lock; a callback that found none records only if none was made meanwhile. Otherwise it is refused (`ASSET_CHANGED`) and records nothing, so an answer that raced a disconnect, a fence or an event never restores what they took away. A proof stands a day. A connection's account, selection and permissions change only when a verification passes, so a refused answer never becomes the next one's expectation, and connecting an installation again is held to the account it was bound for. A verification that sees the same facts re-issues live authorities on the new proof (`issued_at ≥ proof`, as v2 requires) and keeps their epoch, so admitted work continues. A change of account, selection or permissions, a failure, a suspension, a permissions event or an unreachable installation moves the connection's epoch, which fences every authority under it until a verification re-issues them. A removed, deleted or transferred repository ends its authority.
6. **Webhooks.** The body is bounded (1 MiB), its `X-Hub-Signature-256` is checked in constant time on the raw bytes before parsing, and each delivery id applies once. The signature does not cover the event header, so a body takes an effect only when its shape is that event's. Events only narrow (revoke, fence, mark stale); widening waits for a verification. A missed event is caught by the day-long proof; a signed body replayed under a new delivery id can only narrow again. The server holds each sender and GitHub hook id to the webhook delivery rate before it reads the body (`ASSETS_WEBHOOK_RATE_LIMITED`), so another repository's webhook pointed here is counted apart from the app's; an unanswerable counter refuses. A refused delivery is not applied: the day-long proof catches what it carried, or the owner redelivers it from the app's settings. Where the staging boundary (ADR-103) is on, this one path passes it, for POST only and only where the bridge is configured: GitHub cannot present a staging credential, and the signature is this route's admission.
7. **Not active.** Delegated authority, approvals, consent and active assessment stay unused: repository static reading needs none of them. DNS/HTTPS proofs, hosts, websites and AI are not built.

**Legacy GitHub App code (time-bounded review).**

| Component | Legacy | Decision |
|---|---|---|
| App JWT | `client/github-app.ts` signs RS256 | Replaced: ring in `nv-github`, same claims shape |
| Flow state | HMAC-signed, stateless, replayable within its life | Replaced: server-stored one-time states, consumed atomically |
| Code exchange | no PKCE | Replaced: PKCE S256, verifier server-side |
| User check | `findUserInstallation` via `/user/installations` | Concept reused, reimplemented with the app id checked too |
| Installation token | minted with every permission and repository | Replaced: explicit permissions and repositories, scope and expiry validated |
| Records, routes, webhooks | provider sessions, alpha paths | Not reused |

**Consequences.**

- What can be shown locally: connect, verify, select, list, status, disconnect, and webhook narrowing, against PostgreSQL and the simulator.
- What cannot be claimed: GitHub's live behaviour (owner gate G2), hosted operation, a deployed role, or the owner's cutover. TLS to the database is enforced in code and shown locally against a TLS-only server; a hosted database's certificate chain is the owner's to provide.
- A grant given to a role while one of its connections is open is unseen until the pool replaces the connection (five minutes, ADR-111 §4).
- The selecting owner is the authority's grantee: in a workspace with more members another member's request is refused (`GranteeMismatch`) until membership roles exist.

**Held by tests:**

| Test | What it holds |
|---|---|
| `native/crates/nv-authority/src/connection/tests.rs` | Installation judgement, exact token scope, event effects, proof freshness, the authority evaluated at each stage |
| `native/crates/nv-github` (unit) | GitHub's documented webhook vector, RFC 7636's PKCE vector, RFC 3339 instants, bases and path segments |
| `native/apps/nv-github-sim/tests/adapter.rs` | The adapter end to end against the simulator: flow, scoped tokens, faults, overreach, suspension |
| `native/crates/nv-authority-pg/tests/assets.rs` | On PostgreSQL 16 and 17: the writer role, one-time states (a concurrent consume), binding, epochs, events once, a refused connect or verification kept in the audit, the harness refusing a service off this machine, and a stale verification refused after a fence or disconnect, also under twelve concurrent rounds |
| `native/apps/nv-control-plane/tests/assets_flow.rs` | The routes over HTTP on PostgreSQL and the simulator: two tenants, borrowed, tampered and replayed states, a claimed or unreachable installation, wider permissions, an all-repositories installation, provider 404/429/503/timeout, unsigned and repeated webhooks, refusal before any provider read |
| `test/role-grants.test.js`, `test/runtime-role-postgres.test.js` | The runtime role holds nothing on the asset tables |
| `native/slice/vertical-slice.cjs` (CI job `native-slice`) | In Chromium, the server in account mode, the plane, the simulator on another site and PostgreSQL 17: GitHub's redirects arrive without the cookie and resume with it, a second workspace's claim is refused, select, a signed and an unsigned delivery through the server, disconnect; no critical or serious axe violation |

## ADR-113 — A code security scan is a durable job whose every step and publication the repository's authority must still allow

**Status:** Accepted for the bounded NX-5 slice on the milestone draft pull request. Local development only, under ADR-112's conditions: the simulator stands in for GitHub, fixtures are synthetic, and nothing is deployed. ADR-123 amends §1 and §8: a scan may also be made because an owner turned that on.

**Context.** ADR-112 connects a repository and grants a read-only authority over it. NX-5 is the first use of that authority: Uranus 3.0.0 reads one exact commit and reports what it finds. The authority can be revoked, fenced or narrowed at any moment while the work runs, and the worker that reads source must never hold a provider credential.

**Decision.**

1. **Admission.** `POST /api/code-security/v1/scans` (body `{assetId}`, an optional `Idempotency-Key`) resolves the caller from the session, reads the repository's authority as an active owner of the workspace (the store's transaction checks the role and the principal's status), and asks `judge_scan` at the admission stage. A stale proof is verified once with GitHub before refusing. The default branch is resolved to one commit with a token minted for that repository only, and the job records the commit, the authority id and epoch it was admitted under, the engine (`uranus`, `3.0.0`), the ruleset and a budget (5,000 files, 64 MiB, 600 s, 3 attempts). The key comes from the `Idempotency-Key` header or the body's `idempotencyKey` (8–128 of `[A-Za-z0-9._:-]`; a malformed one is refused, never replaced); the server forwards the header, and the browser keeps one key per repository until an answer settles the request, so a retry after no answer is the same request. The authority is read again, and judged at admission, inside the transaction that records the job: one that moved after the first read refuses (`SCAN_REFUSED`) and records nothing. One key is one job however many ask at once (the insert yields to a concurrent one and reads it back), and a key already used for another repository is refused (`SCAN_KEY_REUSED`). A workspace may have at most ten scans queued or running (`LIVE_SCANS_PER_WORKSPACE`): a new request past that is refused (`429 SCAN_QUEUE_FULL`, relayed by the server as the plane answered it), audited as an admission denial (`scan_queue_full`), and records nothing; a retry of an admitted request is still answered with its scan. A workspace's admissions take a transaction advisory lock on the workspace before they count, so requests at once cannot pass the bound between them. A queued scan leaves the count when it is cancelled; a running one when it ends.
2. **Lifecycle (039).** `queued → running → succeeded | failed | cancelled | fenced`, in PostgreSQL only. A worker's claim takes from the workspace whose scans hold the fewest live leases, and between equals from the one a scan of which was given to a worker longest ago or never (`claimed_at`, 052: a retry counts as a turn, where 049's first start did not), its oldest request. One claim chooses at a time, under an advisory lock another claim does not wait for (it is given nothing and asks again), so each reads what the one before it took: the order and the bound below hold with several workers as with one. At most four scans run at once in a deployment (`RUNNING_SCANS`, live leases counted under that lock); past it a claim is given nothing and the scans stay queued. The turn is between workspaces with something to claim at that moment; it does not weigh a scan's size, promise a start time, or take a place back from a scan that runs. A claim gets a lease token the store keeps as a digest (60 s, renewed by heartbeat). A lease that lapses returns the job to the queue, after 30 s for each attempt made, until its attempts are spent, so a crashed worker loses nothing. A scan's time budget is charged only for time its attempts held a lease (`seconds_used`, 052), so an outage or an upgrade with no worker costs it nothing; one with no time left ends as `time_budget`. Cancellation is a request the next step honours, and ends at once a scan that is queued or whose lease lapsed, with no worker needed. A queued scan says how many of its workspace's queued scans are taken before it (`queuedAhead`), which the Code Security pages show as "N ahead". The answers also carry what the last claim found (`queue`: whether workers are configured, when one last asked, whether every place was taken, how many there are), and the pages say it when that is why a scan waits; it is what this process saw since it started, names no other workspace, and counts nothing of theirs. Measured on PostgreSQL 16 and 17 with 10,001 scans queued in 1,001 workspaces and 100,000 ended ones kept: a claim took about 0.13 s, held in `a_deep_queue_and_a_long_history_are_answered_in_time` to the store's own bounds (2 s a statement). Row security keys on the workspace's membership, as in 038, and the asset store's role is the only writer.
3. **Separation.** A worker declares its engine and ruleset digest at claim (`{version: "3.0.0", ruleset: <64 hex>}`, Uranus's `ENGINE.ruleset`); another version, a malformed digest, or one other than `NV_SCAN_RULESET_DIGEST` where that is set, is refused (`SCAN_ENGINE_REFUSED`) and claims nothing. The control plane admits and publishes; the broker (`/internal/scans/v1/*`, present only with a worker secret, compared by digest) reads the tree and blobs from GitHub with the repository token it keeps; the worker (`apps/api/src/modules/uranus/application/scan-worker.ts`, a separate process, loopback broker only) runs Uranus over the broker's reader and sees source text and its lease, never a token. The worker does not execute, install or build anything: Uranus reads text.
4. **Every step is judged.** Each broker read, heartbeat, release, publication and ending re-reads the scan by its lease, its authority and current epoch, and the requester's membership and status, and asks `judge_scan` in the same transaction as the write, under §9's ordering: a revoked authority, a moved epoch, a lapsed membership or standing, a cancellation, a lapsed lease or a spent budget stops the work and records why. The findings and the scan's success land in one transaction or not at all.
5. **The source boundary.** Paths are the tree's as GitHub reports them, never joined to a file system. Symbolic links, submodules and files over 1 MiB are not read and are counted. A truncated tree, unreadable files, skipped kinds and the budget's limits are written into the coverage the page shows; dependency advisories are always listed as not checked. The coverage is never reported complete when anything was left out.
6. **Results.** Each finding carries the workspace, asset, commit, engine, version and ruleset of its scan, the rule, category, severity, path, line and Uranus's explanation; no source text is stored. At most 5,000 findings and the control plane's body bound are accepted; a worker that held some back says so in the coverage.
7. **The broker's own records.** The worker is not trusted for what it may read or claim. On its first tree read the broker records the commit's tree once (`nv_code_scan_files`: path, kind, blob id, size) and serves only blobs listed there; any other read ends the scan `outside_tree`. A read has three steps and no transaction is open across GitHub's answer. *Reserve* (`reserve_blob`): the blob is in the tree and within the budget, and its listed size is charged before GitHub is asked; a read past either bound ends the scan `budget_exceeded`, whatever the worker's own limits; the charge is never refunded, so failed reads cannot be retried past the budget; a file over the read bound by its listing is withheld, recorded and not charged. *Fetch*: GitHub is asked with the repository's token, and bytes whose git object id (SHA-1 over `blob <len>\0` and the bytes, as git names blobs) is not the requested sha are refused as not the blob. *Release* (`release_blob`, 040): the answer is recorded and the step judged again (§4, §9) in one transaction, for the current attempt (a claim starts the release counts again, and a publication is held to its own attempt's releases); text of the listed size is marked `released` only if the lease, authority, standing and cancellation still allow it, otherwise the path records `not_text`, `too_large` or `unavailable`, or stays unanswered. The control plane sends text only after that commit and only when it released it: the commit is the broker's release point; it knows what it released and to which lease, not what the worker received or analysed. A publication must name the ruleset the claim declared. It ends the scan `publication_invalid` and publishes nothing when a finding names a path outside the tree, or cites a line of a file whose text was not released (a finding naming a path alone, as Uranus's repository-level rules do, may name any path of the tree); when the worker read more files than were released, counts its tree otherwise than the broker listed it, or gives counts that disagree with each other; when it states the truncation otherwise than recorded; or when it says complete without having read every file it called eligible, over a truncated tree, entries not followed, or a file withheld, answered as other than text, unavailable or never answered, or over files none of which was released. A publication that holds is stored with the broker's own numbers beside the worker's claim (`coverage.broker`: files listed, reserved, released, withheld, not text, unavailable, unanswered; bytes reserved and released; findings without released text), and every finding carries the declared digest. *Batches* (`reserve_blobs` and `release_blobs`, through `POST /internal/scans/v1/{scan}/blobs` with `{shas}`, 1 to 100 distinct blob ids): the same three steps for many blobs, each of the two recording steps one transaction that holds the scan's row once. A batch is judged whole: one blob outside the tree, or a batch that would pass the budget, ends the scan as the single read would and charges nothing of it, and granted blobs whose listed sizes pass 4 MiB reserve nothing (`413 SCAN_BATCH_TOO_LARGE`); otherwise each blob is charged, released and answered as its own read would be. GitHub is asked for eight at a time; a refusal that would refuse every blob (the token, the installation, the rate) refuses the batch, and any other leaves that blob unavailable. The claim says what the budget has left of its files and bytes (`remainingFiles`, `remainingBytes`).
8. **Not active.** No scheduled or webhook-triggered scans, no AI, no dependency advisories, no website or host assessment, no secret values in findings.
9. **Linearisation (040).** A step (admission, heartbeat, tree, reserve, release, publication) and a change that ends what it stands on are ordered, never interleaved. In each step's transaction, in this order: the scan's row `FOR UPDATE` (one step of a scan at a time); the asset's connection `FOR NO KEY UPDATE`, then its live grants `FOR SHARE`, the order every change takes them (connection, repository, grant; a deselection takes the grant alone). The connection is taken exclusively because PostgreSQL grants a share lock at once to a row other share lockers hold even while a change waits for it, so the steps of an installation's other scans could hold a revocation off past its bound; exclusive lockers queue in turn. The steps of one installation's scans follow one another (each for milliseconds), and since every step holds the connection before it shares a grant, grant share locks never overlap; the requester's standing, a transaction advisory lock taken shared, which 040's triggers take exclusively on every change of a principal's status and every membership removal, whichever role makes it (the store holds SELECT on the identity tables and may not lock their rows, so no UPDATE is granted for this). Reads follow in statements of their own, so they see every change that committed before the locks were held; the clock is read after the waits (`clock_timestamp()`, not the transaction's start), so a lease that lapsed while a step waited holds nothing, and leases are renewed from that clock. So a change that committed first is what the step reads, and stops it; a step that read first commits before the change lands, and stands. Waits are bounded by the store's lock and statement timeouts (2 s); a step that waits past them fails without effect and the worker's next step is judged afresh. Admission takes the standing lock after recording the scan (its reference to the principal waits for a status change in progress) and refuses, undoing the record, when the requester is no longer an active owner. Membership can only be removed by the owner (036); a `TRUNCATE` of it takes no per-principal lock. The standing key is an advisory lock any connected role can take: a compromised database role could hold it and make a suspension or a removal wait out its bound and fail, which is the role's compromise, not a path the services open.

**Consequences.**

- What can be shown locally: request, run, list, read, cancel and fence a scan of a simulated repository, and its findings and coverage in the workspace's Code Security page.
- What cannot be claimed: GitHub's live tree and blob behaviour, a hosted worker, production throughput, or Uranus's results on customer source.
- A worker that dies mid-scan costs one lease (60 s) and the retry's wait (30 s for each attempt made) before another may claim the job. The host starts a worker that exits again by itself, and leaves the plane and the server serving. **Added 23 December 2026:** a worker whose own thread says nothing for 90 seconds is ended by a thread that watches it, and logs `scan-worker-stalled`. The manifests are read on that thread by the frozen engine, some of whose expressions take cubic time: 3,200 spaces in one `pom.xml` held it for four seconds, and 50,000 would for hours, with every workspace's scans waiting. Such a scan now costs three attempts and ends as `attempts_spent`. The expressions themselves are corrected with the engine's next version, because its digest covers them.
- A large repository is read within what its budget has left: past the traced set, a hundred files to a request and checked against the rules alone, until the time the analysis and the publication need (the analysis thread's last rules batch, its traced and rules-only runs, and 30 s). It is published with what was left unread named (`skipped_budget`, `skipped_time_budget`) and never complete; only a worker that reads past the budget ends it `failed` (`budget_exceeded`).

**Held by tests:**

| Test | What it holds |
|---|---|
| `native/crates/nv-authority/src/connection/tests.rs` | `judge_scan` at each stage: cancellation, time, membership, authority id and epoch, then `asset.rs` v2 |
| `native/crates/nv-authority-pg/tests/assets.rs` | The broker's records on PostgreSQL 16 and 17: an authority moved before admission, two concurrent requests with one key, a key on another repository, reads before the tree and outside it, file and byte budgets, a file over the read bound, the tree recorded once, reserved, released, not-text, unavailable and mis-sized reads, and each contradicted publication (with the reason recorded); mutation-checked |
| `native/crates/nv-authority-pg/tests/scan_races.rs` | §9 under the writer's real role on PostgreSQL 16 and 17, interleavings forced and the database asked who waits: a deselection, disconnection, fence, webhook narrowing, suspension or membership removal waits for a publication that read first (which stands) and is read by one that comes after it (which is fenced); every judged step and admission likewise, admission against a suspension too; another scan's step queues behind a waiting fence rather than overtaking it; a release of an earlier attempt is not the next worker's read; a batch is answered and charged as the same reads one at a time, judged whole past a bound or outside the tree, and reads and releases nothing on a lapsed, cancelled or fenced scan; a lease that lapsed during a wait; a wait past the bound failing without effect; steps and changes at once without deadlock; a release judged again after a cancellation, revocation, suspension or lease taken over mid-read; concurrent reservations at the budget's edge; mutation-checked |
| `native/crates/nv-authority-pg/tests/scan_races.rs` (`another_workspace_changes_nothing`, `row_security_keeps_workspaces_apart_behind_the_filters`, `deselect_then_reselect_does_not_revive_a_scan`, `a_stale_proof_refuses_selection_and_fences_a_scan`) | On PostgreSQL: another workspace's member, naming that workspace or its own, has every cancel, deselect, disconnect, select, decision and read refused, and the owner's scans, grants, connections, decisions and recorded audit are byte-equal after; a finding of one asset is not decided under another; on every table with row security the writer's role reads none of a workspace's rows with no principal or another's and some with the owner's, and an insert into another workspace is refused (42501); a scan whose repository was deselected and selected again (a new authority, the same epoch) is fenced `authority_changed`; a proof older than a day refuses a selection, the refusal kept in the audit, and fences a scan in flight `proof_stale`; none publishes a finding |
| `native/apps/nv-github-sim/tests/adapter.rs` | Bytes that are not the blob their id names are refused (`Malformed`) |
| `native/apps/nv-control-plane/tests/assets_flow.rs` | A scan end to end on PostgreSQL 16 and 17 and the simulator: admission, idempotency by header and body, a reused and a malformed key, the worker's secret and lease, an undeclared or unpinned engine, broker reads, publication, cancellation, and fencing on disconnect |
| `test/scan-worker.test.js` | The worker against a broker it cannot leave: the reader, coverage, finding rows, the publication bound, and Uranus finding the synthetic injection |
| `native/slice/vertical-slice.cjs` (CI job `native-slice`) | In Chromium: a scan requested on the Code Security page, run by the worker process through the broker, its findings and coverage shown, no source text served, another workspace refused, and a scan refused once the repository is disconnected |
| `test/role-grants.test.js`, `test/runtime-role-postgres.test.js` | The runtime role holds nothing on the scan tables |

## ADR-114 — Dependency intelligence is looked up by the control plane from package identifiers the owner chose to disclose, never by the scan worker

**Status:** Proposed on the NX-6 continuation candidate, amending ADR-113 §8 ("no dependency advisories"). §1 to §6 are implemented: §5 binds a finding's advisories at publication (migration 047), and §6 offers CycloneDX only, so SPDX is not offered. The NX-6 completion (migration 051) amends §3, §4 and §5: the plane reads the manifests itself, a consent holds to the answer's record, and a kept advisory names the lookups it came from. Local qualification uses recorded fixtures only. Real outbound lookups from a hosted deployment need the owner's explicit approval per deployment, in addition to the per-asset consent below; nothing in this repository turns them on.

**Context.** Uranus 3.0.0 already parses manifests and lockfiles, builds a component inventory with direct/transitive provenance and version resolution, and has tested clients for OSV advisories, deps.dev licences, FIRST EPSS and CISA KEV exploit intelligence, and npm/PyPI registry existence (`auditRepository`'s registry, advisory, licence, intel and query transports). ADR-113 §8 left them inactive: the worker has no network and passes no transport, so every scan reports `dependency_advisories_not_checked`, and the inventory it computed was discarded. The worker must keep no network (ADR-113 §5): it holds repository text and could encode it into any request it builds.

**Decision.**

1. **Inventory is published, not looked up.** Before its findings, under the same lease, the worker publishes the component inventory it already computes (ecosystem, name, version, purl, source lock|pin|range, direct, dev, and the manifest or lockfile that named it; at most 5,000 rows, in the engine's order, with how many the engine listed before any bound) to `POST /internal/scans/v1/{scan}/components`, a lease-judged endpoint with its own body bound, judged as a publication is. The plane refuses a malformed body (400). The store keeps the inventory only if every path it names is a blob of this scan's tree that was released to the publishing attempt, and only once per attempt; otherwise it keeps nothing, records the refusal in the audit and answers 422, and the scan goes on. It is stored with the scan (`nv_code_scan_inventories`, `nv_code_scan_components`, migration 044), with no source text. The inventory needs no consent: nothing leaves the deployment.
2. **Lookups need the owner's consent, per asset.** Looking up advisories, licences or exploit intelligence discloses package identifiers (including private package names) to third parties. An owner enables dependency intelligence per asset, naming the sources (OSV, deps.dev, FIRST EPSS, CISA KEV); the consent is stored with who and when (`nv_asset_dependency_consents`), is shown on the asset, and can be withdrawn. Registry existence checks (npm, PyPI), which disclose every declared name, are a separate consent, off by default.
3. **The plane looks up; the worker only names identifiers.** The worker's transports send `{kind, identifiers}` to `POST /internal/scans/v1/{scan}/lookups` under its lease. The plane judges the scan in the same transaction as every other step (ADR-113 §4, §9), checks consent, checks grammar and bounds (ecosystem in a fixed set, name and version byte limits, no control characters, advisory and CVE identifier patterns), charges a per-scan quota that is never refunded (`nv_code_scan_lookups`), and **builds the outbound request itself** from those identifiers for an exact-host allowlist (api.osv.dev, api.deps.dev, api.first.org, www.cisa.gov; registry.npmjs.org and pypi.org only under §2's second consent). It sends no credentials or cookies, follows no redirects, bounds time and response size, and returns the bounded response body to the worker, whose unchanged Uranus clients parse it. The worker never chooses a host, a path or a body.
   - *What may be named (051).* The worker's word for a package is not enough. The plane reads each manifest and lockfile itself, from the bytes GitHub answered and whose git object id it checked, in `native/crates/nv-manifests`: the formats Uranus reads, by the engine's own reading or a looser one, running nothing. What each file states is kept for the attempt it was released to (`nv_code_scan_manifests`), after the release has committed and before the worker is given the text. A question that names a package none of the attempt's files states, or a version none states, is not charged and not asked (`422`, `lookup_undeclared`, audited). An OSV batch goes on without such packages, their places answered `null`, which the engine reads as unknown and never as no advisory. A format, or a form of a version, that this reader does not recognise is therefore not looked up and reads as not checked. A registry question discloses a name alone and needs the name alone.
   - *The quota.* An attempt may ask as many questions of a kind as its quota, whether the source or the cache answers. A scan may send out no more than that, over all its attempts. So a retry, whose earlier attempt spent the scan's quota, may read again what the workspace's cache still holds, and sends nothing more out. Advisory ids and CVEs must be ones this attempt's own answers named.
   - *Consent holds from the question to the record.* The charge and the record each hold the asset's consent (a transaction advisory lock: shared for a lookup, alone for a decision). A withdrawal before the charge asks no one, whatever the cache holds fresh; one that comes while a question is being charged waits for that charge. A request already sent cannot be called back, so what it disclosed is disclosed; its answer is then withheld: it ends `unavailable` with its receipt (when, the HTTP status, the SHA-256), names nothing, is not cached, and the worker is told `not_asked`. An answer that comes after its attempt is over, or the scan, is withheld the same way (audited `lookup_consent_withdrawn` and `lookup_late`).
4. **Answers are cached with provenance and freshness.** Each answer is stored per workspace with its source, request key, fetched time, response digest and a TTL per source (`nv_dependency_lookup_cache`); a lookup within TTL is served from the cache and says so. A lookup records a fetched time only when the source gave an HTTP answer; one that timed out or failed before answering has none. Each component's status is one of `checked`, `unknown` (source has no record), `unavailable` (source failed or timed out), `rate_limited`, `quota_exhausted`, `not_asked` (no consent), `unsupported` (the plane never asks that source about the component's ecosystem: the registries only npm and PyPI, deps.dev licences not Packagist). A lookup names a PyPI package by its normalised (PEP 503) name. Wherever a package version is matched to a lookup (the owner's read, the SBOM, a finding's binding, the relationship read), both are compared in one spelling: PyPI's normalised name and NuGet's in lower case, because those registries hold the spellings to be one package, and every other registry's name exactly. An OSV batch answer's advisory ids per subject are also kept on the scan's own lookup (`nv_code_scan_lookups.advisories`), so the owner's read and the BOM do not change when the cache row is later replaced or evicted: the cache only spares asking again. Each answer the source gives that is kept evicts up to 100 of the workspace's stale answers from the same source, under the writer's DELETE on the cache; and every claim, whoever makes it, removes up to 100 answers past their TTL in any workspace, so one that asks no more keeps none for ever, with as many rows of what manifests stated to attempts that are over. The owner's read reports these counts, from the lookups of the attempt that succeeded alone. A malformed answer, one that holds another number of results than was asked about or a record of another id, answers nothing: its subjects read as incomplete. A scan's coverage says `dependency_advisories_not_checked` when the plane answered none of its OSV questions, `dependency_advisories_incomplete` when it answered only some or the engine itself left versions unasked, unknown or from an inventory it could not read whole, and neither when every version was checked; a repository that declares no package says neither.
5. **A finding's advisories are bound to the scan's own answers (047).** Evidence model v1 (041) is unchanged; advisories join findings through their own table (`nv_code_scan_finding_advisories`), and how far the binding went is a column of the finding (`nv_code_scan_findings.advisory_binding`).
   - *The claim.* Beside a DEP-003, DEP-005 or DEP-006 finding whose evidence subject names an ecosystem, a package and a version, the worker sends the advisory ids and CVEs the engine's own detail lists: at most six, each id once, ids and CVEs in 044's grammar (an id out of grammar is left out, a CVE out of grammar is sent as none). That is a claim, never proof. The plane checks its shape and nothing else: a claim on another rule, without a package version, past six, with an id twice or out of grammar makes the publication malformed (`400 SCAN_PUBLISH_INVALID`). A binding the worker sends is not read.
   - *What it is bound to.* At publication, in the transaction that writes the findings, the store reads the scan's own OSV lookups (`nv_code_scan_lookups`, kinds `osv_query` and `osv_record`) in its workspace, charged to the attempt that publishes (046), with the answers recorded on them when they were asked (§4: from the source, or from a cache entry within its TTL). It never reads the workspace's cache (`nv_dependency_lookup_cache`) as it stands at publication, another scan's lookups or an earlier attempt's. An id is confirmed when an answered (`checked`) query of this attempt named the package version, held its ids complete for it, and named the id. A CVE is confirmed when an answered record lookup of this attempt, for that id alone, named it.
   - *The six states*, one per published finding:
     - `not_applicable`: nothing claimed, or no package version named. Every finding that is not a dependency finding with claims is bound so.
     - `unasked`: no OSV query of the scan named the package version. Lookups off for the deployment, no consent and a spent quota record no lookup, so each reads as unasked.
     - `stale`: only an earlier attempt's query named it.
     - `unavailable`: this attempt's queries for it went unanswered (still asking, unavailable or rate-limited).
     - `checked`: answered, but no answer held the ids complete for the package version (OSV having no record included), or a claimed CVE had no answered record of its id. Such a CVE is dropped and its id kept.
     - `verified`: every claimed id and CVE was named by this attempt's answers.
   - *What refuses a publication.* An id no held answer names (`advisory_unnamed`), or a CVE the answered record of its id does not name (`advisory_mismatch`), contradicts the plane's own answers. So does a DEP-003, DEP-005 or DEP-006 finding that names no id on a package version every held answer says has none (`advisory_unnamed`). The scan ends `failed` (`publication_invalid`), the refusal is audited with its reason, and no finding is published. A claim the lookups do not contradict refuses nothing: the finding is published in its state, with only what they confirmed kept.
   - *What is kept and read.* Only confirmed ids, each with its CVE only when that was confirmed too, are written to `nv_code_scan_finding_advisories`, with the binding, in the publication's transaction; a second finding of the same id writes neither. The scan's result and the owner's findings read `advisoryBinding` and `advisories` from those two alone. The binding is written once: nothing updates it, and no later answer, cached or fetched, for this scan or another, rewrites it or adds an advisory. Each kept id also names the lookup whose answer held it, and each kept CVE the record lookup that named it (`queryLookupId`, `recordLookupId`, 051): the same scan's, held by the database, whose time, HTTP status and answer's SHA-256 the dependencies read gives. The worker cannot send them. A finding published before 047 reads with no binding and says nothing about its advisories; an advisory kept before 051 names no lookup.
   - *What the owner sees.* The API server relays the plane's answer as received. The finding detail on the Findings page names the state in plain words ("Not applicable", "Not asked", "Earlier attempt only", "Unavailable", "Checked, not confirmed", "Verified by this scan's lookups") and lists the kept ids with their confirmed CVEs, for a checked or verified binding only. A finding with no binding shows nothing about advisories. The findings JSON export carries both fields as read.
   - *Consent and opt-in stay separate.* Binding asks no one and reads no consent: it reads only what the scan's own lookups recorded. Whether a lookup is made at all stays under §2's per-asset consent and the deployment's own opt-in (`NV_DEPENDENCY_LOOKUPS`, off unless set to `1`); neither implies the other, and binding implies neither. Nothing here turns either on, and no live lookup is enabled.
   - *Not claimed.* A verified binding says that the advisories the engine named are ones this scan's OSV answers named for that package version. It does not say they are all of the package's advisories (the engine names at most six, and only OSV is asked), that the vulnerable code is reached, how severe or exploited it is (EPSS and KEV are not bound), or that OSV is right. Nor does it tie the package version to the scan's published inventory: the binding reads the scan's lookups, not its component rows. Any other state confirms nothing, and a worker's claim alone is never shown as an advisory.
6. **SBOM and dependency pages come from stored data.** CycloneDX 1.5 (and SPDX 2.3 when qualified) is generated by the server from the stored inventory, its lookup statuses and the joined advisories, labelled with the scan, commit and coverage completeness.
7. **Unchanged.** Uranus 3.0.0 and its ruleset digest (the clients, `outbound-policy.ts` and `guarded-fetch.ts` are not edited); the worker's lack of network; source minimization; no provider writes; no scheduled re-evaluation (a watch needs a Monitoring purpose grant and its own decision). Migration 044's six tables are the asset store's alone: the runtime role holds nothing on them.

**Consequences.** A scan can say which dependencies it checked, against which source, when, and which it could not. Package identifiers leave the deployment only with consent and only to named hosts. A compromised worker can at most make the plane ask named sources, within a quota, about packages the repository's own manifests state; it cannot choose destinations or send free text, and it cannot record an inventory that names files it was never given. What is left to it is a narrow signal: which of the declared packages it asks about, and in what order. What the owner consented to disclose does not grow by it. Lookups add latency inside the scan's lease budget; the cache and quotas bound it. A deployment that does not enable lookups, or an asset without consent, still reports `dependency_advisories_not_checked` on every scan, and its dependency findings are bound `unasked`. A finding shows an advisory only as far as the scan's own answers confirm it, and a worker cannot publish an advisory those answers contradict.

**Held by tests (§1):**

| Test | What it holds |
| --- | --- |
| `native/crates/nv-authority-pg/tests/scan_races.rs` (`a_component_inventory_names_only_released_files`) | On PostgreSQL: a path not yet released, or outside the tree, is refused; more kept than listed is refused; another lease publishes nothing; the inventory is kept in order with listed and kept; an attempt publishes one; each refusal is audited and keeps nothing; a stopping judge ends the scan |
| `native/apps/nv-control-plane/tests/assets_flow.rs` | Over HTTP: only the worker posts an inventory; a malformed one is 400; an unreleased path is 422; one is kept, a second refused; a finished scan's lease publishes none |
| `test/scan-worker.test.js` | The worker sends the engine's components before its findings, only for released files and within 044's grammar, bounded by count and bytes; a refused inventory is logged and the findings still land; a stopped scan publishes nothing |
| `test/role-grants.test.js`, `test/migrations.test.js` | The runtime role's grant statements revoke everything on 044's tables; the migrations are listed in order, 044 among them |

**Held by tests (§2, §6, the owner's side):**

| Test | What it holds |
| --- | --- |
| `native/crates/nv-authority-pg/tests/scan_races.rs` (`an_owner_reads_dependencies_and_alone_consents`) | On PostgreSQL: nothing before a scan succeeded; each component's latest lookup per kind gives its status (an incomplete answer is not complete; a spent quota is `quota_exhausted`, apart from `not_asked`, and an ecosystem the kind never asks about is `unsupported`; a PyPI registry check is matched under the normalised name); the advisory ids come from the scan's own OSV lookup, so another scan's later answer that replaces the cache row changes only the lookup's freshness; keeping an answer evicts 100 (`EVICTED`) stale answers of that workspace and source and no other row (not its fresh answers, another source's or another workspace's); the inventory is the succeeded attempt's, none when a lapsed attempt published it and the succeeded one kept none; every lookup's freshness; an unknown asset and a stranger are refused; a consent and a withdrawal are each audited |
| `native/apps/nv-control-plane/tests/assets_flow.rs` | Over HTTP: the owner consents through the plane before any lookup; an unknown source is 400; another workspace's asset is 404; the dependencies read, the CycloneDX BOM and the withdrawal after the scan succeeded |
| `native/apps/nv-control-plane/src/dependencies.rs` (unit) | A consent names known sources once; the BOM equals `test/fixtures/sbom/cyclonedx-1.5.json`, which was validated against the CycloneDX 1.5 schema; no inventory, no BOM |
| `test/native-assets-bridge.test.js`, `test/account-route-policy.test.js` | The four routes are bridged as received, the consent's JSON as JSON, and allowed by the account route table |

**Held by tests (§2 to §4, the plane's lookups, in `native/apps/nv-control-plane/src/lookups.rs` and the flow test):** grammar and bound refusals; quota exhaustion; consent absent gives `not_asked` with no outbound request; host allowlist (the plane's client refuses any other host); no redirect following; cache hit within TTL; advisory identifiers not in the plane's answers refused; a lapsed or fenced lease refused, also by a deployment that allows no lookups; a lookup no source answered keeps no fetched time (`scan_races.rs`); a PyPI registry check asked of `pyyaml` reads as checked for the inventory's `PyYAML` (flow test); recorded-fixture contract tests for OSV, deps.dev, EPSS and KEV parsing through the unchanged clients; the ruleset digest unchanged.


**Held by tests (§5):**

| Test | What it holds |
| --- | --- |
| `native/crates/nv-authority-pg/src/lookups.rs` (unit, `binding`) | Eleven cases of the binding: each of the six states, both refusals, and an earlier attempt's record that does not confirm a CVE |
| `native/apps/nv-control-plane/src/scans.rs` (unit, `advisories_are_claimed_only_by_a_dependency_finding_of_its_package_version`) | The plane's claim shape: only DEP-003, DEP-005 and DEP-006 with a package version, six and not seven, each id once, 044's grammar, no unknown field; a binding the worker sends is not read |
| `test/scan-worker.test.js` | The worker's claims: grammar, each id once, the cap and past it, a missing or blank package field, no evidence |
| `native/crates/nv-authority-pg/tests/assets.rs` | On PostgreSQL: a finding that claims nothing is published and read back `not_applicable` |
| `native/crates/nv-authority-pg/src/lookups.rs` (unit, `a_pypi_name_asked_about_in_one_spelling_answers_for_every_spelling`) | A finding on `PyYAML` and one on `pyyaml` are both bound to the one lookup |
| `test/standing-model.test.js` | The finding detail's words for each state, and nothing said for a finding published before 047 |

**Held by tests (051, on PostgreSQL 16 and 17 under the writer's own role, in `native/crates/nv-authority-pg/tests/scan_races.rs` unless named):**

| Test | What it holds |
| --- | --- |
| `a_lookup_names_only_what_a_released_manifest_states` | A file not released, another path or blob, another lease's word and an earlier attempt's reading count for nothing; an undeclared package or version is refused by its place, charged to no one and audited; a retry reads the cache again after the scan's quota is spent and sends nothing more out; an earlier attempt's advisory is not this one's to ask about |
| `an_answer_after_the_consent_or_the_attempt_is_over_keeps_only_its_receipt` | A withdrawal waits for the question being charged (the database is asked who waits); withdrawn in flight, before the cache is read, and before the record; a late answer; the receipt kept, nothing named, nothing cached, each audited |
| `a_contradicted_advisory_prevents_the_publication` | An invented id, a CVE its record does not name, and an advisory finding with no id on a version the answer says has none: the scan fails `publication_invalid`, no finding of it is written, a sound one beside it included, and the reason is in the audit |
| `a_verified_binding_survives_the_write_and_every_read` | A `verified` binding with its lookups read back the same from the scan and from the findings, each lookup with its SHA-256; a worker cannot name a lookup; `unasked`, `unavailable`, `checked` and `stale` each written and read back as such |
| `a_claim_sweeps_what_no_scan_can_use_any_more` | Expired answers of every workspace and what manifests stated to finished attempts go with the next claim; a running attempt's and fresh answers stay |
| `row_security_keeps_workspaces_apart_behind_the_filters` | The new table under row security, and forged writes to it, the cache, the consents and every site table refused (42501) |
| `native/apps/nv-control-plane/tests/assets_flow.rs` | Over HTTP: nothing asked before the manifest is released, a batch without its undeclared package, a malformed answer, and a consent withdrawn while the source is being asked |
| `native/crates/nv-manifests` (unit and golden), `test/native-manifests.test.js` | Every version the engine would ask about, over its own fixtures, damaged files and hostile input, is one the plane's reader finds |
| `test/scan-lookups.test.js`, `test/scan-worker.test.js` | The worker leaves out what the plane's grammar refuses, leaves a rate-limited source alone, and gives each scan its own exploit-intelligence cache |

## ADR-115 — What changed in an asset's tree is read from two recorded listings, or said to be unknown

**Status:** Proposed on the NX-6 continuation candidate (D1a). Implemented: `GET /api/code-security/v1/assets/{assetId}/changes`.

**Context.** A recovery preview (Corona) and a pushed notice (Recall) need to say what changed in a repository between two points, without asking GitHub again and without claiming a change the store cannot see. Every scan records the commit's tree as the broker read it (`nv_code_scan_files`, ADR-113) with when it did (`listed_at`) and whether GitHub truncated it (`tree_truncated`).

**Decision.**

1. **Two latest succeeded scans, joined on path.** The store joins the two latest succeeded scans' listings of the asset (by `finished_at`) on path, matched on its bytes. A path in the later tree only is added, in the earlier only removed, in both as another kind of entry or another blob modified. A symbolic link, submodule or other entry on both sides, whose content the store keeps not, is counted apart as uncompared.
2. **Bounded.** Each kind of change has its exact count and its first 100 paths in byte order; nothing else leaves the store.
3. **Unknown, never partial.** Fewer than two succeeded scans (`fewer_than_two_scans`), a listing never recorded (`listing_missing`) or one GitHub truncated (`listing_truncated`) answer `status: "unknown"` with the reason and no counts.
4. **The owner's read.** The route is served by the native plane under the owner scope of the asset's other reads (another workspace's or a malformed asset is 404), bridged by the API as received. It reads, restores nothing and asks no third party.

**Consequences.** A preview can name what moved between two scans and says plainly when it cannot. A change inside a symbolic link or submodule is not seen, and only the two latest scans are compared. *Since 22 December 2026 (NX-6 §15.2) the latest is compared with any earlier succeeded scan the reader names (`?from=`), and with the one before it when none is named.*

**Held by tests:**

| Test | What it holds |
| --- | --- |
| `native/crates/nv-authority-pg/tests/scan_races.rs` (`an_owner_reads_what_changed_between_two_listed_trees`) | On PostgreSQL: unknown with one scan, a missing and a truncated listing; then exact counts of added, removed, modified (first 100 named, byte order) and uncompared; a stranger and an unknown asset are refused |
| `native/crates/nv-authority-pg/src/changes.rs` (unit) | Only two listed, untruncated trees are compared |
| `native/apps/nv-control-plane/tests/assets_flow.rs` | Over HTTP after a real scan: unknown alone; against an earlier listing, each change named; another workspace and a malformed asset are 404 |
| `test/native-assets-bridge.test.js`, `test/account-route-policy.test.js`, `test/account-route-policy-server.test.js` | The route is bridged as received and allowed by the account route table |

## ADR-116 — A repository's Neural is one bounded relationship read under the owner's scope, never the browser's aggregation

**Status:** Proposed on the NX-6 continuation candidate (D1). Implemented: `GET /api/code-security/v1/assets/{assetId}/relationships`.

**Context.** Workspace Neural built its graph in the browser from three workspace-wide reads and joined two kinds of record by rules of its own (a decision and its triage record by time; findings of one rule across repositories). Mission section 7 asks for an authoritative, bounded relationship read with tenant and asset isolation, typed identities, basis, provenance and time, and for the graph never to grant anything.

**Decision.**

1. **One versioned document per repository asset.** The store computes `nv.relationships/1` (view `code_security`) on read from the rows it keeps, in one read-only snapshot under the owner scope of every other asset read: the repository and its connection, the commits its newest scans read, those scans (state, stage, coverage), the findings of its latest succeeded scan (rule, severity, verdict, path) with their latest decision and the files they name, that scan's packages and the advisories its own OSV answers or its finding advisories recorded, and the asset's audit events. No relationship table is kept: every edge is a column or a key the store already holds (shortcut: computed per read; a versioned edge table comes with cross-provider identities or evidence that cannot be derived).
2. **Typed ids, never merged by name.** A node's id is its kind and its record's key, scoped to the asset or scan where the key alone is not unique (`revision:<asset>/<sha>`, `package:<scan>/<ordinal>`, `advisory:<scan>/<id>`).
3. **Every edge says how it is known.** `observed` when a column of one record names the other; `verified` only where a verification record proves it (a verified, unexpired authority through a verified connection, for the connection listing the repository); `inferred` only for the same-rule chain inside the repository, with its rule. A scan `read` its revision only once the commit's tree was listed for it: one still queued, or ended before that, names no revision. Each edge carries its record (table and key), the API path that reads it, and its time; the document carries the snapshot's instant.
4. **Bounded and honest.** Newest 20 scans (and the latest succeeded one whatever its age), 500 findings, 500 packages, 500 advisory links, 200 events; each part's bound says whether it was cut. The advisories findings cite are read for the findings shown, in their order, so a finding left out takes no place under the cap, and cited rows past it are said to be cut. What is not recorded is listed in `unknown` (no verified authority now, no succeeded scan, a newer scan that ended without a result, incomplete coverage, no inventory or a truncated one, advisories not asked or incomplete, no link between a dependency finding and its package) and never filled in.
5. **Nothing secret, nothing granted.** No source text, finding explanation or fix, lookup body, correlation id or principal id is read. Another workspace's asset or an unknown one is 404, a member who is not the owner 403, as on every asset read. The page relates the overview's connections and repositories and asks for one repository's document only when a reader opens it.
6. **What the page adds is a way through, never a relation** (mission section 6, wave D). Each relation says what holds it and when (`evidence`, `at`), and an inferred one its rule instead. How two records are joined is looked for among recorded relations alone; an inferred one is used only when the reader asks. A search reads what a record says and its identifiers, and says how many repositories are not opened and so not searched. A timeline lists the same records by day, and those that give no time apart. What is shown is kept in the address (`neural-address.ts`): each value is checked, at most five repositories are opened by it, only those the overview lists are asked for, and a record it names that was not read is said to be missing. Every read says when it was made and can be made again; one that fails takes nothing from what is shown and is said beside it. On the map no line passes behind a record it does not join.

**Consequences.** The graph a reader sees is the plane's, with its limits said; nothing crosses an asset, and the browser infers nothing. An address with ids in it is a link, not a permission: the plane answers it for the reader's own workspace. A document is about one repository: a weakness shared by two repositories is not joined. A pathological set of long paths can make a document larger than the API relays (4 MiB), which is then refused whole rather than shown in part.

**Held by tests:** `native/crates/nv-authority-pg/tests/relationships_assemble.rs` (the pure assembly: bases, caps, unknowns, joins, nothing secret), `tests/scan_races.rs` (one asset's read on PostgreSQL, its refusals, a disconnected repository), `native/apps/nv-control-plane/tests/assets_flow.rs` (the route and its codes), `test/native-assets-bridge.test.js` and `test/account-route-policy.test.js` (relay and route table), `test/relationships-model.test.js` and `test/workspace-graph.test.js` (the page's reader, words, graph, timeline, paths and lines), `test/neural-address.test.js` (there and back, and every crafted address), and `test/e2e/account-workspace.spec.js` (the page, by keyboard, partial, failed and repeated reads, a missing record, and at 320 pixels).

## ADR-117 — A repository is a provider's, an installation's and a revision's: GitHub is the first adapter of a provider contract, not the identity model

**Status:** Proposed on the NX-6 continuation candidate (mission section 5). Implemented as a seam with no change of behaviour: production is composed over GitHub alone. No second provider is connected, simulated in production or registered. ADR-123 amends §3: an adapter also says where a repository's default branch is, and names a branch's move as an event.

**Context.** Clerk is how a person signs in; a workspace, its members and its asset authorities are the product's own (ADR-100, ADR-102, ADR-111). GitHub is how a repository arrives, and until now its shapes reached the plane's decisions directly: `u64` ids, `github-app:<id>` issuers, `github:repository:<id>` targets, GitHub's permission names as the only required set, its webhook headers in the route. The mission asks for repository identity around provider, stable external identity, installation or authority, and revision, and for adapters that normalise events and source metadata without pretending providers share permissions or event semantics.

**Decision.**

1. **One boundary: the native plane's connection boundary.** `nv_authority::connection` already said what a provider's answer must be before anything relies on it (an installation judged, a minted scope held to what was asked, an event's effect, the asset's canonical target). It now also holds the contract's facts: `RepositoryIdentity`, `PinnedRevision`, `SourceTree`, `Delivery` and `ProviderFailure`. The adapter's I/O interface, `nv_control_plane::provider::RepositoryProvider`, is declared beside the composition that registers GitHub, because `nv-github` keeps no workspace dependency (`ci/native-dependency-policy.js`) and `nv-authority` performs no I/O. The other candidates are not the boundary: `apps/api/src/modules/github-provider` is the alpha TypeScript surface (personal tokens, repository creation and deletion, code search) that ADR-112 made reference only and that this mission forbids extending; `nv-authority-pg` stores what the connection boundary decides; `nv-github` is one adapter's transport.
2. **Identity.** A repository is `(provider, issuer, installation, repository)`, and a scan's reads are of one `PinnedRevision` of it. A provider name is lowercase letters and digits; an issuer is its provider's own (`<provider>-<kind>:<id>`, so `github-app:1` is GitHub's and no identity of another provider can carry it); installation and repository are the provider's stable ids, opaque text without `:` or `/`. Names are never part of it: a rename or transfer changes nothing. The asset target is `<provider>:repository:<id>`, which for GitHub is the existing `github:repository:<id>`, so stored grants and targets are unchanged and two providers' targets never meet. A revision is an immutable object id (40 or 64 lowercase hex); a branch or tag name moves and pins nothing.
3. **What an adapter supplies.** Its provider name and issuer; the authority proof (`authority`: the installation as the provider describes it to the deployment's registration, judged by `judge_against`); the exact permissions a connected installation holds, in the provider's own words (`required_permissions`); a credential for one repository and nothing more (`credential`; GitHub's is an installation token for `contents: read` and `metadata: read` on that repository, held by `token_holds`); the pin (`pin`: the object id a reference names now); bounded reads of the pinned revision through the broker (`read_tree`, held by `pinned_tree` to the pin's revision; `read_blob`, at most the bound and only bytes whose content id was asked; the broker still serves only blobs of the recorded tree within the scan's budget, ADR-113); and its signed deliveries, verified on the raw bytes before parsing and normalised (`delivery`: issuer, the provider's delivery id as the idempotency key under that issuer, its own event name and action for the record, the installation it names, the `ProviderEvent` it means, the body's digest). An event still only narrows (ADR-112 §6) and acts only on a live connection of the same issuer and installation; any other is recorded unmatched.
4. **What is not unified.** How a person connects (GitHub's app installation, the PKCE user check, `/connections/github/*`), how an installation's repositories are listed, account kinds and the administrator rule, permission names, token lifetimes, rate limits, which events exist and what they mean (`event_of` and its shape check stay GitHub's), and an enterprise server's base. One provider's permissions never stand for another's: each adapter names its own required set, an authority is trusted only for its own proof method and issuer (`asset.rs`), and the token cache is keyed by the whole identity.
5. **Deliberately absent.** No personal access token and no broad OAuth grant (a user's token lives for one request, only to learn who the user is and which installations they reach); no write of any kind (the contract has no method that could create, change, delete, push, merge, comment or set a status); no source retention (blob texts are released to the worker after the step commits and never stored); no clone, execution or dependency installation of customer code; no live or fake GitLab connector; no rewrite of the TypeScript module.
6. **Production registers GitHub only.** `Assets::new` takes an `nv_github::Github`, `main.rs` builds one from the deployment's GitHub App, and the plane's generic helpers are instantiated with it alone. A synthetic second provider exists only in tests, compiled into no binary.
7. **Adding a provider** needs, in order: the owner's approval of the provider and what it may read; a permissions review mapping its narrowest read-only scopes to its required set (anything wider refused, as for GitHub); its own app registration, with secrets mounted from the operator's store, never a personal token; a migration for its rows (`nv_asset_issuers` admits only `github` and `github-app:<id>`, `nv_asset_grants.canonical_target` only `github:repository:<digits>`, `nv_asset_repositories.full_name` only GitHub's `owner/name`, ids are `bigint`, and `nv_asset_webhook_deliveries` keys a delivery by its id alone, which must become the issuer and id together; `register_issuer` and the grant insert name GitHub); its own adapter crate under the dependency policy, its own connect and listing routes, and its own simulator and tests.

**Consequences.** The plane's answers, codes and stored rows are unchanged: `ProviderFailure` carries GitHub's codes, the identity's target is the stored one, and every existing flow test passes unchanged. A second provider is a bounded piece of work with named prerequisites, not a rewrite. What cannot be claimed: that any provider but GitHub works, or GitHub's live behaviour (owner gate G2, ADR-112).

**Held by tests:**

| Test | What it holds |
| --- | --- |
| `native/apps/nv-control-plane/tests/assets_flow.rs` | Unchanged and passing: connect, verify, webhooks once and narrowing only, admission pinning the default branch's commit, the broker's tree and blob reads, an overreaching token serving nothing |
| `native/crates/nv-authority/src/connection/tests.rs` | Unchanged and passing: `judge` (now `judge_against` with GitHub's set), token scope, event effects |
| Synthetic second-provider fixture: `native/apps/nv-control-plane/tests/synthetic_provider.rs`, `native/crates/nv-authority-pg/tests/scan_races.rs` (deliveries) and `test/native-provider-composition.test.js` | Two providers' identities never collide; a revision pin is enforced; an event for an unknown installation changes nothing; permissions are not inherited across providers; the fixture is unreachable from production composition. One continuous loop (ADR-123), written in the contract's terms alone, runs through GitHub's real adapter against its simulator and through the synthetic provider: authority, a pin, a move told twice and one told late, a scan's reads while the branch moves on, and access that ends. It shows that the contract is portable, and nothing of any real second provider |

## ADR-118 — A site's findings are derived on read from its latest passive observations, and an observation never recorded is ended as abandoned

**Status:** Proposed on the NX-6 continuation candidate (mission section 6). Implemented: every site object the plane answers under `/api/assets/v1/sites` carries `observations`, `findings` and `unjudged`.

**Context.** A workspace registers a domain or host, proves control of it and approves passive monitoring of three classes (migration 048): a certificate's facts, the domain's email policy and the landing page's security headers. Each observation the policy admits is kept as a bounded object of allow-listed facts (`probe.rs`). The owner needs to read what those facts mean without a second store of conclusions that could drift from them. An observation is also admitted in one transaction and recorded in another; when the plane's record step failed, or its request was cut, the admitted row stayed `admitted` for ever.

**Decision.**

1. **Derived on read, nothing stored.** A site as its owner reads it (`AssetStore::site`, `sites` and every answer that carries `{site}`) holds `observations`: the latest recorded observation of each class (`{class, observedAt, result}`), read by a lateral join in the site's own query (`DISTINCT ON (class) ... state = 'recorded' ORDER BY class, observed_at DESC`), one query for the whole list under the owner scope and row security of every other site read. A removed site has none; a site whose proof is past its seven days keeps its last facts. It also holds `findings` (`{rule, class, severity, evidence, observedAt}`), computed from those observations by `nv_authority_pg::site_findings::findings`, a pure function of the site's target, the observations and the database's `now()`. Beside them, `unjudged` (`{class, reason}`) names each check that was read and could not all be judged. No table or column holds a finding. The same row carries `challenge` (`{method, expiresAt}`), the challenge still open, never its value.
2. **The fifteen rules.** Severity is `high`, `medium` or `low`; findings are ordered high first, then by rule; evidence is at most 200 bytes, cut at a character's edge.
   - `tls_certificate`: `certificate_expired` (high) when `notAfter` is at or before now; else `certificate_expiring` (medium) within 14 days, or `certificate_expiring_soon` (low) within 30 (each bound inclusive, one expiry finding at most); `certificate_name_mismatch` (high) when the site's target is not among `names`, ASCII case ignored, where `*.parent` covers exactly one label below `parent`. `notAfter` is read strictly as RFC 3339 (`YYYY-MM-DDTHH:MM:SS`, an optional fraction, `Z` or `±HH:MM`, a date that exists); an absent or unreadable `notAfter`, or absent `names`, is no finding and is said in `unjudged`.
   - `security_headers`, only when the status is 2xx: `hsts_missing` (medium); `hsts_short` (low) for a `max-age` under 15552000 seconds or none that reads as a number; `csp_missing` (low); `nosniff_missing` (low) when `x-content-type-options` is absent or not `nosniff`; `framing_unrestricted` (low) with no `x-frame-options` of `DENY` or `SAMEORIGIN` (the two values browsers know) and no `frame-ancestors` directive in any CSP sent. Several CSP headers are kept as one, joined by commas as HTTP joins them, because each applies.
   - `dns_email_policy`: `spf_missing` (medium), `spf_multiple` (medium, more than one record), `spf_permissive` (high, an `all` term qualified `+` or not at all: RFC 7208 tests nothing after `all`), `dmarc_missing` (medium), `dmarc_multiple` (medium: a receiver that finds more than one record applies none, RFC 7489 §6.6.3) and `dmarc_monitor_only` (low, the `p` tag `none`, case ignored).
   A finding says what was seen, never what was not read, and what was read without being judged is said in `unjudged`: `home_page_status` (the landing page did not answer 2xx, so its headers are not the page's), `certificate_end` and `certificate_names` (absent or unreadable), and `fact_cut`. A result names in `cut` each fact the probe kept only in part (a value past 512 bytes, or certificate names past 16), and no rule reads a part as the whole: a policy cut before any `frame-ancestors` is not called unrestricted. The certificate name that covers the site is kept before any other, so a long list still answers for it.
3. **The abandoned-observation sweep.** Each admission locks the site, then, before anything is decided, ends every observation of that site still `admitted` after 120 seconds (`ABANDONED_SECONDS`) as `unavailable` with `observed_at = now()`, and writes one `nv_asset_audit` row per observation (stage `site`, decision `record`, reason `site_observation_abandoned`), in the same transaction, whatever the admission then decides. The bound is longer than the plane lets any request run (10 seconds, the probe's 5-second deadline inside), so no observation whose request may still record it is ended. An abandoned observation still counts against the day's budget and the class's interval, as any admitted one does.
4. **A read is reserved, bound and judged again (050, NX-6 completion).** A read of a challenge is counted, in a transaction that commits, before the network is used, so reads at the same moment and reads whose record failed are counted too. The bounds (`site.rs`): 20 reads of one challenge; 60 a day of one name and 300 a day in all, in one workspace and across its challenges and registrations, so replacing a challenge or registering again resets nothing; three under way at once; 300 changes a day. A verification and an observation are each tied to the owner who asked, the challenge or the policy, the proof and the epoch they were admitted under, and what they answer is recorded only if all of that still stands in the transaction that records it. So a change that ends a read's grounds (a policy revoked, a site removed, an owner suspended or no longer the owner) does not stop bytes already asked for, and keeps nothing of the answer.
5. **Evidence says when it is old.** Each check states whether its last reading is what the site shows now, why not, what the last try came to, and when it may be read next; a reading older than 30 days is not current whatever its policy says. A check's readings are kept 90 days (`HISTORY_DAYS`) and read a page at a time; the store removes what is older.

**Limits.** The daily bounds are one workspace's: two accounts that name the same host are each held to their own. A change the plane refuses an owner (a bound met, a malformed term) is answered and not written to the audit. Ninety days is this candidate's choice of retention, for the owner to confirm.

**Consequences.** The owner reads conclusions that cannot disagree with the facts shown beside them, and a rule changed in code applies to every kept observation at the next read. Findings move with time alone (a certificate becomes expiring without a new observation) and are not a history: only the latest observation of each class is judged. An observation the plane gave up on no longer reads as in flight once its site is next admitted; a site that is never admitted again keeps its row `admitted`.

**Held by tests:** `native/crates/nv-authority-pg/tests/site_findings.rs` (every rule and its bounds on the pure function), `tests/sites.rs` (the latest of each class, the list, and the sweep on PostgreSQL), `tests/scan_races.rs` (row security over the site tables), and `native/apps/nv-control-plane/tests/sites_flow.rs` and `site_probe.rs` (the view over HTTP after an observation, a revocation and a removal; the sweep's bound past the request timeout).

## ADR-119 — Domains and sites are a page of their own beside repositories, and Neural shows Code Security and Security Assessments as two experiences

**Status:** Proposed on the NX-6 continuation candidate (mission section 6, C4 and D2). Implemented in the web app: `apps/web/src/features/sites/` and `apps/web/src/features/neural/assessment-graph.ts`. It draws the plane's site routes as they stand and adds no route, store or contract capability.

**Context.** The native control plane serves a workspace's sites under `/api/assets/v1/sites`: register a domain or a host, issue a challenge, verify it, approve or revoke a monitoring policy, observe one passive check, and remove the site. The API server relays them same-origin. The workspace had no page for them. Neural showed only the code-security graph of connections, repositories and each opened repository's records (ADR-116), so a reader could not see how a proven site, the checks read of it and what they found relate.

**Decision.**

1. **A page under Assets, with a capability of its own.** "Domains & sites" is `/workspace/assets/sites`, listed after Assets in the rail with its own mark. It first opened exactly when Assets did, with no contract capability added. **Amended on the NX-6 completion candidate (mission section 6, C1):** that held only while a deployment could not serve sites without repositories. The plane required the GitHub App to serve either. Now `NV_NATIVE_ASSETS_SERVES` (`sites`, `repositories`, or `repositories,sites`, the default) says which halves of the connected assets a deployment serves. The host, the server and the plane each read it by the same rule and refuse any other value; a missing GitHub App never turns repositories off by itself. The page follows a new contract capability, `workspace.sites` (contract version 2, in TypeScript and Rust), so an open page of the version before is told to reload. A half that is not served has no route in the plane and none in the server: a request for it is a 404 that never crosses, and no store or credential of it is configured. The routes stay asset routes, under the owner rule of every asset read (`ASSET_OWNER_ONLY`).
2. **The plane decides, the page words it.** The page sends only what the person chose (a kind and a name; a method; a policy's terms; one check to observe) through the shell's same-origin transport, and draws what came back. `sites-model.ts` reads each answer strictly, as the asset overview is read; a site's `observations`, `findings` and `unjudged` are optional, and absent means none was recorded. After any refusal the page reads the site again, because the refusal says it is not as shown, and an answer that arrives after a later action never overwrites that action's. A site that could not be read again is said to be shown as last read, with a retry. Every refusal code the routes answer has its own sentence in `refusalText`; an unknown code gets one fallback naming the status and the support reference.
3. **What the person is told before acting.** A domain is proven by a DNS TXT record only and a host by a DNS TXT record or an HTTPS file (`methodsFor`), so the method offered is limited by kind. A challenge's instructions are shown once, with copy buttons and a note that the value is kept nowhere; the page holds them only while the site's view is open. A policy's terms are checked against the plane's bounds before they are sent (`checkPolicy`: at least one check, 1 to 168 hours between reads of a check, 1 to 24 observations a day, 1 to 90 days). "Observe now" is offered only for the checks a live policy allows. Removing asks first. A challenge stays open until it is proven, replaced, expired or read twenty times (`MAX_CHALLENGE_READS`): a record takes time to be seen and a resolver may time out, so a read that proves nothing costs the owner no new value, and the page says to verify again. Only the owner it was issued to may complete it, and the audit names them. A site read later says that a challenge is open, by which method and until when, never its value (ADR-118 §1). The plane refuses, at registration, what no public site is named: an address in any notation (a last label that is neither letters alone nor `xn--`), a port, a path, a wildcard, and eleven reserved top-level names (`.localhost`, `.local`, `.internal`, `.lan`, `.onion`, `.arpa` and their like). A workspace has at most 100 live sites (`SITE_LIMIT`), counted under one lock so two registrations cannot both take the last place. Revoking a policy twice answers the site as it stands. The list also says whether the deployment reads sites (`checks`, `on` or `off`). Where it does not, which is production's state, the plane refuses a challenge, a verification and an observation with `SITE_CHECKS_OFF` and records nothing, and the page says that site checks are off and offers none of the three.
4. **Nothing reads as clean that was not read.** A site never proven is "Not observed"; a verified site with nothing read is "Not observed yet"; only a site with observations and no finding says nothing was found, and only in what was read. A site whose proof has expired keeps what was last read of it, said as such ("Proof expired. Last read: …"), and a check that could not be judged in full is counted beside the findings and explained. Findings are grouped most severe first, each with what it means and what to do. The page says the product's rules where sites are registered: only proven names are observed, every observation is a passive read of the site's own name, and no scan of arbitrary addresses is offered.
5. **Two Neural experiences, one drawing.** Neural switches between Code Security and Security Assessments. `buildAssessmentGraph(sites)` is pure: a node per site, its proof, its monitoring policy, each check read, tried or allowed, and each finding with what it means, what to do and its evidence. A site is joined to its proof by the verification (`verified`); every other edge is observed, because a field of one record names the other, and names that record. A check the policy allows and nobody read is drawn as "not read yet", joined to its policy alone, so a gap is never taken for a clean result; the reason is said where the operator suspended the site or the deployment does not read it. Ids are the kind and the record's keys (`site:<asset>`, `check:<asset>/<class>`, `finding:<asset>/<class>/<rule>`), so the same sites build the same graph in any order. A site never proven is a pending node joined to nothing; one whose proof has expired keeps the checks and findings last read of it, each marked as history, and a check not judged in full says so on its node. Nothing joins a site to a repository: control of a name says nothing of who may read code. Both experiences use the same map (hidden from assistive technology), the same list and timeline (the way through by keyboard), one detail whose relations say what holds them and lead to the other end, and a polite live region (`NeuralViews.tsx`). They read an experience's columns (`Columns`), so none knows which it draws. Under 1100 pixels the detail takes the place of the views, with a way back to the row it was opened from.
6. **The page leads with what the workspace has.** With sites registered, the list comes first, beside the site opened, and registering another waits behind its name with the rules of point 4; with none, the form and the rules are the page. A site opens with its way from a name to what it shows (`siteSteps`: registered, proven, approved, observed), and its parts stand in the order they matter: a proof that is missing, ended or ends within two days first; a policy to approve before what was read; and once the site is watched, what was found before how it is watched. A first approval opens with no check chosen, so what may be read is only what the owner chose; one that replaces a policy opens with the terms that stand.

**Consequences.** A deployment with no GitHub App registers, proves and monitors sites: its overview lists the three steps from a name to its checks and the figures of what was read, Neural opens on Security Assessments with no switch, and the pages of repositories are closed and say what they need. A reader sees the same states, refusals and rules the plane enforces. The page cannot show more than the plane answers: the observations and findings are ADR-118's, and a verified site with none reads "Not observed yet". The assessment graph relates only what one site's record names; nothing joins two sites. Its timeline is of the records it draws; the earlier tries of a check are read in Domains & sites, a page at a time. Whether two fingers move the map as intended was tried with a mouse and a synthetic phone, not on a device. The workspace-group labels and parts listed by `test/workspace-routes.test.js` now include Domains & sites.

**Held by tests:** `test/sites-model.test.js` and `test/assessment-graph.test.js` (each pure function), `test/workspace-routes.test.js` and `test/workspace-contract.test.js` (each half's pages and capabilities), `each_half_is_served_on_its_own_and_an_absent_one_is_no_route` in `native/apps/nv-control-plane/tests/assets_flow.rs`, `test/native-assets-bridge.test.js` and `test/genesis-host.test.js` (the four deployments), and `test/e2e/account-workspace.spec.js` with `test/e2e/site-fixtures.js` (register, challenge, verify, policy, observe, findings and remove on mocked site routes; an outage, a lapsed session and an unknown site; a deployment that reads no site; the Neural switch; and both pages at desktop, 390 and 320 pixels). `the_default_plane_reads_nothing` in `native/apps/nv-control-plane/tests/sites_flow.rs` holds the refusals where checks are off.

## ADR-120 — A scan names each committed credential by a fingerprint made under its asset's own key

**Status:** Proposed on the NX-6 completion candidate (mission section 5, B4). Implemented and off by default: a plane without `NV_SCAN_SECRET_KEY_FILE` behaves as before. No hosted environment has the key; giving it one is the owner's step.

**Context.** Uranus's credential rule (SCR-001) takes at most three places of a credential, reads no key file, and names a finding from the line's tokens, the value among them. The worker therefore published it under an id of rule, path and place (`scan-secret-ids.ts`), so a replaced credential was the same finding and kept the decision made about the old one. Quasar already had what was missing: detectors with bounds, one candidate per credential however often it stands, and a keyed fingerprint (`fingerprintFor`). Its own store, route and page belong to the alpha server, not to the durable scan.

**Decision.**

1. **The pass is part of the scan.** `scan-exposure.ts` watches the scan's own reader: each text the broker releases to the engine is searched once by Quasar's detectors, unchanged (`quasar/domain.ts` is imported, never edited, and so is the pinned engine). For the files it searched, its findings take the place of the engine's SCR-001; every other rule is untouched. There is no second scanner, table, route or permission.
2. **Names.** A finding's id is `xs1-` and the HMAC of path, detector and value under a key lent for that asset. The plane holds one master (a file of at least 32 characters, refused when it is the worker's secret) and lends `HMAC(master, workspace, asset)` in the claim. So one asset's credential always has one name, the same value in another workspace or repository has another, a worker never holds the master, and a name cannot be checked against a guess without the key. A replaced credential is a new finding with no decision. What a name is made from is the credential as its writer ended it, not the detector's match, which can stop short of it or run past it: a URL's user, password and host, each URL of an unspaced line on its own; a named variable's value to its closing quote or the next space; and, for a private key, all that follows its header to its end, across the lines base64 was wrapped at. So an edit beside a credential keeps its finding. Where the end cannot be told, the name takes in the text that follows: an edit there asks for the decision again, and no new credential is given the decision made about an old one. A credential two detectors know at the same places (`NPM_TOKEN=npm_…`) is one finding, named by the closer one. Whether a URL is the machine's own is asked of its own host, not of its line, as the engine does.
3. **What is published.** The detector's name, how many places, the first twenty line numbers, whether there are more, and `base64` when it was encoded. Never the value, a part of it, its length or a digest of it. The plane refuses any other field, a key that is not its own, a line past the released file and a count past the files released.
4. **Key files.** Files known by name (`.pem`, `.key`, `.p8`, `.ppk`, `id_*`, `.npmrc`, `.pypirc`, `.dockercfg`, `.dockerconfigjson`, `.git-credentials`; at most 512 KiB each, as any file a scan reads, and a larger one is counted as not read; a `.key` over 64 KiB is taken for a slide deck and left out) are read through the same broker in one batch, within a tenth of the scan's remaining budget and never more than 100 files or 4 MiB. A keystore or password database (`.p12`, `.jks`, `.kdbx` and the like) is named and never opened, and says so.
5. **An absence is only claimed when it was looked for.** A search that stopped at a bound, and a key file not read, leave the scan incomplete with a limit in words (`secrets_truncated`, `secrets_files_not_read`). A lockfile's checksums do not count as a bound met: the text is searched to its end as written, and then only its runs that decode to text. A pass keeps at most 5,000 credentials; for a file past that the engine's own findings stand, and the scan is incomplete. Credentials are compared between two scans only under one scheme (key, detector, engine and pass versions), so turning the key on, changing it, or changing the detectors or what the pass lists never says a credential was removed, or that one is new. Their names do not change with the pass, so a decision made about one stands. A credential no longer in the commit is said to be gone from the commit only: earlier commits may hold it, and it is safe once it is revoked.
6. **Waivers and tests (changed 23 December 2026, pass version 2).** `nv-audit-ignore SCR-001` on a line waives it, as for the engine. A directive waives exactly when the engine's own expression says so, a line ending at its line feed. On a line that could be slow to read, one that waives nothing has its word replaced by another of the same length: a line cannot be written to hold the scan, and nothing else in it moves. (Where the engine reads comments as words, as in YAML, a finding on such a line gets another id.) A test file is searched as any other, and its key files are read after the product's own. What it holds in the form its issuer gives real ones, and that is no known made-up value, is a finding: verdict `needs-validation`, severity held at serious, with the reason and the way to settle it in its evidence. A private key there is one too: a line of at least 48 of its letters has to stand near its header, so a header alone, or with code after it, is not. Where a scan has more findings than it can publish, these leads give way to confirmed ones of the same severity. What may well be made up is counted and not listed: known made-up values, test-mode and public keys, addresses of the machine itself, passwords in URLs, named variables and Docker logins, which have no issuer's form, and a store of keys known by its name alone. A search of a test file that stops at a bound leaves the scan incomplete, as anywhere. The first version of the pass only counted everything a test file held, and no page showed the count, so a live key committed there was found and never said.
7. **What is set aside is said.** Where a credential was waived or counted, the coverage carries the limit `secrets_not_listed`. It is no gap in what was read, so the scan stays complete. The scan's page gives both numbers and does not say that nothing was found, and wherever a page says that nothing is open it says beside it in how many repositories values were set aside. A scan with no key keeps the engine's own findings, which pass over test files and waived lines without a word: its page says that it does not report those.

**Limits.** How many leads test files add was tried on synthetic repositories only: a library that tests TLS keeps many key files, and each is a serious lead until someone looks. A repository with a large file of made-up tokens under its tests reads as incomplete at every scan. A value a detector refuses outright, such as `sk_live_` and a row of `x`, is counted nowhere, in any file. Only the directories and names the engine calls tests are held to be tests: `testdata/` and `__fixtures__/` outside one are the product's. A private key put in base64 into a variable the detectors know by name is two findings, one for each detector. The master must be kept with the database's backup: another master names every credential anew and its decisions are asked again. History, Git LFS objects, archives, encrypted files and passwords of no recognisable form (`.netrc`, `.pgpass`, `.htpasswd`, Terraform state) are not searched, and no credential is ever tried against its service. The same value in two repositories is two findings that cannot be linked, by design. A file that writes one credential into more than fifty different URLs, as a lockfile can, is searched to the detectors' bound only and leaves the scan incomplete. That no name is made from a value holds for credential findings: a finding of another rule keeps the engine's id, a digest of its line's words, so in a shell or YAML file a password of no recognisable form on that line is among what it digests, as before this decision. The pass searches with detectors the engine also runs once, so a scan of 2,184 files took about 8.6 s instead of 6.4 s on the development container.

**Consequences.** No migration: the evidence and coverage are JSON the plane checks. Rolling back is removing the variable: the next scan publishes the engine's own findings, and the keyed ones read as reported under other rules, never as fixed.

**Held by tests:** `test/scan-exposure.test.js` (what is found and what is not, the names, the bounds, and that no form of a value or key leaves the worker), `native/apps/nv-control-plane/tests/assets_flow.rs` (`a_scans_credentials_are_named_under_its_assets_own_key`), `native/crates/nv-authority-pg/tests/scan_races.rs` (`a_credential_is_compared_only_under_its_own_scheme`), `test/genesis-host.test.js` (only the plane is given the key), and `test/standing-model.test.js` with `test/e2e/account-workspace.spec.js` (what the page says).

## ADR-121 — Public sites are read by a process of its own, for exact names an operator approved, and no deployment has it

**Status:** Proposed on the NX-6 completion candidate (mission section 5, C2 and C4). Written and tested in isolation. Not deployed and not authorised to run: no image contains the prober, and no setting here turns it on. The first public read needs the owner's approval of the exact target, reads, dates and environment.

**Context.** The site routes read through a boundary (`SiteProbe`) that had three implementations: nothing, a fixture and a loopback lab. A public one meets hostile input at every step. A name's owner chooses its addresses, so one DNS record can point it at this machine, a private network or a cloud's metadata; what answers may lie, redirect, or never stop. The plane holds the database's roles and the GitHub App's key, so it must not be the process that talks to strangers. Proof that a customer controls a name is not permission to read it from here.

**Decision.**

1. **A process that holds nothing.** `native/apps/nv-site-probe` is a leaf program with no database, provider or session, and the dependency policy keeps it so. It listens on loopback and answers an ask sealed with the secret made at each start (`public_read::seal`), and seals its answer for that ask alone. The secret is never sent, so a process that holds the port while the prober is down learns nothing and is not believed. The plane asks it through a fourth probe (`probe::Public`) and holds its answers to the bounds of every other. A Node process over the existing guarded client was refused: it uses the system's resolver and lacks the certificate's facts, and its address policy is part of the pinned engine. So was a client inside the plane.
2. **A closed question.** An ask names a host and one of six reads: the DNS challenge, a challenge's file, SPF, DMARC, the landing page, the certificate. There is no URL, address, port, method, path or header to give, so the prober cannot be made a proxy or a scanner.
3. **An exact approval.** `Approval` (`nv_authority::public_read`) is a file the operator writes: the deployment's origin, one to ten exact public names, the purposes, dates at most 30 days apart, reads a day, who approved it and where that is recorded. It has no wildcard, suffix or "any" form. The plane and the prober each ask it at every read, so it ends with no restart. A site outside it is refused `SITE_CHECKS_OFF` before its owner is asked to publish anything. Proving control of a name does not add it.
4. **Several conditions, never one setting.** `NV_SITE_PROBE=public` starts only with the prober's program in the image, a root host, a resolver, and an approval that root alone may write; the plane also needs the shared secret, and that approval must be for its own origin. Each is checked in every mode, production or not, and a missing one stops the start. A lab's probe is refused beside it, and in production always.
5. **Addresses are denied by default.** A name is resolved once, over TCP, at the one resolver named, both families. Every address must be public, or nothing is connected to; the connection goes to the address that was judged. IPv6 is public only in `2000::/3`, less its special ranges, so an address that carries another is refused as it stands (`nv_authority::address`, from IANA's registries). A challenge's record must stand at its own name: one behind an alias is another party's to answer. Port 443 only, one `GET`, no redirect followed, no cookie, nothing retried.
6. **TLS before a request, and a certificate without one.** A page or a file is asked for only once the certificate is verified for the name against the platform's roots. The certificate read accepts what it is shown, so that an expired or misnamed one can be reported, and closes without sending a request; its verifier exists on that path alone.
7. **Bounds.** 4 seconds a read, 12 reads at once, the approval's reads a day, 16 KiB of DNS answer, 64 headers and 16 KiB of them, 4 KiB of a challenge's file and no body of anything else. Of the headers, the six security headers leave the process. A failure has a reason in the log, without the site's name, and is never an absence.
8. **The kernel holds the same line.** `deploy/vps/site-probe-egress.nft` lets the prober's user reach the resolver on 53 and public addresses on 443, and refuses every other packet it sends. It repeats the ranges, and a test holds the two lists to each other.

**Limits.** The resolver learns every name that is read, so it has no default and is the owner's to choose. DNSSEC is not validated here. One place looks, so what it sees may differ from elsewhere. Whether a certificate's issuer is trusted is not yet a finding. On Render the host's users share one network with no rules by user, so this belongs on a host that can load the kernel rules. The prober's count of the day is kept in memory and begins again if it restarts; the plane's, from the database, does not (ADR-122). The resolver is named by an IPv4 address, as the kernel's rules take one.

**Consequences.** Turning it on is an operator's change to the image, the host's settings and the firewall, each visible in review, after the owner's approval. Rolling back is removing the setting. Everything else, `disabled` as the default included, is as before.

**Held by tests:** the crate's own (`site/tests.rs`: private, metadata, loopback, mapped and translated addresses, a name that changes its answer, redirects, wrong certificates, endless and oversized answers, all against a lab on loopback; `dns.rs`; `tests.rs`: approval, budget, deadline, secret), `native/crates/nv-authority` (`address.rs`, `public_read.rs`), `native/apps/nv-control-plane/tests/site_probe.rs` and `sites_flow.rs` (every missing part refused; only approved names asked), `test/genesis-host.test.js` (the fourth process, its user and custody), `test/vps-deployment.test.js` (no deployment has it; the ranges), and `test/site-probe-namespace.test.js` (the built program under the kernel rules, in a network namespace with no way out). Until 23 December 2026 that last one was skipped in CI, which built no prober. The `native` job builds the release program now and names it to the test, which then fails if it cannot run it (closure review, F4). With none named it uses one already built, and skips, saying so, where that, root or a tool is missing.

**Known gap, 23 December 2026.** The host starts the prober without looking for the kernel rules, as it does look for the worker's. It has to, before the public mode is approved anywhere.

## ADR-122 — A site is read on its own only under a policy its owner approved for that, nothing is queued, and an operator can stop any read

**Status:** Proposed on the NX-6 completion candidate (mission section 6, C3 and C4). Implemented in the plane and the web app, migration 055. A deployment that reads no site (`disabled`, the default, and every hosted environment today) starts no schedule.

**Context.** A policy said how often a check may be read, and every read still needed its owner at the page. A proof ends after seven days, so a site nobody visited stopped being monitored without anyone deciding that. A schedule makes reads nobody asks for one by one, so its authority, its bounds and its end must be at least as clear as a person's. Two workspaces may name the same host and each bound was one workspace's own, so together they could be a load on a site that is neither's. And an operator who received a complaint had no way to stop a read short of stopping the plane.

**Decision.**

1. **The owner opts in, per site.** `scheduled` is a term of the policy, false unless the owner says otherwise, approved and audited with the other terms (`site_schedule_approved`) and gone with them. A schedule holds no session. Each read is made on the standing of who approved the policy, checked at that moment: once that person is no longer the workspace's owner, the first read due ends the schedule, once, in the audit (`site_schedule_ended`), and the policy is left to be used by hand.
2. **Nothing is queued.** What is due is worked out from the policy and the last try each time it is asked. So a revocation, a removal, an ended proof or a suspension leaves nothing to run; a plane that was down owes each check once, not once for every interval it missed; and a read that failed waits its interval like any other, with no retry. A read already sent may still come back, within its deadline of a few seconds. It is refused as stale, unless only a suspension came between: then it is kept as the last one made.
3. **One admission.** The list of what is due is a suggestion read under no lock. Each read is then admitted by the code that admits the owner's own (`admit`), with the site locked, on the same proof, classes, interval, daily budget and target. Two planes that list the same check make it once.
4. **A proof goes on while its record stands.** In the 48 hours before a scheduled site's proof ends, its own challenge is looked for again where it was, at most every six hours. The same value at the same place, not behind an alias, renews the proof for the method's seven days, and the site's epoch does not move. Anything else (absent, another value, another place, no answer) changes nothing: the proof ends on its own date. No renewal reaches past ninety days from the owner's own answer, which the schema holds too (`proven_at`, 055): then the owner proves control again, and the page says from which day. So a name that changed hands is monitored at most seven days after its old record is taken down, and never longer than ninety days on one answer.
5. **Bounds that reach across workspaces, proofs apart from monitoring.** Anyone may register a name and ask for a proof of it; only who proved it has it monitored. So the two are counted apart (`Reading`): one name is read at most 60 times an hour for proofs and 60 for monitoring, by everyone together, and the deployment's 10,000 reads a day are three in ten for proofs and the rest for monitoring. Somebody who proved nothing can use up a name's proofs for an hour and never an owner's checks or renewals. A workspace makes at most 300 proof reads and 300 observations a day; a scheduled site adds at most four looks a day in the two days before its proof ends, which the deployment's day counts. An approval's reads a day (ADR-121) take the place of the 10,000 where they are fewer, and are counted before a read is made, not found out from the prober's refusal. The refusal, `SITE_READ_LIMIT`, says that a name, a workspace or the deployment reached its bound and not which. A workspace that counts its own proof reads can tell that others tried to prove the same name in the last hour; it learns nothing of who monitors it.
6. **An operator's suspension.** A row in `nv_asset_site_suspensions` stops new reads: of one workspace, one exact name, one name in one workspace, or everything. It is asked at every admission, so it holds for challenges, verifications, observations, renewals and the schedule from the next one on, in every plane, with no restart. It refuses with `SITE_SUSPENDED`, the page says so and offers no read, and what was read stays. Only the tables' owner may write it; the plane's role can only read. The operator's reason is for their own record and is not shown. There is no automatic suspension.
7. **A turn of the plane.** Every 15 seconds the plane takes at most 20 renewals and 20 observations, one after another, in the places owners' own reads use, and stops for that turn when none is free. The workspaces read least in the last day come first. Where an operator's approval names what may be read (ADR-121), only that is listed: a check that is never made would otherwise be listed at every turn and take the place of one that is. A site's view says what this deployment reads of it (`reads`), and the page offers no proof and no check beyond that.
8. **Rules that never read a part as the whole.** The site rules are at version 3: a list of names or of mail records that is not all text is not judged and says so (`email_records`), and a record that was published and could not be kept is not a missing one.

**Amended 23 December 2026 (closure review, F1 and F2).** No migration: what is compared is already recorded.

- *Decision 4, a renewal belongs to the policy that allowed it.* The look is reserved in one transaction, made with no transaction open, and settled in another. The settlement asks again, with the site locked and by the database's clock, what the first asked: the same policy, still scheduled, still in date, approved by someone who is still the owner, no suspension, and that no later look was reserved. Before, it asked for the challenge, the epoch, the approver's standing and the proof's own end, so a policy that expired, a schedule that ended or a suspension while the answer was on its way still let it renew. A revocation or a replacement by the owner was never such a gap: each moves the site's epoch, and the renewal was already refused. What was reserved is spent once, whatever becomes of it.
- *Decision 5, a read costs what it sends.* The bounds count reads of a name, and the email check is two of them (SPF and DMARC). It was admitted as one and counted as two afterwards, so a deployment's day or a name's hour could end one over. A read is now admitted only if all of it fits. A look for a proof costs the one it sends, though once made it is counted as the four its day can hold. A workspace's 300 a day are observations, and an email check is one of them. Three in ten of an approval's reads, and at least one, are for proofs, so with nothing else read that day an approval needs two reads for a check of one read or a renewal, and three for an email check. A bound counts a question for a record, or one HTTPS or TLS exchange with the site, and not packets: the two address lookups an exchange begins with are part of it.
- *Both.* A renewal waits, as every read does, while three of the workspace's are under way. A workspace's changes of a day (registrations, challenges, approvals) are admitted one after another, so two made at once cannot both be the last.
- *An operator's stop* refuses the next admission. A read that was already sent may still come back within its deadline; it is kept as the last one made, and it renews nothing.

**Limits.** The plane's own clock decides when a turn is taken and the database's what is due. A deployment of several planes shares the bounds, and each takes its own turns. The hour's monitoring of a name can be spent by one workspace that others share the name with; each such workspace proved control of it. The hour's proofs of a name can be spent by three that proved nothing, or one, and the owner's own first proof then waits; an operator can suspend them. A refusal of the schedule is not written to the audit, or a revoked policy could fill it; the read that was not made is seen in the check's last try. Reads are not reported by mail or webhook.

**Consequences.** Migration 055 adds columns, indexes and one table, and one grant for the plane's writer role (`SELECT` on the new table), without which the plane refuses to start. Rolling back is approving the policy again without the schedule, or, for a whole deployment, `NV_SITE_PROBE` unset.

**Held by tests:** `native/crates/nv-authority-pg/tests/sites.rs` (eight planes and one read; missed intervals; a failed read; a revocation, a new policy and a lost standing; the proof's renewal, its ninety days and its end; the bounds across workspaces, an unproven one among them; an approval's reads a day and names; each suspension and its lifting; the role that cannot write one), `native/crates/nv-authority/src/site/tests.rs` (when a proof may be renewed and by what), `tests/site_findings.rs`, `native/apps/nv-control-plane/tests/sites_flow.rs` (`a_turn_reads_what_schedules_owe_and_keeps_their_proofs`, with a deployment that reads nothing and one that may not read this site, and `a_turn_is_not_filled_by_what_may_not_be_read`), `test/sites-model.test.js` and `test/e2e/account-workspace.spec.js` (the opt-in and the suspension as the owner reads them).

## ADR-123 — A repository is scanned on its own only while its owner's approval stands, and what is scanned is where its branch is, never what a push says

**Status:** Proposed on the NX-7 continuous-loop candidate, amending ADR-112 §5 and §6, ADR-113 §1 and §8, and ADR-117 §3. Shown against the simulator only. No App is subscribed to GitHub's push events: that is an owner's step in GitHub, and until it is taken a repository followed for its branch is looked at about once an hour.

**Context.** Until now a scan was made only when a person asked. A result therefore aged in silence: a commit pushed an hour later was nobody's to notice. A push is the obvious signal and a poor authority. It can be lost, repeated, late or out of order, it is written by whoever may push, and a repository that is pushed to all day could spend a workspace's scans, a deployment's one scanner and GitHub's request limit.

**Decision.**

1. **An approval, and nothing by default.** An owner turns automatic scans on for one selected repository: when its default branch moves, every day, every week, or both. The approval (`nv_asset_watches`) lasts ninety days. An owner pauses or resumes it, which changes nothing else of it; changes it or approves it again, for ninety days from then, which is the same approval going on, so what was pushed still waits and where the branch was last seen is not forgotten; or ends it. It ends by itself with the repository's access, with its own date, or once whoever gave it owns the workspace no more, paused or not. One that ended is never revived: selecting the repository again turns nothing on. A workspace has fifty at most.
2. **A push is a reason to look, never an instruction.** A signed delivery that names the default branch of a repository followed for its pushes is written down once (`nv_asset_events`: by its delivery id under its issuer, and by what it says), answered 202, and brings the next look on. It changes no authority and no revision of the connection. One for a repository nobody follows leaves no trace. What it claims to have pushed is shown as what was claimed, and is not scanned for that.
3. **A look decides.** The plane asks GitHub where the branch is, by its whole name so that a tag of the same name is not read for it, and compares that commit with what was scanned under the present engine and ruleset. So pushes that are repeated, late or out of order all lead to the commit the branch is at, once. A commit whose scan a person cancelled, or that cannot be scanned for a reason of its own, is left alone. One that failed for another reason is tried three times in a day and then a day later, and holds up no other commit. A schedule scans its commit whether or not it was scanned before, answers the pushes that wait with that scan, and is given it again within the hour, three times in a day at most, when it failed for no reason of the commit's.
4. **A push that never arrives is found.** A repository followed for its branch is looked at about once an hour, a tenth either way so that they do not all fall together. A look that no push brought writes down, as found by it, a move from where the last answered look saw the branch to a commit no push here named. A repository followed on a schedule alone is not looked at in between, and GitHub is asked nothing of it, whatever was pushed before pushes stopped counting. A look that GitHub answers as though the repository were gone, moved or closed, or whose authority is stale, has the connection verified: as looks begin to fail, and once a day while they go on, once GitHub has answered it. So a lost removal, a new name, a suspension or an app that was uninstalled is found the same way, fenced as an owner's own verification fences it, and written down once.
5. **Durable, in PostgreSQL alone.** The event and the reservation of a look are rows, and the scan is admitted in the transaction that settles them, under ADR-113 §9's order with the workspace's admission first and the approval locked after the grant. One look of a workspace is begun at a time, whichever plane begins it, and no transaction is open while GitHub is asked. A look lost with its plane lapses after a minute, is told of as lost, and is made again as after a failure; an answer that comes back for the lapsed one is refused, so the two never admit two scans. There is no broker and no second queue: the scan is ADR-113's, claimed, judged and published as any other.
6. **Bounds.** Pushes wait three seconds for the ones that follow. Two looks at one repository are a minute apart and two automatic scans five, with 24 in a day; a workspace has five of them live, and people's own scans keep the rest of its places. Scans made this way read 2,500 files through one connection in an hour, half of what GitHub allows it at the least. How many a scan will read is not known before it has, so one that is queued or running counts for what its repository's last one read, or 500 where none has been read; a repository larger than the whole bound is read when nothing else was in that hour. One that has waited an hour for those files holds the connection's others back until it has had them, so small ones cannot pass it for ever. Who has been due longest is looked at first, in a workspace and between workspaces, and what is put off goes behind. A look that fails waits longer each time, from a minute up to an hour, and is recorded when the reason changes, not each time. What waits for room is looked at again, and costs GitHub nothing until there is room.
7. **Who extends an authority.** An authority over a repository rests on a proof a day old at most (ADR-112). A verification nobody asked for renews that proof, but extends the authority only of a repository that is followed and not paused, never past the approval's own end, and never revives one that is over.
8. **Kept, and let go.** Events are kept ninety days. The list of files at a commit, the largest thing a scan stores, is dropped for an automatic scan that did not succeed, and for one that did once two newer ones of the repository have; the comparison of two scans then says that a list is missing, never that nothing changed.
9. **Seen.** The owner sees the state, the last look that was answered or failed and why, the moves learned of with what came of each, and which scans nobody asked for. The page reads it again every fifteen seconds while it is in view and any of it can change, and says so when it could not; ADR-124 tells it at once of what is recorded.
10. **An operator can stop it.** `NV_AUTOMATIC_SCANS=0` on the plane stops every look of the deployment, so no automatic scan is queued, and touches no approval; any value but `0` and `1` keeps the plane from starting. Scans already queued or running go on, five in a workspace at most, as they do after a pause. Pushes are still written down, and the page says that the service makes no automatic scans.

**Limits.** The scan of a commit is as good as ADR-113's, and one that two pushes passed over is never scanned. Whoever may push to a repository can use up its 24 scans of a day, and with a large one the hour's files that the other repositories of its connection share: those wait, and a person's own scan does not. What a look finds is scanned if it has to be, but is not written down as a move of its own when it answers a push too, though a later push was lost, nor when the branch went back to a commit an earlier push had named. The bounds are of a deployment's database, so several planes share them. Whether GitHub's own deliveries behave as the simulator's is the owner's gate G2. Nothing here looks at pull requests, tags or other branches, and nothing is written to GitHub.

**Consequences.** Migration 056 adds two tables, three columns and the writer role's grants on them: the native statements have to be run again (NX0_RECONCILIATION 12.6), and a plane refuses to start without them. The App needs GitHub's **Push** event for the prompt path, and no wider permission. The loop is stopped by the operator's switch, and does not start on a plane that is given no worker secret; a worker that is merely stopped leaves its scans queued. Going back to a release before 056 is restoring a backup taken before it: such a release does not start on a database that has 056, and no release starts on one it was taken out of by hand.

**Held by tests:** `native/crates/nv-authority-pg/tests/watch.rs` (21: a push taken once and only where followed; any order; a missed push, behind a page's own question, a renewal and a look that waited; retries, and another engine; the schedule, and its scan that was lost; a lost look; failures; who extends an authority; room, the hour's files, and whose turn it is; ends with access, approval and approver, paused or not; another workspace; a revocation, a push and a suspension during a look, each forced; all at once without deadlock; what is let go; the fifty), `tests/scan_races.rs` (row security on both tables), `native/apps/nv-control-plane/tests/assets_flow.rs` (`a_followed_repository_is_scanned_when_it_changes_and_only_while_it_may`, `a_look_notices_an_installation_that_is_suspended_or_gone`), `tests/synthetic_provider.rs` and `native/apps/nv-github-sim/tests/adapter.rs` (the two adapters), `native/slice/vertical-slice.cjs` (real processes: three deliveries of two moves out of order, a missed one, the plane killed between its answer and its look, and a schedule's scan), `test/watch-model.test.js` and `test/e2e/account-workspace.spec.js` (the owner's side). `native/slice/continuous-measure.cjs` measures it.

## ADR-124 — What a workspace records is followed from a cursor that loses nothing, and each result says what it changed

**Status:** Proposed on the NX-7 continuous-loop candidate, amending ADR-123 §9. Shown against the simulator, with the processes a deployment runs. Nothing of it is deployed.

**Context.** Scans now begin with nobody at the page, and the page learned of them by asking every fifteen seconds. The plane already writes one record of every decision it makes, in the transaction that makes it (`nv_asset_audit`). A stream that kept a record of its own would be a second truth, and one that sent records only as they were made would lose those made while a page was away. A record's time is no safe place to go on from either: it is taken before its transaction commits, so of two records the later can be seen first.

**Decision.**

1. **One record, read forward.** `GET /api/assets/v1/activity?after=<cursor>` answers what was recorded after a cursor, the oldest first, 200 at most, under the same owner's check as every other read. The newest page of the activity says where to follow from.
2. **A cursor steps past an instant only once nothing can be added to it.** A record's time is no earlier than its transaction's start, and a store's transaction is given three seconds in all; after five a record can no longer appear, unless the server is still committing one whose store has given it up. So the cursor moves over what is older than five seconds and older than the oldest transaction still writing, and stays before the rest, which is answered again, by the same id, until it has settled. A writer that does not end holds it back for a minute and no longer. That writer may be at work for another workspace, so a cursor says the second before, and not when it began. A cursor ahead of the clock, which was set back since, starts from the clock. Every record comes at least once. The page keeps one of each.
3. **The stream holds nothing.** `GET /api/assets/v1/activity/stream` is the server asking the plane that question every three seconds for one page, with that page's own cookie, and writing each answer as one event whose id is the next cursor. The browser gives the id back when it connects again, to this process or another. A stream ends after a quarter of an hour and goes on as a new one.
4. **Authority at every step.** The plane judges the session and names the workspace each time. One signed out, or whose owner owns it no more, is told and closed within a step, and there is no list of listeners that a record could be sent to by mistake. A session confirmed since goes on under another cookie: its stream is closed without a word, and the browser opens the next with the one it holds by then. A page says which workspace it shows, and a browser signed in to another one since is refused.
5. **Bounds.** An account holds as many streams as `NV_LIVE_CLIENTS_PER_REPO` allows, five unless set, and a process `NV_LIVE_CLIENTS_TOTAL`, a hundred. The next question waits until what was written has been taken, so a page holds one answer in memory; one that takes nothing for thirty seconds is dropped, and keeps its place until its connection is gone. A page more than a thousand records behind is told to read afresh. While the plane does not answer it is asked less and less often, fifteen seconds apart at most, and the page is told. Something is written every quarter of a minute, whatever happens, so a connection that has died is noticed at either end. A page out of view holds no stream, and a process that is stopping opens none.
6. **A result says what it changed.** As a scan is published, and in that transaction, the plane counts what the result holds, what it holds that the asset's result before it did not, and the reverse. A difference is called *new* or *no longer found* only where the two scans looked at the same things: both read everything, under the same rules and naming of credentials, with the same dependency lookups (advisories, licences, registries) and none left unanswered. The worker says of each source whether it was asked, of all there was to ask, and answered; a result from before it did is alike to none. Elsewhere it is said to be a difference between two results. Between two scans of one commit it is said to be no change in the code: what is known of it has changed. Findings holds each finding to the same: one that came from a source is called new, or no longer found, only against a scan that heard that source.
7. **The page says whether it is being told:** live, connecting, or not live and to be read again. It opens another stream, from the last message, when it has not been written to for three quarters of a minute, and it keeps what it shows through all of this: older records the reader opened, and a list whose read again failed. A page that cannot follow works as it did before, and Code Security goes on asking every fifteen seconds for what no record is written of, such as a look that found nothing new.

**Limits.** At least once, not once: a record of the last six seconds can come twice to a page that connects again. A record is on its way for up to three seconds before it is told. Each open page costs the plane one session check and two short reads every three seconds; past a few hundred pages, wake the streams from the write instead. A page is told of a thousand records since it was read, and then asks to be read again. A record whose commit takes more than a minute may be stepped over; reading the page again shows it. A cursor that stands still for more than five seconds says that somebody of the deployment is at a long write, to the second, and not who. A writer under another database role is not seen by the plane's: only the plane writes these records. Sites' readings are recorded and so are followed, and nothing else about a site is.

**Consequences.** No migration: what a result changed is kept beside its coverage, and results from before say nothing of it. A scan whose owner did not consent to a source now says so for licences and registries, as it did for advisories. A query string is read as text or a list of texts throughout the server: read as nested objects, one value could throw where it was made a string, in a handler that caught nothing, and end the process. A proxy in front must pass an event stream as it is written. Caddy, in the VPS profile, does so by its own documentation, and does not compress one marked `no-transform` as this is; it was not tried here.

**Held by tests:** `native/crates/nv-authority-pg/tests/assets.rs` (`activity_followed_from_a_cursor_loses_nothing`: more than an answer holds, a record that commits after a later one, a burst, another account; `a_record_that_commits_late_is_given_all_the_same`: a commit held open past the five seconds, a clock set back; and what results changed, alike and not) and `scan_races.rs` (`a_dependency_is_compared_only_with_a_scan_that_asked_its_source`), `native/apps/nv-control-plane/tests/assets_flow.rs` (over HTTP), `test/activity-stream.test.js` (once each, connected again, a silent plane, a session confirmed and one that ends, whatever a request may hold, bounds, a page that stops reading beside one that does not, a stream opened as the process stops), `test/activity-model.test.js` and `test/e2e/account-workspace.spec.js` (the page), and `native/slice/vertical-slice.cjs` with `follower.cjs` (two accounts following through the server while the plane is killed, one confirmed while it follows, compared with the database).

## ADR-125 — What is known of a dependency is judged again when it changes, from an operator's own file

**Status:** Proposed on the NX-7 continuous-loop candidate, beside ADR-114. Shown against made advisories only. Nothing of it is deployed, and no deployment file names a feed.

**Context.** A scan judges a repository's packages by what was known that day. An advisory published an hour later changed nothing until the code moved or a person asked. Scanning everything again each day would read every file of every repository to learn about a handful of names, and would ask a third party about each package again, under a consent that ADR-114 has an owner give for one purpose. Both sides of the question are already at hand: a scan keeps the inventory it listed, and an advisory is a public record that says which versions it is about.

**Decision.**

1. **One file, and nobody is asked.** `NV_ADVISORY_FEED_FILE` names a local file, `{"feed": …, "asOf": …, "advisories": […]}`, each advisory a record in the OSV schema. How it comes to be there, and from whom, is the operator's to decide and to answer for. The plane reads the file every fifteen seconds and fetches nothing. No package's name leaves the deployment, so no owner's consent is needed. Unset, which is the default, nothing is read and nothing is said.
2. **Taken whole or not at all.** At most 8 MiB and 10,000 records, 256 KiB each; what is kept, at most 20,000. One record that is not an advisory, or is there twice, and none of the file is taken, because what is missing would be missing from every judgement. A file older than the last one taken is not taken either, nor another of the same date, since nothing says which of the two is the later; one ahead of the clock is taken when its time has come. Why is kept and shown beside what was taken last, which stays.
3. **An advisory changes only by its database's word.** A record replaces the one kept only when its own `modified` is later, and ends only when it says it is `withdrawn`. One that a later file leaves out stays: a file cut short must not read as every weakness mended.
4. **The latest inventory is judged,** when the feed changed or when a scan brought another: once for each state of both whichever plane does it. One of each workspace has its turn before the second of any, and of one workspace the one longest without a judgement is first. A result that published no inventory does not take the one before it away; the page says which it is. No code is read, no scan is made and no question is sent. A repository that cannot be judged keeps what stood, is said to be judged as of before, and is tried again after a minute, twice as long each time after, about an hour at the most, and at once by a new feed; it holds up no other, and however many are due, the file is still looked at in its time. One its owner let go of is judged no more.
5. **Three answers.** *Affected*, where a lockfile or an exact requirement states a version the advisory names, by the schema's own evaluation. *May be affected*, and why it is not known: only a range is declared and an affected version is not below where it starts, or a version is written in a form whose order this code does not know. *Not affected* otherwise. A version is compared by its own ecosystem's order or not at all: Semantic Versioning for npm, Cargo and Go; plain numbers with dots for the rest, where a suffix such as `-jre`, `rc1` or `.Final` makes the answer the second one, unless the advisory lists that very version. What a lockfile states is said to be resolved by it, and what a manifest requires to be required: neither is seen installed or deployed, and the page says that too. The repository audit's own words follow the same rule since: a package that the engine places in its tier `installed`, which it reads of manifests and lockfiles, is told as *listed* for production. The tier keeps its name, for it is part of the pinned engine.
6. **What ended says why:** the advisory was withdrawn; it was corrected; the repository states the version another way now, exactly where only a range was or the reverse, which is no change of the advisory; a scan that read where the version was declared no longer finds it; or more was found than the 2,000 that are kept, and graver. An inventory is whole only where its scan says that every manifest and lockfile is in it. That is not whether the scan is complete: a complete one may have read a lockfile for the per-file rules alone, past the engine's 600 files, and one that left out a picture or a link may have every manifest. So the worker says it of the inventory by itself (`inventoryComplete`), and an inventory of before it did is not taken for whole. The engine counts a lockfile as read when it held its text, so the worker looks for one that does not give all it states: of a kind or a name it has no reader for (Bun's, uv's, PDM's, Deno's, Paket's, `pylock.toml` and its named forms, `requirements/base.txt` and the like, Gradle's file for each configuration); or one whose text gives no package, has a merge left in it, or is of a form that the engine's readers are known to leave a package out of (Limits). The worker sees that by the file itself on its way to the engine, whatever stands beside it; a file that is whole and names no package is no gap. What an inventory that is not whole leaves out may only not have been read, so it is judged on as it was last known; except what a manifest stated, where the inventory has something else of that very manifest and so did read it. What was thought, and from when to when, is kept.
7. **Beside the findings, not among them.** A finding belongs to a scan and its commit, and its history compares scans that looked at the same things (ADR-124 §6). So the Dependencies page shows this apart, says of each whether the scan's findings name it too, and says what brought it: a scan's inventory, or a change of the advisories with the code unread. Each judgement that changed something is one record of the workspace's activity, with how many matches of an advisory and a version began and how many there are no longer, and so reaches an open page within seconds (ADR-124). One that changed nothing is not recorded; a page that shows a judgement as due asks for it a few times. Code Security says how many advisories name a version, each once, and says so where that is not by the latest scan and the feed as it is now.

**Limits.** A feed says nothing of what it does not hold, and the page never calls a repository clean by it. Only packages the inventory lists are judged, and Uranus 3.0.0 leaves four things out of it that can hide an advisory: what is written in a form its readers of lockfiles do not know (an alias of Yarn's or of npm 6, listed by its other name or not at all; a key of Yarn's past 1,024 characters; one of pnpm's with a registry's host, or with peers before version 6; a category of Pipenv's with a name of its own; what a `go.mod` from before Go 1.17 needs without asking for it), where the page says that the inventory is not whole; a range whose start it does not read is not listed, which the page says: one that starts nowhere (`*`, `<2.0`), after a version (`>1.0`) or in more than one place (`^3.0 || ^4.0`), and every range of Maven, Gradle or NuGet; a range written on a pre-release is listed as its release (`^5.0.0-beta.3` as `5.0.0`), so an advisory fixed in that release is not shown for it; and one version stated in two places is listed as the first states it, so an installed version may hide a range beside it that reaches further, or a range make an installed one read as *may be*. All four need another engine, which the pin of 3.0.0 leaves to a candidate. What a lockfile of a kind without a reader installs is not judged at all, only what the manifests declare (readers for four of them, uv's, PDM's, `pylock.toml` and Bun's text one, are measured in a candidate, `docs/architecture/mission/URANUS_3.1.0_CANDIDATE.md`, and not adopted); and where a repository moves to such a lockfile, what the one before installed stands, marked as not read again, until its advisory is withdrawn or a lockfile is read again. A package that two manifests declare from the same release is known from the first, so where that one drops it and the other was not read, it is said to be gone. A match that is not kept, past the 2,000, is not remembered either where a later inventory leaves its version out. Names are compared without letter case, as the inventory does: two packages of npm whose names differ in it alone (`JSONStream`, `jsonstream`) are judged as one, which can name an advisory of the other. An answer to a page has room for about 3.5 MiB: beside a large inventory the gravest matches that fit are listed, and the page says of how many. Exploitation signals, severity vectors and reachability are not read. The software bill of materials stays what the scan found. An owner cannot yet decide about one of these as they can about a finding. The file is not signed: whoever may write it decides what is said, which is why it is the operator's. A feed for whole ecosystems, hundreds of thousands of records, is beyond the bounds; it needs a store and an import of its own.

**Consequences.** Migration 057 adds five tables and two columns of the audit, and the writer role's grants on them: the native statements have to be run again (NX0_RECONCILIATION 12.6). A plane starts only on the record of migrations it was built for, so the way back is a backup taken before it.

**Held by tests:** `native/crates/nv-manifests/src/tests.rs` (the matcher: bounds, pre-releases, unread forms, a range's reach, thousands of versions against tens of thousands), `native/crates/nv-authority-pg/tests/advisories.rs` (every kind of change and what it ends, each way an inventory is not whole, a lockfile that comes and goes, a result without an inventory, more than is kept, a feed refused, a record that cannot be read, two planes at once, another workspace) and `tests/scan_races.rs` (row security of the new tables), `native/apps/nv-control-plane/src/advisory_feed.rs` and `tests/advisory_feed.rs` (the file: taken once, broken, too large, early, gone; and one repository that cannot be judged among others), `test/scan-worker.test.js` (what the worker says of its inventory), `test/known-model.test.js`, `test/activity-model.test.js` and `test/e2e/account-workspace.spec.js` (the words and the page), and `native/slice/vertical-slice.cjs` with `advisory-change.cjs` (a file changed on disk under the running processes, seen on an open page, with no scan made).

**Addendum (NX-8): a feed says what it covers, and one is made from a public source.** Proposed on the NX-8 advisories candidate. Shown on made archives and local processes. Nothing of it is deployed, no archive was downloaded, and no deployment file names a feed or a source. Where this differs from the points above, this holds.

*Why.* A feed is silent of what it does not hold, and it did not say what that is. So an empty one, or one of another ecosystem, made "No advisory of the feed names a version in its inventory" a pass, and a record's result held though nobody would have heard of an advisory for its parts.

1. **The file has a second form,** which says where it is from and what it covers: `schema` (`nebulavisory.advisory-feed/2`), `feed`, `asOf`, `madeAt`, `source` (its id, what was left out of every record, and for each ecosystem the digest and size of what it was made from, how many records that held and how many about a package that was asked for could not be read), `covers` (for each ecosystem the packages, or all of it) and `advisories`. To cover a package is to hold every advisory that the source had of it at `asOf`. The form is closed as the first is. A file of the first form is still read: what it names is told, and no package is known to have been compared by it.
2. **Order.** Of two files of the second form the one of the later (`asOf`, `madeAt`) is the newer, so a wider choice from one snapshot is taken. `asOf` is the oldest of the archives. So one that is not made any more makes the whole feed old, and an ecosystem that is new to a deployment is taken once its archive is later than the feed that is there: slower than it could be, and never a pass by what is not known. The first form keeps its rules.
3. **What is not covered is not known.** A judgement keeps which of the inventory's packages the feed does not cover. The check of a scan's packages is still claimed once for each scan. That the feed covers all of them is one of the things a pass rests on, beside the feed being read and being recent. So it is not known while one is left out, and says how many of how many. A later feed that covers them lets it hold with no other scan, a narrower one takes that back, and each change stays in its history. A record's result goes by the same rule, part by part. A part that is not covered is not a part that nobody could be heard of, such as a compiler: a pass on it does not stand by itself.
4. **Of what a feed covers its silence is an answer.** An advisory of the same source that it leaves out names the package no more: it was corrected, or taken back without a word. By point 3 above it would have stood for ever, since a file that holds only the packages of a deployment has no place for a record that names another now. One that was changed after the feed's own `asOf` is no such silence: that date is the oldest of its archives, and part of the feed may not have known of it yet. What another source stated, or is about a package that is not covered, stays as before, and each match is told as the word of whoever stated it last. A feed that says what it covers is never refused for what is kept from the ones before it. Where both would be too much, what its source stated and it does not goes first, unless it stands in a repository or is about a part of a record.
5. **The program makes the file, when an operator asks.** `nv-control-plane advisories packages` prints what a deployment names, by name alone. `nv-control-plane advisories import` reads OSV.dev's export, or a folder with a copy of it. It reads the whole archive and makes the choice here, so nobody is told which packages are used. What serves never fetches anything, and an argument that the program does not know stops it. What arrives is data from elsewhere: `https` alone, no redirect, no address from a record; 1 GiB for an archive, 8 MiB for a record of it and 8 GiB for all of them unpacked; 256 MiB for the records about what was asked for; 30 seconds of silence and 30 minutes in all. The reader of ZIP is strict: where anything of an archive does not hold together, none of it is taken. A record that names a package that was asked for and cannot be read leaves that package not covered, and is told of. Each archive is compared with what the last feed was made from. One of fewer than half the records is refused, since its silence would take the advisories away, unless the operator says that it is right (`--fewer`). Without a last feed the run ends, unless the operator says that this is the first (`--first`). The plane's own reader reads the new file before it takes the place of the old one, and a run that fails leaves the old one as it was.
6. **No owner can stop it for the others.** What a deployment names is what its owners write into lockfiles and records, so it is somebody else's word too. The packages stand in turns: the first of every workspace, then the second of each, and of a workspace its inventories before its records. A package waits as long as it is heavy: its place in that order and what its advisories take of a feed count alike. They are taken so until 10,000 advisories, 8 MiB or 50,000 packages are full. The rest is left out, not covered, and told of by name. A name that no registry takes is not asked for, and no workspace can name a whole ecosystem.
7. **Who sees what.** The list of what is covered is made of what every workspace names. No read of an owner's reaches it, by row security, and the file's folder is the plane's alone (DEPLOY_VPS.md). Each is told of their own packages, and of the source and digests of their own ecosystems' snapshots. The Dependencies page names the databases whose words the advisories are, and their licences. The figures count a package that was compared: where none of a repository's was, its row and the card say so, and give no nought.

*Limits.* A feed knows what its source knew at `asOf`, and nothing later. The export is not signed: the digest that is kept is of what arrived, and TLS vouches for the host alone. That one's own package is covered says that somebody here named it, which an owner who names a package without using it could learn; of an ecosystem that is covered whole it says nothing. The databases overlap: one weakness may have a record in two of them, and each is told, with the other among its names where its database says so. A file holds 10,000 advisories in 8 MiB, so npm cannot be covered whole. Many workspaces together can still name more than fits: then each has its first packages covered, and the rest of all of them, and any package with very many advisories, is not known. The Node.js runtime is never covered by this source, which has some of its advisories and not all, so no result that rests on the runtime holds by such a feed alone. A package that nobody named when the feed was made is not covered until the next one. What an ended match was of is kept with it, and nothing takes it away. That an archive is whole is known by the last feed's count alone, so whoever says `--first` vouches for the first. Every import is another file, and has every repository judged again. `details`, `references` and `credits` are left out of a record, so that the packages of a deployment fit: nothing here reads them. Nothing is scheduled, and a feed more than a week old passes nothing.

*Measured,* on made records and an unoptimised build, on a machine of four cores that did other work as well. An archive of as many records as npm's is said to have (234,090, in 144 MB, 412 MB unpacked) was read and 2,000 packages were chosen from it in 42 seconds, with 66 MiB of memory at the most. The feed held 3,760 advisories in 2.0 MB. To take a feed of 2,000 advisories that covers 1,000 packages took PostgreSQL 17 and the plane 0.3 seconds. One of the most there may be, 10,000 and 50,000, took 1.9 to 2.5 seconds where all of it was new, of the three that a plane gives a transaction, and 1.3 to 2.0 with an optimised build; the same again a day later took half. A machine much slower than this one could not take the largest. It would say so in its log at each look, nothing would pass, and the deployment would need a shorter list. To list what 120 repositories of 5,000 packages each name took 6 seconds, and 5 with an optimised build. The command has 60 for it: within the two that the plane gives a statement it ended from 80 repositories on. To judge an inventory of 5,000 packages by it took a second, whether they were covered or not, and to read that judgement a quarter of one. How large the real archives are, and that their answer says when they were made, was not looked up.

*Instead of what.* Asking OSV's interface about each package tells a third party what is used, and needs each owner's consent (ADR-114). Keeping all of a database is hundreds of thousands of records that nobody asks about. A service that fetches by itself gives what serves a way out, and a clock that is the operator's. A second claim for each comparison needs a constraint of 058 dropped, and has two rows for one check of one scan. A claim that came to *unknown* could never pass later, since what a check came to is written once. Taking a package that is not covered for one that nobody could be heard of has its pass stand by itself, which is the fault. A library for ZIP brings a dozen crates; the reader here is one file, and `miniz_oxide` with `adler2` unpacks for it.

*Consequences.* Migration 059 adds two tables and four columns, and the writer role's grants on the two and DELETE on `nv_advisories`: the native statements have to be run again (NX0_RECONCILIATION 12.6). After it, what passed by a feed of the first form is not known to hold until one of the second is taken. That is as it should be: nobody had said that those packages were looked at. A result that was claimed before it goes on naming the feed it was first compared with, since a claim is written once.

**Second addendum (NX-9): a feed speaks to each workspace of its own, and an archive is whole by its source's own list.** Proposed on the NX-9 closure candidate. Shown on made data and local processes. Nothing of it is deployed, no archive was downloaded, and no deployment file names a feed or a source. Where this differs from the points above, this holds.

*Why.* A feed is made for what somebody here names, so what is in it says something of whoever named it, and four things told that on. An owner who named a package that they had only guessed was told at once whether the feed covers it, which it did where another workspace had named it. An advisory that had named a version here, and was corrected to name packages of others alone, was told on in its new words, with its new severity and its withdrawal. An answer about an advisory took longer the more versions of others it named. And where there was no room for all, that a package had a place said that somebody had it at an earlier turn. Nor did anything here know whether an archive was whole. One with a little more than half its records was taken, and its silence for the rest ended what stood.

1. **A feed is made for a list, and the deployment knows whose each name in it is.** `advisories packages` gives out a list with an id: each package that a workspace names, at its turn there, the first of every workspace, then the second of each. One that several name is there once for each of them. Which workspace had which stays in the database, for the service alone: for the last 20 lists, each for 30 days, and for the one that the feed was made for. What is printed does not say it. The file says which list it is for, and one for a list that is not known here is not taken.
2. **It speaks to a workspace only of what that one had in the list,** or of an ecosystem that it has whole, which is public. A package that is named after the list was given out waits for the next feed, whoever else had it by then. A package stands at its workspace's own turn, and as many places further as its advisories take of a feed. Where there is no room for all, a feed ends before a place: what stands at one place is all in it or all out, and what stands after it is out for everybody. What a package takes, with its advisories, is counted for every workspace that has it, though the file has it once. Counted once for all of them, the end came later where another workspace had a name that was guessed, and so told it. As it is, the end says how much is named here in all, and not what. The price is room: a feed holds as many packages of ten workspaces that use the same ones as of ten that use different ones.
3. **What a workspace was told is kept with it,** in the words that it was told in: the advisory's text, severity and date, whose word it is, and which of the workspace's own packages it was about. The service writes that where it judges, and nothing else does. A later text takes its place, and the one before is kept with when it was told. Where an advisory is corrected to name packages of others alone, the match ends, and what was told stays as it was. What the advisory says since, and whether the feed still has it, is told no more: only that its source says nothing of it here. Between a feed and the judgement by it, not even that is known, and it is said that something is still to be compared.
4. **An owner's pages read nothing of the feed.** By row security its eight tables (the lists and their names, the advisories, their packages, what is covered, the archives, what those lack, the states that were taken) are the service's alone, whatever the statement. Dependencies, Assurance, the Overview and Neural read what their own workspace was told. So what others use is no part of an answer's text, of its length or status, or of the work that it is. Nor is it left to PostgreSQL whether to plan a statement of such a read again each time: it goes by how much of a table every workspace has, and beside a large one that took a millisecond more. Each is planned once for a connection, and those of the Findings and Activity pages each time, by the filters that are asked for. Planned once, it is not known how little one workspace has, and to read a table or an index whole may seem as cheap as a part of it. So an index is used wherever there is one, and a lookup is priced as one in memory and not on a disk. What the pages read of each table is then the same beside 40 workspaces as beside 80, but for what is less than one pass through what those have.
   What the feed was made from is told as well, and of when, so that a reader can judge its silence. Of that too a workspace is told only its own: the sources that had something of the repository's packages, and the oldest of their dates. That the feed has another source, another ecosystem or an old archive says what others use. So the feed's own date is told to nobody, and a result grows old by the sources of what it rests on. Before that, an archive of an ecosystem that somebody else used, and that stood still, took the results of everybody back.
5. **An archive is whole where the source's own list of its records says so.** OSV.dev publishes one beside each archive, `modified_id.csv`: when each record was last changed, and its id. Every record that is listed has to be in the archive, no older than it is listed, and every one in the archive has to be listed. The archive is whole up to just before the oldest change that it lacks, and that is its date. Where that is more than a week before its own, it was cut, and the run ends. Without a list, or with a record that its list does not have, what there is is told and nothing is covered by it. What both lost alike neither tells. So an archive with fewer records than the last one by more than one in a hundred is refused, where it was half, and so is an older one. The copy of Node's list (point 6) is held to the same. None of them may be dated ahead of the clock, and neither the program nor the plane takes a feed with one that is: until that date every right one would be older.
   The list says when a record was changed last, and not since when it is there. So of one that is listed, was changed within the week, and is not in the archive as it is listed, it is not known by the two whether that is new or was lost. The feed names every such record, and of when the text is that is there, if there is any (`lacks`). That is the source's own, and says nothing of anybody here. How many are not there at all is told to the operator and beside every judgement, and nobody is told that there are none. A folder's date is given by hand, and where the latest change in its list is more than a week before that, the run says so.
   What was lost speaks to whoever was told of it, and to nobody else. A judgement holds what the archives lack beside what its own workspace was told. Where that is a later text than there is now, or there is none, a match goes on for that workspace and none begins, no earlier text is heard, and what the record is about is not covered, until the archive has it again or the list no more. So a match does not end as corrected by it, and a result that failed does not pass again. The same holds where the archive and its list have both gone back to an earlier text, if this one names a package that the workspace had in the list and that the feed has a place for, be that another one than the match is of. If it names none of those, it is in the feed for somebody else's sake, and to say so would tell of them: then the match ends as silent. The operator is told of every record that went back. To every other workspace the archive is all that there is.
   What the last feed had is no part of this. It had a record since somebody here had named its package. It was the memory of what was lost twice, and each time it told: an owner who guessed a name was shown the lost record, or was told that the package is not covered; and one whose record was corrected and then lost could see whether somebody here has the package that it names now. And it forgot. Where a run left an ecosystem out, or could not read the record once, the next one took what was lost for corrected, and a result that had failed passed.
   Each archive that the operator names is read, also where nobody here names a package of its ecosystem. A record about packages of two ecosystems is in the archives of both, which are made at different hours, and the latest text of it speaks for both, whatever that one names. When the second was read only where somebody used its ecosystem, an owner who used npm alone was told a later text, or of a new record, where another workspace used PyPI, and else not. What this costs is a whole archive in every run for each ecosystem that is named, used or not, and that one of them that is not right ends the run for all.
   A record that the last feed had about a package that is asked for, and that names nothing that is asked for by now, has been corrected, and the operator is told how many those are. One that has no entry for a package, or only for packages of ecosystems that are not known here, does not say what it is about: it leaves all of its archive's ecosystem not covered, as any other that cannot be read leaves what it names, and with it what an earlier text of the record names, in whichever archive that is. That lasts as long as the archive of that package's ecosystem, or its list, still has the record. The list of an ecosystem has the last word on it: once npm's has the record no more, it is over for npm, whatever the later text leaves open. One about a repository's commits alone is about no package. Of two texts of one record that were changed in the same second, the texts themselves decide which is heard, and not which of the two names something that is asked for.
6. **A feed may have several sources, and each answers for its own.** The silence of one ends only what that one stated. The second is a copy of Node's own list of its releases, which an operator hands in (`--node`). A release that is marked there as a security release names every earlier one of its line, as ones that may be affected: which release the fault came with the list does not say. It covers nothing, ever: 26.15.1 of 17 December 2026 mended CVE-2026-143945, which every earlier release of 26 has, and is not marked. So the runtime is still one of which nothing is known by a feed, and what is known of it is told. A match whose source has nothing of it any more, though it covers the package, ends as silent, and not as corrected: a record may leave a source's export because it was withdrawn, and nobody here can tell.
   What is kept of a source is its word in the feed that is there, and nothing of one before. A file of the first form is the operator's own word to everybody. It stands beside what a source states of the same record, and neither takes the other's place. Of the two the later text is told, and the source's only to whoever had its package in the list. One that is dated ahead of the clock is told only where there is no other: a wrong date of the operator's would else keep every right word out until it comes. Where a source has taken back what an owner was told by it, an earlier text of the operator's is heard of each package that the source covers, whether or not it covers the others, and is from then on the word on the whole record. When there was one text of a record for all, a guessed package was answered by the operator's file where nobody had it, and not at all where somebody had.
7. **The form is `nebulavisory.advisory-feed/3`.** It has the list's id and the place that it ends before, and of each source what it was made from, the digest of its list, and which packages it has every advisory of and which only some (`covers`, `partly`), and which records its list has and its archives lack, 20,000 at the most, each with when the text was changed that is there (`lacks`), which is left out where there is none. A file of the second form is read no more, since it says to everybody what it covers: the same command makes it again. One of the first form is read as before. It covers nothing, and what it says is its operator's word to everybody.

*Limits.* That there are others is still felt. More workspaces make for an earlier end of a feed, and for more turns before each has its own again, though none waits for all of another's. That says how much there is, and not what. An operator sees every name, by design. What was told before migration 060 stays told: a text is taken over only where something of the workspace's own was judged by that very text, and else the id alone, until the next judgement. The form of the source's list was read in its documentation, and no real one was fetched. A feed's own date is that of its oldest archive that is whole, and the plane takes no feed of an earlier one: so an archive that stands still keeps every later feed from being taken, whether or not anybody uses its ecosystem, until an operator makes one without it. What an archive and its list lost alike shows from one record in a hundred on, and not below. An owner who was never told of a record has no word that it was lost. If they use its package in a version that it does not name, and move to one that it does while it is lost, they are told that the package is covered, as everybody is, and hear of the record once the archive has it again. So is one who was told of it for one package and takes another that it names. And one who was told by the newer archive of another ecosystem, which the next run leaves out, goes on with the match, but is told that the package is covered, and nothing of another version that the record names. A feed names 20,000 records that its archives lack, and past that the run ends. What the archives are compared with, for their date and how many records they have, is the last feed alone: where that one was made without an ecosystem, or without Node's list, and an older copy is handed in the next time, the program makes a feed that the plane, which keeps every date, does not take. Of the records about what is asked for, 256 MiB are held at once. Past that the package that weighs most is left out, and told as not covered: that too says how much is named here in all. The feed says nothing of that package, and not that it has a part: a record about it is there only where it names something else that is asked for, which may be another workspace's. A text is heard of a package only where its own source has something of that package for the workspace, and not where another source has. After each new feed every repository of the deployment is due, and which of them comes next is asked over all of them: 2,000 took 0.2 seconds in a build that is not optimised, 10,000 took 1.2 and at times more than the three that a plane has, and 30,000 never ended. Then nothing is judged, and it is told to everybody that something is still to be compared. A deployment of that size has to ask for a few of each workspace first. Nobody here reads the notices of Node's project, which are prose. And how long an answer takes was compared, and is not proven to be constant.

*Measured* on 28 December 2026, over HTTP, by an unoptimised build on PostgreSQL 17, on a machine of four cores that did little else. Two worlds: beside the workspace that asks, one that uses 10,000 private packages with an advisory of each, and one that uses a single public one. Each question was asked in three rounds of 70 pairs, now the one world first and now the other. What was allowed was written down before: the middle times no further apart than a fifth of the longer, or a millisecond, and of a hundred pairs of times the one longer in fifty, give or take twenty. Nothing counts before an answer that is two milliseconds late was found out by the same measure, and it was (15, 13 and 16 of a hundred). At first an advisory that nobody has here was told apart (74, 66 and 72 of a hundred, 6.0 against 4.8 ms, beside 300 packages); four statements were planned each time in the one world and once in the other. Since that is mended: its packages 52, 53 and 53 of a hundred (6.8 against 6.6 ms), its own advisory 50, 51 and 54 (22.0 and 21.6), an advisory of the other's 46, 44 and 40 (4.3 and 4.4), its earlier results 42, 47 and 46 (8.7 and 9.2), the Overview's figures 40, 43 and 47 (16.9 and 17.6). In one world, an advisory that the other workspace has and one that nobody has: 46, 50 and 44 (4.3 and 4.4).
   A clock on a busy machine shows little, so what the database goes through is counted as well. With 40 and then with 80 more workspaces beside it, no page of an owner goes through 80 rows more of any table. That found statements which went through what all workspaces have: the results, their records and the repositories. They now read a workspace's own by its keys.
   Nor may a few rows of others be gone through where the policy of a table runs its function for each. On 29 December a slower machine, the one that checks each pull request, told a workspace's own advisory apart (71, 71 and 70 of a hundred, 22.0 against 21.6 ms). Where a table has a handful of rows, to read all of it seems as cheap as to look one up, and `nv_asset_scope` ran some sixteen times more for each answer, for rows of the other's grants, repositories and inventories. Now each such lookup names the workspace, which is compared before the function runs, and in what an `EXISTS` asks about it is named by the question's own parameter: PostgreSQL may hash that whole table, and then compares with another table's column only afterwards. For each page of an owner, for a record that is handed in, and where a connection is verified again or ended, the function is asked about no row of another workspace. That is tested without the indexes, so that it holds whichever way is planned, and the others have a row in each table whose policy runs it: at first they had none in eleven of them, and the answers kept from other services, which the page of a repository's packages reads, went by unnoticed. Nor did the one that asks follow a repository, so the list of what is followed did as well. The same question is at 46 to 58 of a hundred since, in three runs of three rounds. What was left is that one of two short plans may be chosen where the tables are that small, and that showed as well, later the same day: 70, 72 and 73 of a hundred, 12.4 against 12.0 ms. Statistics are of the rows of all workspaces together, so a build that somebody else had signed changed which lookup two statements of an investigation began with. The answer was the same, and took 0.2 ms more of the database here in the one world. In both the order is written down now, and that each question is asked of one advisory or one repository at a time, where PostgreSQL might read all that the workspace has once and for all (`OFFSET 0`). The difference is within 0.05 ms either way (0.03 less and 0.04 more, over 2,400 answers each), and as many rows of results, doubts and standings are read beside no other build, beside one and beside forty, which is tested without a clock. That explains half of what that machine saw. In the same run it held the figures of a posture further apart than here as well (69, 72 and 63), of which no statement costs more in either world. A new table keeps to one or the other: a policy that asks once for a statement (054), or lookups that name the workspace.
   Plans that are made once cost a large workspace nothing on most pages (two owners of 50 repositories, 3,000 results, 60,000 findings and 26,451 events each). They cost it two: the list of findings, and that of events. By one plan for all questions the list of events went through every event of the workspace, and ran into the two seconds that a statement has. Both lists are planned by what they ask for, and the events take 9 to 14 ms. And an investigation of an advisory about fifty packages, over 2,000 repositories with a build of fifty parts each, took nine to eleven seconds: a name that is worked out in the statement (`split_part`) is not taken to an index before the table's policy is asked, so every part of every build was gone through for each package. Worked out first, it takes less than one second. That is tested by the parts that are read.
   A repository of 5,000 packages that 9,000 advisories name was never judged in the three seconds that a plane has, while other work kept the machine busy. What names its packages was looked up again for each hundred records, 7.0 seconds in the server alone. Looked up once, and the records read by their ids, that is 0.24 seconds. With 25 such repositories of one owner beside ten ordinary ones of ten others, the ten were judged within five seconds of a new feed in each of three runs, and all 35 in 122 seconds in the one that was watched for so long. Before, none of the ten was in 390 seconds.

*Instead of what.* To leave out of an answer what is of others, where it is told, has every page of the future do it again, and the work of the answer says it still. A feed for each workspace is as many runs over every archive as there are workspaces. To say nothing where a package is not covered has a pass stand where nobody looked. An answer that always takes as long as the slowest makes every page slow, and says nothing once one is slower. To hold every advisory of every ecosystem says nothing of anybody, and is what an operator has who covers one whole; npm does not fit.

*Consequences.* Migration 060 adds seven tables, columns on five and row security on three that had none, has the texts of an advisory be kept by whose they are, and changes the writer role's grants: the native statements have to be run again (NX0_RECONCILIATION 12.6). It removes no row, and takes back what the judgements before it said was covered, and of what date, since both were everybody's. After it nothing is covered until a feed of the third form is taken, and until then no result holds that rests on one. An owner who names another package waits for the next feed to hear of it, where they heard at once if somebody else had it.

**Held by tests:** `native/crates/nv-authority-pg/tests/two_tenants.rs` (each story lived through in two worlds that differ in what another workspace has, everything that is told compared word for word, the operator's own file before and after a source's, an owner's pages with the right to the feed's tables taken away, how each statement of them is planned, the rows of each table that a page goes through, beside few and beside many, that no policy's function is asked about a row of others, and the newest events of a workspace that has thousands), `native/apps/nv-control-plane/tests/two_worlds.rs` (the same over HTTP: status, headers, length, text, pages, refusals, an access that ended, and how long each takes), `tests/advisories.rs` (lists, turns and cuts, texts before, the eight tables under an owner's scope, sources apart, what one of them lacks, and the time that a feed has to be taken in), `native/apps/nv-control-plane/src/advisory_index.rs`, `node_releases.rs` and `tests/advisory_import.rs` (an archive against its list in both directions, without one, cut, with less by more than one in a hundred, ahead of the clock, and Node's list), `tests/advisory_worlds.rs` (from the archives to an owner's page and result: what was lost, for whoever was told of it and for whoever guesses, also through a run that left it out; an archive that went back with its list; a later text that does not say what it is about, and the list that has it no more; the operator's own file beside a source, also with a wrong date; a withdrawal still to come; and an ecosystem that others use), and `native/slice/advisory-change.cjs` (the whole way by the program and under the running processes).

## ADR-126 — A new database is made by one baseline, and one that exists goes on as it began

**Status:** Proposed on the NX-7 candidate. Tried on local databases of made rows, on PostgreSQL 16 and 17. No deployed database was touched.

**Context.** A new database ran 55 files, and some of them only take back what an earlier one made. To know what a table is, one had to read up to six of them. The deployed database has the first 42 on its record and is still to be brought forward, so none of the 55 may change or go.

**Decision.**

1. **One file makes what 001 to 055 leave**: `db/migrations/baseline/055_baseline.sql`. Each table stands there once, whole, with its keys, checks, indexes and rules beside it. It adds nothing and leaves nothing out: every one of its 91 tables is still named by some program, so none is retired here. A table that nobody writes leaves in a migration of its own, after a backup.
2. **Two lineages, and a database is of one of them for good.** Its own record says which: 001 to 055 and on, or `055_baseline` and on. What follows, from 056, is the same files for both, in the same order, and the newest id is the same. A new migration is written once, numbered after the last, and runs on both.
3. **The runner chooses, and nobody tells it.** With nothing on the record and nothing in the schema, the baseline. With a record, the files of its lineage. No existing database is given the baseline, and no record is rewritten to look like the other.
4. **It refuses what it does not know**, and applies nothing: a schema that holds a table, a function or a type and has no record (what an extension brought does not count); a record that stands in another schema of the search path than the one tables are made in, or things of ours there, which a new record would hide; a record that is half of each lineage; a file changed since; one missing; one this build does not have. A release from before the baseline refuses a database the baseline made, as it refuses any that is ahead of it. The backup that has to be there before a migration asks the same question in the same words, so what the runner takes for new can be backed up as empty.
5. **The plane accepts exactly two records**, by their digests, where it accepted one.
6. **There is one baseline.** Another, later, would need this file kept for the databases it made, and a decision of its own.

**What differs, and only this.** Migration 034 notes that it ended the sessions of before it. A new database had none, so the baseline writes no such note, and the first event of identity is number 1 there and not 2. Where several tables refer to one, three tables have those references made in another order (`nv_code_scans`, `nv_governance_policies`, `nv_governance_policy_versions`): deleting such a row does the same either way, since those that changed places do the same, and only which of them a refusal names can differ. Inside a table the unique and foreign keys are in one order. The server's own bookkeeping of column versions (`pg_attver`, since the minor releases of November 2026) is left out of the comparison: it counts, and no statement sets it.

**Measured.** 0 differences between the two catalogs: 378 relations, 1,745 columns, 1,001 constraints, and the indexes, the order of each table's keys, sequences, functions, triggers, policies, views, types, owners and rights with them. A new database takes 0.3 s where it took 0.4; the longest statement is 0.26 s, and the server allows 10. The baseline is 160 KB, the 55 files 253.

**Instead of:** a dump as it comes from `pg_dump`, which is twice as long, names one schema and one owner, and is read by nobody; starting again from 001, which no plane and no backup would recognise; and marking existing databases as if they had been made this way, which would be a false record.

**Consequences.** An operator who compares two databases by their records (moving a host, trying a restore) sees `055_baseline` first in one made new. A backup keeps its lineage. The numbered files stay for as long as a database that 001 began may be brought forward. Tests that fill a database before its schema now make the schema first.

**Held by tests:** `test/migrations-baseline-postgres.test.js` (one catalog at 055 and at the newest, with a change of each kind shown to be seen; the served roles stand the same and 19 statements come to the same, another tenant's rows unseen; a working day of scans and findings upgraded from 042 and taken by the other; two first runs at once, one cut off, each refusal above, the fence against a plane at work, a schema of another name, and the backup's word on each database that is refused or taken for new), `test/alpha-db-cli.test.js` (a backup taken when a first run had only begun is restored), `test/migrations-postgres.test.js` (every numbered file on a server) and `test/migrations-upgrade-postgres.test.js` (from 042), `native/crates/nv-authority-pg/tests/scan_races.rs` (both digests worked out from the files, and the plane held to each), and by which lineage the rest runs on: the server's PostgreSQL programs and the whole slice on the baseline, the native tests on the numbered files, or, with `NV_TEST_LINEAGE=baseline`, on it.

## ADR-127 — An earlier result is asked about again when something it rests on changes

**Status:** Proposed on the NX-7 candidate, in the place of the method NX-6 tried on made events (NX6_GENESIS 7). Shown on local processes, with this repository as the first subject and an advisory made for it. Nothing of it is deployed.

**Context.** On 21 December our own checks passed on Node 26.15.0, four days after a public advisory had named it. Nothing was wrong with the checks. What was missing was somebody who asks, when an advisory comes, which earlier passes it touches. The same holds for a customer's scan: its answer is of one commit, by one set of rules, resting on packages, a policy and an access that all go on changing after it. A page that goes on showing such a pass as a pass says something that is not known.

**Decision.**

1. **What a check came to is one thing, and what may be said of it now another.** The first is written once, with its evidence, and nothing changes it: the store's role holds no right to. The second is decided again when a fact changes, and is one of four: *current*, what it came to stands; *stale*, something it rests on is known to have changed, so it is to be checked again; *requalifying*, it is being checked again; *unknown*, nothing is known to have changed, and yet it cannot be said that it holds. A pass that went stale passed then, and is never shown as a pass now. It does not become a failure either.
2. **A claim rests on named parts, and only a change of those recalls it.** The core's own tests do not fall because the server's runtime did. A claim that rests on nothing it names is not taken, since nobody could ever ask about it again.
3. **A build is four questions, never one:** what is declared, what that was resolved to, what is installed, and what was seen deployed. A part that nobody looked at is written as not observed, with why, and what rests on it is not known. Nothing is taken from one layer for another: the version of a package that a lockfile states is what was resolved, and is not said to be installed or deployed, which no scan sees.
4. **Evidence comes from two places.** Each scan that succeeds makes claims by itself: that nothing grave is in the code of its commit, which it passes only if it read everything; that it found nothing grave about a package or its licence, which says as well whether it asked anybody about advisories, and passes only if it listed every package; and, where there is a feed, that no advisory of it names a version in the inventory. The three are apart because a grave finding about a package is no fault of the code, and a feed that does not have it must not make it look like none. And an owner may add a *qualification record*, one JSON document (`nebulavisory.qualification/1`, 32 KiB at most): the parts of one build, and what was checked of it, resting on which. It is kept as it came, once however often it is added, and is its author's word: this service made none of those checks. So the page never tells a pass by a record as one by a scan: it *holds as stated*, and is not green. A failure *failed as stated*, and is red as any other, for its author says that something is wrong. The sentence begins with "The record says", also where the record names this service's own engine. A repository says how many of those that hold, or failed, did so as stated, and is marked as well only where every result that holds is of a scan. No record can make a claim under a scan's own key (`scan.`), and the answer names the record as the evidence of each. `scripts/qualification-record.js` writes one of this repository from its checkout.
5. **Seventeen reasons, and those that apply are told, the gravest first, forty at the most:** the access ended, or the connection it goes by is suspended or has to be proven again; an advisory names a version; a part was seen at another version since; the branch moved on, which GitHub's last answer says, whoever asked and whatever became of the scan that followed; other rules are in force; the policy was taken back; the advisory that made it fail is gone; it is older than it may be; a push says that the branch moved, and nobody has looked yet, which is its sender's word and so makes a result not known, never recalled; the default branch is another one now, and nobody has looked there yet; an advisory may name a version; a part was not observed; for five minutes, or ever, no plane has said by which rules it scans; there is no feed of advisories, or no plane has read it for five minutes, or it is older than a week; and the feed does not say that it covers something the result rests on (ADR-125, addendum). The last four are said only of what would be heard of there, and the one before them only of what names this service's engine, a record among them. Only a pass rests on any of the five: what failed stands, whoever is silent. A version is told with where it was read: resolved, declared, or only where a declared range starts, and to commit a lockfile is the next step of that last one alone.
6. **The decision reads facts, not events.** What it needs is read in one place, as it is now: the feed and its judgement (ADR-125), the newest version seen of each part, the branch, the rules in force, the policies taken back, the clock, the access. So the order in which things came, or how often, cannot matter, and a lost event is not a lost change. NX-6's method replayed events, and one that was missing left it unable to say. No model is asked, and the same facts give the same answer. Where the branch is, is kept as of when GitHub was asked and not of when its answer was written down, and an answer to an older question changes nothing. So a push that came in between is not lost in it: whatever was received since, and names another commit, leaves the branch open, in whatever order it came and whatever became of the watch it came for. The rules in force are one row of the database, so that every process holds claims to the same: the plane started last says them, says them again each minute, and one that still runs takes them over when it has been silent for three. That is before anything falls for want of a plane that is there. Where none does, the row that is left is no word of now after five: a pass by it is neither read nor decided to stand. Every plane says the rules that its deployment names, one that takes no scan too: to say that any are in force would have what others passed by stand again.
7. **The newest result of a check is the one that is asked about,** by when it was observed and not by when it arrived. An older one that is replaced keeps the reasons it had and names the newer. So the way from a claim to the change, and from the old evidence to the new, stays readable. Of two observed at one moment neither is the later: of two results the worse one is asked about, and two versions of one part make each other doubtful. A package is one part however two records spell it, by its own ecosystem's rule for names, and its version is one with or without a leading `v`. Of anything else, a tree or a tool, name and version are as they are written.
8. **Asked again only when a fact differs.** Every five seconds the plane compares each repository's facts, as one line, with those its claims were last asked with, and asks again where they differ or where a claim has just aged. It reads its own database and nobody else. Whatever is said otherwise than before is one record of the workspace's activity (ADR-124), also where a result only became not known, or is in doubt for another reason, so an open page hears of it within seconds. One repository of each workspace is asked about in turn, so nobody waits for another's many. After five seconds what is due is listed anew, whatever is left of the round. One review reads the newest claim of each check and a thousand others at the most, so a repository with more that was never asked about takes several, and nothing of it is said to stand until the last. One that cannot be asked about is left for a minute, then two, and up to about an hour, and holds up no other.
9. **What was not asked about is not said to stand.** A reader's answer makes the same comparison itself. Where a fact differs, for a second or because the asking fails, a claim that stood is told as being asked about, and never as one that holds. So neither a slow loop nor one that is not running makes an old answer look new. The pass that no advisory names an inventory needs one thing more, that the feed which came last was compared with it. From the moment a feed is taken, or a newer inventory is there, until then, it is told as being asked about, just as the Dependencies page says that a newer scan or feed is not judged yet. That is no change of the claim: seconds of waiting are neither written among what became of it nor told as a recall. After five minutes they are, as nobody comparing them. Nor is what was said of the packages before told in that time as what is so, where it is the word of that feed or of an older inventory: neither what a newer scan took the place of, nor a reason that is over, nor that no advisory names a version any more. What failed and stands is told. A latest list with nothing in it waits for no comparison. And where the packages were never compared, so that there is no result to say it, the repository itself says so for as long as that lasts, and is not marked as well. An answer about all repositories leaves out what each result rests on, what became of it and what the build is made of, and says so by whom that is told: the repository's own address, which the page reads when it is opened and again whenever anything else is said of its results.
10. **Checking again is as far as an owner allowed.** Where the rules changed and the owner has pushes followed (ADR-123), the repository is looked at now and its commit scanned again, within every bound a look has. For everything else the page says what to do next. Nothing is repaired, moved or stopped by itself.

**Limits.** An advisory names a version. Whether the fault can be reached or was used is another question, which nothing here answers, and the page says so. A runtime is found only where the operator's feed names it as the record does, `node` of `npm`: how Node's own advisories are brought into that form is the operator's to see to. What is deployed is known only as far as somebody looks and writes it down; there is no collector. A branch that nobody follows is known to have moved only once it is looked at, so each result says of which commit it is. Pushes are kept for 90 days, and a result is fresh for 30. What a scan found about its packages is of the day it ran: an advisory published since is told by a feed, or by the next scan. An open page hears at once of what fell, but of a first result that passes only when it reads again. A feed that no plane has read for five minutes, because it is gone, broken or refused, is taken for one that nobody reads, and not before, and so are rules that no plane has said for five minutes: a plane reads the one four times a minute and says the other once, so one that was missed is no silence. For so long a pass by the feed taken last, or by the rules said last, is still said to hold. A range that names no version to begin from is in no inventory (ADR-125), and so in no claim. Two builds of one repository that hold the same part at two versions make each other's results doubtful: a repository is one subject here. An advisory of the feed that this build cannot read leaves the repositories that rest on what it names unasked, and nothing of them is said to hold until it can. A repository keeps 500 records for good, and none is taken away; they may claim 200 different checks; of both, half is for records that were signed (the second addendum); a record names 200 parts and 50 claims, and a claim rests on 50 parts at the most. A policy taken back stays so: another version is what comes after it.

**Measured** on one machine, with made rows. The comparison over 2,000 repositories with 200,000 claims takes 60 to 90 ms, and 3 to 7 ms for one. A plane gives a statement two seconds and a transaction three. Within that, in a build that is not optimised, the largest review there can be, 200 checks that rest on 50 parts each and are all recalled at once, takes 0.8 to 0.9 s, and reading it 0.2 s (NX-9, on a machine busy with other work: 1.0 s in the middle of twenty runs and 2.1 s at the most). A repository of 500 records, 25,000 claims and 100,000 parts, none of it asked about so far, takes 27 reviews of 0.07 to 0.2 s, and reading it 0.2 to 0.3 s. The answer about all repositories finds the newest result of each check in an index: of ten that hold 25,100 claims each it visits two rows for a check, and takes 2 ms where reading them all took 650. One workspace reads one such answer at a time and has four callers in line at the most, so that it does not take the places others are served from. With real processes, from the feed's file in place to the earlier result recalled took 14.3 s, and to the open page 15.4 s, most of it waiting for the next look at the file, which is every fifteen seconds.

**Judged by others.** 81 cases with 199 results were written from the requirement's words by authors who had not seen this code, and each answer was given by two judges who worked apart. The first set, 27 long cases, found nothing. Because it had missed a fault that we then found ourselves, a second set of 54 short ones was made. The code of that day said three of its 81 results wrongly: one recalled for nothing, two said to be unknown that stood. None was said to hold that did not. All 199 are said as judged now. One of the three was settled by the judges against our first reading, and the code was changed, not the case. Authors and judges were model agents and no people.

**Instead of:** marking the earlier result itself, which loses that it passed; recalling everything at once when anything changes, which is what a rerun of all does and which nobody reads for long; and asking a model what a change touches, which cannot be asked the same thing twice.

**Consequences.** Migration 058 adds nine tables, three columns of the audit, one of the feed's row and an index of the pushes, and the writer role's grants on the tables: the native statements have to be run again (NX0_RECONCILIATION 12.6). It writes down once, from each repository's last scan, where that found the branch, where GitHub was not asked since. From then on every request for a scan keeps GitHub's answer with the repository too, so the pages that show where a branch is know it from there as well. Six of the nine are only added to. Eight are under row security; the ninth is the one row that says which rules the deployment holds its scans to, and is of no workspace. A plane starts only on the record of migrations it was built for, so the way back is a backup taken before it. NX-6's `recallClaim` stays as the record of that experiment and is used by no route.

**Held by tests:** `native/crates/nv-authority/src/assurance/tests.rs` (the decision, each reason, and that no order of them matters), `native/crates/nv-authority-pg/src/assurance_record.rs` (a record read whole or not at all), `native/crates/nv-authority-pg/tests/assurance.rs` (the incident; a correction and a withdrawal; a feed missing, old, unread and unreadable, one that changes more often than it is asked about, and what is told while one is still to be compared, or never was; a version seen elsewhere; a policy and time; a scan's own claims, also from a part of an inventory and before it is judged, and what it found of its packages; what the migration takes from the last scan; a part told with all of its layers; a scan that ended early, and a connection that is suspended; whose rules are in force; what could not be asked again; every change told; spellings and one moment; every order of arrival; workspaces apart and in turn; what is bounded and never rewritten; reviews at once; and, with the two seconds for a statement and three for a transaction that a plane has, the largest review and a backlog of 25,000 claims), `tests/assurance_held_out.rs` (the cases judged by others), `tests/watch.rs` (other rules have a commit read again, a push that nobody looked after, and a branch known as of when it was asked for) and `tests/scan_races.rs` (row security), `native/apps/nv-control-plane/tests/assurance.rs` (one that cannot be asked about holds up no other, a round that ends in its time, and the rules that a plane without workers says), `test/assurance-model.test.js` and `test/e2e/account-workspace.spec.js` (the words and the page), `test/qualification-record.test.js`, and `native/slice/assurance.cjs` (all of it with real processes, the plane killed in between).

### Addendum, 27 December 2026: a record that is made from a build

**Status:** Proposed on the NX-8 candidate. Made and worked out again on one machine from a real archive of this repository. No workflow makes one yet.

**Context.** The first record of this repository was typed: a person said what passed, and it named no archive. A typed pass cannot be looked into, and nothing kept it from being of another commit than the build that went out.

**Decision.**

1. **An outcome is what a report shows, or it is not claimed.** `scripts/qualification-record.js --archive` takes a check's outcome from the runner's own report: the program matrix's for the server, Playwright's for the workspace's pages. The report has to name this archive by its digest, and to come to its own hash where it has one, which is of everything but when the run was and how long it took. A file that cannot be read whole, that was changed, or that is of another archive is no report. Its check is then not claimed, since the newest word on a check takes the place of what was said before, and nobody checked anything; the record says beside that file why nothing is taken from it. A report that is one, but does not name everything that the commit has to run, makes the outcome *unknown*, and the result says what is missing or was skipped. What failed is a failure, however much ran, and of several runs of one test the worst counts. The core's tests leave no report that is read here, so a build's record does not claim them.
2. **A record has one moment.** Its results are ordered by it, so the reports in it end within a day of each other. One that is older is named and left out, and can have a record of its own: dated by the newest beside it, an old pass would take the place of a failure that was seen in between.
3. **Somebody's word stays possible, in a record of its own.** Each result of such a record says that it was typed, and it is under another policy (`release-gate` 1) than what the reports of a build show (`release-gate` 2). So an owner can take the one back and keep the other. The record of a build takes no typed word.
4. **The archive is held to the commit, file by file.** What is hashed, listed and unpacked is one copy of it. One file that differs, is missing or is extra, and there is no record. So the way from an outcome to the source is: the report names the archive, and the archive holds the files of the commit.
5. **The four layers are four places.** *Declared* is package.json and the Dockerfile. *Resolved* is the lockfiles, the pinned image, the bill of materials and what it names, and the runtime that the checks ran on. *Installed* is only what was read inside a built image, by running it without a network, within a time and with bounds, and only if every source file in it is the commit's; an archive of sources has nothing installed. *Deployed* is what somebody saw, or nobody. What was not read is said to be not observed, with why. The runtime of the checks was called installed until now, also where nothing was built; it is *resolved* in both kinds of record.
6. **What belongs to one build recalls no other's.** The digests of the archive, the reports, the bill of materials and the image are parts of the record, and no result rests on them. The lockfiles are what results rest on now: with another one, other packages were tested.
7. **It is worked out again.** `--verify` makes the record once more from the same files and names every difference. It also says what no file shows: who made it, and when, if no report says so.
8. **Beside the record stands an in-toto Statement** (v1), with the archive as its subject and the record in its predicate. It is not signed and says so. Who wrote it (authenticity), whether anybody allowed a release (authorization), whether what it says is so (truth) and how the archive was built (provenance) are four questions, and it answers none of them for another. It claims no SLSA level and reaches none (Build L0): SLSA asks how a package was built, and this says what was checked of it.
9. **The service adds the one thing that it knows by itself:** whether a scan of its own was of the commit that the record names, in that repository. It is asked for when the record is read, and needs no index of its own: 1.5 ms for a repository of 2,190 scans, 30 ms for forty of them at once (87,600 scans, PostgreSQL 17, four cores with other work on them). It makes no outcome surer: a pass still *holds as stated*, and is not green.
10. **No record is kept in this repository,** and the command writes none into the checkout. A record names its commit, so no commit can hold its own.

**Limits.** A report that somebody changed together with its hash is believed: nothing here is signed. That a run was of the archive it names is the word of whoever started it. An image is asked by its own Node, so an image made to lie would; only its id is Docker's word. Its source files are held to the commit. The programs and the pages that were built into it are not: nothing in it says of which source those were built. The record says how many there are and what all of them come to, and shows the digest of the native program beside the one that the bill of materials names. What the image holds outside of the folder it starts in is looked at by nobody, and the record says so. The commit is known by the ids that git gives, which are SHA-1. A record made in a pull request's CI names the merge commit that GitHub made for it, which no scan here reads.

**Shown** on 27 December 2026 on one machine, of this repository at commit `a737acce`: an archive of 2,431 files that `scripts/package-release.js` made, the whole program matrix (504 programs), every page test of the workspace in Chromium (69, 4 of them for one device alone), a bill of materials, and an image built by `deploy/genesis/Dockerfile`. The record held 27 parts and 3 results: the server's programs and the pages passed, as their reports show, and what is deployed is *unknown*. The service read the record, kept it, and told both passes as holding as stated; after a scan of that commit it told that too. It was worked out again from the same files without a difference. One byte changed in the archive, in the bill of materials, in either report, in the image (a source file, its native program, a package), in the record or in its statement: each was refused or named. An archive packed again with one byte of one source file changed gave no record. A made advisory on the runtime of the checks put both passes in doubt. An earlier try with parts of both reports gave *unknown* for each, with what was missing.

That was before a feed had to say what it covers (ADR-125, its addendum). With both in one tree the same record was read again. Under a feed that names no source, and under one that covers packages and not Node.js, as an import from OSV.dev does, both passes are told as *not known*, and the runtime as what is missing. Under a feed that covers all of npm both hold, and the made advisory puts both in doubt.

**Instead of:** SLSA's own provenance, which would have to say how the archive was built and by whom, and which a local build cannot say so that anybody should believe it; in-toto's `test-result`, which has no word for *not known*; a signature, which names the holder of a key and not whether what is signed is so, and which needs a key that this repository does not keep; the release decision of the public alpha (`src/public-alpha-qualification.js`), which rests on hosted and manual evidence and is another question.

**Held by tests:** `test/qualification-record.test.js` (every reason for an unknown outcome, from the runners' own reports; the archive, the bill of materials and the image held to the commit; each change named when it is worked out again; the statement's words; the command), `native/crates/nv-authority-pg/tests/assurance.rs` (`the_commit_of_a_record_is_told_as_scanned_here_or_not`), `test/assurance-model.test.js` and `test/e2e/account-workspace.spec.js` (the words beside a record).

### Second addendum, 28 December 2026: a record that its builder signed

**Status:** Proposed on the NX-9 candidate. Shown on local processes with keys that were made for a test and thrown away. No deployment names a builder, no workflow signs, and no key is kept here.

**Context.** Whoever makes a report makes its checksum. So the hash that a report comes to, and the archive that it names, prove nothing against somebody who controls both. And a record that a person typed looked like one that the build made, since whoever may press "Add a record" could have been its author. What was missing is a root that is not in the hands of whoever writes the report.

**Who may do what.**

| Who | What they can do | What they cannot |
| --- | --- | --- |
| A runner that is taken over, which has the key or may use it | Sign whatever it likes for the repositories of that key, until the key is taken back. This is the limit of a signature, and nothing here sees it | Speak for another repository; claim a check of this service (`scan.`), or have its green mark; keep what was received since the moment as of which the key is taken back |
| Somebody who can hand in a record: whoever controls the report and its checksum | State things that nobody signed, and so say of a signed pass that it failed later. Hand in an envelope that they have. Keep one back, and then nobody here knows of it | Have anything told as signed. Put what nobody signed in the place of what somebody did, unless it is later and says worse. Put a signed failure in doubt. Undo, for a signed result, what a signed record saw of a part. Use up the room that signed records have |
| Somebody who can write the file of trusted builders, or put another in its place | Everything here but one thing: that file is the root | Give back a key that was taken back. Root alone may write the file, and one that its group or everybody may write is not taken. Who owns it, and who may write to the folders above it, is not looked at |
| Somebody who has an old envelope | Hand it in again: it is one record, and nothing changes | Have it take the place of a newer one, use it for another repository, or have it taken for the first time once its key's time is over |
| Somebody who has an old key, or a stolen one | Sign by it | Be believed. After its end nothing is received by it. After a theft nothing is that comes later than the moment as of which it was taken back, however it is dated |
| Another workspace | Hand in a copy of somebody else's envelope | Learn whether that key is trusted here for others: "not known" and "not for this repository" are one answer |
| Whoever stands in between | Lose a request, or break it | Change a byte of what is signed |

**Decision.**

1. **Two established forms, and nothing of our own around the record.** The envelope is DSSE's: a payload, its type, and one to five signatures over the two together, each with its length before it. The payload is an in-toto Statement (v1) of two subjects, the archive by its SHA-256 and the source by its commit. Its predicate is ours: the repository, and the record as it was. An owner hands it in where a record is handed in, in its place. What those two specifications do not name is passed over, as both ask. What is ours is closed.
2. **The root is the operator's own file,** `NV_PROVENANCE_TRUST_FILE`: public keys, each with a name for people, the repositories that it may speak for, from when until when, and since when it is taken back and why. Whoever hands a record in cannot write it. A repository stands there by GitHub's number, because its name can be another's tomorrow. The file is read as the feed of advisories is: every fifteen seconds, whole or not at all. One with a private key in it is refused by that name. Without one no signature counts, and an envelope is refused for that. At each look the plane compares its file with the one in force. Where they differ it hands its own in again, and the log says that another file was in force. **A key that a file took back stays taken back,** as of the earliest moment that any file named, whatever a later file says of it. The rest of such a file is taken, and the log names the key by its id. So an old file, on another machine or put back by mistake, gives no stolen key back. One that names the key no more gives it nothing either: such a key speaks at no time, and what it signed before counts no longer, until a file names it again. Whoever took a key back by mistake makes a new one.
3. **First whose it is, then what it says.** The plane verifies with `ring`, by Ed25519, by ECDSA on P-256 with SHA-256 or by ECDSA on P-384 with SHA-384, and the key's own form says which of the three. The id beside a signature is a hint. It can only say whose the signature was meant to be. A key's id here is the SHA-256 of the key, worked out here. The bytes that are read are the bytes that were verified, and none of them is read before. One signature that counts is enough, and the answer says what each of the others is worth nothing for.
4. **Time is this service's own.** A signature counts where the envelope was received while its key was trusted, by the database's clock. What the statement says of its own time orders results as before. It has to lie in the key's time as well, and extends nothing. So an envelope that is dated back after a theft gets nothing, and one that was received long before stays.
5. **What is said twice has to agree.** The repository's number with the repository that it is handed in for, the archive with the record's, the commit with the record's. Each that differs is refused with its own reason.
6. **What does not verify is refused, and not kept as something less.** Whoever wants a plain statement hands in the record itself.
7. **What was received is kept as it came,** in the workspace's own rows: the envelope, and each signature that counted, with its key, the signer's name and the moment. Beside it stands whether it counts now. That is looked at again with every review of the repository. A review is due when the signers of that repository are others than before, or when nobody has read the file for five minutes. A file that changes nothing for a repository has nobody ask about it again, and so does one that gives its builder a repository of somebody else. The keys themselves, and for which repositories they are, are read by the service's own work alone: they would tell one workspace of another.
8. **Three levels that look different.** A check that this service made holds, and is green. A record that a trusted builder signed *holds, signed by* that builder's name, with a mark of its own that is neither green nor a severity. A record that nobody signed *holds as stated*. The first page, the investigation and the list of parts keep the three apart, and no figure of what holds adds one to another without saying so. What failed, and what stands again, is counted whoever says so.
9. **An eighteenth reason: the signature does not count now.** It stands after the policy that was taken back. A pass by such a signature is *not known* to hold. It does not fall back to "as stated", since it was taken for its signature. A failure stays one, for no key makes it better, and is told as stated. One whose signer the file names no more is heard over an earlier signed pass too, as any that nobody signed is. One by a key that was taken back is not, since it may be a thief's: wherever that key signed, and unless somebody else signed the same text. And what does not count takes the place of no failure, neither a pass nor an *unknown* by a key that was taken back: a thief chooses the word, and would else have hidden a failure for good. While nobody reads the file this is not so (point 10): what is above a failure then may count again in a minute.
10. **What nobody signed can only make it worse.** Where a counted signature claims a check, a result that nobody signed takes its place only if it is of a later time and says worse: a failure is worse than what is not known, and that is worse than a pass. It is then told as stated. One that says as good or better, or is not later, is refused, and passed over where it was there before. So whoever may hand a record in can hide no signed failure, and what was seen to fail after a signed pass is still heard. Only a later signed result takes that back. When the key is taken back, or a file names it no more, the check may be stated again. While nobody reads the file it may not, since a signature that counts for nothing then can count again in a minute. What a record saw of a part, signed or not, can put a signed pass in doubt. A signed result that failed, or is not known, is put in doubt by signed records alone. No other can take away a doubt that a signed record made. A doubt that only an unsigned record made can go by an unsigned one: whoever may state the one may state the other, and nothing signed is lost by either. What a key saw that is taken back is heard in none of this, nor in the list of parts, nor in which advisory an investigation follows: a thief could else take a doubt from a pass, or hide a failure behind one. Their own failure takes the place of no other either, since it could be of another version of a part, or good for a day alone, and then read as one to check again. The price is that a failure which such a key told rightly gives way to an earlier one of somebody else's, even where that one is in doubt by now. And what nobody signed uses up no room of what somebody did: a repository keeps 250 records of each kind, and the records of each kind may claim 100 checks. Those are the bounds of before, divided: twice as much did not fit the time that a transaction has. A record that is stated first and handed in signed later is two records, one of each kind, since what was signed is another text.
11. **A result that was replaced can come back.** Which result of a check is asked about goes by the signatures that count now. So when a stolen key is taken back, the earlier word of another key has its place again. That was not possible before: what was replaced stayed so.
12. **The same text is one record,** however it is wrapped, and whoever signs it. Another trusted key's signature is added to it, and it keeps the moment at which each was first received.
13. **The script signs where it is asked to.** `scripts/qualification-record.js --sign` writes the envelope beside the record, by a key that it is given, and prints that key's id. It makes no key. `--verify … --key` holds an envelope to a public key.

**What a signature proves** is who said this, and that nobody changed it since. It does not prove that it is so. It does not prove how the archive was built, and no SLSA level is claimed: Build L1 asks for provenance of the build, and this is a word about checks. It proves nothing of what is deployed, which is not known here as before, signed or not.

**Limits.** A runner that is taken over signs lies, and they are told by its builder's name until somebody finds out. A theft that nobody noticed is told as nothing. The operator has to say since when, and may be wrong. Until the key is taken back, a thief can fill the room that signed records have, and no record is taken away again. The packages that their records name keep turns in the list that a feed is made for, so that others may find no place in it: those are then told as not covered. What nobody hands in is not missed: there is no list of the records that there should be. Of results that nobody signed the newest is asked about: somebody can state a failure over a signed pass, and somebody else after that that it is not known. An owner can take back the policy of a record, and then a signed failure of it is told as to check again. If several planes run, each needs the same file. Where two differ, both hand theirs in at each look and both logs say so, and the one that looked last counts: a builder that only one file names is trusted by turns, and a key that either takes back is taken back for both. Whether the file belongs to root, and who may write to the folders above it, the operator has to see to: neither is looked at. A key is replaced by adding another. None of the three kinds of key is safe from a quantum computer that could break elliptic curves. P-384 is there for those whose rules allow no smaller curve. ML-DSA is not, because `ring` does not verify it. It can be added without touching what was signed before, since a key says its own kind. A signature is told by the name that its key had when it was received. One file names 1,000 keys at the most, a key is for 100 repositories and a repository has 20 keys. To find those of a repository, handing in an envelope goes through every key that is kept, which takes 0.6 ms for 1,000: an index of the repositories is not used under row security, because PostgreSQL does not hold its comparison to be leakproof. Envelopes are opened beside the threads that answer requests, one at a time. The costliest, five signatures by nobody that are each tried with twenty keys of P-384, takes 80 ms, and another that is handed in meanwhile waits for it. For up to fifteen seconds after a key is taken back an envelope by it is still taken, and what it then holds is recalled within seconds after that. For five minutes after the file is gone, what was trusted last is.

**Shown** on 28 December 2026 with the plane, the server and a browser on one machine. While no builder was named, an envelope was refused. 12.0 s after the file was put in place the same envelope was taken, and the open page said "Holds, signed by Slice builder". A record with one changed byte was refused, and so was one that nobody signed. The key was then taken back as of half an hour before: 8.6 s later the result was recalled, and 10.8 s later the open page said "Not known" and why. Most of that is the wait for the next look at the file.

**Measured** on the same machine with other work on it, in a build that is not optimised, with made rows: a repository with 500 records of 50 checks each, half of them with five signatures on every record, all by keys that are then taken back at once. Weighing the 1,250 signatures and asking about the 50 results took 0.2 to 0.8 s in one review, and reading the repository's page 0.2 to 1.0 s, while other work took all of the machine. Which result of a check is asked about is found in an index as before, and a repository with nothing signed costs little more than it did: 730 blocks and 2.2 ms for 50 checks with 25,000 claims, where it was 522 and 1.6, since a failure is looked for beside the newest. Whose signature a record has is found in an index too. So a page reads none of the 10,000 signatures that other workspaces were given for it.

**Not read here:** a Sigstore bundle, a certificate, or an entry of a transparency log. Those would free the operator of handing out keys, and would show a signature that its owner did not make. They need a root outside of this deployment, which has to be fetched and renewed, an identity service that names the builder (OIDC), and calls to others. Each of them is the owner's decision, and none was made. The envelope and the statement are the ones that such a bundle would hold, so what is signed now need not change for it.

**Instead of:** believing a checksum, which its maker makes; a shared secret, by which whoever checks could also sign; the owner's own list of keys, since the owner is the one who hands the record in; a signature over the record in a form of our own, for which nobody else has a program; keeping what does not verify with a warning beside it, which is read as nearly signed.

**Read for it:** in-toto's Attestation Framework (v1: Statement, Envelope, DigestSet), from its own documents; SLSA 1.2, "Software attestations" and "Verifying artifacts"; DSSE's encoding from the documentation of Sigstore's protobuf types and of a Rust implementation. DSSE's own `protocol.md` is on GitHub alone and was not opened. Its encoding was held to OpenSSL's signatures over bytes that were put together by hand.

**Consequences.** Migration 061 adds one row that says when the operator's file was last read, three tables under row security, a column on two that are there and an index of the signed claims, and the writer role's grants: the native statements have to be run again (NX0_RECONCILIATION 12.6). No row changes, and every record that is there stays one that nobody signed. The account server takes 64 KiB on that one route, and 32 KiB on every other as before.

**Held by tests:** `native/apps/nv-control-plane/tests/provenance.rs`, over HTTP and named for who tries what (whoever controls the report and its checksum; a byte changed on the way; a record handed in for something else; a stolen key, an old one; an envelope again; what nobody signed over what somebody did; the file gone, broken, and back; two planes with two files; whom the operator trusts for others; no part in the repository; the largest there may be; what OpenSSL signed), `src/envelope.rs` and `src/provenance.rs` beside it (the encoding, the hint, several signatures, a file read whole or not at all), `native/crates/nv-authority/src/provenance.rs` and `src/assurance/tests.rs` (a key's time, and the reason's place), `native/crates/nv-authority-pg/tests/provenance.rs` (a pass and a failure whose signature ends, nobody reading the file, what nobody signed, another key's word that comes back, the file changed while an envelope is judged, a part that somebody signed for, the room of each kind, a key that stays taken back, who is asked about again, two workspaces, as many records and signatures as there may be weighed in time), `tests/two_tenants.rs` and the plane's `tests/two_worlds.rs` (what a workspace learns of another's signed records, and that its pages read none of their rows), `tests/scan_races.rs` (row security), `test/qualification-record.test.js` (signing and holding to a key), `test/assurance-model.test.js` and `test/e2e/account-workspace.spec.js` (the three levels beside each other), and `native/slice/assurance.cjs` (the whole way with real processes, and a key that is taken back while they run).

## ADR-128 — Where a workspace stands is counted in one place, at one moment, and each figure leads to what it counts

**Status:** Proposed on the NX-8 candidate. Shown on local processes and on made data. Nothing of it is deployed.

**Context.** The first page put its figures together in the browser, out of four answers, each of its own moment. To show three numbers it read every open finding of the workspace. It could not say what had changed, nothing on it spoke of packages or of earlier results, and a repository whose last scan had failed looked much like one that was well. What an owner asks first is something else: what is open and how grave it would be, what changed, what was not read, what can still be relied on, and where to begin.

**Decision.**

1. **One answer, of one moment.** `GET /api/code-security/v1/posture` counts everything in one snapshot of the database, under the owner's scope and row security, and says as of when. Two figures of it never speak of different moments. It is bounded, and where a bound was met it says so.
2. **Every figure has a contract:** what it counts, from where, out of what, of which time, how fresh it is, and what it does not say (`docs/reference/METRIC_CONTRACTS.md`). The page shows a short form of it, which stands in the contract word for word, and a test compares the two.
3. **A figure of what stands is a way in.** What is open leads to the list that it counts, narrowed to the same, and that list is as long as the figure says. The others lead to the page that tells of them, for the repository that the figures are of. What changed has no list of its own, and leads to the scans in Activity. The days and the repository are in the address, as every other page keeps what it is narrowed to: a reload, a bookmark or a link that somebody sends opens the same.
4. **There is no score.** How grave a finding would be, how sure the engine is, what somebody decided, how much was read and how old the answer is are five things. Nothing adds them up. Repositories and sites are not made one risk.
5. **The five are not drawn alike,** so that a colour alone never says anything, and one colour never says two of them. A severity is a shape of its own, a diamond, a triangle or a circle, in its tone (`SeverityMark`). A state is a sign: a check, a cross, an alert, a dash, a ring (`StatusMark`). What is not confirmed, or not known, is striped (`ShareBar`). Age is a clock, in ink. What people decided is counted, in ink. The pages use the same few parts for the same few things, and their colours are named once, in `apps/web/src/styles/workspace.css`.
6. **Not known is not nought.** A repository without a result has no figure, a day without one has no bar, and a feed that nobody took is said to be missing. A finding that is gone from a later result is *no longer found*, never *repaired*: nobody here knows. What a record states and nobody here checked never wears the mark of what was checked.
7. **What changed is told only between two results that can be compared,** as the later one kept it when it was published (ADR-124): both read whole, by the same rules, with credentials named by the same key, with the same sources asked and each of them answering in full. Every other result is counted as not compared, and a first one as a first.
8. **Where to begin is an order and not a number,** always the same, with the reason in words beside each line: critical findings that are confirmed; then whatever keeps the figures from being of now, such as an access that ended, a scan that did not finish or a repository that is followed no more; then what others say of what is in use, and earlier results that no longer stand; then what else is open, the gravest first.
9. **The other pages begin the same way.** Code review, Dependencies, Assurance and Activity each say in a sentence where things stand, and then what asks for something. On Dependencies and Assurance a bar of all there is comes between the two, and it is also the filter. What still stands, or is a step on the way, is counted and opened on request. The record of what happened stays whole: every line of it is one press away, and what was refused, allowed and only recorded stay three things.
10. **It is drawn without a chart library,** out of boxes whose sizes are the figures. Each chart has a table that says the same, and nothing has to move for it to be read.

**Limits.** A figure is as good as the results it is counted from: a result that read a part counts for that part. What an earlier result had found in the rest is then neither open nor no longer found, and the row says how much was read and that the rest is not counted. Results of a time before they kept what they changed are among those not compared. By which day a finding is past due is what its repository's latest result says. The kinds of change are told of the latest 500 results that changed something, as far as those hold 50,000 findings together. Whether a finding is new or came back, and since when one that is near its day has been known, is searched for in every result before it, as far as 250,000 looks of each kind; what is past that is counted among those with no day known, or said to be left out. Whether earlier results still stand is told of 50 repositories. A list that came cut is read whole for the one repository that it is narrowed to. The page follows the activity while it is open (ADR-124), and reads again when something is recorded; between two such moments it says of which moment it is. Asking about an earlier result, or comparing packages with the feed, is recorded only where it changes something: while either is still to come the page asks again by itself, four times at the most.

**Measured** on 26 December 2026, on one machine of four cores with everything on it, by a build of the plane that is not optimised, PostgreSQL 17 and headless Chromium 158. Fifty repositories with sixty results each over 89 days and twenty findings in each result, beside another workspace of the same size. The budgets were written down before anything was timed. Of 40 calls each, through the server, half took at most, and 95 of 100: the answer for 7 days 180 and 203 ms, for 30 days 236 and 254 ms (budget: 500), for 90 days 274 and 289 ms, and for 90 days of one repository 43 and 47 ms. The first figures stand on the page, with nothing in the browser's store, after 374 and 427 ms, where the page before needed 695 and 785; with the store filled, 300 and 320 where it needed 578 and 767. What is read for it went from 1.64 MB to 0.16 MB. Nothing on the page moves while it loads (a layout shift of 0; 0.6 before). Other days are drawn 303 and 341 ms after the press (budget: 500), of which the browser works 57 and 83 ms (budget: 100). The script that a signed-in page loads grew by 11.9 KB compressed (budget: 20), its style by 1 KB. The machine itself is not steady: the same figure came out up to a quarter higher in other runs of the same day, and the page before was measured in one of them.

Four things were found by measuring and put right. A result keeps a long document, and taking four values out of it one by one opened it each time; it is now opened once. The newest result of each repository was looked for with every document that ever was in hand; it is now found in the index first. Months of history were gone through for every finding again; they are gone through once, or as far as a bound. And the right to each repository was looked for by going through all of them, for each one: a workspace that had just selected 200 got no answer. The Findings page is read by these same steps. In the store alone, one call each, in seconds, with what the store before this change took for the findings:

| Repositories, results of each, findings of each | Figures, 7 to 90 days | Findings | Findings, before |
|---|---|---|---|
| 1, 2,400 (every hour for 100 days), 200 | 0.7 to 1.0 | 0.4 | no answer |
| 1, 60, 5,000, all of them new in each | 0.6 | 1.4 | 1.8 |
| 200, 90, 20 | 0.6 to 0.7 | 0.7 | 1.2 |
| 1,000, 20, 20 | 1.1 to 1.2 | 1.3 | no answer |

A statement is given two seconds and an answer three. What is left grows with the history: each reading of the findings counts how often each was found. To keep the first day and the count beside a finding when a result is published is the next step here. It needs a migration, a right and a change of how a result is published, and is not part of this.

**Instead of:** a table of daily counts, which is a second truth that has to be put right whenever a decision runs out, an access ends or a repository is given up, and which nothing measured so far asks for; a chart library, whose weight is many times that of what is drawn here; one number for the security of a workspace, which hides what it is made of; and counting in the browser, which has to read everything to say little.

**Consequences.** No migration, and no new right of any role: the writer role reads these tables already. One route more for the owner's session, a read, bound to its workspace like the others. The answers of the routes that were there are what they were, with one field more: the answer about earlier results says of each repository whether it is in the figures (`counted`), so that the Assurance page counts the repositories that this one does and tells of the others apart. This answer waits for a place in the same line as those about earlier results. Of that line half is kept for a workspace that has nothing under way, so that two that ask often keep no third one out.

**Held by tests:** `native/crates/nv-authority-pg/tests/posture.rs` (every figure against one worked out from its definition by going through all results; decisions that ran out, repositories given up, another workspace; the bounds, and a long history answered in the time a plane has), `native/apps/nv-control-plane/tests/assets_flow.rs` (the route: whose, which days, which repository), `test/posture-model.test.js` (an answer read whole or not at all, the order of what to look at, the words, and the contracts beside the page that says them), `test/standing-model.test.js`, `test/known-model.test.js`, `test/dependencies-model.test.js`, `test/assurance-model.test.js` and `test/activity-model.test.js` (the parts of the other pages), `test/e2e/account-workspace.spec.js` (the pages at each width, by keyboard, in both themes, with full, partial, failed, missing and foreign data), and `native/slice/overview.cjs` (a signed push, an advisory that comes and is withdrawn, and the end of an access, each seen on a page left open and held to what the other pages are given).

## ADR-129 — One question is followed through the records it touches, at any moment, and says what it does not know

**Status:** Proposed on the NX-8 candidate. Shown on local processes and on made data. Nothing of it is deployed.

**Context.** Neural drew what one repository's records say of each other. What an owner asks when an advisory comes out crosses pages and repositories: which versions does it name here, which earlier results did it put in doubt, which did it not touch, what became of them, and which record says so. For a finding: which scans have it, by which way, what was decided, and what rests on those scans. Each page held a piece of the answer, as it is now.

**Decision.**

1. **One answer to one question.** `GET /api/code-security/v1/investigation` starts at an advisory (of the workspace, or of one repository) or at a finding. It tells the records that it touches, how they are joined, from when until when, how far each part was read, and what is not known (`nv.investigation/1`). It is one snapshot under the owner's scope and row security, and a page reads it whole or not at all. Whose it is is asked before anything of it is read. What is of another workspace, and what is of nobody, get the same answer: not found. So does an advisory that nothing of the workspace is joined to, whether or not the feed has it: a feed is made for the packages that somebody here names, so that it has one says something of others. Two databases may each have a record of one weakness, and name other versions by it. Asked for by an id that several go by, the first that names or named something here is followed, or else the first that is joined to it in another way, and the others that are joined to it are told beside it. Joined to the workspace is one that names or named a version here, that names a part of a record, that a finding here cites for a package that it names, or that an earlier answer had as a reason. That a finding cites a name is not enough: a record about somebody else's package may go by it as well, and then only that name is told, as of one that the feed does not have. One that is asked for by its own id is the one that is followed, wherever it had anything to do with what was asked about. Nor does the time of an answer say what others use: to look through the earlier answers is what takes long, and it is done once for all that go by the id, and as well where the feed has none.
2. **It is told by the functions that the other pages are told by.** What it says of a match, of a result and of a finding is what Dependencies, Assurance and Findings say, so a node of the graph can be held to its own page.
3. **The page says first what it comes to,** in a sentence or two; then the records behind that as a list, a map or a timeline. They are one state: what is chosen, narrowed or looked at is the same in all three, and is in the address, so that a reload, a bookmark or a link that somebody sends opens the same.
4. **A relation says how two records are joined, and nothing more.** Observed is a field of a record that names the other, and the record is named beside it. Inferred is a rule, drawn dashed, and the rule is said: that a scan's result was put in doubt by this version is one, since its reason says a package and a version and names no other record. What an advisory may name, because only a range is declared or a version cannot be read, is joined by that word and not by the one for what it names. A relation that ended and began again is told once for each time. "How it is joined to" gives the fewest recorded relations between two records, step by step. An advisory names a version: whether a fault can be reached is said nowhere, and the page says that once.
5. **What can be relied on looks different from what was recorded.** A result and an answer about one stand in a chip; a severity is a shape; a relation is a line. An answer that a record states and nobody here checked never wears the mark of what was checked. A result that no reason of its own ever joined to the advisory is told apart from those that it put in doubt.
6. **A moment shows what was so then.** It is worked out from when each record and relation began and ended, at the instants at which something changed and at no others. What is not kept as it was, such as the wording of an advisory, or what an answer does not tell of then, is said beside the moment. That a finding was found, and that it names an advisory, is dated by the scan that says so, and not by the first that had it. Two moments are compared as begun, ended and changed from what to what; what came and went in between is counted too.
7. **Everything keeps its place.** A repository owns rows of the map, and a record keeps the row it was given while newer answers come; what ended leaves its place empty. The page follows the activity, reads once after a burst, and moves nothing that the reader did not. While something is still to be settled it asks again by itself, less and less often: a comparison that comes to nothing new is recorded nowhere, so nobody would tell of it.
8. **The list says everything the map says,** also where two moments are compared, comes first on a phone, and is the way through by keyboard and screen reader. The map is for the eye and is hidden from them.
9. **Every read is bounded, and what was cut is said:** 200 matches, 40 repositories by name, and of the first six their latest scans, 40 findings and 60 results each. The first are those that may still be read, and of those that a record joins to the advisory one with a result in doubt: so where only a few are followed, a doubt is among them wherever there is one. No further one is begun after 1.2 of the three seconds that a read has, and an answer past 3.5 MiB names the last of them alone again. While a scan of the workspace is still to be compared with the feed as it is, no version is said to be unnamed. A reader follows one repository more when they ask, at most five at once. A lane of the map draws 40 records; the list holds them all, and both say how many are not shown.
10. **An answer that access has ended takes the old picture away;** a read that fails does not, nor does a sign-in that is only to be confirmed again, and the page says of when it is.

**Limits.** An advisory's text, severity and withdrawal are kept only as they are now. What it was joined to once it stays joined to, and is told in the words of now: where it was corrected since to name packages of others alone, that the feed still has it says that somebody here names one of them. Dependencies and Assurance tell it likewise. An owner who names a package, in a lockfile or in a record of a build, is joined to what the feed has of it, whether or not they use it, and may so learn that somebody here names it: that is the limit of ADR-125, and this route does not widen it. And where an advisory names ten thousand versions of others, an answer about it takes some ten milliseconds longer, for want of an index by workspace and advisory. All that is to be closed before owners who do not know each other share a deployment. The feed may be made from another source than the one that stated an advisory, whose word then stands (ADR-125): the page says so, and does not date that word by the feed of now. Nor does it where the feed that stated it last did not say where it was from, or where the feed of now is of the same source and not known to have said it. That it covers a package is not that it states an advisory. But a feed takes a package that it covers from every advisory of its source that it does not state, unless that was changed after the feed's own date. So one that still names a package that the feed covers, is no younger than the feed, and was brought by a feed of that source, is its word. What a feed covers is a list of what every workspace names, so that is worked out from this workspace's own rows: an inventory that was compared with the feed, and what a passed result of a record says of its parts, where all its reasons were kept. An advisory beside the one that is followed, and one that a finding cites, is given no date. One that its own source has left out is in no feed any more, and what it did here is told still. Of a finding beside an advisory only the decision of now is known; followed alone, each decision is told. A finding that none of the latest 21 scans of its repository has is not followed, though what was found and decided is kept. Of an advisory that nothing of now joins to the workspace, the latest 21 scans and the latest 2,000 answers of each repository are looked through, and not what is older. Where something of now does, a repository in which a result was only once in doubt because of it, or a finding that is gone named it, is not looked for, and the page says so. Nor is an advisory that had only an earlier result in doubt, where the id that was asked for is the own id of another that names or named something here. Which record of the activity belongs to a change is worked out by a rule, and is drawn as that. No collector sees what is deployed: the part of a build that a record states is told as its author's word, and a deployed one as not observed. The Overview's queue counts advisories and does not name them, so it leads to Dependencies, where each is followed.

**Measured** on 27 December 2026, on one machine of four cores with other work on it, headless Chromium 158, made data, the median of five pages each. From the answer to the drawn map: 58 ms for 93 records, 108 for 507 and 235 for 2,002; the list 69, 208 and 448. While the map is dragged the screen keeps its own pace (16.7 ms from one frame to the next; 95 of 100 within 33 ms at 2,002 records). With the processor slowed to a quarter the map of 2,002 records stands after 796 ms and the list after 2.3 s. With no bound on a lane, and so 2,247 cards drawn, one frame in twenty waits 133 ms: the bound is what makes SVG enough. The workspace's script grew by 63 KB before it is packed. The answer itself, by an unoptimised build on PostgreSQL 17: 0.2 s for an advisory that puts a result of each of 120 repositories in doubt, and 0.3 s to find that none of 240,000 answers of theirs ever named it, as long where the feed has no such advisory as where ten of others go by the id, and 0.4 s where each of those answers names it. With several times as many answers that question ends at the time a read has, and the page says that it could not be read.

**Instead of:** a graph library, which draws a second map beside the one that is here, brings 0.3 to 2 MB before it is packed, and would leave the list, the words and the moments to be written all the same; a graph database or a table of relations, which would be a second truth beside the records; a history table of the pages' own, for the same reason; and a score of how bad it is.

**Consequences.** No migration, no new right of any role, no new package. One route more for the owner's session, a read. The two presentations of Neural that were there are as they were; the hub has a field for an advisory's id, and Dependencies, Assurance and a finding's own page lead here.

**Held by tests:** `native/crates/nv-authority-pg/tests/investigation.rs` (each record and relation against the row that it is of, moments, bounds, another workspace, an access that ended), `native/apps/nv-control-plane/tests/assets_flow.rs` (the route: whose, and which questions it takes), `test/investigation-model.test.js` (a document read whole or not at all, a word for everything that the plane can write, moments, comparisons, places and addresses), `test/e2e/account-workspace.spec.js` (the three views, by keyboard, at each width, cut, failed, refused and live), and `native/slice/investigation.cjs` (an advisory that comes, is corrected and is held to the database, a finding to its evidence, and another workspace).

**Addendum (NX-9): it tells what its own workspace was told, and what an advisory said before.** Proposed on the NX-9 closure candidate, and shown as the decision above is. Where this differs from it, this holds.

1. **An advisory is told in the words that its workspace was last told it in** (ADR-125, second addendum, point 3), and never in those that the feed has by now. Where that is no word of the feed as it is now, the page says "told before", and no more: why not, and whether the feed has it still, would be of others. While something of the workspace is still to be compared with that feed, it says that instead, since what the feed says of it is not known yet. Where only the id was kept of what was told before migration 060, that is said too.
2. **What it said before stands beside it.** Each earlier text is a record of its own, joined to the advisory as what it said before, from when until when it was told, twenty at the most. A moment of then shows the advisory by the text of then, with its severity and whether it was withdrawn, and a comparison says what changed from one to the other. Where other texts may have been told before migration 060, that they are not kept is said.
3. **Nothing of others is looked through to answer.** Which advisories a workspace was told of, and which claims each put in doubt, is kept by workspace and advisory, and is looked up there. The earlier answers of every repository are no longer read for it.

*What this closes* of the limits above: the text, the severity and the withdrawal are kept as they were told; that the feed has a corrected advisory still is not told; whoever names a package of others learns nothing by it; and an answer does no work for what others use. The other limits stand. *Consequences.* The answer has one kind of record more (`text`), one relation (`said_before`), one state (`told_before`), five words more for what is not known and one bound. It stays `nv.investigation/1`: what was in it means what it meant, a page that does not know the new words reads none of it, and no deployed page reads it yet.

**Second addendum (NX-9): one workbench, whose map can be worked by hand, by key and by finger.** Proposed on the NX-9 candidate, and shown on made records. Points 7 and 8 of the decision are replaced by 2 and 3 here.

1. **The workspace, a question that is followed and the sites are read in one frame:** a row of tools, the stage with the map, the list or the timeline, what is chosen beside it, and a bar of time under it. The two presentations that were there before are taken out.
2. **Everything keeps its place, at every moment too.** A record that is not there yet, or not any more, leaves its row empty. Records may be told in groups (repository, commit, package, result). A group that is folded is one card that says how many it holds, the gravest that may be said of one of them, and how much of it is not known; it opens where it stands. The view moves by itself for one thing alone: a record that the reader chose and that is out of sight.
3. **The map comes first at every width, and is no picture for the eye alone.** Its cards are buttons with names, one of them in the order of the tab key and the others reached by the arrow keys. The lines stay hidden from a screen reader, since the details say each relation. The list says everything that the map says, and has what the map has no room for. The reader's own choice of the three is kept in their browser.
4. **The question may start at an earlier result:** `claimId` with `assetId`. It is told what the result was made from, every answer to whether it can be relied on with the reasons of each, and what took its place. Whose it is is asked first, and one that is guessed is unknown, as another workspace's is. So is one older than what Assurance lists of its repository.
5. **What has to be known before the rest is believed lies open over the stage,** in full sentences, and is said once where it holds for several repositories.
6. **A map draws 480 cards at the most, 40 in a lane, and says how many are left out.** Of a site, its past is worked out from its recorded tries, and a try that came to nothing ends nothing.

*Consequences.* A read more by an address that was there; no table, no right of any role, no new package. *Held by tests:* `test/e2e/neural.spec.js` (each source, by key, by finger, at each width, cut, failed, refused and live), `test/neural-bench.test.js` (groups, folds, moments, places) and `native/crates/nv-authority-pg/tests/investigation.rs`. *What it does not say:* no screen reader and no telephone in a hand has been tried, and no browser but Chromium.

## ADR-130 — One product: the earlier server is deleted, and what it answered is refused before anything is asked

**Status:** Proposed on the NX-9 candidate. Tried on local PostgreSQL 16 and 17 with synthetic accounts and made-up rows. No deployed service or database was touched.

**Context.** The server held two products. Which one ran hung on a setting: with an identity provider, accounts and the native plane; without, a GitHub workbench with token sign-in, its own governance, evidence and scans. ADR-110 had retired most of the second and left its code in place. Two sign-ins, two ways to a repository and 142 routes that refused every account were still read, tested and shipped. And the choice failed open: a production server without `NV_IDENTITY_PROVIDER` started the old product, and demanded no staging boundary, which it did only where a provider was named.

**Decision.**

1. **There is one profile.** `NV_IDENTITY_PROVIDER` must be `clerk` in every environment, and a database must be named. Otherwise the server stops at start with one sentence that names the setting. No setting brings an old part back.
2. **What is retired is a list of 23 prefixes**, not of routes. Each answers `410 ROUTE_RETIRED` with a fixed body, itself and everything below it, for every method, after the staging boundary and the origin rule and before the rate limit. No body is read, no session looked up, no database asked. Any other address under `/api` that the table does not hold answers 404.
3. **The route table holds what is served** and nothing else; `test/account-route-policy.test.js` counts its rows. It is default deny, as before.
4. **The server loads no client of a provider and none of the engine.** Repositories and their credentials are the plane's, and the scans the plane's and the worker's.
5. **What the digest of the engine's ruleset is made of stays byte for byte**, also the 32 files of it that do no work any more. Taking it out is another engine, and waits for one.
6. **The database closes, and loses nothing.** An account's first sign-in counted rows in 26 of the earlier product's 57 tables, as the server's role, to learn that its new key was nobody's history. With migration 062 the database works out the key of an account of today from the provider's own ids, as it did for the earlier accounts, and compares it. So the server's role holds rights on eleven tables and on no sequence. A right on one of the 57 is an excess: in production the server is not ready and names it. Only the owner's role still reaches them: a decision about an account ends old sessions, and a purge removes a retired scope's rows.
7. **A note in the scanned code decides nothing here.** The earlier product listed what a repository waives (`nv-audit-ignore`, or its licence policy file) beside its findings. The scans of today left it out without a word, so a comment could hide a weakness from whoever had the repository scanned. Such a finding is now published under the id it always has. It is open until somebody decides about it here, and it says that the source or the policy file waives it, never in whose words. SARIF has it as a suppression under review, which counts as not suppressed. A waived credential stays as ADR-120 has it: counted, and said to be set aside. The engine and its digest are what they were, so a result says for itself that it lists what is waived (`waived` in its coverage). What one that does not say so has, it found; that it lacks a finding says nothing. So no finding is told as gone by it, none that comes after it as new or as back again, and nothing beside it as a change of the code. A finding that it has and a scan since then lacks is told as gone, as ever. What an older scan claimed is asked about once more after the upgrade and stands no longer, and a repository whose pushes are followed is scanned again though its commit did not move, at once or, where that commit was scanned six times or more in the day before, once that day is over.

**What becomes of the 57 tables** is for the owner of a database to decide, since dropping them destroys evidence. What would drop them is a candidate in `db/candidates/`, which no runner, image or program reads and a test holds to today's schema. It drops only what somebody acknowledged by count and digest, and leaves a receipt. An export comes before that decision (`scripts/alpha-db.js retired`). It seals what is evidence, only counts what holds tokens or a person's data, and says whether the signatures hold. The verifier for them stays in the tree and is held to records that the release at 7635a76f signed, so that release need not be kept for it. The page beside the candidate says what has to be decided, and what a release that takes it has to change.

**Consequences.** The grants are run after migration 062 and never before it: before it they stop every new account, while the probe stays green. The guide shows that case first. Rows that used to age out stay until somebody decides, sealed tokens among them. A deployment of the earlier profile cannot be upgraded by code alone: it stops at start until it has an identity provider. Going back to it is a restore under its own release with its own secrets (runbook 06). A webhook that an earlier release made at GitHub gets 410 until somebody removes it there. Operators lose the invitation, privacy, smoke and load tools; an account's access is ended with `scripts/identity-directory.js` (runbook 08). The live and hosted jobs of the qualification are gone with what they drove, and with them every credential it held. One workflow still has one: the identity key monitor's, which reads the trusted keys of a deployment and nothing else.

**Instead of:** a flag that keeps the old profile for later, which would have to be kept safe for nobody; the old rows as refusals, which is a second table to maintain; moving the old code to a package, which would still be shipped and read; a function with the owner's rights that the server may call, which would keep a way into the old tables; and dropping them now.

**Not shown.** The scan of a real repository, a hosted start, and the image built from this tree.

**Held by tests:** `test/account-route-policy.test.js` and `test/account-route-policy-server.test.js` (the table, the prefixes, and on the real server that nothing is counted, read or asked), `test/account-identity-config.test.js` and `test/account-session-server.test.js` (no start without Clerk), `test/architecture-oracles.test.js` (every step and route, in order), `test/module-boundaries.test.js` (what the server loads), `test/role-grants.test.js` and `test/runtime-role-postgres.test.js` (what the server's role may touch), `test/earlier-tables-postgres.test.js` (the rows stay, three roles are refused, accounts live), `test/retired-tables.test.js` and `test/retirement-candidate-postgres.test.js` (the export, and that nothing applies the candidate), `test/scan-worker.test.js` (a note in the code hides nothing), `native/crates/nv-authority-pg/tests/{assurance,watch,scan_races,assets}.rs` (what a result from before that lacks says nothing), `test/uranus-ruleset.test.js` (the digest), `test/runbook-contract.test.js` (the guides name only what is there).

## ADR-131 — Graphite, and a scale of its own for each thing a colour can mean

**Status:** Proposed on the NX-9 candidate, 28 December 2026. It amends [ADR-099](#adr-099--one-design-system-black-and-white-two-appearances-material-by-distance) and point 4 of [ADR-128](#adr-128--where-a-workspace-stands-is-counted-in-one-place-at-one-moment-and-each-figure-leads-to-what-it-counts) where it differs from them.

**Context.** The first page of the workspace said much and showed little: its largest marks were three grey noughts, one bar at the edge of a small plot, and sentences. Severity and state shared one set of tones: "serious" was amber as a stale answer is, "warning" was blue as a remark is, and a person without short cones could not tell "warning" from "good" (3.0 apart, in hundredths of OKLab, where about 2 is hardly seen). Charts were grey by rule, so a second series could not be told from the first.

**Two directions were drawn and compared.** *A, the graphite ledger:* a near-black page, graphite surfaces with a hairline, ink for figures and bars, hue only where something is grave, stale or changed, one grid whose rows end together. *B, the analyst's console:* a column of filters that stays, one small chart for each repository in a colour of its own, an inspector on every page. B serves a person with forty repositories on a wide screen, and has to be taken apart for a tablet and a phone; with one to five repositories its small charts say nothing, and its colours compete with severity. **A is built.** From B come two things, for Neural alone: the map goes to the edges of the page, and the row of events can be opened under it.

**Decision:**

1. **Grounds.** The page stays `#0A0A0A`. What rests on it is `#171717`, what floats over it `#1F1F1F`, a well `#0F0F0F`. A surface is told by its fill and a hairline; a shadow is for what leaves the page. The light appearance keeps its grounds.
2. **Five meanings, five ways to say them,** none of which stands for another:
   - *How grave a thing would be* (`--severity-*`): critical red, high orange, medium amber, low blue, none given grey. A filled shape or a bar. The engine's serious and warning, and an advisory's moderate, are drawn on it and keep their own words: one is not turned into the other.
   - *How a thing works* (`--state-*`): failed, needs attention or stale, good, information, not known. A line glyph in a chip, and never the fill of a bar, so that a stale answer in amber is not read as a severity.
   - *How sure something is*: no hue at all. A whole fill or line is observed, a striped or broken one is inferred or needs validation, a dotted one is what a record's author states, an outline is not known. A check that proves something has a heavier line.
   - *What changed* (`--change-*`): came, is other than it was, is not there any more, and, only with a later comparable check, proved gone.
   - *Which series of a chart is meant* (`--series-*`): four and the rest. Each has a dash and a marker too, and its name at its end where there is room.
3. **Nothing is told by hue alone.** Each step has a word beside it and a shape, a line or a place of its own. The steps of a scale stand at least 8 apart in both appearances for whoever has all cones and for whoever has no long, no middle or no short ones; every mark holds 3:1 on every surface, and a state's tone 4.5:1.
4. **Charts are ours, in SVG.** The first page needs columns from a line of nought, stacked bars, a small line and a range, of 92 marks at the most. Recharts (136 kB compressed for bars and lines), ECharts (131 kB with no chart), Visx (41 kB for the parts) and Observable Plot (132 kB) were weighed against 162 kB for the whole workspace: each brings the drawing, and leaves the keys, the touch, the table beside it, the stripes and our words to be written. uPlot is small and had no release for 21 months. If a page ever needs free zoom over more than about a thousand points, this is asked again.
5. **The map of Neural stays ours too.** Its kinds have a known order, so lanes are the layout. React Flow (92 kB) would replace the frame of it alone, ELK (460 kB, under EPL or GPL) would work out what is given, Cytoscape and Sigma draw on a canvas, which takes text, focus and high contrast from the page.

**Held by tests:** `test/design-tokens.test.js` (what has a hue is named by its scale; no other token has one; contrast on every surface; the distance of every pair of a scale for four kinds of eyes, by the matrices of Machado, Oliveira and Fernandes, 2009), `test/workspace-style.test.js` (every severity and every tone has one place in its map, and severity is drawn after state).

**What it does not say.** The distances are of a simulation: nobody with a deficiency has looked at the pages. The sizes of the libraries are of their packages on 27 December 2026, minified and compressed, React left out; none of them was installed or run.

## ADR-132 — What is handed to others follows the current edition of its standard, and a file held by tests says which that is

**Status:** Proposed on the NX-9 candidate, 28 December 2026, amending ADR-114 §6. Shown on local processes and on made data. Nothing of it is deployed.

**Context.** A repository's bill of materials was CycloneDX 1.5, held to its schema once, by hand. 1.7 has been the current edition since October 2025. The SARIF export was checked against sentences of the specification, because no copy of the schema was here. MITRE published another Top 25 in December 2026, and a stored rank does not say of which year it is. Which edition of what is in use stood in many places and was held in none.

**Decision.**

1. **A repository's bill of materials is CycloneDX 1.7.** It says that it was made before a build, since it is read from manifests and lock files. The graph has the one step that is known, from the repository to the packages it asks for itself; the rest is said to be unknown. Under the scan's number it is the second version of the document, the first having been one of 1.5.
2. **What nobody saw is not told as a version.** Where a manifest declares only a range, the package has no version. The lowest one accepted stands beside it under that name, and an advisory is joined to that.
3. **The list is called complete only where no more is known to be:** the repository read whole, the scan without a doubt of its inventory, and a lock file behind every package. Fewer kept than listed is incomplete. Everything else is unknown, which is what a deployment without lookups says.
4. **The product's own bill of materials follows the same edition,** with the graph of both lock files, and says that it is not all that a deployment runs. CI makes it from the program that it has just built and holds it to the schema. It is kept nowhere: the same commit and program give the same bytes.
5. **What is handed out is held to the publisher's own schema, in tests, offline.** The schemas are copies with a digest, and a copy that changed is refused before it is read. What a schema does not ask is asked beside it: the edition by name, that each reference leads somewhere, package URLs and licences of the right form.
6. **One file says which editions are current and in use** (`config/standards.json`): the page that was read, the day, the licence as stated there. Its test fails on facts: a digest, a text that is gone, an edition in the code that no entry has. It never fails because time went by. How old a reading is is a line of the daily self-audit, which it does not fail either.
7. **A rank in the CWE Top 25 is told with its year.** 2026 stands beside 2025, and a weakness that left says so. The two lists do not measure the same, so nothing speaks of a rise or a fall. A rank that a scan stored is of 2025 for good, since every engine that stored one read that list. The engine is not changed.
8. **Our standing against ASVS 5.0.0 is written down, row by row** (`config/asvs-5.0.0.json`), by our own reading: level 2, and level 3 for authorisation and for tokens. A row is met only with the name of a test that shows it. The lists for APIs, language models and agents stand beside it, with the year at every number. No conformity is claimed anywhere.
9. **Not adopted.** SPDX as an export: the store keeps no licence answer that could fill it. The Agent Control Standard, at version 0.1.0: no agent runs here. CycloneDX 2.0 is announced and not out.

**Limits.** A reader that takes only 1.5 cannot take what is handed out now, and there is no choice. The document of an older scan changes its form when it is next asked for. It names what the scan's own lookups named, and not what the deployment's feed matched. That a test shows what its row in the ASVS file says was judged once, by an agent that wrote the row, and has to be judged again when either changes.

**Instead of:** both editions side by side, for a need that nobody has; a check by schema at run time, which finds in production what a test finds before it; schemas fetched by the tests, which would fail when nothing here changed; and a library that writes the format, for a hundred lines.

**Consequences.** ajv 6.15.0, which eslint brings already, becomes a development package by name. 420 KB of schemas and their notices lie under `test/schemas/`. No migration, no new right, no new route; the content type says 1.7. The page still reads 1.5, so that it can be deployed before the plane.

**Held by tests:** `test/standards-documents.test.js`, `test/standards-registry.test.js`, `test/asvs-matrix.test.js`, `test/cwe-top25.test.js`, `test/sbom.test.js`, `test/dependencies-model.test.js`, `test/assessment-export.test.js`, `test/self-audit.test.js`, the unit tests of `native/apps/nv-control-plane/src/dependencies.rs`, `native/apps/nv-control-plane/tests/assets_flow.rs`, and `test/native-ci-contract.test.js` (that CI makes the product's own and holds it to the schema).