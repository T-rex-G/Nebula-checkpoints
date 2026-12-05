'use strict';

const crypto = require('crypto');
const EVIDENCE_SCHEMA_VERSION = '1.1.0';
const ARTIFACT_TYPES = Object.freeze(['automated', 'provider-live', 'hosted-live', 'manual']);
const SHA256_PATTERN = /^[0-9a-f]{64}$/;
const COMMIT_PATTERN = /^[0-9a-f]{40}$/;
const ORIGIN_PATTERN = /^[a-zA-Z0-9][a-zA-Z0-9._:-]{2,127}$/;
const MAX_JSON_DEPTH = 64;
const FORBIDDEN_JSON_KEYS = Object.freeze(['__proto__', 'constructor', 'prototype']);
const CLAIM_PATTERN = /^(?:automated|hosted|manual)\.[a-z0-9][a-z0-9.-]*$|^providers\.(?:github|gitlab|gitea)\.[a-z0-9][a-z0-9.-]*$/;
const SAFE_SECRET_LIKE_FIELDS = Object.freeze([
  'secret-scan',
  'token-bearing-state-removed'
]);
// Historical definitions remain readable for archived evidence, never live qualification.
const HISTORICAL_PROVIDER_CAPABILITY_REQUIREMENTS = deepFreeze({
  github: {
    'repository.read': ['repository-read'],
    'pulls.read': ['pulls-read'],
    'issues.read': ['issues-read'],
    'releases.read': ['releases-read'],
    'workflows.read': ['workflows-read'],
    'branches.read': ['default-branch-read'],
    'branches.write': ['disposable-branch-create', 'cleanup-absence'],
    'file.read': ['utf8-readback'],
    'file.write': ['expected-head-write', 'conditional-update', 'stale-head', 'permission-denial'],
    'file.delete': ['stale-head-delete', 'expected-head-delete', 'cleanup-absence'],
    'tree.read': ['tree-read'],
    'rate.read': ['rate-read'],
    /*
     * The two push capabilities, which the registry has been calling
     * Experimental with the reason "implemented, but not exercised by the
     * alpha.17 live-provider harness". That reason was accurate, and the only
     * way out of it is to exercise them.
     *
     * They are one chain, not two: native-push hands the provider bytes and
     * gets an object identity back, and file.batch spends that identity in a
     * tree. Proving them separately would leave the join -- the part the
     * upload page actually walks -- unproven.
     */
    'native-push': ['blob-create'],
    'file.batch': ['batch-commit'],
    /*
     * LFS is its own chain and not part of the push one. It reaches a
     * different host, authenticates differently, and stores bytes outside the
     * git tree entirely -- so a passing blob proof says nothing about it.
     */
    lfs: ['lfs-object-upload'],
    /*
     * Everything the registry called Experimental with the reason
     * "implemented, but not exercised by the alpha.17 live-provider harness".
     * Each is exercised now through the product's own requests, and each
     * claim rests on the probe that walks exactly its route. The two star
     * capabilities share one probe because the product reads a star through
     * the same endpoint it sets one, and neither proof means anything alone.
     */
    'exposure.scan': ['exposure-read'],
    'file.rename': ['file-rename'],
    'folder.move': ['folder-move'],
    'issues.write': ['issue-write'],
    'pulls.write': ['pull-write'],
    'releases.write': ['release-write'],
    'stars.read': ['star-toggle'],
    'stars.write': ['star-toggle'],
    search: ['code-search'],
    /* In the hosted alpha, the same scoped query once per invitation repository. */
    'global-search': ['code-search'],
    'workflows.rerun': ['workflow-rerun']
  },
  gitlab: {
    'repository.read': ['repository-read'],
    'branches.read': ['default-branch-read'],
    'tree.read': ['tree-read'],
    'pulls.read': ['pulls-read'],
    'issues.read': ['issues-read'],
    /*
     * Every GitLab run has always created its disposable branch and removed it
     * again, and recorded both. The capability those two checks prove was
     * declared Unavailable with the reason "Branch mutation is not qualified
     * for GitLab", so the run proved it twice and claimed it never.
     *
     * Claiming it costs no new call and no new setup. It is the same pair
     * GitHub claims for the same capability.
     */
    'branches.write': ['disposable-branch-create', 'cleanup-absence'],
    'file.read': ['utf8-readback'],
    'file.write': ['expected-head-write', 'conditional-update', 'stale-head', 'permission-denial'],
    'file.delete': ['stale-head-delete', 'expected-head-delete', 'cleanup-absence'],
    /*
     * The same write proofs GitHub carries, through GitLab's own requests: an
     * issue by state event and note, a merge request reviewed by note and
     * merged against a pinned head between two disposable branches.
     */
    'issues.write': ['issue-write'],
    'pulls.write': ['pull-write']
  },
  // Retired provider contracts are retained only for historical audit decoding.
  gitea: {
    'repository.read': ['repository-read'],
    'branches.read': ['default-branch-read'],
    'file.read': ['utf8-readback'],
    'file.write': ['expected-head-write', 'conditional-update', 'stale-head', 'permission-denial'],
    'file.delete': ['stale-head-delete', 'expected-head-delete', 'cleanup-absence']
  }
});
const PROVIDER_CAPABILITY_REQUIREMENTS = deepFreeze({
  github: {
    ...HISTORICAL_PROVIDER_CAPABILITY_REQUIREMENTS.github,
    /*
     * Proven by the probes that walk them with the credentials the
     * repository-confined harness credential must never have: one disposable
     * repository created and deleted in a dedicated qualification account, and
     * the inbox read through a classic notification credential. Artifacts made
     * before these claims existed keep the historical contract above.
     */
    'repository.create': ['repository-create'],
    'repository.delete': ['repository-delete'],
    notifications: ['notifications-read']
  }
});

/*
 * Capabilities the provider can prove only to a deployment it can reach. Their
 * proof is a hosted check, which every release record already requires, so a
 * Provider-verified claim on one of these rests on that check rather than on a
 * provider-live artifact. Live events: GitHub delivers a webhook to staging.
 */
const HOSTED_CAPABILITY_REQUIREMENTS = deepFreeze({
  github: {
    'live-events': ['live-events-delivery']
  }
});

/*
 * The mutation sequence and readback checks shared by current GitHub proof and
 * archived provider evidence. Only GitHub can produce a new qualification.
 */
const SHARED_CHECKS_BEFORE_PROBES = deepFreeze([
  { key: 'repository-read', fields: { status: 'pass', statusClass: '2xx' } },
  { key: 'default-branch-read', fields: { status: 'pass', statusClass: '2xx' } },
  { key: 'disposable-branch-create', fields: { status: 'pass', statusClass: '2xx' } },
  { key: 'expected-head-write', fields: { status: 'pass', statusClass: '2xx' } },
  {
    key: 'utf8-readback',
    fields: { status: 'pass', statusClass: '2xx', bytes: '$positive-integer', contentSha256: '$sha256' }
  }
]);

/*
 * Cross-checks rather than reachability pings. An endpoint that answers 200
 * with a tree belonging to some other repository passes a ping; it fails a
 * proof that the listing names the file this run just wrote and gives it the
 * blob identity the contents API reported for it.
 *
 * The rate proof carries comparisons rather than the figures themselves. What
 * has to be true is that the ceiling is real and the remaining budget sits
 * under it; the account's actual quota is not the evidence's business.
 */

/*
 * The collection reads share one proof, because they share one shape: a list
 * endpoint and a detail endpoint over the same objects.
 *
 * What is proven is that the pair is live, scoped to this repository, and
 * discriminating -- every object the list names can be fetched on its own and
 * agrees with the listing, and an identifier that does not exist is refused
 * rather than answered. A disposable qualification repository usually holds
 * none of these objects, and `listed` records how many were actually verified,
 * so the evidence says how far it reaches. It does not claim that a populated
 * listing renders correctly; it claims the path is qualified and refuses to
 * invent what it did not see. Seeding the target strengthens the same proof
 * without changing it.
 */
const COLLECTION_READ_KEYS = deepFreeze([
  'pulls-read', 'issues-read', 'releases-read', 'workflows-read'
]);
const PROVIDER_PROBE_CHECKS = deepFreeze({
  github: [
    {
      key: 'tree-read',
      fields: {
        status: 'pass',
        statusClass: '2xx',
        entries: '$positive-integer',
        proofPathPresent: true,
        blobIdentityMatched: true
      }
    },
    {
      key: 'rate-read',
      fields: { status: 'pass', statusClass: '2xx', limitPositive: true, remainingWithinLimit: true }
    },
    ...COLLECTION_READ_KEYS.map(key => ({
      key,
      fields: {
        status: 'pass',
        statusClass: '2xx',
        /*
         * Positive, not merely non-negative. A collection probe against a
         * target with nothing in it lists zero objects, never runs the detail
         * comparison, and passes -- having proved the endpoint answers and
         * discriminates, which is not the capability being claimed.
         *
         * That was written into the dispatch procedure as a hazard for a
         * human to remember: delete a fixture and the proof quietly weakens
         * while the run stays green. A hazard a gate can enforce should not
         * be a note. An empty listing now fails.
         */
        listed: '$positive-integer',
        detailAgreed: true,
        absentDiscriminated: true
      }
    })),
    /*
     * The push chain, proved as a chain.
     *
     * blob-create hands the provider bytes over the Git Data API and requires
     * the identity it hands back to be the git object hash of those exact
     * bytes, computed here. That is a cross-check rather than a ping: a
     * provider that answered 201 with any well-formed sha would pass a
     * reachability test and fail this one. It then reads the object back and
     * requires the bytes to return unchanged.
     *
     * batch-commit spends that identity. It builds one tree carrying two
     * paths -- one by inline content, one by the blob sha the previous probe
     * earned -- commits it against the head it observed, and moves the ref.
     * The conditions are what makes it a batch rather than two writes:
     *
     *   parentIsObservedHead   the commit descends from the head this run
     *                          read, so nothing was rebased underneath it;
     *   pathsLanded            both paths are readable at the new head with
     *                          the bytes and identities they were given, so
     *                          the commit is atomic in fact and not just in
     *                          shape;
     *   nonFastForwardRefused  replaying the ref move back to the parent with
     *                          force:false is refused by the provider. That
     *                          is the exact refusal commitTree translates
     *                          into "the branch changed", and it has never
     *                          been observed from the provider until now.
     */
    {
      key: 'blob-create',
      fields: {
        status: 'pass',
        statusClass: '2xx',
        gitObjectIdentityMatched: true,
        blobReadBack: true
      }
    },
    {
      key: 'batch-commit',
      fields: {
        status: 'pass',
        statusClass: '2xx',
        paths: '$positive-integer',
        parentIsObservedHead: true,
        pathsLanded: true,
        nonFastForwardRefused: true
      }
    },
    /*
     * The LFS store, proved without touching the tree.
     *
     *   oidEchoed             the provider answered about the object that was
     *                         asked about, at the size it was told;
     *   uploadOffered         it had never seen the object -- true only for a
     *                         synthetic payload, which is why the probe makes
     *                         a random one rather than reusing a fixture;
     *   objectStored          the bytes were accepted by the storage endpoint;
     *   deduplicatedOnRepeat  asked again for the same oid it offers no
     *                         upload, which is the provider stating it holds
     *                         the object. This is the branch of the LFS
     *                         upload that has never been observed and the behaviour
     *                         the upload page relies on to avoid resending;
     *   pointerCommitted      false, measured by comparing the branch head
     *                         before and after. The store is what is under
     *                         test; a committed pointer would leave the branch
     *                         carrying state this proof does not need.
     *
     * A verify action the provider offers is called, as the LFS upload calls
     * it, and its refusal fails the check through `status`. It carries no
     * field of its own: the protocol leaves it optional, and the proof shape
     * admits no optional fields.
     */
    {
      key: 'lfs-object-upload',
      fields: {
        status: 'pass',
        statusClass: '2xx',
        oidEchoed: true,
        uploadOffered: true,
        objectStored: true,
        deduplicatedOnRepeat: true,
        pointerCommitted: false
      }
    },
    /*
     * The exposure reader, the product's own module, run against the branch:
     *
     *   refResolved      the ref resolves to the head the branch reports;
     *   treeBound        the tree at that commit names the proof file under
     *                    the identity the contents API gave it;
     *   blobTextMatched  that blob reads back as the exact proof text;
     *   historyReached   walking history reaches the commit that added the
     *                    file, with the proof line as an added line -- the
     *                    line a history scan would report a leak on.
     */
    {
      key: 'exposure-read',
      fields: { status: 'pass', statusClass: '2xx', refResolved: true, treeBound: true, blobTextMatched: true, historyReached: true }
    },
    /*
     * A rename re-links the blob at the new path in one commit on the
     * observed head. identityPreserved is the proof it was re-linked and not
     * re-uploaded or altered; sourceRemoved that it moved rather than copied.
     */
    {
      key: 'file-rename',
      fields: { status: 'pass', statusClass: '2xx', parentIsObservedHead: true, identityPreserved: true, sourceRemoved: true }
    },
    {
      key: 'folder-move',
      fields: {
        status: 'pass', statusClass: '2xx', filesMoved: '$positive-integer',
        parentIsObservedHead: true, identitiesPreserved: true, sourceEmptied: true
      }
    },
    /* Created, commented and closed, each read back; the read-only credential refused. */
    {
      key: 'issue-write',
      fields: { status: 'pass', statusClass: '2xx', createdReadBack: true, commentReadBack: true, closedReadBack: true, readOnlyRefused: true }
    },
    /*
     * Opened and reviewed, then merged with a pinned head: the provider
     * refuses the merge against a head it no longer has and accepts it
     * against the head it reported, onto a disposable base -- and both
     * disposable branches are gone afterwards.
     */
    {
      key: 'pull-write',
      fields: {
        status: 'pass', statusClass: '2xx', createdReadBack: true, reviewRecorded: true,
        staleHeadRefused: true, mergedIntoBase: true, refsRemoved: true
      }
    },
    {
      key: 'release-write',
      fields: { status: 'pass', statusClass: '2xx', createdReadBack: true, tagAtTarget: true, cleanupAbsent: true }
    },
    {
      key: 'star-toggle',
      fields: { status: 'pass', statusClass: '2xx', starVisible: true, unstarVisible: true, initialStateRestored: true }
    },
    /* The scoped query finds the permanent fixture, only in the target, and a word that exists nowhere finds nothing. */
    {
      key: 'code-search',
      fields: { status: 'pass', statusClass: '2xx', fixtureFound: true, resultsScoped: true, absentDiscriminated: true }
    },
    /* A dispatched run, finished, re-run through the product's request, reported at its next attempt. */
    {
      key: 'workflow-rerun',
      fields: { status: 'pass', statusClass: '2xx', dispatchedRunCompleted: true, rerunAccepted: true, attemptAdvanced: true }
    },
    /*
     * One disposable repository in the qualification account, created through
     * the product's own create, read back by name and by identity, refused to
     * the repository-confined credential, and deleted only once it is proved
     * to be exactly that repository -- then absent by name and by identity.
     */
    {
      key: 'repository-create',
      fields: { status: 'pass', statusClass: '2xx', identityChecked: true, createdReadBack: true, readBackById: true, defaultRefReported: true }
    },
    {
      key: 'repository-delete',
      fields: { status: 'pass', statusClass: '2xx', unprivilegedRefused: true, administratorVerified: true, absentByName: true, absentById: true }
    },
    /* The inbox and the target's threads through the product's reader with a classic connection; fine-grained refused by both. */
    {
      key: 'notifications-read',
      fields: {
        status: 'pass', statusClass: '2xx', classicConnection: true, inboxRead: true, scopedRead: true,
        productRefusesFineGrained: true, providerRefusesFineGrained: true
      }
    }
  ],
  gitlab: [
    {
      key: 'tree-read',
      fields: {
        status: 'pass',
        statusClass: '2xx',
        entries: '$non-negative-integer',
        proofPathPresent: true,
        blobIdentityMatched: true
      }
    },
    ...['pulls-read', 'issues-read'].map(key => ({
      key,
      fields: {
        status: 'pass',
        statusClass: '2xx',
        /*
         * Positive, not merely non-negative. A collection probe against a
         * target with nothing in it lists zero objects, never runs the detail
         * comparison, and passes -- having proved the endpoint answers and
         * discriminates, which is not the capability being claimed.
         *
         * That was written into the dispatch procedure as a hazard for a
         * human to remember: delete a fixture and the proof quietly weakens
         * while the run stays green. A hazard a gate can enforce should not
         * be a note. An empty listing now fails.
         */
        listed: '$positive-integer',
        detailAgreed: true,
        absentDiscriminated: true
      }
    })),
    {
      key: 'issue-write',
      fields: { status: 'pass', statusClass: '2xx', createdReadBack: true, commentReadBack: true, closedReadBack: true, readOnlyRefused: true }
    },
    {
      key: 'pull-write',
      fields: {
        status: 'pass', statusClass: '2xx', createdReadBack: true, reviewRecorded: true,
        staleHeadRefused: true, mergedIntoBase: true, refsRemoved: true
      }
    }
  ],
  gitea: []
});

const SHARED_CHECKS_AFTER_PROBES = deepFreeze([
  /*
   * The control for the stale-head proof below. The provider is handed this
   * run's concurrency token while it is still current and must ACCEPT the
   * write; the next check hands it the same token after this write has landed
   * under it and requires a refusal. Without the accepted half, a refusal
   * proves only that the provider dislikes something about the request.
   */
  {
    key: 'conditional-update',
    fields: { status: 'pass', statusClass: '2xx', contentSha256: '$sha256' }
  },
  {
    key: 'stale-head',
    fields: {
      status: 'pass',
      zeroCommit: true,
      fileVerificationStatus: 'verified',
      fileVerificationReasonCode: null,
      fileVerificationDetail: 'content bytes and provider file identity match'
    }
  },
  { key: 'permission-denial', fields: { status: 'pass', zeroCommit: true } },
  { key: 'stale-head-delete', fields: { status: 'pass', zeroCommit: true, fileRetained: true } },
  {
    key: 'expected-head-delete',
    fields: { status: 'pass', statusClass: '2xx', headAdvanced: true, fileAbsent: true }
  },
  /*
   * reasonCode is null on a pass and carries the provider refusal code on a
   * failure, the same shape stale-head already uses. A cleanup that fails is
   * the one outcome that leaves a branch behind in the target repository, so
   * the artifact records what refused rather than only that something did.
   */
  { key: 'cleanup-absence', fields: { status: 'pass', reasonCode: null } }
]);

function providerProbeKeys(provider) {
  if (!Object.hasOwn(PROVIDER_CAPABILITY_REQUIREMENTS, provider)) fail('provider is not supported for qualification');
  const probes = PROVIDER_PROBE_CHECKS[provider];
  if (!Array.isArray(probes)) fail('provider artifact context is invalid');
  return probes.map(check => check.key);
}

function providerCheckContract(provider) {
  if (!Object.hasOwn(PROVIDER_CAPABILITY_REQUIREMENTS, provider)) fail('provider is not supported for qualification');
  return historicalProviderCheckContract(provider);
}

function historicalProviderCheckContract(provider) {
  const probes = PROVIDER_PROBE_CHECKS[provider];
  if (!Array.isArray(probes)) fail('provider artifact context is invalid');
  return [...SHARED_CHECKS_BEFORE_PROBES, ...probes, ...SHARED_CHECKS_AFTER_PROBES];
}
const RESTORE_RUNNER_CHECK_CONTRACT = deepFreeze({
  status: 'pass',
  latestMigration: '$migration',
  backupManifestSha256: '$sha256',
  backupCiphertextSha256: '$sha256',
  restoreTargetFingerprint: '$sha256',
  restoreAppDeployIdSha256: '$sha256',
  restoreEvidenceSha256: '$sha256',
  sourceIdentitySha256: '$sha256',
  targetIdentitySha256: '$sha256',
  sourceTargetDistinct: true,
  controlPlaneVerified: true,
  liveTargetVerified: true,
  smokePassed: true,
  backupRemoved: true
});

function fail(message) {
  const error = new TypeError(message);
  error.code = 'PUBLIC_ALPHA_EVIDENCE_ARTIFACT_MISMATCH';
  throw error;
}

function isPlainObject(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

function hasExactKeys(value, keys) {
  return isPlainObject(value) &&
    JSON.stringify(Object.keys(value).sort()) === JSON.stringify([...keys].sort());
}

function isNonzeroSha256(value) {
  return SHA256_PATTERN.test(String(value || '')) && !/^0{64}$/.test(value);
}

function assertDepth(depth, location) {
  if (depth > MAX_JSON_DEPTH) fail(`${location} exceeds the maximum nesting depth`);
}

function cloneJson(value, location = 'artifact', depth = 0) {
  assertDepth(depth, location);
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return value;
  if (typeof value === 'number' && Number.isFinite(value)) return value;
  if (Array.isArray(value)) {
    return value.map((item, index) => cloneJson(item, `${location}[${index}]`, depth + 1));
  }
  if (!isPlainObject(value)) fail(`${location} must contain JSON data only`);
  const output = {};
  for (const [key, child] of Object.entries(value)) {
    if (FORBIDDEN_JSON_KEYS.includes(key)) fail(`${location} contains a forbidden property name`);
    if (child === undefined) fail(`${location} contains undefined data`);
    output[key] = cloneJson(child, `${location}.${key}`, depth + 1);
  }
  return output;
}

function deepFreeze(value, location = 'artifact', depth = 0) {
  assertDepth(depth, location);
  if (!value || typeof value !== 'object' || Object.isFrozen(value)) return value;
  for (const [key, child] of Object.entries(value)) {
    deepFreeze(child, `${location}.${key}`, depth + 1);
  }
  return Object.freeze(value);
}

function parseIsoTimestamp(value, label) {
  const parsed = new Date(value);
  if (typeof value !== 'string' || Number.isNaN(parsed.getTime()) || parsed.toISOString() !== value) {
    fail(`${label} must use a canonical ISO-8601 timestamp`);
  }
  return parsed;
}

function assertNoSecretMaterial(value, location = 'artifact', depth = 0) {
  assertDepth(depth, location);
  if (Array.isArray(value)) {
    return value.forEach((item, index) => assertNoSecretMaterial(item, `${location}[${index}]`, depth + 1));
  }
  if (isPlainObject(value)) {
    for (const [key, child] of Object.entries(value)) {
      const normalized = key.replace(/([a-z0-9])([A-Z])/g, '$1-$2').toLowerCase();
      if (
        !CLAIM_PATTERN.test(key) &&
        !SAFE_SECRET_LIKE_FIELDS.includes(normalized) &&
        /(^|[-_])(password|passwd|credential|token|secret|authorization|cookie|private[-_]?key|api[-_]?key|database[-_]?url)([-_]|$)/.test(normalized)
      ) fail(`${location} contains a secret-like field name`);
      assertNoSecretMaterial(child, `${location}.${key}`, depth + 1);
    }
    return;
  }
  if (typeof value === 'string' && (
    /authorization\s*:\s*bearer/i.test(value) ||
    /\bbearer\s+[a-z0-9._~+/=-]{12,}/i.test(value) ||
    /\bgh[pousr]_[a-z0-9_]{20,}/i.test(value) ||
    /\bgithub_pat_[a-z0-9_]{40,}/i.test(value) ||
    /\bglpat-[a-z0-9_-]{12,}/i.test(value) ||
    /(?:postgres(?:ql)?|https?):\/\/[^\s/:]+:[^@\s]+@/i.test(value) ||
    /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/.test(value)
  )) fail(`${location} contains secret-like material`);
}

function expectedPrefix(artifact) {
  if (artifact.artifactType === 'provider-live') return `providers.${artifact.provider}.`;
  if (artifact.artifactType === 'hosted-live') return 'hosted.';
  if (artifact.artifactType === 'automated') return 'automated.';
  return 'manual.';
}

/*
 * The qualification tooling's canonical JSON: the server's stored form
 * (apps/api/src/platform/values/stable-hash.ts), written here because a
 * qualification program must not load the server it qualifies. It is held
 * equal to the server's on every value by test/canonical-json-forms.test.js.
 */
function stableJson(value) {
  if (Array.isArray(value)) return `[${value.map(stableJson).join(',')}]`;
  if (value && typeof value === 'object') {
    return `{${Object.keys(value).sort().map(key => `${JSON.stringify(key)}:${stableJson(value[key])}`).join(',')}}`;
  }
  return JSON.stringify(value);
}

function sha256(value) {
  return crypto.createHash('sha256').update(String(value), 'utf8').digest('hex');
}

function validateProviderEvidence(artifact, historical = false) {
  const requirements = (historical ? HISTORICAL_PROVIDER_CAPABILITY_REQUIREMENTS : PROVIDER_CAPABILITY_REQUIREMENTS)[artifact.provider];
  if (!requirements) fail('provider artifact context is invalid');
  const expectedCapabilities = Object.keys(requirements).sort();
  if (
    !Array.isArray(artifact.capabilities) ||
    JSON.stringify(artifact.capabilities) !== JSON.stringify(expectedCapabilities)
  ) fail('provider artifact capabilities do not match the qualified proof contract');
  const expectedClaims = expectedCapabilities.map(capability => `providers.${artifact.provider}.${capability}`).sort();
  if (JSON.stringify(Object.keys(artifact.claims).sort()) !== JSON.stringify(expectedClaims)) {
    fail('provider artifact claims do not match the qualified proof contract');
  }
  if (artifact.status !== 'pass') fail('provider artifact status is invalid');
  if (!SHA256_PATTERN.test(String(artifact.targetHash || '')) || /^0{64}$/.test(artifact.targetHash)) {
    fail('provider artifact target hash is invalid');
  }
  if (!/^[0-9]+\.[0-9]+\.[0-9]+$/.test(String(artifact.nodeVersion || ''))) {
    fail('provider artifact Node version is invalid');
  }
  const startedAt = parseIsoTimestamp(artifact.startedAt, 'provider artifact start');
  if (startedAt.getTime() > new Date(artifact.completedAt).getTime()) {
    fail('provider artifact completed before it started');
  }
  const checkContract = historical
    ? historicalProviderCheckContract(artifact.provider) : providerCheckContract(artifact.provider);
  if (!Array.isArray(artifact.checks) || artifact.checks.length !== checkContract.length) {
    fail('provider artifact checks are incomplete');
  }
  for (let index = 0; index < checkContract.length; index += 1) {
    const check = artifact.checks[index];
    const contract = checkContract[index];
    if (!isPlainObject(check) || check.key !== contract.key) fail('provider artifact check order is invalid');
    const expectedFields = ['key', ...Object.keys(contract.fields)].sort();
    if (JSON.stringify(Object.keys(check).sort()) !== JSON.stringify(expectedFields)) {
      fail(`provider artifact check ${contract.key} contains incomplete or unsupported proof fields`);
    }
    for (const [field, rule] of Object.entries(contract.fields)) {
      if (rule === '$positive-integer') {
        if (!Number.isSafeInteger(check[field]) || check[field] <= 0) {
          fail(`provider artifact check ${contract.key} contains invalid proof`);
        }
      } else if (rule === '$non-negative-integer') {
        if (!Number.isSafeInteger(check[field]) || check[field] < 0) {
          fail(`provider artifact check ${contract.key} contains invalid proof`);
        }
      } else if (rule === '$sha256') {
        if (!SHA256_PATTERN.test(String(check[field] || '')) || /^0{64}$/.test(check[field])) {
          fail(`provider artifact check ${contract.key} contains invalid proof`);
        }
      } else if (check[field] !== rule) {
        fail(`provider artifact check ${contract.key} contains invalid proof`);
      }
    }
  }
}

function validateEvidenceEnvelope(input) {
  return validateEvidenceEnvelopeInternal(input);
}

// Audit-only decoding of historical proof contracts. The live gate never calls this.
function validateHistoricalEvidenceEnvelope(input) {
  return validateEvidenceEnvelopeInternal(input, true);
}

function validateEvidenceEnvelopeInternal(input, historical = false) {
  if (!isPlainObject(input)) fail('artifact verifier must return a parsed evidence envelope');
  const artifact = cloneJson(input);
  assertNoSecretMaterial(artifact);
  if (artifact.schemaVersion !== EVIDENCE_SCHEMA_VERSION) fail('artifact evidence schema does not match');
  if (!ARTIFACT_TYPES.includes(artifact.artifactType)) fail('artifact type is invalid');
  if (!SHA256_PATTERN.test(String(artifact.subjectSha256 || '')) || /^0{64}$/.test(artifact.subjectSha256)) {
    fail('artifact subject SHA-256 is invalid');
  }
  if (!COMMIT_PATTERN.test(String(artifact.sourceCommit || '')) || /^0{40}$/.test(artifact.sourceCommit)) {
    fail('artifact source commit is invalid');
  }
  if (!ORIGIN_PATTERN.test(String(artifact.originId || ''))) fail('artifact origin ID is invalid');
  parseIsoTimestamp(artifact.completedAt, 'artifact completion');
  if (artifact.cleanupVerified !== true) fail('artifact cleanup is not verified');
  if (!isPlainObject(artifact.claims) || Object.keys(artifact.claims).length === 0 || Object.keys(artifact.claims).length > 500) {
    fail('artifact claims are missing or invalid');
  }
  if (artifact.artifactType === 'provider-live') {
    if (!['github', 'gitlab', 'gitea'].includes(artifact.provider)) fail('provider artifact context is invalid');
    if (!SHA256_PATTERN.test(String(artifact.authorizedTargetSha256 || '')) || /^0{64}$/.test(artifact.authorizedTargetSha256)) {
      fail('provider target authorization hash is invalid');
    }
    validateProviderEvidence(artifact, historical);
  } else if (Object.hasOwn(artifact, 'provider')) {
    fail('non-provider artifact contains provider context');
  }
  if (artifact.artifactType === 'hosted-live') {
    if (
      !artifact.originId.endsWith('-hosted') ||
      !SHA256_PATTERN.test(String(artifact.authorizedTargetSha256 || '')) ||
      /^0{64}$/.test(artifact.authorizedTargetSha256) ||
      !SHA256_PATTERN.test(String(artifact.deploymentSha256 || '')) ||
      /^0{64}$/.test(artifact.deploymentSha256)
    ) fail('hosted artifact context is invalid');
    const attestation = artifact.operatorAttestation;
    if (
      !isPlainObject(attestation) ||
      JSON.stringify(Object.keys(attestation).sort()) !== JSON.stringify([
        'completedAt', 'keyId', 'record', 'recordSha256', 'schemaVersion'
      ]) ||
      attestation.schemaVersion !== '1.0.0' ||
      !/^[a-zA-Z0-9._-]{3,80}$/.test(String(attestation.keyId || '')) ||
      !SHA256_PATTERN.test(String(attestation.recordSha256 || '')) ||
      /^0{64}$/.test(attestation.recordSha256)
    ) fail('hosted operator attestation is invalid');
    const attestedAt = parseIsoTimestamp(attestation.completedAt, 'hosted operator attestation completion');
    if (attestedAt.getTime() > new Date(artifact.completedAt).getTime()) {
      fail('hosted artifact completed before its operator attestation');
    }
    const signedRecord = attestation.record;
    if (
      !isPlainObject(signedRecord) ||
      signedRecord.schemaVersion !== attestation.schemaVersion ||
      signedRecord.subjectSha256 !== artifact.subjectSha256 ||
      signedRecord.sourceCommit !== artifact.sourceCommit ||
      signedRecord.completedAt !== attestation.completedAt ||
      !isPlainObject(signedRecord.signature) ||
      signedRecord.signature.algorithm !== 'ed25519' ||
      signedRecord.signature.keyId !== attestation.keyId ||
      !/^[A-Za-z0-9+/]+={0,2}$/.test(String(signedRecord.signature.value || '')) ||
      sha256(stableJson(signedRecord)) !== attestation.recordSha256
    ) fail('hosted signed operator record does not match its attestation');
    if (
      !isPlainObject(signedRecord.checks) ||
      Object.hasOwn(signedRecord.checks, 'isolated-database-restore')
    ) fail('hosted operator record must not attest the workflow-runner restore');

    const restoreAttestation = artifact.restoreRunnerAttestation;
    if (
      !hasExactKeys(restoreAttestation, [
        'completedAt', 'record', 'recordSha256', 'schemaVersion'
      ]) ||
      restoreAttestation.schemaVersion !== '1.0.0' ||
      !isNonzeroSha256(restoreAttestation.recordSha256)
    ) fail('hosted restore runner attestation is invalid');
    const restoreAttestedAt = parseIsoTimestamp(
      restoreAttestation.completedAt,
      'hosted restore runner attestation completion'
    );
    if (restoreAttestedAt.getTime() > new Date(artifact.completedAt).getTime()) {
      fail('hosted artifact completed before its restore runner attestation');
    }
    const restoreRecord = restoreAttestation.record;
    const expectedRestoreOrigin = artifact.originId.endsWith('-hosted')
      ? `${artifact.originId.slice(0, -'-hosted'.length)}-restore`
      : '';
    if (
      !hasExactKeys(restoreRecord, [
        'schemaVersion', 'artifactType', 'subjectSha256', 'sourceCommit', 'originId',
        'completedAt', 'cleanupVerified', 'check', 'provenance', 'signature'
      ]) ||
      restoreRecord.schemaVersion !== restoreAttestation.schemaVersion ||
      restoreRecord.artifactType !== 'hosted-restore-runner' ||
      restoreRecord.subjectSha256 !== artifact.subjectSha256 ||
      restoreRecord.sourceCommit !== artifact.sourceCommit ||
      restoreRecord.originId !== expectedRestoreOrigin ||
      restoreRecord.completedAt !== restoreAttestation.completedAt ||
      restoreRecord.cleanupVerified !== true ||
      sha256(stableJson(restoreRecord)) !== restoreAttestation.recordSha256
    ) fail('hosted restore runner record does not match its attestation');
    const restoreProvenance = restoreRecord.provenance;
    const restoreSignature = restoreRecord.signature;
    const restoreRunId = expectedRestoreOrigin.slice('workflow-'.length, -'-restore'.length);
    if (
      !hasExactKeys(restoreProvenance, ['issuer', 'workflowOwnerProjectSha256', 'workflow', 'runId']) ||
      restoreProvenance.issuer !== 'github-actions' ||
      !isNonzeroSha256(restoreProvenance.workflowOwnerProjectSha256) ||
      !/^\.github\/workflows\/[a-zA-Z0-9._-]+\.ya?ml$/.test(String(restoreProvenance.workflow || '')) ||
      restoreProvenance.runId !== restoreRunId ||
      !hasExactKeys(restoreSignature, ['algorithm', 'keyId', 'value']) ||
      restoreSignature.algorithm !== 'hmac-sha256' ||
      restoreSignature.keyId !== `github-actions-${restoreRunId}` ||
      !isNonzeroSha256(restoreSignature.value)
    ) fail('hosted restore runner provenance is invalid');
    if (!hasExactKeys(restoreRecord.check, Object.keys(RESTORE_RUNNER_CHECK_CONTRACT))) {
      fail('hosted restore runner proof is invalid');
    }
    for (const [field, rule] of Object.entries(RESTORE_RUNNER_CHECK_CONTRACT)) {
      if (rule === '$sha256') {
        if (!isNonzeroSha256(restoreRecord.check[field])) fail('hosted restore runner proof is invalid');
      } else if (rule === '$migration') {
        if (!/^\d{3}_[a-z0-9_-]+$/.test(String(restoreRecord.check[field] || ''))) fail('hosted restore runner proof is invalid');
      } else if (restoreRecord.check[field] !== rule) {
        fail('hosted restore runner proof is invalid');
      }
    }
    if (
      restoreRecord.check.sourceIdentitySha256 === restoreRecord.check.targetIdentitySha256 ||
      !isPlainObject(artifact.checks) ||
      stableJson(artifact.checks['isolated-database-restore']) !== stableJson(restoreRecord.check)
    ) fail('hosted restore runner proof is not bound to the hosted evidence');
  }
  const prefix = expectedPrefix(artifact);
  for (const [label, claim] of Object.entries(artifact.claims)) {
    if (!CLAIM_PATTERN.test(label) || !label.startsWith(prefix)) fail('artifact contains a claim outside its context');
    if (!isPlainObject(claim)) fail('artifact claim is invalid');
    if (!['pass', 'fail', 'blocked'].includes(claim.status)) fail('artifact claim status is invalid');
    if (typeof claim.cleanupVerified !== 'boolean') fail('artifact claim cleanup state is invalid');
    const claimTime = parseIsoTimestamp(claim.completedAt, `artifact claim ${label}`);
    if (claimTime.getTime() > new Date(artifact.completedAt).getTime()) {
      fail('artifact completed before one of its claims');
    }
  }
  return deepFreeze(artifact);
}

function artifactTypeForLabel(label) {
  if (String(label).startsWith('automated.')) return 'automated';
  if (String(label).startsWith('providers.')) return 'provider-live';
  if (String(label).startsWith('hosted.')) return 'hosted-live';
  if (String(label).startsWith('manual.')) return 'manual';
  fail('qualification evidence label is invalid');
}

/*
 * Resolve a key id against the operator keyring and return it ready to verify.
 *
 * Shared by the two records an operator signs, so a keyring the one accepts
 * cannot be a keyring the other rejects.
 */
function trustedOperatorKey(trustedOperatorKeys, keyId) {
  if (
    !isPlainObject(trustedOperatorKeys) ||
    Object.keys(trustedOperatorKeys).length === 0 ||
    Object.keys(trustedOperatorKeys).length > 16
  ) fail('trusted operator keyring is invalid');
  if (!Object.hasOwn(trustedOperatorKeys, keyId)) fail('hosted operator signature key is not trusted');
  const encoded = String(trustedOperatorKeys[keyId] || '').trim();
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(encoded) || encoded.length > 4096) {
    fail('trusted operator public key is invalid');
  }
  try {
    const publicKey = crypto.createPublicKey({
      key: Buffer.from(encoded, 'base64'),
      format: 'der',
      type: 'spki'
    });
    if (publicKey.asymmetricKeyType !== 'ed25519') throw new Error('wrong key type');
    return publicKey;
  } catch {
    return fail('trusted operator public key is invalid');
  }
}

/*
 * The restore witness closes the one gap the rest of this file cannot.
 *
 * The restore runner signs its record with a key generated inside its own job
 * and destroyed when the job ends, so nothing downstream can verify that HMAC
 * -- it is an in-run integrity check, not a signature anyone else can check.
 * Everything else about the restore proof is shape and cross-reference, which
 * means whoever can produce the evidence can also produce a restore record the
 * gate accepts, digests and all.
 *
 * The witness is the operator saying, with the key this gate already trusts,
 * "this exact restore record is the one from that run". It deliberately does
 * not attest that the restore passed -- that claim stays the runner's, which
 * is why the operator's own record is still forbidden from carrying it.
 */
function verifyRestoreWitness(input, witness, trustedOperatorKeys) {
  const artifact = validateEvidenceEnvelope(input);
  if (artifact.artifactType !== 'hosted-live') fail('restore witness verification requires hosted evidence');
  if (!isPlainObject(witness) || !hasExactKeys(witness, [
    'artifactType', 'completedAt', 'originId', 'restoreRecordSha256',
    'schemaVersion', 'signature', 'sourceCommit', 'subjectSha256'
  ])) fail('hosted restore witness fields do not match the schema');
  if (witness.schemaVersion !== '1.0.0' || witness.artifactType !== 'hosted-restore-witness') {
    fail('hosted restore witness schema does not match');
  }
  if (
    witness.subjectSha256 !== artifact.subjectSha256 ||
    witness.sourceCommit !== artifact.sourceCommit ||
    witness.originId !== artifact.originId
  ) fail('hosted restore witness is not bound to this run');
  if (witness.restoreRecordSha256 !== artifact.restoreRunnerAttestation.recordSha256) {
    fail('hosted restore witness does not cover the restore record in evidence');
  }
  /*
   * The operator can only witness a record that already exists, so a witness
   * dated before the run it covers was signed against something else.
   */
  const witnessedAt = parseIsoTimestamp(witness.completedAt, 'hosted restore witness completion');
  if (witnessedAt.getTime() < new Date(artifact.restoreRunnerAttestation.completedAt).getTime()) {
    fail('hosted restore witness predates the restore it covers');
  }
  const signature = witness.signature;
  if (
    !isPlainObject(signature) ||
    !hasExactKeys(signature, ['algorithm', 'keyId', 'value']) ||
    signature.algorithm !== 'ed25519' ||
    !/^[a-zA-Z0-9._-]{3,80}$/.test(String(signature.keyId || '')) ||
    !/^[A-Za-z0-9+/]+={0,2}$/.test(String(signature.value || ''))
  ) fail('hosted restore witness signature is invalid');
  const publicKey = trustedOperatorKey(trustedOperatorKeys, signature.keyId);
  const unsigned = cloneJson(witness);
  delete unsigned.signature;
  if (!crypto.verify(
    null,
    Buffer.from(stableJson(unsigned), 'utf8'),
    publicKey,
    Buffer.from(signature.value, 'base64')
  )) fail('hosted restore witness signature does not verify');
  return true;
}

function verifyHostedOperatorSignature(input, trustedOperatorKeys) {
  const artifact = validateEvidenceEnvelope(input);
  if (artifact.artifactType !== 'hosted-live') fail('operator signature verification requires hosted evidence');
  const signedRecord = artifact.operatorAttestation.record;
  const publicKey = trustedOperatorKey(trustedOperatorKeys, signedRecord.signature.keyId);
  const unsigned = cloneJson(signedRecord);
  const signature = Buffer.from(unsigned.signature.value, 'base64');
  delete unsigned.signature;
  if (!crypto.verify(null, Buffer.from(stableJson(unsigned), 'utf8'), publicKey, signature)) {
    fail('hosted operator signature does not verify');
  }
  return true;
}

module.exports = Object.freeze({
  EVIDENCE_SCHEMA_VERSION,
  HOSTED_CAPABILITY_REQUIREMENTS,
  PROVIDER_CAPABILITY_REQUIREMENTS,
  providerCheckContract,
  providerProbeKeys,
  validateEvidenceEnvelope,
  validateHistoricalEvidenceEnvelope,
  verifyHostedOperatorSignature,
  verifyRestoreWitness,
  artifactTypeForLabel,
  stableJson
});
