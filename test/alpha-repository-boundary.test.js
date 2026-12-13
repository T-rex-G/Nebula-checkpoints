'use strict';

const { serverEntry } = require('./helpers/server-entry');
const { freePort } = require('./helpers/free-port');
const assert = require('assert');
const { signedIn } = require('./helpers/signed-in-account');
const { providerIdentityKey } = require('../apps/api/src/modules/identity-access/index.ts');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');
const { evidenceRecordHash } = require('../apps/api/src/modules/corona/index.ts');
const { hashJson } = require('../apps/api/src/platform/values/stable-hash.ts');
const { KEY_PURPOSES, deriveKey, deriveSecret } = require('../apps/api/src/platform/crypto/key-derivation.ts');
const {
  createCsrfToken,
  createStepUpGrant,
  normalizeStepUpRequest,
  scopeHash
} = require('../apps/api/src/platform/authorization/security-foundation.ts');

const root = path.resolve(__dirname, '..');
const port = freePort();
const secret = 'alpha-boundary-test-secret-0123456789abcdef-0123456789abcdef';
const snapKey = 'alpha-boundary-snapshot-secret-fedcba9876543210-fedcba9876543210';
/* The server derives a purpose-specific key per construction; mirror those
   derivations rather than the single raw secret they replaced. */
const key = deriveKey(secret, KEY_PURPOSES.SESSION_CONTENT);
const csrfSecret = deriveSecret(secret, KEY_PURPOSES.CSRF_TOKEN);
const stepUpSecret = deriveSecret(secret, KEY_PURPOSES.STEP_UP_GRANT);
const termsVersion = '2026-07-30';
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'nv-alpha-server-boundary-'));
const fixture = path.join(tmp, 'fixture.js');
const eventLog = path.join(tmp, 'events.log');
const alphaStateFile = path.join(tmp, 'alpha-state.json');
const sessionNonce = 'a'.repeat(48);
const webhookId = 'b'.repeat(32);
const webhookSecret = 'alpha-live-stream-webhook-secret';

function seal(value) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([
    cipher.update(JSON.stringify(value), 'utf8'),
    cipher.final()
  ]);
  return Buffer.concat([iv, cipher.getAuthTag(), encrypted]).toString('base64url');
}

/*
 * Accounts as a session holds them. The GitHub account is the one the fixture
 * provider answers for (id 7), keyed by that id; an account of a retired
 * provider carries the key it was written under; an App connection in the
 * alpha is keyed by its installation. Each is its tester's.
 */
function account(provider, baseUrl) {
  const named = {
    provider,
    baseUrl,
    login: 'fixture-user',
    avatar: '',
    authMethod: 'token',
    token: `fixture-${provider}-token`
  };
  return provider === 'github'
    ? signedIn({ ...named, providerAccountId: 7 })
    : { ...named, identityKey: hashJson({ provider, baseUrl, login: named.login }) };
}

function githubAppAccount() {
  const connection = {
    provider: 'github',
    baseUrl: '',
    login: 'fixture-user',
    avatar: '',
    authMethod: 'github-app',
    token: '',
    installationId: 4242,
    installationAccountId: 4343
  };
  return { ...connection, identityKey: providerIdentityKey(connection) };
}

const accounts = Object.freeze({
  github: account('github', ''),
  gitlab: account('gitlab', 'https://gitlab.com'),
  gitlabPath: account('gitlab', 'https://gitlab.com/root'),
  gitea: account('gitea', 'https://gitea.example'),
  giteaPath: account('gitea', 'https://gitea.example/root'),
  githubApp: githubAppAccount()
});

/* The key an account carries: what its session, its CSRF token and its step-up grant are bound to. */
function identityKey(selectedAccount) {
  return selectedAccount.identityKey;
}

function providerSession(selectedAccount, stepUp = null) {
  return seal({
    accounts: [selectedAccount],
    active: 0,
    security: { sessionNonce, stepUp },
    safety: {
      readOnly: false,
      freezeSync: false,
      protected: {
        'Acme/Demo': ['allowed.txt'],
        'Acme/Production': ['private.txt']
      }
    }
  });
}

const appDeleteOperation = normalizeStepUpRequest(
  'repository.delete',
  { owner: 'acme', repo: 'demo' },
  { provider: 'github', identityKey: identityKey(accounts.githubApp) }
);
const appDeleteJti = crypto.randomUUID();
const appDeleteStepUp = {
  jti: appDeleteJti,
  action: appDeleteOperation.action,
  scopeHash: scopeHash(appDeleteOperation.scope),
  expiresAt: Date.now() + 300000,
  assurance: 'github-app'
};
const appDeleteGrant = createStepUpGrant(stepUpSecret, {
  sessionBinding: sessionNonce,
  identityKey: identityKey(accounts.githubApp),
  action: appDeleteOperation.action,
  scope: appDeleteOperation.scope,
  assurance: 'github-app'
}, { jti: appDeleteJti, ttlMs: 300000 });

const providerSessions = {
  'provider-github': providerSession(accounts.github),
  'provider-gitlab': providerSession(accounts.gitlab),
  'provider-gitlab-path': providerSession(accounts.gitlabPath),
  'provider-gitea': providerSession(accounts.gitea),
  'provider-gitea-path': providerSession(accounts.giteaPath),
  'provider-app': providerSession(accounts.githubApp),
  /* A retired account still selected beside a GitHub one: nothing may act as the GitHub one in its place. */
  'provider-mixed-retired-active': seal({
    accounts: [accounts.gitlab, accounts.github], active: 0,
    security: { sessionNonce, stepUp: null },
    safety: { readOnly: false, freezeSync: false, protected: {} }
  }),
  'provider-app-delete': providerSession(accounts.githubApp, appDeleteStepUp),
  /* The same pair, for removing the retired account. */
  'provider-mixed-retired-remove': seal({
    accounts: [accounts.gitlab, accounts.github], active: 0,
    security: { sessionNonce, stepUp: null },
    safety: { readOnly: false, freezeSync: false, protected: {} }
  })
};

const fixtureSource = String.raw`
'use strict';
const fs = require('fs');
const path = require('path');
const Module = require('module');
const { evidenceRecordHash } = require(path.join(process.env.NV_ALPHA_TEST_ROOT, 'apps', 'api', 'src', 'modules', 'corona', 'index.ts'));
const { hashJson } = require(path.join(process.env.NV_ALPHA_TEST_ROOT, 'apps', 'api', 'src', 'platform', 'values', 'stable-hash.ts'));
const { KEY_PURPOSES, deriveSecret } = require(path.join(process.env.NV_ALPHA_TEST_ROOT, 'apps', 'api', 'src', 'platform', 'crypto', 'key-derivation.ts'));
const sessionSecret = process.env.SESSION_SECRET;
const originalLoad = Module._load;
const originalSetInterval = global.setInterval;
const eventLog = process.env.NV_ALPHA_TEST_EVENT_LOG;
const alphaStateFile = process.env.NV_ALPHA_TEST_STATE_FILE;
const sessions = new Map(Object.entries(JSON.parse(process.env.NV_ALPHA_TEST_PROVIDER_SESSIONS || '{}')));
const sessionRevisions = new Map([...sessions.keys()].map(sid => [sid, 0]));

global.setInterval = function acceleratedLiveValidation(callback, delay, ...args) {
  return originalSetInterval(callback, delay === 15000 ? 5 : delay, ...args);
};

/*
 * The evidence ledger is only meaningful if a written chain can be read back
 * and verified, so this store keeps appended rows instead of discarding them.
 */
const evidenceRows = [];

/*
 * Stand in for a deployment that already had an evidence chain when the hashing
 * key was rotated. The first record for a repository is hashed with the former
 * raw session secret and marked legacy, so every record the server appends
 * afterwards extends a chain that straddles the rotation.
 *
 * Records carry no key identifier; verification tries the active key and then
 * each retired one. Two eras are seeded, because this ledger has survived two
 * key changes: one record hashed with the raw session secret from before the
 * evidence key was separated, and one hashed with the evidence key derived from
 * a previous SESSION_SECRET, from before that secret was rotated.
 *
 * Without the retired keys these rows would fail to reproduce their hash, and a
 * tamper-evident ledger would report tampering that never happened.
 */
const EVIDENCE_GENESIS = 'NEBULAVERSE-EVIDENCE-GENESIS-V2';
function seedLegacyEvidence(repoKey) {
  if (!repoKey || evidenceRows.some(row => row.repo_key === repoKey)) return;
  const priorSecret = JSON.parse(process.env.NV_EVIDENCE_RETIRED_SESSION_SECRETS_JSON)[0];
  const eras = [
    { recordId: 'pre-separation-record', secret: sessionSecret },
    { recordId: 'pre-rotation-record', secret: deriveSecret(priorSecret, KEY_PURPOSES.EVIDENCE_LEDGER) }
  ];
  let previousHash = EVIDENCE_GENESIS;
  for (const era of eras) {
    const payloadHash = hashJson({ record: era.recordId });
    const recordHash = evidenceRecordHash(
      era.secret, previousHash, repoKey, 'webhook', era.recordId, payloadHash
    );
    evidenceRows.push({
      seq: evidenceRows.length + 1,
      repo_key: repoKey,
      kind: 'webhook',
      record_id: era.recordId,
      previous_hash: previousHash,
      record_hash: recordHash,
      payload_hash: payloadHash,
      created_at: new Date().toISOString()
    });
    previousHash = recordHash;
  }
}

function record(event) {
  fs.appendFileSync(eventLog, JSON.stringify(event) + '\n');
}

function accessError(message, code, status) {
  const error = new Error(message);
  error.code = code;
  error.status = status;
  return error;
}

function alphaState(letter) {
  const state = JSON.parse(fs.readFileSync(alphaStateFile, 'utf8'));
  return state[letter] || 'active';
}

function activeSession(letter) {
  const scopes = {
    A: ['github:github.com/acme/demo'],
    M: ['github:github.com/acme/demo', 'gitlab:gitlab.com/acme/old'],
    N: ['github:github.com/acme/demo', 'gitea:git.example/acme/old'],
    /*
     * An unbound invitation: no scopes, so no list to check against. It is a
     * distinct shape from a session whose scopes failed to load, which is why
     * the server asks for an array of length zero and nothing else -- and why
     * this is spelled out here rather than left to a missing entry, which is
     * what every letter below the map means and which must still refuse.
     */
    U: [],
    G: ['github:github.com/fixture-user/cohort-new'],
    E: ['gitlab:gitlab.com/acme/demo'],
    F: ['gitea:gitea.example/acme/demo'],
    P: ['gitea:gitea.example/acme/demo'],
    Q: ['gitlab:gitlab.com/acme/demo']
  }[letter];
  if (!scopes) throw accessError('Alpha access is required', 'ALPHA_ACCESS_REQUIRED', 401);
  return {
    testerId: '10000000-0000-4000-8000-000000000001',
    testerLabel: 'Invited tester',
    repositoryScopes: scopes,
    termsVersion: process.env.NV_ALPHA_TERMS_VERSION,
    expiresAt: '2026-08-05T12:00:00.000Z'
  };
}

/* The real module's exports, so the server meets the same interface it ships against. */
class AlphaAccessOperationalError extends Error {
  constructor() {
    super('Alpha access operation could not be completed');
    this.name = 'AlphaAccessOperationalError';
  }
}

class AlphaAccessStore {
  constructor() {}

  async redeemInvite(input) {
    record({ kind: 'alpha.redeem', input });
    if (input.code === 'valid-invitation' && input.termsVersion === process.env.NV_ALPHA_TERMS_VERSION) {
      return {
        tester: activeSession('A'),
        sessionId: 'A'.repeat(43),
        expiresAt: '2026-08-05T12:00:00.000Z'
      };
    }
    if (input.code === 'locked-invitation') {
      throw accessError('raw lock detail must stay private', 'ALPHA_REDEMPTION_LOCKED', 403);
    }
    if (input.code === 'operational-invitation') {
      throw new Error('raw database detail and secret nvx_alpha_private');
    }
    throw accessError('generic store rejection', 'ALPHA_INVITE_REJECTED', 403);
  }

  async readSession(sessionId, options = {}) {
    const letter = String(sessionId || '').slice(0, 1);
    const state = alphaState(letter);
    record({
      kind: 'alpha.read',
      sessionId,
      touch: options.touch !== false,
      state
    });
    if (letter === 'B' || state === 'expired') {
      throw accessError('raw expiry detail', 'ALPHA_SESSION_EXPIRED', 401);
    }
    if (letter === 'C' || state === 'revoked') {
      throw accessError('raw revocation detail', 'ALPHA_ACCESS_REVOKED', 403);
    }
    if (letter === 'D' || state === 'operational') {
      const error = new Error('raw driver failure with secret');
      error.code = 'RAW_DATABASE_SECRET';
      error.status = 418;
      throw error;
    }
    return activeSession(letter);
  }
}

class AlphaPrivacyStore {
  constructor(options) {
    this.sessionCodec = options.sessionCodec;
  }

  async readHostedProviderSession(input) {
    record({ kind: 'privacy.read', testerId: input.testerId, sessionId: input.sessionId });
    const data = sessions.get(String(input.sessionId));
    if (!data) throw accessError('Provider session unavailable', 'ALPHA_PROVIDER_SESSION_UNAVAILABLE', 401);
    return {
      session: this.sessionCodec.decode(data),
      revision: sessionRevisions.get(String(input.sessionId)) || 0
    };
  }

  async mutateHostedProviderSession(input) {
    const sid = String(input.sessionId);
    const data = sessions.get(sid);
    if (!data) throw accessError('Provider session unavailable', 'ALPHA_PROVIDER_SESSION_UNAVAILABLE', 401);
    const revision = sessionRevisions.get(sid) || 0;
    const next = await input.mutate(this.sessionCodec.decode(data), { revision, attempt: 0 });
    sessions.set(sid, this.sessionCodec.encode(next));
    sessionRevisions.set(sid, revision + 1);
    return { session: next, revision: revision + 1 };
  }

  async connectHostedProviderAccount(input) {
    const sid = String(input.sessionId);
    const session = { accounts: [input.account], active: 0 };
    sessions.set(sid, this.sessionCodec.encode(session));
    sessionRevisions.set(sid, 0);
    return { session, revision: 0 };
  }

  async createCleanupTask(input) {
    record({ kind: 'privacy.cleanup.create', input });
    return {
      cleanupId: '70000000-0000-4000-8000-000000000001',
      status: 'pending'
    };
  }

  async inspectProviderWebhookCleanup(input) {
    record({ kind: 'privacy.cleanup.inspect', input });
    throw accessError(
      'Provider webhook ownership could not be verified',
      'ALPHA_PROVIDER_WEBHOOK_OWNERSHIP_CONFLICT',
      409
    );
  }

  async completeProviderWebhookCleanup(input) {
    record({ kind: 'privacy.cleanup.complete', input });
    return { verified: true, shared: false, localRemoved: true };
  }
}

class Pool {
  on() { return this; }
  async connect() {
    return {
      query: this.query.bind(this),
      release() {}
    };
  }

  async query(sql, params = []) {
    const normalized = String(sql).replace(/\s+/g, ' ').trim();
    if (normalized.startsWith('SELECT 1 FROM nv_sessions WHERE sid=')) {
      const data = sessions.get(String(params[0]));
      return { rows: data ? [{ ok: 1 }] : [], rowCount: data ? 1 : 0 };
    }
    if (normalized.startsWith('SELECT data FROM nv_sessions WHERE sid=')) {
      const data = sessions.get(String(params[0]));
      return { rows: data ? [{ data }] : [], rowCount: data ? 1 : 0 };
    }
    if (normalized.startsWith('INSERT INTO nv_sessions')) {
      record({ kind: 'session.write', sid: String(params[0]) });
      sessions.set(String(params[0]), String(params[1]));
      return { rows: [], rowCount: 1 };
    }
    if (normalized.startsWith('INSERT INTO nv_security_state')) {
      record({ kind: 'safety.write' });
      return { rows: [], rowCount: 1 };
    }
    if (normalized.startsWith('INSERT INTO nv_evidence_chain')) {
      record({ kind: 'evidence.write' });
      evidenceRows.push({
        seq: evidenceRows.length + 1,
        repo_key: String(params[0]),
        kind: String(params[1]),
        record_id: String(params[2]),
        previous_hash: String(params[3]),
        record_hash: String(params[4]),
        payload_hash: String(params[5]),
        created_at: new Date().toISOString()
      });
      return { rows: [{ seq: evidenceRows.length, created_at: new Date().toISOString() }], rowCount: 1 };
    }
    if (normalized.startsWith('SELECT record_hash FROM nv_evidence_chain')) {
      seedLegacyEvidence(String(params[0]));
      const chain = evidenceRows.filter(row => row.repo_key === String(params[0]));
      const head = chain[chain.length - 1];
      return { rows: head ? [{ record_hash: head.record_hash }] : [], rowCount: head ? 1 : 0 };
    }
    if (normalized.startsWith('SELECT count(*)::int AS total FROM nv_evidence_chain')) {
      seedLegacyEvidence(String(params[0]));
      const total = evidenceRows.filter(row => row.repo_key === String(params[0])).length;
      return { rows: [{ total }], rowCount: 1 };
    }
    if (normalized.startsWith('SELECT seq,kind,record_id,previous_hash,record_hash,payload_hash,created_at FROM nv_evidence_chain')) {
      seedLegacyEvidence(String(params[0]));
      const chain = evidenceRows
        .filter(row => row.repo_key === String(params[0]))
        .slice(0, Number(params[1]));
      return { rows: chain, rowCount: chain.length };
    }
    if (normalized.startsWith('SELECT hook_id,owner,repo,identity_key,secret_enc,active FROM nv_webhooks')) {
      return {
        rows: [{
          hook_id: process.env.NV_ALPHA_TEST_WEBHOOK_ID,
          owner: 'Acme',
          repo: 'Demo',
          identity_key: process.env.NV_ALPHA_TEST_WEBHOOK_IDENTITY,
          secret_enc: process.env.NV_ALPHA_TEST_WEBHOOK_SECRET_ENC,
          active: true
        }],
        rowCount: 1
      };
    }
    if (normalized.startsWith('SELECT hook_id,provider_hook_id,alpha_resource_key_hash FROM nv_webhooks')) {
      return {
        rows: [{
          hook_id: process.env.NV_ALPHA_TEST_WEBHOOK_ID,
          provider_hook_id: 'upgrade-provider-hook-91',
          alpha_resource_key_hash: null
        }],
        rowCount: 1
      };
    }
    if (normalized.startsWith('UPDATE nv_webhooks SET alpha_resource_key_hash=')) {
      record({
        kind: 'webhook.hash.backfill',
        resourceKeyHash: String(params[0]),
        hookId: String(params[1])
      });
      return { rows: [{ alpha_resource_key_hash: params[0] }], rowCount: 1 };
    }
    if (normalized.startsWith('DELETE FROM nv_webhooks WHERE hook_id=')) {
      record({ kind: 'webhook.local.delete', hookId: String(params[0]) });
      return { rows: [], rowCount: 1 };
    }
    if (normalized.startsWith('SELECT state FROM nv_security_state')) {
      return { rows: [], rowCount: 0 };
    }
    if (normalized.startsWith('INSERT INTO nv_intelligence_events')) {
      record({ kind: 'repository.event', eventId: String(params[0]) });
      return {
        rows: [{ created_at: new Date().toISOString() }],
        rowCount: 1
      };
    }
    if (normalized.startsWith('DELETE FROM nv_sessions WHERE sid=')) {
      return { rows: [], rowCount: sessions.delete(String(params[0])) ? 1 : 0 };
    }
    if (normalized === 'SELECT 1') return { rows: [{ ok: 1 }], rowCount: 1 };
    /*
     * The rate limit's counter, as a counter answers that has counted one request: this boundary is not about limits, and
     * the store refuses to decide on an answer a counting statement cannot give -- the empty one below among them.
     */
    if (normalized.startsWith('WITH counted_identity AS')) {
      return { rows: [{ identity_count: 1, identity_remaining_ms: 60000, network_count: 1, network_remaining_ms: 60000 }], rowCount: 1 };
    }
    return { rows: [], rowCount: 0 };
  }

  async end() {}
}

/*
 * The modules this fixture stands in for, where the server's composition root
 * imports them, and the webhook worker where governance's host starts it.
 * Those importers are ES modules, whose imports do not pass through
 * Module._load, so each seam is a module hook instead: the importer is handed
 * a module that re-exports the real one with this fixture's exports in their
 * place, and every other importer still gets the real module. .ts as the
 * source names them, .js as the compiled tree does.
 */
const FIXTURE = Symbol.for('nv.alpha-boundary.fixture');
const ROOT_FILE = /\/apps\/api\/src\/(?:main|composition\/[^/]+)\.[jt]s$/;
const SEAMS = [
  /* The identity-access module, its stores replaced by this fixture's. */
  {
    name: 'identity-access', importer: ROOT_FILE, module: /\/apps\/api\/src\/modules\/identity-access\/index\.[jt]s$/,
    exports: { AlphaAccessStore, AlphaAccessOperationalError, AlphaPrivacyStore }
  },
  /* The GitHub provider module, its credential resolution replaced by this fixture's. */
  {
    name: 'github-provider', importer: ROOT_FILE, module: /\/apps\/api\/src\/modules\/github-provider\/index\.[jt]s$/,
    exports: {
      async resolveProviderAccount(account) {
        record({ kind: 'credential.resolve', authMethod: account && account.authMethod });
        if (account && account.authMethod === 'github-app') {
          record({ kind: 'installation.lookup', installationId: account.installationId });
          record({ kind: 'token.mint', installationId: account.installationId });
          return { ...account, token: 'uncached-fixture-installation-token' };
        }
        return { ...account };
      }
    }
  },
  {
    name: 'migrations', importer: ROOT_FILE, module: /\/apps\/api\/src\/platform\/persistence\/migrations\.[jt]s$/,
    exports: {
      loadMigrations: () => [{ id: '015_alpha_privacy' }],
      runMigrations: async () => ({ applied: [], total: 15 }),
      verifyMigrations: async () => ({
        ok: true,
        expectedLatest: '015_alpha_privacy',
        missing: [],
        changed: [],
        unknown: []
      })
    }
  },
  /* The pool, built from this fixture's Pool: the pool module's own import of pg is an ES module's too. */
  {
    name: 'database-pool', importer: ROOT_FILE, module: /\/apps\/api\/src\/platform\/persistence\/database-pool\.[jt]s$/,
    exports: { createDatabasePool: (connectionString, onIdleError) => new Pool({ connectionString }).on('error', onIdleError) }
  },
  /* Governance's webhook worker, held still. */
  {
    name: 'webhook-worker',
    importer: /\/apps\/api\/src\/modules\/kepler\/application\/governance-host\.[jt]s$/,
    module: /\/apps\/api\/src\/modules\/kepler\/delivery\/governance-webhook-worker\.[jt]s$/,
    exports: { startWebhookWorker: () => ({ stop() {} }) }
  }
];
globalThis[FIXTURE] = Object.fromEntries(SEAMS.map(seam => [seam.name, seam.exports]));
Module.registerHooks({
  resolve(specifier, context, nextResolve) {
    const resolved = nextResolve(specifier, context);
    if (!context.parentURL || !resolved.url.startsWith('file:')) return resolved;
    const seam = SEAMS.find(candidate => candidate.module.test(new URL(resolved.url).pathname)
      && candidate.importer.test(new URL(context.parentURL).pathname));
    return seam ? { ...resolved, url: resolved.url + '?nv-fixture=' + seam.name } : resolved;
  },
  load(url, context, nextLoad) {
    const seam = /\?nv-fixture=([\w-]+)$/.exec(url);
    if (!seam) return nextLoad(url, context);
    record({ kind: 'fixture.seam', name: seam[1] });
    const names = Object.keys(globalThis[FIXTURE][seam[1]]);
    return {
      format: 'module',
      shortCircuit: true,
      source: 'export * from ' + JSON.stringify(url.slice(0, seam.index)) + ';\n'
        + 'export const { ' + names.join(', ') + ' } = globalThis[Symbol.for(' + JSON.stringify('nv.alpha-boundary.fixture') + ')]['
        + JSON.stringify(seam[1]) + '];\n'
    };
  }
});
Module._load = function load(request, parent, isMain) {
  if (request === 'pg') return { Pool };
  if (request === 'dns') {
    return { promises: { lookup: async () => [{ address: '93.184.216.34', family: 4 }] } };
  }
  return originalLoad.call(this, request, parent, isMain);
};

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' }
  });
}

global.fetch = async function providerFetch(url, options = {}) {
  const href = String(url);
  record({ kind: 'provider.fetch', method: options.method || 'GET', url: href });
  if (/\/repos\/Acme\/Demo\/commits\?/i.test(href)) {
    return jsonResponse([{ sha: 'a'.repeat(40), commit: {
      message: 'Allowed activity', author: { name: 'Fixture', date: '2026-01-01T10:00:00Z' },
      committer: { date: '2026-09-20T10:00:00Z' }
    } }]);
  }
  if (/api\.github\.com\/user$/.test(href)) {
    return jsonResponse({ id: 7, login: 'fixture-user', name: 'Fixture', avatar_url: '' });
  }
  if (/api\.github\.com\/user\/repos\?/.test(href)) {
    return jsonResponse([
      {
        full_name: 'Acme/Demo',
        name: 'Demo',
        owner: { login: 'Acme' },
        private: true,
        default_branch: 'main'
      },
      {
        full_name: 'Acme/Production',
        name: 'Production',
        owner: { login: 'Acme' },
        private: true,
        default_branch: 'main'
      }
    ]);
  }
  if (href === 'https://api.github.com/repos/acme/production') {
    return jsonResponse({
      id: 21, full_name: 'Acme/Production', default_branch: 'main',
      private: true, description: 'Production'
    });
  }
  if (href === 'https://api.github.com/repos/acme/production/branches?per_page=100') {
    return jsonResponse([{ name: 'main', protected: true, commit: { sha: 'c'.repeat(40) } }]);
  }
  if ((href === 'https://api.github.com/user/repos' && options.method === 'POST')
    || href === 'https://api.github.com/repos/fixture-user/cohort-new') {
    return jsonResponse({ id: 12, full_name: 'fixture-user/cohort-new', default_branch: 'main' });
  }
  if (/api\.github\.com\/repos\/acme\/demo\/notifications\?/.test(href)) {
    return jsonResponse([
      { id: 'allowed', repository: { full_name: 'Acme/Demo' }, subject: { title: 'Allowed update', type: 'Issue' } },
      { id: 'outside', repository: { full_name: 'Acme/Production' }, subject: { title: 'Private production incident', type: 'Issue' } }
    ]);
  }
  if (/api\.github\.com\/notifications\?/.test(href)) {
    return jsonResponse([{
      id: 'notification-1',
      reason: 'security_alert',
      unread: true,
      updated_at: '2026-07-30T00:00:00.000Z',
      subject: { title: 'Private production incident', type: 'Issue' },
      repository: {
        full_name: 'Acme/Production',
        html_url: 'https://github.com/Acme/Production'
      }
    }]);
  }
  if (/api\.github\.com\/search\/code\?/.test(href)) {
    return jsonResponse({
      items: [{ name: 'README.md', path: 'README.md', repository: { full_name: 'Acme/Demo' } }]
    });
  }
  return jsonResponse({ message: 'unexpected provider fixture URL: ' + href }, 500);
};
`;

fs.writeFileSync(fixture, fixtureSource, { mode: 0o600 });
fs.writeFileSync(eventLog, '', { mode: 0o600 });
fs.writeFileSync(alphaStateFile, JSON.stringify({ A: 'active' }), { mode: 0o600 });

const child = spawn(process.execPath, ['-r', fixture, serverEntry()], {
  cwd: root,
  env: {
    ...process.env,
    PORT: String(port),
    NODE_ENV: 'production',
    /* This deployment holds records written before the ledger key was separated
       from SESSION_SECRET, so it opts in to accepting that retired key. Without
       this the chain below is refused, which is the production default. */
    NV_EVIDENCE_LEGACY_SESSION_KEY: 'true',
    /* This ledger also predates a SESSION_SECRET rotation, so the previous
       secret is supplied and its derived evidence key stays verifiable. */
    NV_EVIDENCE_RETIRED_SESSION_SECRETS_JSON: JSON.stringify([
      'alpha-boundary-prior-secret-0123456789abcdef-0123456789abcdef'
    ]),
    SESSION_SECRET: secret,
    NV_SNAPSHOT_SIGNING_KEY_ID: 'alpha-boundary-snapshot-key',
    NV_SNAPSHOT_SIGNING_SECRET: snapKey,
    DATABASE_URL: 'postgresql://alpha:test@db.example.test/alpha?sslmode=verify-full',
    NV_ALPHA_ACCESS_MODE: 'invite',
    NV_ALPHA_INVITE_PEPPER: 'alpha-test-pepper-0123456789abcdef-0123456789abcdef',
    NV_ALPHA_TERMS_VERSION: termsVersion,
    NV_ALPHA_TEST_EVENT_LOG: eventLog,
    NV_ALPHA_TEST_ROOT: root,
    NV_TRUSTED_PROXIES: '127.0.0.1/32,::1/128',
    NV_ALPHA_TEST_STATE_FILE: alphaStateFile,
    NV_ALPHA_TEST_WEBHOOK_ID: webhookId,
    NV_ALPHA_TEST_WEBHOOK_IDENTITY: identityKey(accounts.github),
    NV_ALPHA_TEST_WEBHOOK_SECRET_ENC: seal({ secret: webhookSecret }),
    NV_ALPHA_TEST_PROVIDER_SESSIONS: JSON.stringify(providerSessions)
  },
  stdio: ['ignore', 'pipe', 'pipe']
});

let logs = '';
child.stdout.on('data', chunk => { logs += chunk.toString(); });
child.stderr.on('data', chunk => { logs += chunk.toString(); });

function alphaCookie(letter) {
  return `nv_alpha_access=${seal({ alphaSid: letter.repeat(43) })}`;
}

function providerCookie(sid) {
  return `nv_session=${seal({ sid })}`;
}

function combinedCookie(letter, sid) {
  return `${alphaCookie(letter)}; ${providerCookie(sid)}`;
}

function events(kind) {
  const text = fs.readFileSync(eventLog, 'utf8').trim();
  if (!text) return [];
  return text.split('\n').map(line => JSON.parse(line)).filter(event => event.kind === kind);
}

function transportEvents() {
  return [
    ...events('credential.resolve'),
    ...events('installation.lookup'),
    ...events('token.mint'),
    ...events('provider.fetch')
  ];
}

function setAlphaState(state) {
  const replacement = `${alphaStateFile}.${process.pid}.tmp`;
  fs.writeFileSync(replacement, JSON.stringify({ A: state }), { mode: 0o600 });
  fs.renameSync(replacement, alphaStateFile);
}

async function waitForCondition(predicate, description, timeoutMs = 3000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) {
      throw new Error(`Server exited while waiting for ${description}\n${logs}`);
    }
    if (predicate()) return;
    await new Promise(resolve => setTimeout(resolve, 10));
  }
  throw new Error(`Timed out waiting for ${description}\n${logs}`);
}

function collectEventStream(response) {
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  const stream = { text: '', done: false };

  return {
    stream,
    async waitFor(predicate, description, timeoutMs = 3000) {
      const deadline = Date.now() + timeoutMs;
      while (!predicate(stream)) {
        const remaining = deadline - Date.now();
        if (remaining <= 0) {
          throw new Error(
            `Timed out waiting for ${description}; stream so far:\n${stream.text}\n${logs}`
          );
        }
        let timer;
        const result = await Promise.race([
          reader.read(),
          new Promise((_, reject) => {
            timer = setTimeout(
              () => reject(new Error(`Timed out reading ${description}`)),
              remaining
            );
          })
        ]).finally(() => clearTimeout(timer));
        stream.done = result.done;
        if (result.value) stream.text += decoder.decode(result.value, { stream: true });
        if (result.done) stream.text += decoder.decode();
      }
      return stream.text;
    },
    async cancel() {
      if (!stream.done) await reader.cancel().catch(() => {});
    }
  };
}

async function sendRepositoryEvent(marker) {
  const body = JSON.stringify({
    ref: 'refs/heads/main',
    before: '0'.repeat(40),
    after: '1'.repeat(40),
    size: 1,
    distinct_size: 1,
    repository: {
      name: 'Demo',
      full_name: 'Acme/Demo',
      default_branch: 'main',
      owner: { login: 'Acme' }
    },
    sender: { login: 'fixture-sender' },
    commits: [{ added: [`${marker}.txt`], modified: [], removed: [] }]
  });
  const signature = crypto.createHmac('sha256', webhookSecret)
    .update(body)
    .digest('hex');
  return request(`/hooks/github/${webhookId}`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      'x-hub-signature-256': `sha256=${signature}`,
      'x-github-delivery': crypto.randomUUID(),
      'x-github-event': 'push'
    },
    body
  });
}

async function request(pathname, options = {}) {
  return fetch(`http://127.0.0.1:${port}${pathname}`, options);
}

async function json(response) {
  const text = await response.text();
  return text ? JSON.parse(text) : null;
}

async function waitForServer() {
  const deadline = Date.now() + 10000;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) throw new Error(`Server exited early\n${logs}`);
    try {
      const response = await request('/healthz');
      if (response.ok) return;
    } catch {}
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  throw new Error(`Server did not become ready\n${logs}`);
}

function postJson(body, headers = {}) {
  return {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      'x-nv': '1',
      ...headers
    },
    body: JSON.stringify(body)
  };
}

function csrfFor(selectedAccount) {
  return createCsrfToken(csrfSecret, {
    sessionBinding: sessionNonce,
    identityKey: identityKey(selectedAccount)
  });
}

async function assertAlphaStreamTermination(state) {
  setAlphaState('active');
  const response = await request(
    '/api/repo/acme/demo/live-events/stream',
    { headers: { cookie: combinedCookie('A', 'provider-github') } }
  );
  const rejection = response.status === 200 ? '' : await response.clone().text();
  assert.strictEqual(response.status, 200, `SSE must open before ${state}: ${rejection}\n${logs}\n${fs.readFileSync(eventLog, 'utf8')}`);
  const collector = collectEventStream(response);
  try {
    await collector.waitFor(
      stream => stream.text.includes('event: ready'),
      `${state} stream readiness`
    );
    const activeMarker = `before-alpha-${state}`;
    const activeWebhook = await sendRepositoryEvent(activeMarker);
    assert.strictEqual(
      activeWebhook.status,
      202,
      `repository event before alpha ${state} must be accepted: ${await activeWebhook.clone().text()}
${logs}`
    );
    await collector.waitFor(
      stream => stream.text.includes(activeMarker),
      `${state} stream active repository event`
    );
    const liveEventsBeforeValidation = (
      collector.stream.text.match(/event: intelligence\n/g) || []
    ).length;
    assert.strictEqual(
      liveEventsBeforeValidation,
      1,
      'the open stream must receive the active-state repository event'
    );
    const readsBefore = events('alpha.read').length;
    setAlphaState(state);
    await waitForCondition(
      () => events('alpha.read').slice(readsBefore).some(event =>
        event.touch === false && event.state === state
      ),
      `non-touch alpha ${state} stream validation`
    );

    const marker = `after-alpha-${state}`;
    const webhook = await sendRepositoryEvent(marker);
    assert.strictEqual(
      webhook.status,
      202,
      `repository event after alpha ${state} validation must be accepted`
    );
    await collector.waitFor(
      stream => stream.done,
      `${state} stream closure`
    );
    assert.match(
      collector.stream.text,
      /event: alpha-access-ended\n/,
      `${state} must produce the safe alpha terminal event`
    );
    assert.strictEqual(
      (collector.stream.text.match(/event: intelligence\n/g) || []).length,
      liveEventsBeforeValidation,
      `${state} stream must not receive another repository event`
    );
    assert(
      !collector.stream.text.includes(marker),
      `${state} stream must not receive the post-validation marker`
    );
    assert(
      !collector.stream.text.includes('A'.repeat(43)),
      'the alpha session ID must not be exposed in SSE output'
    );
    const terminalEvent = collector.stream.text.slice(
      collector.stream.text.indexOf('event: alpha-access-ended')
    );
    assert(
      !/raw|secret|ALPHA_/i.test(terminalEvent),
      'the safe alpha terminal event must not expose store failure detail'
    );
  } finally {
    setAlphaState('active');
    await collector.cancel();
  }
}

(async () => {
  try {
    await waitForServer();
    /* Every module the fixture stands in for was reached through its seam: a missed one would test the real module instead. */
    assert.deepStrictEqual(
      [...new Set(events('fixture.seam').map(event => event.name))].sort(),
      ['database-pool', 'github-provider', 'identity-access', 'migrations', 'webhook-worker'],
      'every fixture seam must be reached'
    );

    for (const pathname of ['/healthz', '/readyz']) {
      const response = await request(pathname);
      assert.strictEqual(response.status, 200, `${pathname} must remain public`);
    }
    const beforeUnauthenticatedFeed = transportEvents();
    const unauthenticatedFeed = await request('/api/activity/recent');
    assert.strictEqual(unauthenticatedFeed.status, 401);
    assert.deepStrictEqual(transportEvents(), beforeUnauthenticatedFeed,
      'an unauthenticated feed request must not resolve credentials or contact providers');
    for (const pathname of [
      '/api/version',
      '/api/config',
      '/api/capabilities',
      '/api/alpha/status'
    ]) {
      const response = await request(pathname);
      assert.strictEqual(response.status, 200, `${pathname} must remain public`);
    }

    for (const pathname of [
      '/api/version',
      '/api/config',
      '/api/capabilities',
      '/api/alpha/status'
    ]) {
      const head = await request(pathname, { method: 'HEAD' });
      assert.strictEqual(head.status, 401, `HEAD ${pathname} must not inherit the GET alpha exemption`);
      const options = await request(pathname, { method: 'OPTIONS' });
      assert.strictEqual(options.status, 401, `OPTIONS ${pathname} must not inherit the alpha exemption`);
      assert.strictEqual((await json(options)).code, 'ALPHA_ACCESS_REQUIRED');
      const wrongMethod = await request(pathname, postJson({}));
      assert.strictEqual(wrongMethod.status, 401, `POST ${pathname} must not inherit the GET alpha exemption`);
      assert.strictEqual((await json(wrongMethod)).code, 'ALPHA_ACCESS_REQUIRED');
    }
    for (const [method, options] of [
      ['GET', {}],
      ['HEAD', { method: 'HEAD' }],
      ['OPTIONS', { method: 'OPTIONS' }]
    ]) {
      const response = await request('/api/alpha/redeem', options);
      assert.strictEqual(response.status, 401, `${method} /api/alpha/redeem must not inherit the POST exemption`);
      if (method !== 'HEAD') assert.strictEqual((await json(response)).code, 'ALPHA_ACCESS_REQUIRED');
    }

    const initialStatus = await request('/api/alpha/status');
    assert.deepStrictEqual(await json(initialStatus), {
      mode: 'invite',
      authenticated: false,
      termsVersion,
      testerLabel: null,
      repositoryScopes: [],
      expiresAt: null
    });

    const providerFetchesBeforeBlockedLogin = events('provider.fetch');
    const blockedLogin = await request('/api/login', postJson({
      token: 'fixture-login-token',
      provider: 'github'
    }));
    assert.strictEqual(blockedLogin.status, 401);
    assert.deepStrictEqual(await json(blockedLogin), {
      error: 'Alpha access is required',
      code: 'ALPHA_ACCESS_REQUIRED'
    });
    assert.deepStrictEqual(
      events('provider.fetch'),
      providerFetchesBeforeBlockedLogin,
      'provider login must not run before alpha admission'
    );

    const providerOnly = await request('/api/me', {
      headers: { cookie: providerCookie('provider-github') }
    });
    assert.strictEqual(providerOnly.status, 401);
    assert.strictEqual((await json(providerOnly)).code, 'ALPHA_ACCESS_REQUIRED');

    const alphaOnly = await request('/api/me', {
      headers: { cookie: alphaCookie('A') }
    });
    assert.strictEqual(alphaOnly.status, 401);
    assert.strictEqual((await json(alphaOnly)).code, 'AUTH_REQUIRED');

    const redeem = await request('/api/alpha/redeem', postJson({
      code: 'valid-invitation',
      acceptedTermsVersion: termsVersion
    }, { 'x-forwarded-for': '203.0.113.7' }));
    assert.strictEqual(redeem.status, 200);
    assert.deepStrictEqual(await json(redeem), {
      ok: true,
      testerLabel: 'Invited tester',
      repositoryScopes: ['github:github.com/acme/demo'],
      expiresAt: '2026-08-05T12:00:00.000Z'
    });
    const redeemCookie = redeem.headers.get('set-cookie') || '';
    for (const attribute of [
      /^nv_alpha_access=/,
      /;\s*HttpOnly/i,
      /;\s*Secure/i,
      /;\s*SameSite=Lax/i,
      /;\s*Path=\//i,
      /;\s*Max-Age=604800/i
    ]) {
      assert.match(redeemCookie, attribute, `alpha cookie missing ${attribute}`);
    }
    const redeemCalls = events('alpha.redeem');
    assert.deepStrictEqual(redeemCalls.at(-1).input, {
      code: 'valid-invitation',
      termsVersion,
      ip: '203.0.113.7'
    }, 'redeem must call the atomic store API directly with the accepted terms and request IP');

    const genericFailures = [
      { code: 'malformed', acceptedTermsVersion: termsVersion },
      { code: 'unknown-invitation', acceptedTermsVersion: termsVersion },
      { code: 'used-invitation', acceptedTermsVersion: termsVersion },
      { code: 'expired-invitation', acceptedTermsVersion: termsVersion },
      { code: 'revoked-invitation', acceptedTermsVersion: termsVersion },
      { code: 'valid-invitation', acceptedTermsVersion: '2026-07-29' }
    ];
    const genericBodies = [];
    for (const body of genericFailures) {
      const response = await request('/api/alpha/redeem', postJson(body));
      assert.strictEqual(response.status, 403);
      genericBodies.push(await json(response));
    }
    for (const body of genericBodies) {
      assert.deepStrictEqual(body, {
        error: 'Invitation could not be redeemed',
        code: 'ALPHA_INVITE_REJECTED'
      });
    }

    const locked = await request('/api/alpha/redeem', postJson({
      code: 'locked-invitation',
      acceptedTermsVersion: termsVersion
    }));
    assert.strictEqual(locked.status, 429);
    assert.deepStrictEqual(await json(locked), {
      error: 'Invitation could not be redeemed',
      code: 'ALPHA_REDEMPTION_LOCKED'
    });

    const operational = await request('/api/alpha/redeem', postJson({
      code: 'operational-invitation',
      acceptedTermsVersion: termsVersion
    }));
    assert.strictEqual(operational.status, 500);
    const operationalBody = await json(operational);
    assert.deepStrictEqual(operationalBody, {
      error: 'Alpha access operation could not be completed'
    });

    for (const [letter, status, code] of [
      ['B', 401, 'ALPHA_SESSION_EXPIRED'],
      ['C', 403, 'ALPHA_ACCESS_REVOKED']
    ]) {
      const response = await request('/api/me', {
        headers: { cookie: alphaCookie(letter) }
      });
      assert.strictEqual(response.status, status);
      assert.strictEqual((await json(response)).code, code);
      assert.match(response.headers.get('set-cookie') || '', /^nv_alpha_access=;/);
      assert.match(response.headers.get('set-cookie') || '', /Max-Age=0/i);
    }
    const boundaryOperational = await request('/api/me', {
      headers: { cookie: alphaCookie('D') }
    });
    assert.strictEqual(boundaryOperational.status, 500);
    assert.deepStrictEqual(await json(boundaryOperational), {
      error: 'Alpha access operation could not be completed'
    });
    const statusOperational = await request('/api/alpha/status', {
      headers: { cookie: alphaCookie('D') }
    });
    assert.strictEqual(statusOperational.status, 500);
    assert.deepStrictEqual(await json(statusOperational), {
      error: 'Alpha access operation could not be completed'
    });
    assert(!JSON.stringify(await json(
      await request('/api/alpha/status', {
        headers: { cookie: 'nv_alpha_access=not-a-sealed-cookie' }
      })
    )).match(/raw|secret|stack/i));

    for (const state of ['revoked', 'expired', 'operational']) {
      await assertAlphaStreamTermination(state);
    }

    const loginWithAlpha = await request('/api/login', postJson({
      token: 'fixture-login-token',
      provider: 'github'
    }, { cookie: alphaCookie('A') }));
    assert.strictEqual(loginWithAlpha.status, 200);
    assert.strictEqual((await json(loginWithAlpha)).login, 'fixture-user');

    const providerMutationsBeforeUnownedDelete = events('provider.fetch')
      .filter(event => event.method === 'DELETE').length;
    const unownedDelete = await request('/api/repo/acme/demo/live-events', {
      method: 'DELETE',
      headers: {
        cookie: combinedCookie('A', 'provider-github'),
        'x-nv': '1',
        'x-nv-csrf': csrfFor(accounts.github)
      }
    });
    assert.strictEqual(unownedDelete.status, 202,
      `an upgrade webhook without requester ownership must remain pending: ${await unownedDelete.clone().text()}`);
    assert.deepStrictEqual(await json(unownedDelete), {
      ok: false,
      status: 'pending',
      cleanupId: '70000000-0000-4000-8000-000000000001'
    });
    assert.deepStrictEqual(events('webhook.hash.backfill'), [{
      kind: 'webhook.hash.backfill',
      resourceKeyHash: 'b93bc739b72fb5f4349ee9c9fe0bef45e328ed04219bc605ae1d96fb5dac6e6d',
      hookId: webhookId
    }], 'direct deletion must compute and backfill the exact domain-separated provider hash');
    assert.strictEqual(events('privacy.cleanup.create').at(-1).input.resourceKeyHash,
      'b93bc739b72fb5f4349ee9c9fe0bef45e328ed04219bc605ae1d96fb5dac6e6d');
    assert.strictEqual(events('privacy.cleanup.inspect').length, 1);
    assert.strictEqual(events('privacy.cleanup.complete').length, 0,
      'unowned direct deletion must not complete local or retained cleanup state');
    assert.strictEqual(events('webhook.local.delete').length, 0,
      'unowned direct deletion must preserve the local webhook row');
    assert.strictEqual(
      events('provider.fetch').filter(event => event.method === 'DELETE').length,
      providerMutationsBeforeUnownedDelete,
      'unowned direct deletion must not issue a provider mutation');

    const unknownProtected = await request('/api/does-not-exist');
    assert.strictEqual(unknownProtected.status, 401);
    assert.strictEqual((await json(unknownProtected)).code, 'ALPHA_ACCESS_REQUIRED');
    const unknownAdmitted = await request('/api/does-not-exist', {
      headers: { cookie: alphaCookie('A') }
    });
    assert.strictEqual(unknownAdmitted.status, 404);

    const endWithoutAlpha = await request('/api/alpha/end', postJson({}));
    assert.strictEqual(endWithoutAlpha.status, 401);
    const end = await request('/api/alpha/end', postJson({}, {
      cookie: alphaCookie('A')
    }));
    assert.strictEqual(end.status, 200);
    assert.deepStrictEqual(await json(end), { ok: true });
    assert.match(end.headers.get('set-cookie') || '', /^nv_alpha_access=;/);
    assert.match(end.headers.get('set-cookie') || '', /Max-Age=0/i);

    for (const [letter, sid] of [
      ['A', 'provider-github'],
      ['M', 'provider-github'],
      ['N', 'provider-github']
    ]) {
      const response = await request('/api/repos', {
        headers: { cookie: combinedCookie(letter, sid) }
      });
      const repositories = await json(response);
      assert.strictEqual(
        response.status,
        200,
        `${sid} repository list: ${JSON.stringify(repositories)}\n${logs}`
      );
      assert.deepStrictEqual(
        repositories.map(repository => repository.full_name),
        ['Acme/Demo'],
        `${sid} list must contain only the exact invitation scope`
      );

      const beforeFeed = events('provider.fetch').length;
      const feedResponse = await request('/api/activity/recent?repositoryLimit=999', {
        headers: { cookie: combinedCookie(letter, sid) }
      });
      const feed = await json(feedResponse);
      assert.strictEqual(feedResponse.status, 200, JSON.stringify(feed));
      assert.strictEqual(feedResponse.headers.get('cache-control'), 'no-store');
      assert.deepStrictEqual(feed.repositories, ['Acme/Demo']);
      assert.strictEqual(feed.inventoryCount, 1);
      assert.strictEqual(feed.events[0].title, 'Allowed activity');
      assert.strictEqual(feed.events[0].at, Date.parse('2026-09-20T10:00:00Z'));
      assert.strictEqual(feed.perRepositoryLimit, 20);
      const reads = events('provider.fetch').slice(beforeFeed);
      assert.ok(reads.every(event => event.method === 'GET'), 'the overview must never write to a provider');
      assert.ok(!reads.some(event => /Production/i.test(event.url)), 'the feed must not read a repository outside the invitation');
      assert.strictEqual(reads.filter(event => /commits\?/.test(event.url)).length, 1);
    }

    for (const letter of ['E', 'F']) {
      const transportBefore = transportEvents();
      const retiredGrant = await request('/api/repo/acme/demo', {
        headers: { cookie: combinedCookie(letter, 'provider-github') }
      });
      assert.strictEqual(retiredGrant.status, 403, 'a retired-only invitation cannot admit a GitHub account');
      assert.strictEqual((await json(retiredGrant)).code, 'ALPHA_REPOSITORY_NOT_ALLOWED');
      assert.deepStrictEqual(transportEvents(), transportBefore);
    }

    const cacheIdentityResponse = await request('/api/me', {
      headers: { cookie: combinedCookie('A', 'provider-github') }
    });
    assert.strictEqual(cacheIdentityResponse.status, 200);
    const cacheIdentity = await json(cacheIdentityResponse);
    assert.match(cacheIdentity.offlineCacheScope, /^[A-Za-z0-9_-]{32}$/);
    assert.strictEqual(cacheIdentityResponse.headers.get('cache-control'), 'no-store',
      'identity endpoints must remain network-only even when they return the cache scope');

    const cacheEligible = await request('/api/repos', {
      headers: {
        cookie: combinedCookie('A', 'provider-github'),
        'x-nv-offline-scope': cacheIdentity.offlineCacheScope,
        'x-nv-offline-repo': 'account'
      }
    });
    assert.strictEqual(cacheEligible.status, 200);
    assert.strictEqual(cacheEligible.headers.get('x-nv-offline-scope'), cacheIdentity.offlineCacheScope);
    assert.strictEqual(cacheEligible.headers.get('x-nv-offline-repo'), 'account');
    assert.strictEqual(cacheEligible.headers.get('cache-control'), 'private, max-age=0, must-revalidate');
    for (const vary of ['Cookie', 'X-NV-Offline-Scope', 'X-NV-Offline-Repo']) {
      assert((cacheEligible.headers.get('vary') || '').toLowerCase().includes(vary.toLowerCase()));
    }
    await json(cacheEligible);

    const staleScope = await request('/api/repos', {
      headers: {
        cookie: combinedCookie('A', 'provider-github'),
        'x-nv-offline-scope': 'staleScope_123456789012345',
        'x-nv-offline-repo': 'account'
      }
    });
    assert.strictEqual(staleScope.status, 200);
    assert.strictEqual(staleScope.headers.get('x-nv-offline-scope'), null);
    assert.strictEqual(staleScope.headers.get('x-nv-offline-repo'), null);
    assert.strictEqual(staleScope.headers.get('cache-control'), 'no-store');
    await json(staleScope);

    const transportBeforeDeniedRepository = transportEvents();
    const deniedRepository = await request('/api/repo/acme/production', {
      headers: { cookie: combinedCookie('A', 'provider-app') }
    });
    assert.strictEqual(deniedRepository.status, 403);
    assert.deepStrictEqual(await json(deniedRepository), {
      error: 'This repository is not allowed for this alpha invitation',
      code: 'ALPHA_REPOSITORY_NOT_ALLOWED'
    });
    assert.deepStrictEqual(
      transportEvents(),
      transportBeforeDeniedRepository,
      'an uncached GitHub App denied repository must perform zero credential, installation, token, or provider calls'
    );

    /*
     * The same repository, under an unbound invitation, is reached.
     *
     * This is the whole of the loosening, and the only place it is visible
     * end to end: the predicate is proved in isolation elsewhere and the
     * column's relaxed floor is proved against real PostgreSQL, but neither
     * says the server consults them. Asserted against the repository the
     * scoped invitation directly above is refused, so the two cases differ
     * in the invitation alone.
     *
     * It is also the risk, stated as a test rather than a sentence: an
     * unbound invitation reaches whatever the tester's own credential
     * reaches, and nothing in the product narrows that further.
     */
    const transportBeforeUnbound = transportEvents();
    const unboundRepository = await request('/api/repo/acme/production', {
      headers: { cookie: combinedCookie('U', 'provider-app') }
    });
    assert.strictEqual(unboundRepository.status, 200,
      'an unbound invitation must reach a repository a scoped invitation may not');
    assert.deepStrictEqual(await json(unboundRepository), {
      full_name: 'Acme/Production',
      default_branch: 'main',
      private: true,
      description: 'Production',
      homepage: null,
      permission: 'unknown',
      archived: false,
      branches: [{ name: 'main', protected: true, sha: 'c'.repeat(40) }]
    });
    assert.notDeepStrictEqual(
      transportEvents(),
      transportBeforeUnbound,
      'an unbound invitation must actually reach the provider, not be answered from the boundary'
    );

    for (const [provider, letter, sid] of [
      ['gitlab', 'E', 'provider-gitlab'],
      ['gitea', 'F', 'provider-gitea'],
      ['gitlab', 'Q', 'provider-gitlab-path'],
      ['gitea', 'P', 'provider-gitea-path']
    ]) {
      const transportBefore = transportEvents();
      for (const route of ['/api/repo/acme/demo', '/api/repos', '/api/activity/recent']) {
        const response = await request(route, {
          headers: { cookie: combinedCookie(letter, sid) }
        });
        assert.strictEqual(response.status, 401, `${provider} saved sessions cannot read ${route}`);
        assert.strictEqual((await json(response)).code, 'AUTH_REQUIRED');
      }
      assert.deepStrictEqual(transportEvents(), transportBefore,
        `${provider} historical sessions fail before credential or provider transport`);
    }

    {
      const transportBefore = transportEvents();
      const cookie = combinedCookie('A', 'provider-mixed-retired-active');
      for (const route of ['/api/repos', '/api/repo/acme/demo', '/api/me']) {
        const response = await request(route, { headers: { cookie } });
        assert.strictEqual(response.status, 409, `a retired selected account is refused on ${route}, not swapped for GitHub`);
        assert.strictEqual((await json(response)).code, 'ACCOUNT_SELECTION_REQUIRED');
      }
      assert.deepStrictEqual(transportEvents(), transportBefore, 'no provider request is made as another account');
      const listed = await request('/api/accounts', { headers: { cookie } });
      assert.strictEqual(listed.status, 200);
      const body = await json(listed);
      assert.deepStrictEqual(body.accounts.map(item => [item.provider, item.retired]), [['gitlab', true], ['github', false]],
        'the account list shows the retired account so it can be replaced');
      assert.strictEqual(body.active, 0);
    }

    {
      /* Removing the retired account records the operator's cleanup and takes its credential out of the session. */
      const cookie = combinedCookie('A', 'provider-mixed-retired-remove');
      const cleanupsBefore = events('privacy.cleanup.create').length;
      const removed = await request('/api/accounts/remove', postJson({ idx: 0 }, { cookie, 'x-nv-csrf': csrfFor(accounts.gitlab) }));
      const removedBody = await json(removed);
      assert.strictEqual(removed.status, 200, JSON.stringify(removedBody));
      assert.strictEqual(removedBody.revocationGuidance.length, 1, 'the person is told to revoke the old token at its provider');
      const cleanups = events('privacy.cleanup.create').slice(cleanupsBefore);
      assert.deepStrictEqual(cleanups.map(event => [event.input.provider, event.input.resourceType, event.input.reasonCode]),
        [['gitlab', 'provider-session', 'PROVIDER_RETIRED_MANUAL_CLEANUP_REQUIRED']]);
      const listed = await json(await request('/api/accounts', { headers: { cookie } }));
      assert.deepStrictEqual(listed.accounts.map(item => [item.provider, item.retired]), [['github', false]]);
      assert.strictEqual((await request('/api/me', { headers: { cookie } })).status, 200, 'the GitHub account now acts');
    }

    const fetchesBeforeAllowedSearch = events('provider.fetch').length;
    const allowedSearch = await request('/api/repo/acme/demo/search?q=readme', {
      headers: { cookie: combinedCookie('A', 'provider-github') }
    });
    assert.strictEqual(allowedSearch.status, 200);
    assert.deepStrictEqual(await json(allowedSearch), [{ name: 'README.md', path: 'README.md' }]);
    assert.strictEqual(
      events('provider.fetch').length,
      fetchesBeforeAllowedSearch + 1,
      'repository-scoped search must remain available after the repository boundary'
    );

    const transportBeforeRefusal = transportEvents();
    const writesBeforeRefusal = events('session.write');
    const create = await request('/api/repos', postJson({ name: 'new-repository' }, {
      cookie: combinedCookie('A', 'provider-app'), 'x-nv-csrf': csrfFor(accounts.githubApp)
    }));
    assert.strictEqual(create.status, 409);
    assert.strictEqual((await json(create)).code, 'GITHUB_APP_CAPABILITY_UNAVAILABLE');
    const outsideCreation = await request('/api/repos', postJson({ name: 'not-in-invitation' }, {
      cookie: combinedCookie('A', 'provider-github'), 'x-nv-csrf': csrfFor(accounts.github)
    }));
    assert.strictEqual(outsideCreation.status, 403);
    assert.strictEqual((await json(outsideCreation)).code, 'ALPHA_REPOSITORY_NOT_ALLOWED');
    const remove = await request('/api/repo/acme/demo', {
      method: 'DELETE', headers: {
        cookie: combinedCookie('A', 'provider-app-delete'),
        'x-nv': '1', 'x-nv-csrf': csrfFor(accounts.githubApp), 'x-nv-step-up': appDeleteGrant
      }
    });
    assert.strictEqual(remove.status, 400);
    assert.strictEqual((await json(remove)).code, 'REPOSITORY_DELETE_CONFIRMATION_REQUIRED');
    const appNotifications = await request('/api/notifications', {
      headers: { cookie: combinedCookie('A', 'provider-app') }
    });
    assert.strictEqual(appNotifications.status, 409);
    assert.strictEqual((await json(appNotifications)).code, 'GITHUB_NOTIFICATIONS_CONNECTION_UNSUPPORTED');
    assert.deepStrictEqual(transportEvents(), transportBeforeRefusal,
      'unsupported connections, missing confirmation and unapproved creation must precede provider transport');
    assert.deepStrictEqual(events('session.write'), writesBeforeRefusal,
      'early refusals must not consume step-up state or rewrite the session');

    const searchBefore = events('provider.fetch').length;
    const globalSearch = await request('/api/search?q=secret', {
      headers: { cookie: combinedCookie('A', 'provider-github') }
    });
    assert.strictEqual(globalSearch.status, 200);
    assert.deepStrictEqual(await json(globalSearch), [{ repo: 'Acme/Demo', path: 'README.md' }]);
    const searchRequest = events('provider.fetch').slice(searchBefore).find(event => event.url.includes('/search/code?'));
    assert.strictEqual(new URL(searchRequest.url).searchParams.get('q'), 'secret repo:acme/demo');
    const beforeEscape = transportEvents();
    const escapedSearch = await request('/api/search?q=secret%20repo%3Aacme%2Fproduction', {
      headers: { cookie: combinedCookie('A', 'provider-github') }
    });
    assert.strictEqual(escapedSearch.status, 400);
    assert.deepStrictEqual(transportEvents(), beforeEscape);

    const inboxBefore = events('provider.fetch').length;
    const patNotifications = await request('/api/notifications', {
      headers: { cookie: combinedCookie('A', 'provider-github') }
    });
    assert.strictEqual(patNotifications.status, 200);
    const inbox = await json(patNotifications);
    assert.strictEqual(inbox.length, 1);
    assert.strictEqual(inbox[0].repo, 'Acme/Demo');
    assert(!JSON.stringify(inbox).includes('Private production incident'));
    assert.deepStrictEqual(events('provider.fetch').slice(inboxBefore).map(event => event.url),
      ['https://api.github.com/repos/acme/demo/notifications?per_page=30']);

    const approvedCreation = await request('/api/repos', postJson({ name: 'cohort-new' }, {
      cookie: combinedCookie('G', 'provider-github'), 'x-nv-csrf': csrfFor(accounts.github)
    }));
    assert.strictEqual(approvedCreation.status, 201, JSON.stringify(await json(approvedCreation.clone())));
    assert.strictEqual((await json(approvedCreation)).verified, true);

    const stepUpCsrf = csrfFor(accounts.github);
    const disallowedStepUpBaseline = {
      transport: transportEvents(),
      session: events('session.write'),
      safety: events('safety.write'),
      evidence: events('evidence.write')
    };
    for (const [action, scope] of [
      ['repository.delete', { owner: 'acme', repo: 'production' }],
      ['branch.reset', {
        owner: 'acme', repo: 'production', branch: 'main',
        targetSha: '1'.repeat(40), expectedHeadSha: '2'.repeat(40)
      }],
      ['pull.merge', { owner: 'acme', repo: 'production', pullNumber: 7, method: 'squash' }]
    ]) {
      const deniedStepUp = await request('/api/security/step-up', postJson({
        action,
        scope,
        confirm: accounts.github.login,
        credential: 'fresh-fixture-token'
      }, {
        cookie: combinedCookie('A', 'provider-github'),
        'x-nv-csrf': stepUpCsrf
      }));
      assert.strictEqual(deniedStepUp.status, 403, `${action} step-up must reject a disallowed repository`);
      assert.strictEqual((await json(deniedStepUp)).code, 'ALPHA_REPOSITORY_NOT_ALLOWED');
    }
    assert.deepStrictEqual(transportEvents(), disallowedStepUpBaseline.transport, 'denied step-up must not resolve or verify provider credentials');
    assert.deepStrictEqual(events('session.write'), disallowedStepUpBaseline.session, 'denied step-up must not issue grants or mutate the session');
    assert.deepStrictEqual(events('safety.write'), disallowedStepUpBaseline.safety, 'denied step-up must not mutate safety state');
    assert.deepStrictEqual(events('evidence.write'), disallowedStepUpBaseline.evidence, 'denied step-up must not append evidence');

    const allowedIdentityStepUp = await request('/api/security/step-up', postJson({
      action: 'sessions.revoke-others',
      scope: {},
      confirm: accounts.github.login,
      credential: 'fresh-fixture-token'
    }, {
      cookie: combinedCookie('A', 'provider-github'),
      'x-nv-csrf': stepUpCsrf
    }));
    assert.strictEqual(allowedIdentityStepUp.status, 200, 'non-repository step-up must remain deliberately available');
    const allowedIdentityBody = await json(allowedIdentityStepUp);
    assert.strictEqual(allowedIdentityBody.action, 'sessions.revoke-others');
    assert.strictEqual(allowedIdentityBody.assurance, 'credential');

    const safety = await request('/api/safety', {
      headers: { cookie: combinedCookie('A', 'provider-github') }
    });
    assert.strictEqual(safety.status, 200);
    const safetyBody = await json(safety);
    assert.deepStrictEqual(safetyBody.protected, {
      'Acme/Demo': ['allowed.txt']
    }, 'safety aggregate must not disclose protected-path metadata for disallowed repositories');
    assert.strictEqual(safetyBody.globalControls, false, 'the hosted alpha says its global switches are not changeable here');

    const safetyMutationBaseline = {
      session: events('session.write'),
      safety: events('safety.write'),
      evidence: events('evidence.write')
    };
    const deniedSafety = await request('/api/safety', postJson({
      protect: { repo: 'Acme/Production', path: 'new-private.txt', on: true }
    }, {
      cookie: combinedCookie('A', 'provider-github'),
      'x-nv-csrf': stepUpCsrf
    }));
    assert.strictEqual(deniedSafety.status, 403);
    assert.strictEqual((await json(deniedSafety)).code, 'ALPHA_REPOSITORY_NOT_ALLOWED');
    const deniedGlobalSafety = await request('/api/safety', postJson({
      readOnly: true
    }, {
      cookie: combinedCookie('A', 'provider-github'),
      'x-nv-csrf': stepUpCsrf
    }));
    assert.strictEqual(deniedGlobalSafety.status, 403);
    assert.strictEqual((await json(deniedGlobalSafety)).code, 'ALPHA_REPOSITORY_SCOPE_REQUIRED');
    assert.deepStrictEqual(events('session.write'), safetyMutationBaseline.session, 'denied safety changes must not mutate the session');
    assert.deepStrictEqual(events('safety.write'), safetyMutationBaseline.safety, 'denied safety changes must not persist state');
    assert.deepStrictEqual(events('evidence.write'), safetyMutationBaseline.evidence, 'denied safety changes must not append evidence');

    const serializedLogs = `${logs}\n${JSON.stringify(operationalBody)}`;
    assert(!serializedLogs.includes('raw database detail'));
    assert(!serializedLogs.includes('nvx_alpha_private'));

    /*
 * The chain the server built spans three key eras: a record hashed with the raw
 * session secret from before the evidence key was separated, a record hashed
 * with the evidence key derived from a previous SESSION_SECRET, and the records
 * the server appended under the current derived key. Verification must report
 * the ledger valid and say how many verified under a retired key.
 *
 * This is the false alarm the retired keyring exists to prevent. The ledger is
 * tamper-evident, so without it every pre-rotation record would reproduce the
 * wrong hash and the export would accuse itself of tampering on first deploy.
 */
const evidenceExport = await request('/api/repo/acme/demo/evidence', {
  headers: { cookie: combinedCookie('A', 'provider-github') }
});
assert.strictEqual(evidenceExport.status, 200, 'the evidence export must be reachable');
const evidenceBody = await json(evidenceExport);
assert(evidenceBody.records.length > 1,
  'the exported chain must span more than the seeded record, or this proves nothing');
assert.strictEqual(evidenceBody.chain.legacyRecords, 2,
  'both the pre-separation and pre-rotation records must verify under retired keys');
assert.strictEqual(evidenceBody.chain.valid, true,
  'a chain written before the key rotation and extended after it must still verify');
assert.strictEqual(evidenceBody.chain.available, true);
assert.strictEqual(evidenceBody.chain.legacyKeyRequired, false,
  'an opted-in deployment must not report the retired key as still required');

console.log('alpha repository boundary integration tests passed');
  } finally {
    child.kill('SIGTERM');
    await new Promise(resolve => {
      if (child.exitCode !== null) return resolve();
      child.once('exit', resolve);
      setTimeout(() => {
        child.kill('SIGKILL');
        resolve();
      }, 2000).unref();
    });
    fs.rmSync(tmp, { recursive: true, force: true });
  }
})().catch(error => {
  console.error(error.stack || error);
  process.exitCode = 1;
});
