'use strict';

const crypto = require('crypto');
const fs = require('fs');
const fsp = require('fs/promises');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');
const {
  decodeBackupKey,
  encryptBackupFile,
  decryptBackupFile,
  validateBackupManifest
} = require('../apps/api/src/platform/persistence/backup-format.ts');
const { ADVISORY_LOCK_ID, heldBesideRecord, loadBaseline, loadMigrations, runMigrations, verifyMigrations } = require('../apps/api/src/platform/persistence/migrations.ts');
const { EXPORT_SCHEMA, ROWS, acknowledgementOf, differencesOf, readRetired, readSecrets, rowsIn, verdicts } = require('./retired-tables.js');

const COMMANDS = Object.freeze({
  retired: Object.freeze({ '--output-dir': 'outputDir' }),
  'retired-verify': Object.freeze({ '--manifest': 'manifest', '--output-dir': 'outputDir' }),
  backup: Object.freeze({ '--output-dir': 'outputDir' }),
  verify: Object.freeze({ '--backup': 'backup', '--manifest': 'manifest' }),
  migrate: Object.freeze({ '--backup-manifest': 'backupManifest' }),
  'restore-target': Object.freeze({}),
  restore: Object.freeze({ '--backup': 'backup', '--manifest': 'manifest' })
});
const REQUIRED = Object.freeze({
  retired: Object.freeze(['outputDir']),
  'retired-verify': Object.freeze(['manifest']),
  backup: Object.freeze(['outputDir']),
  verify: Object.freeze(['backup', 'manifest']),
  migrate: Object.freeze(['backupManifest']),
  'restore-target': Object.freeze([]),
  restore: Object.freeze(['backup', 'manifest'])
});
const SAFE_CHILD_ENV_KEYS = Object.freeze([
  'PATH', 'LANG', 'LC_ALL', 'LC_CTYPE', 'TZ', 'SYSTEMROOT', 'WINDIR',
  'PGSSLROOTCERT'
]);
const NEON_API_ORIGIN = 'https://console.neon.tech';
const NEON_RESPONSE_MAX_BYTES = 64 * 1024;
const NEON_REQUEST_TIMEOUT_MS = 10_000;
const DATABASE_CONNECTION_TIMEOUT_MS = 10_000;
const DATABASE_STATEMENT_TIMEOUT_MS = 60_000;
const DATABASE_QUERY_TIMEOUT_MS = DATABASE_STATEMENT_TIMEOUT_MS + 5_000;
const NEON_PROJECT_ID_PATTERN = /^[a-z0-9][a-z0-9-]{2,127}$/;
const NEON_BRANCH_ID_PATTERN = /^br-[a-z0-9][a-z0-9-]{2,127}$/;
const DATABASE_VERIFICATION_OPTIONS = Object.freeze({
  connectionTimeoutMillis: DATABASE_CONNECTION_TIMEOUT_MS,
  statement_timeout: DATABASE_STATEMENT_TIMEOUT_MS,
  query_timeout: DATABASE_QUERY_TIMEOUT_MS
});

function parseArgs(argv) {
  const values = Array.isArray(argv) ? argv : [];
  const command = String(values[0] || '').trim();
  const spec = COMMANDS[command];
  if (!spec) throw new TypeError('Command must be backup, verify, migrate, restore-target, restore, retired, or retired-verify');
  const parsed = { command };
  for (let index = 1; index < values.length; index += 2) {
    const option = String(values[index] || '');
    const property = spec[option];
    if (!property) throw new TypeError(`Unknown option for ${command}: ${option}`);
    if (Object.hasOwn(parsed, property)) throw new TypeError(`Duplicate option: ${option}`);
    const value = String(values[index + 1] || '');
    if (!value || value.startsWith('--')) throw new TypeError(`${option} requires a value`);
    if (!path.isAbsolute(value)) throw new TypeError(`${option} must use an absolute path`);
    parsed[property] = path.normalize(value);
  }
  for (const property of REQUIRED[command]) {
    if (!parsed[property]) {
      const option = Object.entries(spec).find(([, name]) => name === property)?.[0] || property;
      throw new TypeError(`${command} requires ${option}`);
    }
  }
  return parsed;
}

function assertSafeOutputDirectory(raw) {
  const resolved = path.resolve(String(raw || ''));
  const root = path.parse(resolved).root;
  if (!path.isAbsolute(String(raw || '')) || resolved === root || path.dirname(resolved) === root) {
    throw new TypeError('Backup output directory is too broad or unsafe');
  }
  try {
    const stat = fs.lstatSync(resolved);
    if (stat.isSymbolicLink() || !stat.isDirectory()) {
      throw new TypeError('Backup output directory must be a real directory');
    }
  } catch (error) {
    if (error && error.code !== 'ENOENT') throw error;
  }
  return resolved;
}

function parseDatabaseUrl(raw, label = 'database URL') {
  let url;
  try { url = new URL(String(raw || '').trim()); }
  catch { throw new TypeError(`${label} is not a valid PostgreSQL URL`); }
  if (!['postgres:', 'postgresql:'].includes(url.protocol) || !url.hostname) {
    throw new TypeError(`${label} is not a valid PostgreSQL URL`);
  }
  let database;
  try { database = decodeURIComponent(url.pathname.replace(/^\//, '')); }
  catch { throw new TypeError(`${label} contains invalid encoding`); }
  if (!database || database.includes('/')) throw new TypeError(`${label} must name one database`);
  return { url, database };
}

function neonConnectionIdentity(raw, label = 'database URL', options = {}) {
  const { url, database } = parseDatabaseUrl(raw, label);
  let role;
  try { role = decodeURIComponent(url.username || ''); }
  catch { throw new TypeError(`${label} contains invalid role encoding`); }
  if (!role) throw new TypeError(`${label} must name one database role`);
  const hostname = url.hostname.toLowerCase();
  const sslmode = String(url.searchParams.get('sslmode') || '').toLowerCase();
  if (options.requireVerifiedTls !== false && sslmode !== 'verify-full') {
    throw new TypeError(`${label} must explicitly use sslmode=verify-full for certificate and hostname verification`);
  }
  if (options.requireVerifiedTls === false && sslmode && !['require', 'verify-ca', 'verify-full'].includes(sslmode)) {
    throw new TypeError(`${label} contains an invalid TLS mode`);
  }
  return Object.freeze({
    hostname,
    port: url.port || '5432',
    database,
    role,
    sslmode,
    pooled: hostname.split('.')[0].endsWith('-pooler')
  });
}

function sameNeonConnectionIdentity(left, right) {
  return left.hostname === right.hostname
    && left.port === right.port
    && left.database === right.database
    && left.role === right.role
    && left.pooled === right.pooled;
}

function neonConnectionIdentitySha256(raw, projectId, branchId, label = 'database URL') {
  const project = String(projectId || '').trim().toLowerCase();
  const branch = String(branchId || '').trim().toLowerCase();
  if (
    !NEON_PROJECT_ID_PATTERN.test(project) ||
    !NEON_BRANCH_ID_PATTERN.test(branch)
  ) {
    throw new TypeError(`${label} identity requires valid Neon project and branch IDs`);
  }
  const preimage = {
    schemaVersion: 'nvx-neon-connection-identity.v1',
    connection: neonConnectionIdentity(raw, label),
    projectId: project,
    branchId: branch
  };
  return crypto.createHash('sha256').update(JSON.stringify(preimage), 'utf8').digest('hex');
}

function databaseIdentity(raw) {
  const { url, database } = parseDatabaseUrl(raw);
  return `${url.hostname.toLowerCase()}:${url.port || '5432'}/${database}`;
}

/*
 * The same Neon endpoint by its own name, where the address names its pooler. The migration lock is a session's, and the
 * pooler keeps no session: through it a backup would hold a lock that is nobody's, and could leave it held.
 */
function directDatabaseUrl(raw) {
  const { url } = parseDatabaseUrl(raw);
  if (!url.hostname.toLowerCase().endsWith('.neon.tech')) return raw;
  const [endpoint, ...rest] = url.hostname.split('.');
  if (!endpoint.endsWith('-pooler')) return raw;
  url.hostname = [endpoint.slice(0, -'-pooler'.length), ...rest].join('.');
  return url.href;
}

/* Which database a backup is of, by a digest of its address: a restore tells its own source by it, whatever the variables call it. */
const backupSourceSha256 = raw => crypto.createHash('sha256').update(databaseIdentity(directDatabaseUrl(raw)), 'utf8').digest('hex');

function assertRestoreTargetDifferent(source, target) {
  if (databaseIdentity(source) === databaseIdentity(target)) {
    throw new TypeError('NV_RESTORE_DATABASE_URL must differ from DATABASE_URL');
  }
}

function normalizeRestoreContext(input = {}) {
  const context = {
    cohortNeonProjectId: String(input.cohortNeonProjectId || '').trim().toLowerCase(),
    cohortNeonBranchId: String(input.cohortNeonBranchId || '').trim().toLowerCase(),
    restoreNeonProjectId: String(input.restoreNeonProjectId || '').trim().toLowerCase(),
    restoreNeonBranchId: String(input.restoreNeonBranchId || '').trim().toLowerCase(),
    restoreTargetKind: String(input.restoreTargetKind || '').trim().toLowerCase()
  };
  if (
    !NEON_PROJECT_ID_PATTERN.test(context.cohortNeonProjectId) ||
    !NEON_BRANCH_ID_PATTERN.test(context.cohortNeonBranchId) ||
    !NEON_PROJECT_ID_PATTERN.test(context.restoreNeonProjectId) ||
    !NEON_BRANCH_ID_PATTERN.test(context.restoreNeonBranchId) ||
    context.restoreTargetKind !== 'isolated-neon-branch'
  ) {
    throw new TypeError('Restore target requires explicit valid Neon project, branch, and isolated-target context');
  }
  return context;
}

function restoreTargetFingerprint(source, target, input) {
  assertRestoreTargetDifferent(source, target);
  const context = normalizeRestoreContext(input);
  const sourceIdentity = neonConnectionIdentity(source, 'DATABASE_URL');
  const targetIdentity = neonConnectionIdentity(target, 'NV_RESTORE_DATABASE_URL');
  if (
    context.cohortNeonProjectId === context.restoreNeonProjectId &&
    context.cohortNeonBranchId === context.restoreNeonBranchId
  ) {
    throw new TypeError('The isolated Neon branch must differ from the cohort branch');
  }
  const preimage = {
    schemaVersion: 'nvx-isolated-restore-target.v2',
    source: {
      connectionIdentity: sourceIdentity,
      neonProjectId: context.cohortNeonProjectId,
      neonBranchId: context.cohortNeonBranchId
    },
    target: {
      connectionIdentity: targetIdentity,
      neonProjectId: context.restoreNeonProjectId,
      neonBranchId: context.restoreNeonBranchId,
      kind: context.restoreTargetKind
    }
  };
  return crypto.createHash('sha256').update(JSON.stringify(preimage), 'utf8').digest('hex');
}

function assertReviewedRestoreFingerprint(source, target, input) {
  const context = normalizeRestoreContext(input);
  const supplied = String(input?.restoreTargetFingerprint || '').trim().toLowerCase();
  const expected = restoreTargetFingerprint(source, target, context);
  if (
    !/^[0-9a-f]{64}$/.test(supplied) ||
    !crypto.timingSafeEqual(Buffer.from(supplied, 'hex'), Buffer.from(expected, 'hex'))
  ) {
    throw new TypeError('NV_RESTORE_TARGET_FINGERPRINT does not match the reviewed isolated restore target');
  }
  return Object.freeze({ ...context, fingerprint: expected });
}

async function readBoundedJsonResponse(response) {
  const declared = Number(response.headers.get('content-length') || 0);
  if (Number.isFinite(declared) && declared > NEON_RESPONSE_MAX_BYTES) {
    throw new TypeError('Neon control-plane response exceeds the safe limit');
  }
  if (!response.body) throw new TypeError('Neon control-plane response is empty');
  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > NEON_RESPONSE_MAX_BYTES) {
        await reader.cancel();
        throw new TypeError('Neon control-plane response exceeds the safe limit');
      }
      chunks.push(Buffer.from(value));
    }
  } finally {
    reader.releaseLock();
  }
  if (!total) throw new TypeError('Neon control-plane response is empty');
  try {
    return JSON.parse(Buffer.concat(chunks, total).toString('utf8'));
  } catch {
    throw new TypeError('Neon control-plane response is invalid');
  }
}

async function retrieveNeonConnectionIdentity({
  projectId,
  branchId,
  configuredUrl,
  neonApiKey,
  fetchImpl,
  timeoutMs
}) {
  const expected = neonConnectionIdentity(configuredUrl);
  const endpoint = new URL(`/api/v2/projects/${encodeURIComponent(projectId)}/connection_uri`, NEON_API_ORIGIN);
  endpoint.searchParams.set('branch_id', branchId);
  endpoint.searchParams.set('database_name', expected.database);
  endpoint.searchParams.set('role_name', expected.role);
  endpoint.searchParams.set('pooled', String(expected.pooled));
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  timer.unref?.();
  let record;
  try {
    const response = await fetchImpl(endpoint, {
      method: 'GET',
      headers: {
        accept: 'application/json',
        authorization: `Bearer ${neonApiKey}`
      },
      redirect: 'error',
      signal: controller.signal
    });
    if (response.status !== 200) {
      throw new TypeError('Neon control-plane ownership verification failed');
    }
    record = await readBoundedJsonResponse(response);
  } catch (error) {
    if (error instanceof TypeError && /^Neon control-plane (?:ownership|response)/.test(error.message)) {
      throw error;
    }
    throw new TypeError('Neon control-plane ownership verification failed');
  } finally {
    clearTimeout(timer);
  }
  let observed;
  try {
    observed = neonConnectionIdentity(record && record.uri, 'Neon control-plane connection URI', {
      requireVerifiedTls: false
    });
  }
  catch { throw new TypeError('Neon control-plane response is invalid'); }
  if (!sameNeonConnectionIdentity(expected, observed)) {
    throw new TypeError('Configured database URL does not match the Neon control-plane connection identity');
  }
  return expected;
}

async function verifyNeonRestoreOwnership(source, target, input, dependencies = {}) {
  const context = normalizeRestoreContext(input);
  const neonApiKey = String(dependencies.neonApiKey || '').trim();
  if (!neonApiKey) throw new TypeError('NEON_API_KEY is required for restore ownership verification');
  const fetchImpl = dependencies.fetchImpl || globalThis.fetch;
  const connectDatabaseImpl = dependencies.connectDatabaseImpl || (
    (databaseUrl, options) => connectDatabase(
      databaseUrl,
      options,
      dependencies.databaseEnv || process.env
    )
  );
  const timeoutMs = Number.isInteger(dependencies.timeoutMs) && dependencies.timeoutMs > 0
    ? Math.min(dependencies.timeoutMs, NEON_REQUEST_TIMEOUT_MS)
    : NEON_REQUEST_TIMEOUT_MS;
  if (typeof fetchImpl !== 'function' || typeof connectDatabaseImpl !== 'function') {
    throw new TypeError('Restore ownership verification dependencies are unavailable');
  }
  // Validate both URLs completely before making either control-plane request.
  neonConnectionIdentity(source, 'DATABASE_URL');
  neonConnectionIdentity(target, 'NV_RESTORE_DATABASE_URL');
  const [sourceIdentity, targetIdentity] = await Promise.all([
    retrieveNeonConnectionIdentity({
      projectId: context.cohortNeonProjectId,
      branchId: context.cohortNeonBranchId,
      configuredUrl: source,
      neonApiKey,
      fetchImpl,
      timeoutMs
    }),
    retrieveNeonConnectionIdentity({
      projectId: context.restoreNeonProjectId,
      branchId: context.restoreNeonBranchId,
      configuredUrl: target,
      neonApiKey,
      fetchImpl,
      timeoutMs
    })
  ]);
  const client = await connectDatabaseImpl(target, DATABASE_VERIFICATION_OPTIONS);
  try {
    const result = await client.query('SELECT current_database() AS database, current_user AS role');
    const observed = result && result.rows && result.rows[0];
    if (
      !observed ||
      String(observed.database || '') !== targetIdentity.database ||
      String(observed.role || '') !== targetIdentity.role
    ) {
      throw new TypeError('The live restore session identity does not match the reviewed target');
    }
  } finally {
    await client.end().catch(() => {});
  }
  return Object.freeze({ source: sourceIdentity, target: targetIdentity });
}

async function assertIsolatedRestoreTarget(source, target, input, dependencies = {}) {
  const reviewed = assertReviewedRestoreFingerprint(source, target, input);
  await verifyNeonRestoreOwnership(source, target, reviewed, dependencies);
  return reviewed;
}

function restoreContextFromEnvironment(env) {
  return {
    cohortNeonProjectId: requireEnvironment(env, 'NV_COHORT_NEON_PROJECT_ID'),
    cohortNeonBranchId: requireEnvironment(env, 'NV_COHORT_NEON_BRANCH_ID'),
    restoreNeonProjectId: requireEnvironment(env, 'NV_RESTORE_NEON_PROJECT_ID'),
    restoreNeonBranchId: requireEnvironment(env, 'NV_RESTORE_NEON_BRANCH_ID'),
    restoreTargetKind: requireEnvironment(env, 'NV_RESTORE_TARGET_KIND'),
    restoreTargetFingerprint: String(env.NV_RESTORE_TARGET_FINGERPRINT || '').trim()
  };
}

function trustedSslRootCertificate(url, baseEnv = process.env) {
  const urlValue = url.searchParams.get('sslrootcert');
  const configured = String(urlValue === null ? baseEnv.PGSSLROOTCERT || '' : urlValue).trim();
  if (!configured) {
    if (urlValue !== null) throw new TypeError('sslrootcert must name an absolute trusted CA file');
    return '';
  }
  if (
    /[\u0000\r\n]/.test(configured) ||
    !path.isAbsolute(configured)
  ) {
    throw new TypeError('PGSSLROOTCERT/sslrootcert must name an absolute trusted CA file');
  }
  return path.normalize(configured);
}

function databaseEnvironment(raw, baseEnv = process.env) {
  const { url, database } = parseDatabaseUrl(raw);
  const env = {};
  for (const key of SAFE_CHILD_ENV_KEYS) {
    if (baseEnv[key] != null && String(baseEnv[key])) env[key] = String(baseEnv[key]);
  }
  env.PGHOST = url.hostname;
  env.PGPORT = url.port || '5432';
  if (url.username) env.PGUSER = decodeURIComponent(url.username);
  if (url.password) env.PGPASSWORD = decodeURIComponent(url.password);
  env.PGDATABASE = database;
  const sslmode = String(url.searchParams.get('sslmode') || '').toLowerCase();
  if (sslmode !== 'verify-full') {
    throw new TypeError('PostgreSQL URLs must explicitly use sslmode=verify-full for certificate and hostname verification');
  }
  env.PGSSLMODE = sslmode;
  const sslRootCertificate = trustedSslRootCertificate(url, baseEnv);
  if (sslRootCertificate) env.PGSSLROOTCERT = sslRootCertificate;
  else delete env.PGSSLROOTCERT;
  return env;
}

function databaseConnectionString(raw, baseEnv = process.env) {
  const childEnv = databaseEnvironment(raw, baseEnv);
  const { url } = parseDatabaseUrl(raw);
  if (childEnv.PGSSLROOTCERT && !url.searchParams.has('sslrootcert')) {
    url.searchParams.set('sslrootcert', childEnv.PGSSLROOTCERT);
  }
  return url.toString();
}

function redactErrorMessage(raw, secrets = []) {
  let message = String(raw || 'Operation failed')
    .replace(/postgres(?:ql)?:\/\/[^\s'"<>]+/gi, '[redacted-database-url]')
    .replace(/(?:password|token|secret|key)=\S+/gi, '$1=[redacted]');
  for (const secret of secrets) {
    const value = String(secret || '');
    if (value) message = message.split(value).join('[redacted]');
  }
  /* Bounded, and long enough for a refusal that names several statements to run: one cut off in a role's name is a statement for another role. */
  return message.slice(0, 2000);
}

function requireEnvironment(env, key) {
  const value = String(env[key] || '').trim();
  if (!value) throw new TypeError(`${key} is required`);
  return value;
}

async function spawnChecked(command, args, env) {
  await new Promise((resolve, reject) => {
    const child = spawn(command, args, {
      env,
      shell: false,
      stdio: ['ignore', 'ignore', 'ignore']
    });
    child.once('error', () => reject(new Error(`${command} could not be started`)));
    child.once('exit', (code, signal) => {
      if (code === 0) return resolve();
      reject(new Error(`${command} failed (${signal || `exit ${code}`})`));
    });
  });
}

/* It holds the dump in the open while a command runs, so it goes when the process does: at its end, or by any signal answered below. SIGKILL and a power cut leave it. */
function createTemporaryRoot() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'nvx-alpha-db-'));
  fs.chmodSync(root, 0o700);
  process.once('exit', () => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}

async function writeJsonExclusive(filePath, value) {
  const handle = await fsp.open(filePath, 'wx', 0o600);
  try {
    await handle.writeFile(`${JSON.stringify(value, null, 2)}\n`, 'utf8');
  } finally {
    await handle.close();
  }
  await fsp.chmod(filePath, 0o600);
}

async function readBackupRecord(manifestPath) {
  const stat = await fsp.lstat(manifestPath);
  if (stat.isSymbolicLink() || !stat.isFile()) throw new TypeError('Backup manifest must be a regular file');
  const record = JSON.parse(await fsp.readFile(manifestPath, 'utf8'));
  const manifest = validateBackupManifest(record);
  if (manifest.metadata.format !== 'postgres-custom') throw new TypeError('This is a table of an export, and no backup');
  return Object.freeze({ record, manifest });
}

function backupPathFromRecord(manifestPath, record) {
  const name = String(record.backupFile || '');
  if (!name || path.basename(name) !== name || !name.endsWith('.nvxenc')) {
    throw new TypeError('Backup manifest does not contain a safe backupFile name');
  }
  return path.join(path.dirname(manifestPath), name);
}

function assertFreshBackup(manifest, now = Date.now()) {
  const created = Date.parse(manifest.metadata.createdAt);
  const age = now - created;
  if (!Number.isFinite(created) || age < -5 * 60 * 1000 || age > 60 * 60 * 1000) {
    throw new TypeError('Migration requires a backup created within the last 60 minutes');
  }
}

function printResult(value) {
  process.stdout.write(`${JSON.stringify(value)}\n`);
}

async function withVerifiedPlaintext({ backupPath, manifest, key }, operation) {
  const temporaryRoot = createTemporaryRoot();
  const plaintextPath = path.join(temporaryRoot, 'verified.dump');
  try {
    await decryptBackupFile({
      inputPath: backupPath,
      outputPath: plaintextPath,
      key,
      manifest
    });
    return await operation(plaintextPath);
  } finally {
    await fsp.rm(plaintextPath, { force: true }).catch(() => {});
    await fsp.rm(temporaryRoot, { recursive: true, force: true }).catch(() => {});
  }
}

/* The directory an operator named, made where it is not there, and for its owner alone. */
async function openOutputDirectory(raw) {
  const outputDir = assertSafeOutputDirectory(raw);
  await fsp.mkdir(outputDir, { recursive: true, mode: 0o700 });
  const outputStat = await fsp.lstat(outputDir);
  if (outputStat.isSymbolicLink() || !outputStat.isDirectory()) {
    throw new TypeError('Backup output directory must be a real directory');
  }
  await fsp.chmod(outputDir, 0o700);
  return outputDir;
}

const stampOf = now => now.toISOString().replace(/[-:]/g, '').replace(/\.\d{3}Z$/, 'Z');

async function backupCommand(args, env, now = new Date()) {
  const databaseUrl = directDatabaseUrl(requireEnvironment(env, 'DATABASE_URL'));
  const key = decodeBackupKey(requireEnvironment(env, 'NV_BACKUP_KEY_BASE64'));
  const outputDir = await openOutputDirectory(args.outputDir);

  const temporaryRoot = createTemporaryRoot();
  const plaintextPath = path.join(temporaryRoot, 'cohort.dump');
  const handle = fs.openSync(plaintextPath, 'wx', 0o600);
  fs.closeSync(handle);
  const stamp = stampOf(now);
  const backupPath = path.join(outputDir, `nvx-alpha17-${stamp}.dump.nvxenc`);
  const manifestPath = path.join(outputDir, `nvx-alpha17-${stamp}.nvxbackup.json`);
  try {
    const manifest = await withBackupSchema(databaseUrl, env, async schemaVersion => {
      await spawnChecked('pg_dump', [
        '--format=custom',
        '--no-owner',
        '--no-privileges',
        '--file', plaintextPath
      ], databaseEnvironment(databaseUrl, env));
      await fsp.chmod(plaintextPath, 0o600);
      return encryptBackupFile({
        inputPath: plaintextPath,
        outputPath: backupPath,
        key,
        metadata: { format: 'postgres-custom', schemaVersion, createdAt: now.toISOString() }
      });
    });
    await writeJsonExclusive(manifestPath, {
      ...manifest,
      backupFile: path.basename(backupPath),
      sourceSha256: backupSourceSha256(databaseUrl)
    });
    printResult({
      command: 'backup',
      backupPath,
      manifestPath,
      schemaVersion: manifest.metadata.schemaVersion,
      sizeBytes: manifest.sizeBytes,
      plaintextSha256: manifest.plaintextSha256,
      ciphertextSha256: manifest.ciphertextSha256
    });
  } finally {
    await fsp.rm(plaintextPath, { force: true }).catch(() => {});
    await fsp.rm(temporaryRoot, { recursive: true, force: true }).catch(() => {});
  }
}

async function verifyCommand(args, env) {
  const key = decodeBackupKey(requireEnvironment(env, 'NV_BACKUP_KEY_BASE64'));
  const { manifest } = await readBackupRecord(args.manifest);
  await withVerifiedPlaintext({ backupPath: args.backup, manifest, key }, async plaintextPath => {
    await spawnChecked('pg_restore', ['--list', plaintextPath], databaseEnvironment(
      'postgresql://localhost/verification-only?sslmode=verify-full',
      env
    ));
  });
  printResult({
    command: 'verify',
    backupPath: args.backup,
    manifestPath: args.manifest,
    schemaVersion: manifest.metadata.schemaVersion,
    sizeBytes: manifest.sizeBytes,
    plaintextSha256: manifest.plaintextSha256,
    ciphertextSha256: manifest.ciphertextSha256
  });
}

async function connectDatabase(databaseUrl, options = {}, env = process.env) {
  const { Client } = require('pg');
  const client = new Client({ ...options, connectionString: databaseConnectionString(databaseUrl, env) });
  /* A connection lost between queries is an event, and one nobody hears ends the process before it removes the plaintext dump it made. The next query says it was lost. */
  client.on('error', () => {});
  await client.connect();
  return client;
}

// Hold the migration runner's lock, shared, until the dump is complete: no
// migration runs under it, and the native plane, which refuses its writes
// while the lock is held alone, goes on working through a backup. The
// manifest describes the source DB (including a pre-upgrade 015 backup), not
// whichever migration happens to be bundled with this CLI. A first install's
// database holds nothing, or the record of migrations with nothing in it: the
// gate asks for its backup all the same, and it is named 000_empty. What the
// runner would not take for new (heldBesideRecord) is somebody's, and is refused.
async function withBackupSchema(databaseUrl, env, operation, dependencies = {}) {
  const client = await (dependencies.connectDatabaseImpl || connectDatabase)(databaseUrl, DATABASE_VERIFICATION_OPTIONS, env);
  try {
    await client.query('SELECT pg_advisory_lock_shared($1)', [ADVISORY_LOCK_ID]);
    const { versioned } = (await client.query(`SELECT to_regclass('nv_schema_migrations') IS NOT NULL AS versioned`)).rows[0] || {};
    const version = versioned === false ? undefined
      : (await client.query('SELECT migration_id FROM nv_schema_migrations ORDER BY migration_id DESC LIMIT 1')).rows[0]?.migration_id;
    const held = version === undefined ? await heldBesideRecord(client) : [];
    const at = version === undefined && !held.length ? '000_empty' : String(version || '');
    if (!/^\d{3}_[a-z0-9_-]+$/.test(at)) throw new Error(`Backup requires a versioned database, or an empty one${held.length ? `: this one holds ${held.join(', ')}` : ''}`);
    const result = await operation(at);
    /* The lock goes with its connection: one lost meanwhile let a migration run under the dump, which is then no backup of the version it names. */
    await client.query('SELECT 1').catch(() => { throw new Error('The connection holding the migration lock was lost during the backup: take it again'); });
    return result;
  } finally {
    await client.query('SELECT pg_advisory_unlock_shared($1)', [ADVISORY_LOCK_ID]).catch(() => {});
    await client.end().catch(() => {});
  }
}

/*
 * Whether a database's record is the one its backup was taken at: every
 * migration this release has up to that version, each as this release has
 * it, and none after. A backup taken before an upgrade is restored to go
 * back to, so it is behind this release and is not refused for that.
 */
function recordIsAt(verification, version, directory) {
  return !verification.changed.length && !verification.unknown.length
    && verification.missing.join() === migrationsAfter(version, directory)?.join();
}

/* What this release has after a version, in whichever lineage has it (ADR-126); nothing where none does. */
function migrationsAfter(version, directory) {
  const lineages = [loadMigrations(directory), loadBaseline(directory)].map(list => list.map(migration => migration.id));
  const ids = lineages.find(list => list.includes(version));
  return ids?.slice(ids.indexOf(version) + 1);
}

async function migrateCommand(args, env, dependencies = {}) {
  const databaseUrl = directDatabaseUrl(requireEnvironment(env, 'DATABASE_URL'));
  databaseEnvironment(databaseUrl, env);
  const key = (dependencies.decodeBackupKeyImpl || decodeBackupKey)(requireEnvironment(env, 'NV_BACKUP_KEY_BASE64'));
  const { record, manifest } = await (dependencies.readBackupRecordImpl || readBackupRecord)(args.backupManifest);
  assertFreshBackup(manifest);
  /* The way back is a backup of this database: a fresh one of another, a restored copy's say, holds nothing of what is migrated here. Known by address, so two machines behind one tunnel's port look alike. */
  if (record?.sourceSha256 !== backupSourceSha256(databaseUrl)) throw new Error('Migration refused: this backup was not taken through the address DATABASE_URL names (host, port and database), or does not say. Take one through it, then migrate');
  const backupPath = backupPathFromRecord(args.backupManifest, record);
  await (dependencies.withVerifiedPlaintextImpl || withVerifiedPlaintext)(
    { backupPath, manifest, key },
    async () => {}
  );
  const client = await (dependencies.connectDatabaseImpl || connectDatabase)(
    databaseUrl,
    DATABASE_VERIFICATION_OPTIONS,
    env
  );
  /* Pending migrations are refused while the native plane is at work, unless the operator says so (migrations.ts): then the result says it. */
  const allowActiveWriters = env.NV_DATABASE_MIGRATION_ALLOW_ACTIVE_WRITERS === '1';
  try {
    const migration = await (dependencies.runMigrationsImpl || runMigrations)(client, {
      directory: path.join(__dirname, '..', 'db', 'migrations'),
      allowActiveWriters,
      logger: { info() {} }
    });
    const verification = await (dependencies.verifyMigrationsImpl || verifyMigrations)(client, {
      directory: path.join(__dirname, '..', 'db', 'migrations')
    });
    if (!verification.ok) throw new Error('Database migration verification failed');
    (dependencies.printResultImpl || printResult)({
      command: 'migrate',
      applied: migration.applied,
      migration: verification.expectedLatest,
      ...(allowActiveWriters ? { activeWriterCheck: 'overridden' } : {})
    });
  } finally {
    await client.end().catch(() => {});
  }
}

/*
 * A restore replaces the tables its backup holds and leaves any other, so over
 * a database that has gone further it leaves two releases' tables under the
 * earlier one's record. Read before anything is replaced: such a target is
 * refused, and an empty database is what going back needs. So is one that holds
 * anything when the backup does not say which database it is of.
 */
async function assertTargetNotAhead(targetUrl, schemaVersion, sourceSha256, env, connect) {
  const client = await connect(targetUrl, DATABASE_VERIFICATION_OPTIONS, env);
  try {
    const versioned = (await client.query(`SELECT to_regclass('nv_schema_migrations') IS NOT NULL AS versioned`)).rows[0]?.versioned;
    const at = versioned ? (await client.query('SELECT migration_id FROM nv_schema_migrations ORDER BY migration_id DESC LIMIT 1')).rows[0]?.migration_id : undefined;
    if (at && at > schemaVersion) throw new Error(`Restore refused: the target is at ${at} and the backup is of ${schemaVersion}. Restore into an empty database`);
    if (versioned && !/^[0-9a-f]{64}$/.test(sourceSha256)) throw new Error('Restore refused: this backup does not say which database it is of, so the target may be that one. Restore into an empty database');
  } finally {
    await client.end().catch(() => {});
  }
}

async function restoreCommand(args, env, dependencies = {}) {
  const sourceUrl = requireEnvironment(env, 'DATABASE_URL');
  const targetUrl = requireEnvironment(env, 'NV_RESTORE_DATABASE_URL');
  await (dependencies.assertIsolatedRestoreTargetImpl || assertIsolatedRestoreTarget)(
    sourceUrl,
    targetUrl,
    restoreContextFromEnvironment(env),
    {
      neonApiKey: requireEnvironment(env, 'NEON_API_KEY'),
      databaseEnv: env
    }
  );
  const key = (dependencies.decodeBackupKeyImpl || decodeBackupKey)(requireEnvironment(env, 'NV_BACKUP_KEY_BASE64'));
  const { record, manifest } = await (dependencies.readBackupRecordImpl || readBackupRecord)(args.manifest);
  /* With source and target exchanged, every identity Neon confirms is still right. The backup knows which one it is of. */
  if (record?.sourceSha256 === backupSourceSha256(targetUrl)) {
    throw new Error('Restore refused: the target is the database this backup was taken from. Check which address is DATABASE_URL and which is NV_RESTORE_DATABASE_URL');
  }
  const target = parseDatabaseUrl(targetUrl, 'NV_RESTORE_DATABASE_URL');
  const directory = path.join(__dirname, '..', 'db', 'migrations');
  const { schemaVersion } = manifest.metadata;
  /* What is restored is checked against this release's migrations, after it has replaced the target: a backup this release could not check is refused before. */
  if (!migrationsAfter(schemaVersion, directory)) {
    throw new Error(`Restore refused: this release has no migration ${schemaVersion}, so it could not check what it restored. Use the release the backup was taken with, or a later one`);
  }
  await assertTargetNotAhead(targetUrl, schemaVersion, String(record?.sourceSha256), env,dependencies.connectDatabaseImpl || connectDatabase);
  await (dependencies.withVerifiedPlaintextImpl || withVerifiedPlaintext)(
    { backupPath: args.backup, manifest, key },
    async plaintextPath => {
      /* In one transaction: a restore that fails leaves the target as it was. */
      await (dependencies.spawnCheckedImpl || spawnChecked)('pg_restore', [
        '--single-transaction',
        '--clean',
        '--if-exists',
        '--no-owner',
        '--no-privileges',
        '--dbname', target.database,
        plaintextPath
      ], databaseEnvironment(targetUrl, env));
    }
  );
  const client = await (dependencies.connectDatabaseImpl || connectDatabase)(
    targetUrl,
    DATABASE_VERIFICATION_OPTIONS,
    env
  );
  try {
    const verification = await (dependencies.verifyMigrationsImpl || verifyMigrations)(client, { directory });
    if (!recordIsAt(verification, schemaVersion, directory)) {
      throw new Error(`Restored database migration verification failed: its record is not the backup's (${schemaVersion})`);
    }
    (dependencies.printResultImpl || printResult)({ command: 'restore', migration: schemaVersion });
  } finally {
    await client.end().catch(() => {});
  }
}

async function restoreTargetCommand(env) {
  const sourceUrl = requireEnvironment(env, 'DATABASE_URL');
  const targetUrl = requireEnvironment(env, 'NV_RESTORE_DATABASE_URL');
  assertRestoreTargetDifferent(sourceUrl, targetUrl);
  const context = normalizeRestoreContext(restoreContextFromEnvironment(env));
  await verifyNeonRestoreOwnership(sourceUrl, targetUrl, context, {
    neonApiKey: requireEnvironment(env, 'NEON_API_KEY'),
    databaseEnv: env
  });
  const fingerprint = restoreTargetFingerprint(sourceUrl, targetUrl, context);
  printResult({
    command: 'restore-target',
    kind: context.restoreTargetKind,
    cohortNeonProjectId: context.cohortNeonProjectId,
    cohortNeonBranchId: context.cohortNeonBranchId,
    restoreNeonProjectId: context.restoreNeonProjectId,
    restoreNeonBranchId: context.restoreNeonBranchId,
    restoreDatabaseIdentitySha256: neonConnectionIdentitySha256(
      targetUrl,
      context.restoreNeonProjectId,
      context.restoreNeonBranchId,
      'NV_RESTORE_DATABASE_URL'
    ),
    fingerprint
  });
}

/*
 * The earlier product's 57 tables, exported so that their owner can decide what
 * becomes of them (db/candidates/README.md): the rows of what is evidence or
 * configuration, each table sealed as a backup is; of what holds secrets or a
 * person's data its count and digest alone; and whether what was signed still
 * verifies, as far as its keys are given. It changes nothing in the database,
 * and says how many, never what.
 */
async function retiredCommand(args, env, now = new Date()) {
  const databaseUrl = directDatabaseUrl(requireEnvironment(env, 'DATABASE_URL'));
  const key = decodeBackupKey(requireEnvironment(env, 'NV_BACKUP_KEY_BASE64'));
  const secrets = readSecrets(env.NV_RETIRED_KEYS_JSON);
  const directory = path.join(await openOutputDirectory(args.outputDir), `nv-retired-${stampOf(now)}`);
  await fsp.mkdir(directory, { mode: 0o700 });
  const temporaryRoot = createTemporaryRoot();
  try {
    const { schemaVersion, tables, open } = await withBackupSchema(databaseUrl, env, async at => {
      const client = await connectDatabase(databaseUrl, DATABASE_VERIFICATION_OPTIONS, env);
      try { return { schemaVersion: at, ...(await readRetired(client, temporaryRoot)) }; } finally { await client.end().catch(() => {}); }
    });
    const exported = Object.entries(tables).filter(([, { file }]) => file);
    for (const [table, entry] of exported) {
      const difference = differencesOf(entry, path.join(temporaryRoot, entry.file));
      if (difference) throw new Error(`What was written of ${table} is not what the database holds: ${difference}`);
    }
    const chains = verdicts(rowsIn(tables, file => path.join(temporaryRoot, file)), secrets);
    for (const [, entry] of exported) {
      entry.sealed = await encryptBackupFile({
        inputPath: path.join(temporaryRoot, entry.file), outputPath: path.join(directory, `${entry.file}.nvxenc`), key,
        metadata: { format: 'retired-jsonl', schemaVersion, createdAt: now.toISOString() }
      });
    }
    const [manifestPath, acknowledgementPath] = ['manifest.json', 'acknowledgement.json'].map(name => path.join(directory, name));
    await writeJsonExclusive(manifestPath, { schema: EXPORT_SCHEMA, takenAt: now.toISOString(), schemaVersion, sourceSha256: backupSourceSha256(databaseUrl), tables, open, chains });
    const exportSha256 = crypto.createHash('sha256').update(await fsp.readFile(manifestPath)).digest('hex');
    await writeJsonExclusive(acknowledgementPath, acknowledgementOf(tables, exportSha256));
    printResult({
      command: 'retired', manifestPath, acknowledgementPath, exportSha256, schemaVersion,
      tablesWithRows: Object.values(tables).filter(({ rows }) => rows > 0).length, rows: Object.values(tables).reduce((sum, { rows }) => sum + rows, 0),
      tablesExported: exported.length, open, chains
    });
  } finally {
    await fsp.rm(temporaryRoot, { recursive: true, force: true }).catch(() => {});
  }
}

/* An export read again, with no database: each table is what its manifest says, and the signatures are looked at anew. With an output directory, its rows are left there in the clear. */
async function retiredVerifyCommand(args, env) {
  const key = decodeBackupKey(requireEnvironment(env, 'NV_BACKUP_KEY_BASE64'));
  const secrets = readSecrets(env.NV_RETIRED_KEYS_JSON);
  const text = await fsp.readFile(args.manifest);
  const { schema, tables } = JSON.parse(text.toString('utf8'));
  if (schema !== EXPORT_SCHEMA || !tables || typeof tables !== 'object') throw new TypeError('This is not the manifest of an export');
  const exported = Object.entries(tables).filter(([, entry]) => entry && entry.file);
  /* The names of files are this program's own, whatever a manifest says they are. */
  for (const [table, { file }] of exported) if (!Object.hasOwn(ROWS, table) || file !== `${table}.jsonl`) throw new TypeError('The manifest names a file that no export has');
  const temporaryRoot = createTemporaryRoot();
  try {
    for (const [table, entry] of exported) {
      const outputPath = path.join(temporaryRoot, entry.file);
      await decryptBackupFile({ inputPath: path.join(path.dirname(args.manifest), `${entry.file}.nvxenc`), outputPath, key, manifest: entry.sealed });
      const difference = differencesOf(entry, outputPath);
      if (difference) throw new Error(`${table} is not what the manifest says: ${difference}`);
    }
    const chains = verdicts(rowsIn(tables, file => path.join(temporaryRoot, file)), secrets);
    if (args.outputDir) {
      const outputDir = await openOutputDirectory(args.outputDir);
      for (const [, { file }] of exported) await fsp.copyFile(path.join(temporaryRoot, file), path.join(outputDir, file), fs.constants.COPYFILE_EXCL);
    }
    printResult({ command: 'retired-verify', exportSha256: crypto.createHash('sha256').update(text).digest('hex'), tablesExported: exported.length, chains });
  } finally {
    await fsp.rm(temporaryRoot, { recursive: true, force: true }).catch(() => {});
  }
}

async function main(argv = process.argv.slice(2), env = process.env) {
  const args = parseArgs(argv);
  if (args.command === 'retired') return retiredCommand(args, env);
  if (args.command === 'retired-verify') return retiredVerifyCommand(args, env);
  if (args.command === 'backup') return backupCommand(args, env);
  if (args.command === 'verify') return verifyCommand(args, env);
  if (args.command === 'migrate') return migrateCommand(args, env);
  if (args.command === 'restore-target') return restoreTargetCommand(env);
  return restoreCommand(args, env);
}

if (require.main === module) {
  /* Node ends on these at once, and runs nothing: through an exit the plaintext goes too (createTemporaryRoot). */
  for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP', 'SIGQUIT']) process.once(signal, () => process.exit(1));
  main().catch(error => {
    const secrets = [
      process.env.DATABASE_URL,
      process.env.NV_RESTORE_DATABASE_URL,
      process.env.NV_BACKUP_KEY_BASE64,
      process.env.NEON_API_KEY,
      process.env.NV_RETIRED_KEYS_JSON
    ];
    process.stderr.write(`${JSON.stringify({
      ok: false,
      error: redactErrorMessage(error && error.message, secrets)
    })}\n`);
    process.exitCode = 1;
  });
}

module.exports = {
  DATABASE_VERIFICATION_OPTIONS,
  parseArgs,
  assertSafeOutputDirectory,
  assertRestoreTargetDifferent,
  assertIsolatedRestoreTarget,
  verifyNeonRestoreOwnership,
  neonConnectionIdentity,
  neonConnectionIdentitySha256,
  databaseEnvironment,
  databaseConnectionString,
  redactErrorMessage,
  restoreTargetFingerprint,
  withBackupSchema,
  backupSourceSha256,
  directDatabaseUrl,
  migrateCommand,
  restoreCommand,
  main
};
