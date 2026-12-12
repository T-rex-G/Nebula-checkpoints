'use strict';
/*
 * Every transaction the server runs goes through transactions.ts, which alone
 * decides whether a connection is given back to the pool or closed (ADR-104).
 * This holds that by the syntax tree of the server's source (apps/api/src),
 * so an unsafe pattern cannot come back by accident:
 *
 *   - no release() outside transactions.ts: a store that gives a connection
 *     back itself decides, alone, that its session is clean;
 *   - no connect() outside transactions.ts, except a pool adapter's own
 *     `connect: () => pool.connect()` that hands the checkout on;
 *   - no BEGIN, COMMIT, ROLLBACK, SAVEPOINT or other transaction statement
 *     outside transactions.ts and the migrations, whose connection the
 *     database lifecycle closes after them;
 *   - no session-level state a later checkout would inherit: SET or RESET
 *     without LOCAL, set_config(..., false), DISCARD, LISTEN, a session-level
 *     advisory lock (outside the migrations), a temporary table.
 *
 * The rules are checked against examples of each violation as well, so the
 * guard is shown to catch what it names.
 */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const ts = require('typescript');

const ROOT = path.resolve(__dirname, '..');
const SOURCE = 'apps/api/src';
const TRANSACTIONS = 'apps/api/src/platform/persistence/transactions.ts';
const MIGRATIONS = 'apps/api/src/platform/persistence/migrations.ts';

const TRANSACTION_STATEMENT = /^\s*(BEGIN|START\s+TRANSACTION|COMMIT|END|ROLLBACK|ABORT|SAVEPOINT|RELEASE(\s+SAVEPOINT)?|PREPARE\s+TRANSACTION)\b/i;
const SESSION_STATEMENT = /^\s*(SET(?!\s+LOCAL\b)(?!\s+TRANSACTION\b)\s|RESET\s|DISCARD\s|LISTEN\s|UNLISTEN\s|CREATE\s+(TEMP|TEMPORARY)\s)/i;
const SESSION_LOCK = /\bpg_(try_)?advisory_lock(_shared)?\s*\(/i;
const SESSION_CONFIG = /\bset_config\s*\([^)]*,\s*false\s*\)/i;

function sources(directory) {
  return fs.readdirSync(directory, { withFileTypes: true }).flatMap(entry => {
    const full = path.join(directory, entry.name);
    if (entry.isDirectory()) return sources(full);
    return /\.tsx?$/.test(entry.name) && !entry.name.endsWith('.d.ts') ? [full] : [];
  });
}

/* The text of a string argument a statement is written as, where it is written whole. */
function literalText(node) {
  if (!node) return null;
  if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) return node.text;
  if (ts.isTemplateExpression(node)) return node.head.text + node.templateSpans.map(span => ` \${} ${span.literal.text}`).join('');
  return null;
}

/* Whether a connect() call is a pool adapter handing its checkout on: the whole body of a `connect` property's function. */
function forwardsCheckout(call) {
  let node = call.parent;
  if (node && ts.isAwaitExpression(node)) node = node.parent;
  if (node && ts.isReturnStatement(node)) {
    node = node.parent;
    if (node && ts.isBlock(node)) node = node.parent;
    if (node && ts.isTryStatement(node)) node = node.parent && ts.isBlock(node.parent) ? node.parent.parent : node.parent;
  }
  if (!node || !(ts.isArrowFunction(node) || ts.isFunctionExpression(node) || ts.isMethodDeclaration(node))) return false;
  const holder = ts.isMethodDeclaration(node) ? node : node.parent;
  return Boolean(holder && (ts.isPropertyAssignment(holder) || ts.isMethodDeclaration(holder))
    && holder.name && ts.isIdentifier(holder.name) && holder.name.text === 'connect');
}

const scriptKind = relative => (relative.endsWith('.tsx') ? ts.ScriptKind.TSX : ts.ScriptKind.TS);

/* Every violation in one parsed source, named by file and line. */
function violationsIn(source) {
  const relative = source.fileName;
  const found = [];
  const at = node => `${relative}:${source.getLineAndCharacterOfPosition(node.getStart(source)).line + 1}`;
  const owner = relative === TRANSACTIONS;
  const visit = node => {
    if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression)) {
      const method = node.expression.name.text;
      if (method === 'release' && !owner) found.push(`${at(node)} gives a connection back itself: use withTransaction or withConnection`);
      if (method === 'connect' && node.arguments.length === 0 && !owner && !forwardsCheckout(node)) {
        found.push(`${at(node)} checks a connection out itself: use withTransaction or withConnection`);
      }
      if (method === 'query') {
        const sql = literalText(node.arguments[0]);
        if (sql !== null) {
          if (TRANSACTION_STATEMENT.test(sql) && !owner && relative !== MIGRATIONS) found.push(`${at(node)} runs a transaction statement itself: use withTransaction`);
          if (SESSION_STATEMENT.test(sql)) found.push(`${at(node)} leaves session-level state a later checkout would inherit`);
          if (SESSION_CONFIG.test(sql)) found.push(`${at(node)} sets a session-level setting: set_config(..., true) holds for the transaction only`);
          if (SESSION_LOCK.test(sql) && relative !== MIGRATIONS) found.push(`${at(node)} takes a session-level advisory lock: use pg_advisory_xact_lock`);
        }
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(source);
  return found;
}

process.exitCode = 1;

/* 1. The guard catches each pattern it names, and passes what is allowed. */
const examples = [
  ['client.release();', 1],
  ['client.release(true);', 1],
  ['async function f(pool) { const c = await pool.connect(); }', 1],
  ["const adapter = { connect: () => pool().connect(), query: () => null };", 0],
  ["const adapter = { connect: async () => { try { return await pool.connect(); } catch (e) { throw e; } } };", 0],
  ["client.query('BEGIN');", 1],
  ["client.query('BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY');", 1],
  ["client.query(`COMMIT`);", 1],
  ["client.query('ROLLBACK').catch(() => {});", 1],
  ["client.query('SAVEPOINT a');", 1],
  ["client.query('SET statement_timeout = 0');", 1],
  ["client.query('SET ROLE someone');", 1],
  ["client.query('SET LOCAL statement_timeout = 0');", 0],
  ["client.query('SET TRANSACTION ISOLATION LEVEL SERIALIZABLE');", 0],
  ["client.query('RESET ALL');", 1],
  ["client.query('DISCARD ALL');", 1],
  ["client.query('LISTEN feed');", 1],
  ["client.query('CREATE TEMP TABLE t(x int)');", 1],
  ["client.query(\"SELECT set_config('nv.request_principal', $1, false)\", [id]);", 1],
  ["client.query(\"SELECT set_config('nv.request_principal', $1, true)\", [id]);", 0],
  ["client.query('SELECT pg_advisory_lock($1)', [1]);", 1],
  ["client.query('SELECT pg_try_advisory_lock($1)', [1]);", 1],
  ["client.query('SELECT pg_advisory_xact_lock($1)', [1]);", 0],
  ["client.query(`UPDATE t SET x=1 WHERE y=$1`, [y]);", 0],
  ["client.query(`SELECT * FROM t WHERE begin_at < now()`);", 0]
];
const example = (relative, text) => violationsIn(ts.createSourceFile(relative, text, ts.ScriptTarget.Latest, true, scriptKind(relative)));
for (const [text, expected] of examples) {
  assert.equal(example('apps/api/src/modules/example/store.ts', text).length, expected, `the guard on: ${text}`);
}
assert.deepEqual(example(TRANSACTIONS, "client.release(true); client.query('ROLLBACK'); pool.connect();"), [], 'transactions.ts is where a checkout ends');
assert.deepEqual(example(MIGRATIONS, "client.query('BEGIN'); client.query('SELECT pg_advisory_lock($1)', [1]);"), [], 'the migrations run their own transactions on a connection the lifecycle closes');
assert.equal(example(MIGRATIONS, 'client.release();').length, 1, 'the migrations never give their connection back');

/* 2. The server's source holds the rule. */
const files = sources(path.join(ROOT, SOURCE));
assert.ok(files.length > 100, 'the server source was found');
const violations = files.flatMap(file => {
  const relative = path.relative(ROOT, file).split(path.sep).join('/');
  return violationsIn(ts.createSourceFile(relative, fs.readFileSync(file, 'utf8'), ts.ScriptTarget.Latest, true, scriptKind(relative)));
});
assert.deepEqual(violations, [], `transactions and checkouts outside transactions.ts:\n  ${violations.join('\n  ')}`);

/* 3. The module the rule names is there, with what the stores use. */
const contract = require(path.join(ROOT, TRANSACTIONS));
for (const name of ['withTransaction', 'withConnection', 'commitOutcomeUnknown', 'commitRolledBack', 'failureCode']) assert.equal(typeof contract[name], 'function', name);

process.exitCode = 0;
console.log(`transaction safety guard: ${files.length} server sources hold the rule; ${examples.length} examples caught as expected`);
