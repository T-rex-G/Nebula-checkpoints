'use strict';
/*
 * Every transaction the server runs goes through transactions.ts, which alone
 * decides whether a connection is given back to the pool or closed (ADR-104).
 * This holds that by the syntax tree of the server's source (apps/api/src),
 * so an unsafe pattern cannot come back by accident:
 *
 *   - no reference to release outside transactions.ts -- called, taken off
 *     the client, destructured or reached by its name in brackets: a store
 *     that gives a connection back itself decides, alone, that its session
 *     is clean;
 *   - no connect() outside transactions.ts -- nor its callback form, nor the
 *     method taken off the pool -- except a pool adapter's own
 *     `connect: () => pool.connect()` that hands the checkout on;
 *   - no pool or client of the driver made outside database-pool.ts;
 *   - no BEGIN, COMMIT, ROLLBACK, SAVEPOINT or other transaction statement
 *     outside transactions.ts and the migrations, whose connection the
 *     database lifecycle closes after them; withTransaction's own begin is a
 *     BEGIN with its modes and nothing else;
 *   - no session-level state a later checkout would inherit: SET or RESET
 *     without LOCAL, set_config(...) unless its third argument is true,
 *     DISCARD, LISTEN, LOAD, PREPARE, DEALLOCATE, a cursor WITH HOLD, a
 *     named prepared statement, a session-level advisory lock or unlock
 *     (outside the migrations), a temporary table.
 *
 * A statement is read where its text can be read from the source: a string
 * or template (with what it interpolates unread), a const it is bound to in
 * the same file, a concatenation, either branch of a choice, a query config's
 * text -- comments removed and each of several statements on its own. A
 * query method reached through call, apply or bind is refused, since its
 * statement could not be read.
 *
 * This is an engineering regression guard, not a security boundary. It sees
 * the syntax of apps/api/src and nothing else: SQL assembled at run time or
 * returned by a function, a property reached by a computed name, code
 * outside the server's source (scripts/ are operator tools run outside the
 * service) are beyond it, and the examples below show one such limit. What
 * holds at run time is transactions.ts's custody and PostgreSQL's own
 * limits (idle_in_transaction_session_timeout); this keeps the code from
 * drifting back to the patterns they were written against.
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
const DATABASE_POOL = 'apps/api/src/platform/persistence/database-pool.ts';

const TRANSACTION_STATEMENT = /^(BEGIN|START\s+TRANSACTION|COMMIT|END|ROLLBACK|ABORT|SAVEPOINT|RELEASE(\s+SAVEPOINT)?|PREPARE\s+TRANSACTION)\b/i;
const SESSION_STATEMENT = /^(SET(?!\s+LOCAL\b)(?!\s+TRANSACTION\b)\s|RESET\s|DISCARD\s|LISTEN\s|UNLISTEN\s|LOAD\s|PREPARE\s+(?!TRANSACTION\b)|DEALLOCATE\s|DECLARE\s[\s\S]*\bWITH\s+HOLD\b|CREATE\s+((GLOBAL|LOCAL)\s+)?(TEMP|TEMPORARY)\s)|\bINTO\s+(TEMP|TEMPORARY)\s/i;
const SESSION_LOCK = /\bpg_(try_)?advisory_(un)?lock(_shared|_all)?\s*\(/i;
const BEGIN_ONLY = /^BEGIN(\s+(TRANSACTION|WORK))?(\s+ISOLATION\s+LEVEL\s+(SERIALIZABLE|REPEATABLE\s+READ|READ\s+COMMITTED|READ\s+UNCOMMITTED))?(\s+READ\s+(ONLY|WRITE))?(\s+(NOT\s+)?DEFERRABLE)?$/i;
const UNREAD = ' ${} ';

function sources(directory) {
  return fs.readdirSync(directory, { withFileTypes: true }).flatMap(entry => {
    const full = path.join(directory, entry.name);
    if (entry.isDirectory()) return sources(full);
    return /\.tsx?$/.test(entry.name) && !entry.name.endsWith('.d.ts') ? [full] : [];
  });
}

/* The name a member is reached by: `x.name`, or `x['name']`. */
function memberName(node) {
  if (ts.isPropertyAccessExpression(node)) return node.name.text;
  if (ts.isElementAccessExpression(node) && ts.isStringLiteralLike(node.argumentExpression)) return node.argumentExpression.text;
  return null;
}

/* The consts a file binds by name, for a statement passed by one. */
function constantsOf(source) {
  const constants = new Map();
  const visit = node => {
    if (ts.isVariableDeclarationList(node) && (node.flags & ts.NodeFlags.Const)) {
      for (const declaration of node.declarations) {
        if (ts.isIdentifier(declaration.name) && declaration.initializer) {
          constants.set(declaration.name.text, [...(constants.get(declaration.name.text) || []), declaration.initializer]);
        }
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(source);
  return constants;
}

/* Each text a statement argument can be, as far as the source shows it; what it cannot show is left unread. */
function sqlTexts(node, constants, depth = 0) {
  if (!node || depth > 6) return [];
  if (ts.isStringLiteralLike(node)) return [node.text];
  if (ts.isTemplateExpression(node)) return [node.head.text + node.templateSpans.map(span => UNREAD + span.literal.text).join('')];
  if (ts.isParenthesizedExpression(node) || ts.isAsExpression(node) || ts.isNonNullExpression(node) || ts.isSatisfiesExpression(node)) return sqlTexts(node.expression, constants, depth + 1);
  if (ts.isConditionalExpression(node)) return [...sqlTexts(node.whenTrue, constants, depth + 1), ...sqlTexts(node.whenFalse, constants, depth + 1)];
  if (ts.isBinaryExpression(node)) {
    const kind = node.operatorToken.kind;
    if (kind === ts.SyntaxKind.QuestionQuestionToken || kind === ts.SyntaxKind.BarBarToken) return [...sqlTexts(node.left, constants, depth + 1), ...sqlTexts(node.right, constants, depth + 1)];
    if (kind === ts.SyntaxKind.PlusToken) {
      const left = sqlTexts(node.left, constants, depth + 1);
      const right = sqlTexts(node.right, constants, depth + 1);
      if (!left.length && !right.length) return [];
      return (left.length ? left : [UNREAD]).flatMap(a => (right.length ? right : [UNREAD]).map(b => a + b)).slice(0, 64);
    }
  }
  if (ts.isIdentifier(node)) return (constants.get(node.text) || []).flatMap(initializer => sqlTexts(initializer, constants, depth + 1));
  if (ts.isObjectLiteralExpression(node)) {
    const text = node.properties.find(property => ts.isPropertyAssignment(property) && property.name && ts.isIdentifier(property.name) && property.name.text === 'text');
    return text ? sqlTexts(text.initializer, constants, depth + 1) : [];
  }
  return [];
}

/* The statements a text holds: comments removed, split at semicolons outside quotes and dollar quotes. */
function statementsOf(sql) {
  const statements = [];
  let current = '';
  let i = 0;
  while (i < sql.length) {
    const c = sql[i];
    const next = sql[i + 1];
    if (c === '-' && next === '-') { const end = sql.indexOf('\n', i); i = end === -1 ? sql.length : end; continue; }
    if (c === '/' && next === '*') { const end = sql.indexOf('*/', i + 2); i = end === -1 ? sql.length : end + 2; current += ' '; continue; }
    if (c === "'" || c === '"') {
      const end = sql.indexOf(c, i + 1);
      const stop = end === -1 ? sql.length : end + 1;
      current += sql.slice(i, stop);
      i = stop;
      continue;
    }
    const tag = c === '$' ? /^\$[A-Za-z_]*\$/.exec(sql.slice(i)) : null;
    if (tag) {
      const end = sql.indexOf(tag[0], i + tag[0].length);
      const stop = end === -1 ? sql.length : end + tag[0].length;
      current += sql.slice(i, stop);
      i = stop;
      continue;
    }
    if (c === ';') { statements.push(current.trim()); current = ''; i += 1; continue; }
    current += c;
    i += 1;
  }
  statements.push(current.trim());
  return statements.filter(Boolean);
}

/* set_config calls whose third argument is not true: the setting then holds for the session. */
function sessionConfigs(statement) {
  let count = 0;
  const pattern = /\bset_config\s*\(/gi;
  let match;
  while ((match = pattern.exec(statement))) {
    const args = [''];
    let depth = 1;
    let quote = null;
    for (let i = pattern.lastIndex; i < statement.length; i += 1) {
      const c = statement[i];
      if (quote) { args[args.length - 1] += c; if (c === quote) quote = null; continue; }
      if (c === "'" || c === '"') { quote = c; args[args.length - 1] += c; continue; }
      if (c === '(') depth += 1;
      if (c === ')') { depth -= 1; if (depth === 0) break; }
      if (c === ',' && depth === 1) { args.push(''); continue; }
      args[args.length - 1] += c;
    }
    if (args.length !== 3 || args[2].trim().toLowerCase() !== 'true') count += 1;
  }
  return count;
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
const isFunction = node => ts.isArrowFunction(node) || ts.isFunctionExpression(node);
const calledAs = node => ts.isCallExpression(node.parent) && node.parent.expression === node;
const indirect = node => ts.isPropertyAccessExpression(node.parent) && node.parent.expression === node && ['call', 'apply', 'bind'].includes(node.parent.name.text);
const callee = call => (ts.isIdentifier(call.expression) ? call.expression.text : memberName(call.expression));

/* Every violation in one parsed source, named by file and line. */
function violationsIn(source) {
  const relative = source.fileName;
  const found = [];
  const at = node => `${relative}:${source.getLineAndCharacterOfPosition(node.getStart(source)).line + 1}`;
  const owner = relative === TRANSACTIONS;
  const constants = constantsOf(source);
  const statement = (node, sql) => {
    for (const text of statementsOf(sql)) {
      if (TRANSACTION_STATEMENT.test(text) && !owner && relative !== MIGRATIONS) found.push(`${at(node)} runs a transaction statement itself: use withTransaction`);
      if (SESSION_STATEMENT.test(text)) found.push(`${at(node)} leaves session-level state a later checkout would inherit`);
      if (sessionConfigs(text)) found.push(`${at(node)} sets a session-level setting: set_config(..., true) holds for the transaction only`);
      if (SESSION_LOCK.test(text) && relative !== MIGRATIONS) found.push(`${at(node)} takes or drops a session-level advisory lock: use pg_advisory_xact_lock`);
    }
  };
  const visit = node => {
    const name = memberName(node);
    if (name === 'release' && !owner) found.push(`${at(node)} gives a connection back itself: use withTransaction or withConnection`);
    if (name === 'connect' && !owner && !ts.isTypeOfExpression(node.parent)) {
      const call = calledAs(node) ? node.parent : null;
      if (!call) found.push(`${at(node)} takes a pool's connect off it: use withTransaction or withConnection`);
      else if ((call.arguments.length === 0 || call.arguments.some(isFunction)) && !forwardsCheckout(call)) found.push(`${at(node)} checks a connection out itself: use withTransaction or withConnection`);
    }
    if (name === 'query' && indirect(node)) found.push(`${at(node)} reaches query through call, apply or bind: its statement cannot be read`);
    if (ts.isBindingElement(node) && !owner) {
      const bound = node.propertyName || node.name;
      if (ts.isIdentifier(bound) && (bound.text === 'release' || bound.text === 'connect')) found.push(`${at(node)} takes ${bound.text} off a pool or client: use withTransaction or withConnection`);
    }
    if (ts.isNewExpression(node) && relative !== DATABASE_POOL) {
      const made = ts.isIdentifier(node.expression) ? node.expression.text : memberName(node.expression);
      if (made === 'Pool' || made === 'Client') found.push(`${at(node)} makes its own ${made}: the service's pools come from createDatabasePool`);
    }
    if (ts.isCallExpression(node)) {
      const method = callee(node);
      if (method === 'query') {
        const config = node.arguments[0];
        if (config && ts.isObjectLiteralExpression(config) && config.properties.some(property => property.name && ts.isIdentifier(property.name) && property.name.text === 'name')) {
          found.push(`${at(node)} names a prepared statement: it stays on the session a later checkout inherits`);
        }
        for (const sql of sqlTexts(config, constants)) statement(node, sql);
      }
      if (method === 'withTransaction' && node.arguments[2] && ts.isObjectLiteralExpression(node.arguments[2])) {
        const begin = node.arguments[2].properties.find(property => ts.isPropertyAssignment(property) && property.name && ts.isIdentifier(property.name) && property.name.text === 'begin');
        for (const text of begin ? sqlTexts(begin.initializer, constants) : []) {
          if (!BEGIN_ONLY.test(text.trim())) found.push(`${at(node)} opens its transaction with more than a BEGIN: the begin option is BEGIN and its modes, nothing else`);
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
  ["client['release']();", 1],
  ['const giveBack = client.release; giveBack(true);', 1],
  ['client.release.call(client);', 1],
  ['const { release } = client; release();', 1],
  ['async function f(pool) { const c = await pool.connect(); }', 1],
  ['pool.connect((error, client, done) => done());', 1],
  ["pool['connect']();", 1],
  ['const checkout = pool.connect.bind(pool);', 1],
  ['const { connect } = pool;', 1],
  ["const adapter = { connect: () => pool().connect(), query: () => null };", 0],
  ["const adapter = { connect: async () => { try { return await pool.connect(); } catch (e) { throw e; } } };", 0],
  ["if (typeof pool.connect !== 'function') throw new Error('no pool');", 0],
  ['const socket = net.connect({ port: 5432 });', 0],
  ['const pool = new Pool({ connectionString });', 1],
  ['const client = new pg.Client(url);', 1],
  ["client.query('BEGIN');", 1],
  ["client.query('BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY');", 1],
  ["client.query(`COMMIT`);", 1],
  ["client.query('ROLLBACK').catch(() => {});", 1],
  ["client.query('SAVEPOINT a');", 1],
  ["client['query']('COMMIT');", 1],
  ["client.query({ text: 'ROLLBACK' });", 1],
  ["const OPEN = 'BEGIN'; client.query(OPEN);", 1],
  ["client.query('BEG' + 'IN');", 1],
  ["client.query('SELECT 1; COMMIT');", 1],
  ["client.query('/* settle */ COMMIT');", 1],
  ["client.query('-- settle\\nCOMMIT');", 1],
  ["client.query(done ? 'SELECT 1' : 'ROLLBACK');", 1],
  ["client.query.call(client, 'SELECT 1');", 1],
  ["client.query('SET statement_timeout = 0');", 1],
  ["client.query('SET ROLE someone');", 1],
  ["client.query('SET ' + name + ' = 1');", 1],
  ["client.query('SET LOCAL statement_timeout = 0');", 0],
  ["client.query('SET TRANSACTION ISOLATION LEVEL SERIALIZABLE');", 0],
  ["client.query('RESET ALL');", 1],
  ["client.query('DISCARD ALL');", 1],
  ["client.query('LISTEN feed');", 1],
  ["client.query(\"LOAD 'auto_explain'\");", 1],
  ["client.query('PREPARE plan AS SELECT 1');", 1],
  ["client.query('DEALLOCATE ALL');", 1],
  ["client.query('DECLARE c CURSOR WITH HOLD FOR SELECT 1');", 1],
  ["client.query('DECLARE c CURSOR FOR SELECT 1');", 0],
  ["client.query('CREATE TEMP TABLE t(x int)');", 1],
  ["client.query('CREATE GLOBAL TEMPORARY TABLE t(x int)');", 1],
  ["client.query('SELECT * INTO TEMP t FROM s');", 1],
  ["client.query({ name: 'cached', text: 'SELECT 1' });", 1],
  ["client.query(\"SELECT set_config('nv.request_principal', $1, false)\", [id]);", 1],
  ["client.query(\"SELECT set_config('nv.request_principal', $1, $2)\", [id, local]);", 1],
  ["client.query(\"SELECT set_config('a', 'b', true), set_config('c', 'd', false)\");", 1],
  ["client.query(\"SELECT set_config('nv.request_principal', $1, true)\", [id]);", 0],
  ["client.query('SELECT pg_advisory_lock($1)', [1]);", 1],
  ["client.query('SELECT pg_try_advisory_lock($1)', [1]);", 1],
  ["client.query('SELECT pg_advisory_unlock($1)', [1]);", 1],
  ["client.query('SELECT pg_advisory_unlock_all()');", 1],
  ["client.query('SELECT pg_advisory_xact_lock($1)', [1]);", 0],
  ["client.query('SELECT pg_try_advisory_xact_lock($1)', [1]);", 0],
  ["withTransaction(pool, work, { begin: 'BEGIN; SET ROLE someone' });", 1],
  ["withTransaction(pool, work, { begin: 'BEGIN ISOLATION LEVEL SERIALIZABLE READ ONLY DEFERRABLE' });", 0],
  ["withTransaction(pool, work, { begin: 'BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY', finish: 'rollback' });", 0],
  ["client.query(`UPDATE t SET x=1 WHERE y=$1`, [y]);", 0],
  ["client.query(`SELECT * FROM t WHERE begin_at < now()`);", 0],
  ["client.query(\"SELECT 'a; COMMIT' AS text\");", 0],
  ["client.query('SELECT $$; COMMIT$$ AS text');", 0],
  ['const limit = req.query.limit;', 0],
  /* Beyond what the guard reads (stated above): a statement that reaches the call only at run time. */
  ['function run(client, sql) { return client.query(sql); }', 0]
];
const example = (relative, text) => violationsIn(ts.createSourceFile(relative, text, ts.ScriptTarget.Latest, true, scriptKind(relative)));
for (const [text, expected] of examples) {
  assert.equal(example('apps/api/src/modules/example/store.ts', text).length, expected, `the guard on: ${text}`);
}
assert.deepEqual(example(TRANSACTIONS, "client.release(true); client.query('ROLLBACK'); pool.connect();"), [], 'transactions.ts is where a checkout ends');
assert.deepEqual(example(MIGRATIONS, "client.query('BEGIN'); client.query('SELECT pg_advisory_lock($1)', [1]); client.query('SELECT pg_advisory_unlock($1)', [1]);"), [], 'the migrations run their own transactions on a connection the lifecycle closes');
assert.equal(example(MIGRATIONS, 'client.release();').length, 1, 'the migrations never give their connection back');
assert.deepEqual(example(DATABASE_POOL, 'const pool = new pg.Pool({ connectionString, Client: ObservedClient });'), [], 'database-pool.ts makes the service\'s pools');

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
