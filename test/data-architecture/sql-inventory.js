'use strict';
/*
 * Every SQL statement the release can send, read from its syntax trees.
 *
 *   node test/data-architecture/sql-inventory.js          a summary, and which modules read and write each table
 *   node test/data-architecture/sql-inventory.js --json   every statement, with its file and line
 *
 * A statement is the first argument of a .query(...) call, or a string that
 * opens with an SQL verb and names one of the release's tables wherever it
 * sits (statements held in constants). A template's expressions are resolved
 * when they are text in the same file and are kept as ${...} otherwise; a call
 * whose statement is built at run time is listed as unresolved.
 */
const fs = require('node:fs');
const path = require('node:path');
const ts = require('typescript');
const { ROOT } = require('./local');

const VERB = /^\s*(WITH|SELECT|INSERT|UPDATE|DELETE|CREATE|ALTER|DROP|TRUNCATE|BEGIN|COMMIT|ROLLBACK|SAVEPOINT|LOCK|SET|GRANT|REVOKE|COPY|LISTEN|NOTIFY|DO|CALL)\b/i;
const ROOTS = ['apps/api/src', 'scripts', 'src', 'packages', 'ci'];

function files(directory, found = []) {
  for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
    if (entry.name === 'node_modules' || entry.name === 'dist') continue;
    const full = path.join(directory, entry.name);
    if (entry.isDirectory()) files(full, found);
    else if (/\.(?:ts|tsx|js|mjs|cjs)$/.test(entry.name)) found.push(full);
  }
  return found;
}

function textOf(node, source, scope) {
  if (!node) return null;
  if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) return node.text;
  if (ts.isTemplateExpression(node)) {
    let text = node.head.text;
    for (const span of node.templateSpans) {
      const inner = textOf(span.expression, source, scope);
      text += (inner !== null && inner.length < 600 ? inner : `\${${span.expression.getText(source).replace(/\s+/g, ' ').slice(0, 60)}}`) + span.literal.text;
    }
    return text;
  }
  if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.PlusToken) {
    const left = textOf(node.left, source, scope);
    const right = textOf(node.right, source, scope);
    return left !== null && right !== null ? left + right : null;
  }
  if (ts.isParenthesizedExpression(node)) return textOf(node.expression, source, scope);
  if (ts.isIdentifier(node) && scope.has(node.text)) return scope.get(node.text);
  return null;
}

function statements(root = ROOT) {
  const found = [];
  for (const base of ROOTS) {
    const directory = path.join(root, base);
    if (!fs.existsSync(directory)) continue;
    for (const file of files(directory)) {
      const source = ts.createSourceFile(file, fs.readFileSync(file, 'utf8'), ts.ScriptTarget.Latest, true, file.endsWith('.tsx') ? ts.ScriptKind.TSX : undefined);
      const relative = path.relative(root, file);
      const scope = new Map();
      const collect = node => {
        if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer) {
          const value = textOf(node.initializer, source, scope);
          if (value !== null) scope.set(node.name.text, value);
        }
        ts.forEachChild(node, collect);
      };
      collect(source);
      const seen = new Set();
      const add = (node, sql, how) => {
        if (seen.has(node.getStart(source))) return;
        seen.add(node.getStart(source));
        found.push({ file: relative, line: source.getLineAndCharacterOfPosition(node.getStart(source)).line + 1, how, sql: sql.replace(/\s+/g, ' ').trim() });
      };
      const visit = node => {
        if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression) && node.expression.name.text === 'query' && node.arguments.length) {
          const first = node.arguments[0];
          const sql = textOf(first, source, scope);
          if (sql !== null) add(first, sql, 'query');
          else add(first, first.getText(source).replace(/\s+/g, ' ').slice(0, 160), 'unresolved');
        } else if ((ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node) || ts.isTemplateExpression(node)) && !(node.parent && ts.isTemplateSpan(node.parent))) {
          const sql = textOf(node, source, scope);
          if (sql && VERB.test(sql) && /\bnv_[a-z0-9_]+\b/.test(sql)) add(node, sql, 'text');
        }
        ts.forEachChild(node, visit);
      };
      visit(source);
    }
  }
  return found;
}

const tablesOf = sql => [...new Set(sql.match(/\bnv_[a-z0-9_]+\b/g) || [])];
function verbOf(sql) {
  if (/^\s*WITH\b/i.test(sql)) return /\bINSERT\s+INTO\b/i.test(sql) ? 'INSERT' : /\bUPDATE\s+nv_/i.test(sql) ? 'UPDATE' : /\bDELETE\s+FROM\b/i.test(sql) ? 'DELETE' : 'SELECT';
  const match = /^\s*([A-Za-z]+)/.exec(sql);
  return match ? match[1].toUpperCase() : '?';
}

if (require.main === module) {
  const all = statements();
  if (process.argv.includes('--json')) { process.stdout.write(`${JSON.stringify(all, null, 1)}\n`); return; }
  const resolved = all.filter(statement => statement.how !== 'unresolved');
  const verbs = {};
  for (const statement of resolved) verbs[verbOf(statement.sql)] = (verbs[verbOf(statement.sql)] || 0) + 1;
  console.log(`${resolved.length} statements in ${new Set(resolved.map(statement => statement.file)).size} files; ${all.length - resolved.length} built at run time`);
  console.log(Object.entries(verbs).sort((a, b) => b[1] - a[1]).map(([verb, n]) => `${verb} ${n}`).join(', '));
  for (const statement of all.filter(statement => statement.how === 'unresolved')) console.log(`  built at run time: ${statement.file}:${statement.line}  ${statement.sql.slice(0, 90)}`);
  const byTable = new Map();
  for (const statement of resolved) for (const table of tablesOf(statement.sql)) {
    if (!byTable.has(table)) byTable.set(table, { SELECT: 0, INSERT: 0, UPDATE: 0, DELETE: 0, modules: new Set() });
    const row = byTable.get(table);
    const verb = verbOf(statement.sql);
    if (verb in row) row[verb] += 1;
    row.modules.add(statement.file.replace(/^apps\/api\/src\/(?:modules\/)?/, '').split('/')[0]);
  }
  console.log(`\n${'table'.padEnd(40)} read  ins  upd  del  by`);
  for (const [table, row] of [...byTable].sort((a, b) => a[0].localeCompare(b[0]))) {
    console.log(`${table.padEnd(40)} ${[row.SELECT, row.INSERT, row.UPDATE, row.DELETE].map(n => String(n).padStart(4)).join(' ')}  ${[...row.modules].sort().join(', ')}`);
  }
}

module.exports = { statements, tablesOf, verbOf };
