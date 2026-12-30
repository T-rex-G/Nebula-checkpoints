'use strict';

/*
 * The form that programs are traced in (uranus-ts-plain.ts), for what a small program does not show: a list is a constant
 * only where the whole repository leaves it alone, a repository of more than a megabyte is gone through in parts with the
 * same answers, of a larger one a fixed part is, and says so, and a large one's form is made on a thread of its own
 * (audit-worker.ts), whose end by time, heap or cancellation is the audit's.
 */
const assert = require('node:assert/strict');
const { Worker } = require('node:worker_threads');
const { analyse } = require('../apps/api/src/modules/uranus/index.ts');
const { analyseOffThread, BUDGET } = require('../apps/api/src/modules/uranus/index.ts').auditWorker;
const { analyseFlows, plainOf } = require('../apps/api/src/modules/uranus/domain/uranus-trace.ts');
const { grows, stays } = require('./helpers/uranus-list-cases');
const { weak, right, ways } = require('./helpers/uranus-program-cases');

const SQL = 'SEC-001';
const PACKAGE = { path: 'package.json', text: '{"name":"program","version":"1.0.0"}' };
const inputOf = (given, more = []) => {
  const files = [PACKAGE, ...Object.entries(given).map(([path, text]) => ({ path, text })), ...more];
  return { files, paths: files.map(({ path }) => path), registry: new Map(), advisories: new Map() };
};
const isOf = given => ({ path }) => Object.hasOwn(given, path);
const said = (given, more) => analyse(inputOf(given, more)).findings.filter(isOf(given)).map(({ rule, path, line, severity, verdict }) => `${rule} ${path}:${line} ${severity} ${verdict}`);
const injection = audit => audit.ledger.find(({ id }) => id === 'injection');

/* A comment is as long as a program, and soon read. */
const bulk = count => Array.from({ length: count }, (_, at) => ({ path: `bulk/${at}.js`, text: `/* ${'a line of words, '.repeat(6000)} */\nexports.f = (req, res) => { res.end(); };\n` }));
const LARGE = bulk(12);

const wrong = (cases, is) => Object.entries(cases).filter(([, files]) => said(files).some(one => one.startsWith(SQL)) !== is).map(([id]) => id);
assert.deepEqual(wrong(grows, true), [], 'a list that grows is no proof');
assert.deepEqual(wrong(stays, false), [], 'a list that stays as it is written is one');
/* The same where nothing says what the database is, so that only the names are followed. */
const undeclared = cases => Object.fromEntries(Object.entries(cases).map(([id, files]) => [id, Object.fromEntries(Object.entries(files).map(([path, text]) => [path, text.replace("const { Pool } = require('pg');\nconst pool = new Pool();", "const pool = require('./pool');")]))]));
assert.deepEqual(wrong(undeclared(grows), true), [], 'a list that grows is no proof, whatever the database is');
assert.deepEqual(wrong(undeclared(stays), false), [], 'a list that stays as it is written is one, whatever the database is');

/* The form itself, where what is said of the program would not show the difference. */
const formOf = text => plainOf([{ path: 'server.js', text }], Infinity).texts.get('server.js');
const EXPRESS = "const express = require('express');\nconst { exec } = require('node:child_process');\nconst app = express();\n";
{
  const koa = formOf("const Koa = require('koa');\nconst app = new Koa();\nconst fill = (box, ctx) => {\n  ctx.body = '<p>' + box.name + '</p>';\n};\nconst show = ctx => {\n  ctx.body = '<p>' + ctx.query.name + '</p>';\n};\napp.use(show);\nmodule.exports = { fill };\n");
  assert.match(koa, /const show = \(ctx, res\) => \{\n {2}res\.end\(/, 'a page that Koa sends');
  assert.match(koa, /const fill = \(box, ctx\) => \{\n {2}ctx\.body = /, 'a function whose first parameter is not the request is no function of Koa');
}
assert.match(formOf(`${EXPRESS}const NAMES = new Set(['a']);\nconst seen = {};\nfunction isKnown(x) {\n  return NAMES.has(seen.last = x);\n}\napp.get('/a', (req, res) => {\n  const { name } = req.query;\n  if (!isKnown(name)) return res.end();\n  exec('ls ' + name);\n  res.end(seen.last);\n});\n`), /if \(!isKnown\(name\)\)/, 'a function that gives a field a value is not written away');
assert.match(formOf(`${EXPRESS}function pick({ kind }) {\n  return kind;\n}\napp.get('/a', (req, res) => {\n  const kind = pick(req.query);\n  exec('ls ' + kind);\n  res.end();\n});\n`), /const kind = req\.query\.kind;/, 'a field that a function takes out of what it is given');
assert.match(formOf(`${EXPRESS}function pick({ kind = 'a' }) {\n  return kind;\n}\napp.get('/a', (req, res) => {\n  const kind = pick(req.query);\n  exec('ls ' + kind);\n  res.end();\n});\n`), /const kind = \(req\.query\.kind \?\? 'a'\);/, 'and what it is where nothing is given');
assert.match(formOf(`${EXPRESS}const link = kind => \`<a href="/a?\${new URLSearchParams({ kind })}">more</a>\`;\napp.get('/a', (req, res) => {\n  res.send(link(req.query.kind));\n});\n`), /new URLSearchParams\(\{ kind: req\.query\.kind \}\)/, 'a field that is written short keeps its name');
/* A page of 3.6 KB that is made in 130 places would be half a megabyte. */
const CELL = `<td>${'words of a page '.repeat(225)}</td>`;
assert.equal(formOf(`${EXPRESS}const row = name => \`${CELL}\${name}\`;\napp.get('/a', (req, res) => {\n${Array.from({ length: 130 }, (_, at) => `  res.write(row(req.query.q${at}));`).join('\n')}\n  res.end();\n});\n`), undefined, 'a form that is longer than 400 KiB is not taken');
{
  /* A quarter of the time is the form's: past it, a program is traced as it is, and counted. */
  let at = 0;
  const { asWritten } = analyseFlows([{ path: 'server.js', text: `${EXPRESS}app.get('/a', (req, res) => { exec(req.query.a); });\n` }], { deadline: 20, now: () => { at += 10; return at; } });
  assert.equal(asWritten, 1);
}

/* In parts: whatever a program takes from another file is there with it, and what the rest does to it is known. */
const several = [...Object.entries({ ...weak, ...right }).map(([id, [, files]]) => [id, files]), ...ways().map(([id, , , files]) => [id, files]), ...Object.entries(grows), ...Object.entries(stays)].filter(([, files]) => Object.keys(files).length > 1);
assert(several.length > 70, `${several.length} programs of several files`);
const differs = several.filter(([, files]) => JSON.stringify(said(files)) !== JSON.stringify(said(files, LARGE))).map(([id]) => id);
assert.deepEqual(differs, [], 'what is said of a program does not depend on how large its repository is');

/* More than is gone through: the files that read a request come first, the others are followed as they are, and the ledger counts them. */
const [, asked] = several.find(([id]) => id in right);
const partial = analyse(inputOf(asked, bulk(60)));
assert.deepEqual(partial.findings.filter(isOf(asked)).filter(({ evidence }) => evidence === 'traced'), [], 'a program that reads a request is gone through first');
assert.equal(partial.engine.traced.limit, null, 'the same files each time: no limit was met');
assert.equal(injection(partial).status, 'partial');
assert.match(injection(partial).detail, /in \d+ files values were followed without what called functions and tests do to them/);
assert.doesNotMatch(injection(analyse(inputOf(asked))).detail, /values were followed without/);

/* What each thread is given, and what it is to do when it is asked to stop. */
const answering = (answers, seen = []) => class extends Worker {
  constructor(file, options) {
    seen.push(options.workerData);
    const answer = answers[seen.length - 1];
    super(answer ? `const { parentPort } = require('node:worker_threads'); (${answer})(parentPort);` : file, answer ? { ...options, eval: true } : options);
  }
};
/* A check left waiting forever ends the process with nothing failed: it fails unless every check has finished. */
process.exitCode = 1;
(async () => {
  const input = inputOf(asked, LARGE);
  const plain = result => JSON.parse(JSON.stringify(result));
  {
    const seen = [];
    const result = await analyseOffThread(input, { spawn: answering([], seen) });
    assert.deepEqual(plain(result), plain(analyse(input)), 'the same answers as without a thread');
    assert.deepEqual(seen.map(({ mode }) => mode), ['plain', 'analyse']);
    assert(seen[1].plain.texts instanceof Map && seen[1].plain.limit === null && seen[1].plain.left === 0);
    assert(seen[0].trace.traceMs < BUDGET.traceMs / 2 && seen[1].trace.traceMs < BUDGET.traceMs, 'what the form took is of the analysis\'s own time');
  }
  {
    const seen = [];
    await analyseOffThread(inputOf(asked), { spawn: answering([], seen) });
    assert.deepEqual(seen.map(({ mode, plain: form }) => [mode, form]), [['analyse', undefined]], 'a small repository needs one thread');
  }
  /* The thread's own end: each file is traced as it is, and the audit says which limit was met. */
  for (const [limit, budget, answer] of [['memory', BUDGET, 'port => process.exit(1)'], ['time', { ...BUDGET, traceMs: 1000, hardMs: 60_000 }, 'port => setInterval(() => {}, 1000)']]) {
    const seen = [];
    const result = await analyseOffThread(input, { budget, spawn: answering([answer], seen) });
    assert.deepEqual([seen[1].plain.texts.size, seen[1].plain.left, seen[1].plain.limit], [0, input.files.length - 1, limit]);
    assert.equal(result.engine.traced.limit, limit);
    assert.match(injection(result).detail, new RegExp(`in ${input.files.length - 1} files values were followed without`));
  }
  {
    const controller = new AbortController();
    const seen = [];
    const running = analyseOffThread(input, { signal: controller.signal, spawn: answering(['port => setInterval(() => {}, 1000)'], seen) }).catch(error => error);
    setTimeout(() => controller.abort(new Error('private')), 200);
    const ended = await running;
    assert.notEqual(ended.message, 'private');
    assert.equal(seen.length, 1, 'no analysis begins for an audit that was cancelled');
    assert((await analyseOffThread(inputOf(asked))).findings, 'and the next one has its turn');
  }
  process.exitCode = 0;
  console.log(`uranus program parts tests passed (${Object.keys(grows).length} lists that grow, ${Object.keys(stays).length} that stay, ${several.length} programs in parts)`);
})();
