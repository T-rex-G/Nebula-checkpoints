'use strict';

/*
 * Uranus, flow by flow and endpoint by endpoint.
 *
 * Every sink is shown reached by a caller's value, with the trace that proves
 * it, and shown quiet when the value is parameterised, parsed, reduced,
 * allow-listed or never the caller's -- a flow engine that only ever fires is
 * a pattern matcher with extra steps. The endpoint map is shown finding the
 * handler that changes data for anyone, the record fetched by any id and the
 * open admin route, and staying quiet on the guarded, the owner-scoped and
 * the public-by-design.
 */

const assert = require('assert');
const audit = require('../apps/api/src/modules/uranus/index.ts');
const { lexJs, lexPython, analyseFlows, analyseSurface } = audit;

/* A rules-only batch can contain JavaScript and still has no need for the compiler. */
{
  const compiler = require.resolve('typescript');
  const view = { path: 'app/view.ts', text: 'const node = document.createElement("p"); node.innerHTML = "Label";' };
  assert.equal(require.cache[compiler], undefined, 'importing the public engine should leave the compiler cold');
  audit.scanRules([view]);
  audit.analyse({ files: [{ path: 'app/total.ts', text: 'export const total = 1;' }, { path: 'app/total.py', text: 'total = 1' }] });
  assert.equal(require.cache[compiler], undefined, 'rules-only and no-candidate audits keep the compiler cold');
  const result = audit.analyse({ files: [view] });
  assert.equal(result.engine.traced.semantic.files, 1);
  assert.equal(result.engine.traced.semantic.complete, true);
  assert(require.cache[compiler], 'the first semantic candidate loads the production compiler');
}

const I = '$'; /* splits template interpolations so this file stays plain text */
const tpl = (...parts) => parts.join('');

function flows(files) {
  return analyseFlows(files.map(file => ({ client: false, ...file }))).flows;
}
function rulesOf(result) {
  return result.map(flow => `${flow.rule}@${flow.path}:${flow.line}`).sort();
}
function fires(label, files, expected) {
  const result = flows(files);
  const found = rulesOf(result);
  for (const want of expected) assert(found.includes(want), `${label}: expected ${want}, got ${found.join(', ') || 'nothing'}`);
  return result;
}
function quiet(label, files) {
  const result = flows(files);
  assert.deepStrictEqual(rulesOf(result), [], `${label}: expected no flows, got ${rulesOf(result).join(', ')}`);
}
function express(body) {
  return { path: 'server/app.js', text: `const express = require('express');\nconst app = express();\n${body}\n` };
}

/* Container fields belong to the current binding, including across branch and block scopes. */
{
  const entry = body => express("app.get('/items', (req, res) => {\n" + body + "\n});");
  const read = "const query = 'SELECT title FROM items WHERE title = ' + row.term; db.query(query);";
  const cases = [
    ["let row = {term: 'safe'}; row = req.query;", true],
    ["let row = {term: req.query.term}; row = {term: 'safe'};", false],
    ["let row = {term: 'safe'}; if (enabled) { row = req.query; }", true],
    ["let row = {term: req.query.term}; if (enabled) { row = {term: 'a'}; } else { row = {term: 'b'}; }", false],
    ["let row = {term: 'safe'}; { let row = req.query; }", false],
    ["let row = {term: 'safe'}; row = {term: 'safe', other: req.query.q};", false],
    ["let row = {term: 'safe', ...req.query};", true],
    ["let row = {term: 'safe', ...defaults};", false]
  ];
  for (const [body, expected] of cases) {
    const result = flows([entry(body + '\n' + read)]);
    assert.strictEqual(result.some(flow => flow.rule === 'SEC-001'), expected, body);
  }
}

{
  // The next statement starts at the token after an implicit JavaScript line ending.
  const handler = target => ({ path: 'routes/profile.ts', text: [
    'export function profile() {', '  return async (req: Request, res: Response) => {',
    '    const url = req.body.url', '    if (seen(url)) record()',
    '    const member = lookup(req.cookies.key)', '    if (member) {',
    '      try { const reply = await fetch(' + target + ') } catch (err) {}',
    '    }', '  }', '}'
  ].join('\n') });
  fires('semicolon-free returned handler', [handler('url')], ['SEC-021@routes/profile.ts:7']);
  quiet('fixed service URL', [handler('"https://service.example/items"')]);
  const update = (receiver, selector) => express("app.patch('/item', (req, res) => { " + receiver + ".update({ id: " + selector + " }, { active: true }); });");
  const query = flows([update('db.itemCollection', 'req.body.id')]).find(flow => flow.rule === 'SEC-029');
  assert.strictEqual(query?.verdict, 'needs-validation');
  quiet('typed collection selector', [update('db.itemCollection', 'Number(req.body.id)')]);
  quiet('ordinary object update', [update('preferences', 'req.body.id')]);
}

/* A Mongoose filter interprets the runtime shape of each field independently. */
{
  const prefix = [
    'import express from "express";', 'import { model } from "mongoose";',
    'const entries = model("Entry", schema);', 'const app = express();',
    'app.post("/records", async (incoming, res) => {'
  ];
  const cases = [
    ['const code = incoming.body.code;', 'entries.deleteOne({code});', true],
    ['let code = incoming.body.code;', 'entries.deleteOne({code: {$eq: code}});', false],
    ['let code = incoming.body.code; if (typeof code !== "string") return;', 'entries.deleteOne({code});', false],
    ['const code = incoming.query.code;', 'entries.countDocuments({code});', true],
    ['const code = incoming.body.code;', 'if (typeof code === "number") entries.findOne({code});', false],
    ['const code = incoming.body.code; if (typeof code !== "string") res.status(400);', 'entries.findOne({code});', true],
    ['let code = incoming.body.code; if (typeof code !== "string") return; code = incoming.body.next;', 'entries.findOne({code});', true],
    ['const code = incoming.body.code; { const code = 42; if (typeof code !== "number") return; }', 'entries.findOne({code});', true],
    ['const code = incoming.body.code;', 'entries.findOne({key: {$eq: incoming.body.key}, code});', true],
    ['', 'entries.findOne({key: {"$eq": incoming.body.key}, active: true});', false],
    ['', 'entries.updateOne({active:true}, {key:incoming.body.key});', false],
    ['const code = String(incoming.body.code);', 'entries.findOne({code});', false],
    ['const code = `record-${incoming.query.code}`;', 'entries.findOne({code});', false],
    ['const code = incoming.params.code;', 'entries.findOne({code});', false],
    ['const other = {findOne(value) {return value;}}; const code = incoming.body.code;', 'other.findOne({code});', false],
    ['', 'entries.findOne({key: {$eq: incoming.body.key}}); Legacy.find({key: incoming.body.key});', true],
    ['const code = incoming.body.code; const selected = enabled ? "fixed" : code;', 'entries.findOne({key: selected});', true]
  ];
  for (const [setup, sink, expected] of cases) {
    const path = 'server/records.js', line = prefix.length + 2;
    const matches = flows([{path, text: [...prefix, setup, sink, '});'].join('\n')}]).filter(f => f.rule === 'SEC-029');
    assert.deepStrictEqual(matches.map(f => [f.path, f.line, f.verdict]), expected ? [[path, line, 'needs-validation']] : [], setup + sink);
  }
  const typed = [...prefix, 'const code = incoming.body.code as string;', 'entries.findOne({code});', '});'].join('\n');
  fires('erased filter field annotation', [{path: 'server/records.ts', text: typed}], ['SEC-029@server/records.ts:7']);
  const imported = typed.replace('import { model } from "mongoose";', 'import { entries } from "./model";')
    .replace('const entries = model("Entry", schema);', '');
  const model = 'import mongoose from "mongoose"; export const entries = mongoose.model("Entry", schema);';
  const split = source => [{path: 'server/records.ts', text: imported}, {path: 'server/model.ts', text: source}];
  fires('imported Mongoose model', split(model), ['SEC-029@server/records.ts:7']);
  quiet('replaced model method', split(model + ' entries.findOne = customSearch;'));
}

/* Only a file that actually lost a flow is reported as truncated. */
{
  const source = count => express("app.get('/', (req, res) => {\n" + Array(count).fill("res.redirect(req.query.to);").join('\n') + "\n});");
  const full = audit.analyse({ files: [source(40)] });
  const clipped = audit.analyse({ files: [source(41)] });
  assert.strictEqual(full.engine.traced.flows, 40);
  assert.strictEqual(full.engine.traced.truncated, 0);
  assert.strictEqual(clipped.engine.traced.flows, 40);
  assert.strictEqual(clipped.engine.traced.truncated, 1);
  assert.strictEqual(clipped.ledger.find(item => item.id === 'requests').status, 'partial');
}

/* ---- The lexers ----------------------------------------------------------------- */
{
  const tokens = lexJs(tpl('const q = `SELECT ', I, '{req.params.id} AND ', I, '{a + `n', I, '{b}`}`;\nconst r = /ab+c/g.test(s);\nreturn <p>Don\'t {x}</p>;\n'));
  const template = tokens.find(token => token.t === 'tpl');
  assert.deepStrictEqual(template.exprs[0].map(token => token.v), ['req', '.', 'params', '.', 'id'], 'an interpolation is lexed as code');
  assert(tokens.some(token => token.t === 're'), 'a regular expression literal is one token');
  assert(tokens.some(token => token.v === 'x' && token.line === 3), 'an apostrophe in JSX text does not swallow the rest of the file');
  assert(tokens.every((token, index) => token.i === index), 'every token knows its place');

  const lines = lexPython('def f(request):\n    q = f"SELECT {request.args[\'id\']}"\n    cur.execute(q,\n        (1,))\n');
  assert.strictEqual(lines.length, 3, 'a call continued inside brackets is one logical line');
  assert.strictEqual(lines[1].tokens.find(token => token.t === 'tpl').exprs[0][0].v, 'request', 'an f-string holds code');
}

/* ---- Injection, traced ------------------------------------------------------------ */
{
  const sql = fires('SQL from a route parameter', [express(tpl("app.get('/users/:id', async (req, res) => {\n  const id = req.params.id;\n  const rows = await db.query(`SELECT * FROM users WHERE id = ", I, "{id}`);\n  res.json(rows);\n});"))], ['SEC-001@server/app.js:5']);
  assert.deepStrictEqual(sql[0].trace.map(step => [step.role, step.line]), [['entrypoint', 4], ['sink', 5]]);
  assert.strictEqual(sql[0].verdict, 'confirmed');
  assert.strictEqual(sql[0].source, 'route parameter');
  quiet('placeholders', [express("app.get('/u/:id', async (req, res) => { await db.query('SELECT * FROM u WHERE id = $1', [req.params.id]); });")]);
  quiet('a parsed number', [express(tpl("app.get('/u', async (req, res) => { const n = parseInt(req.query.page, 10); await db.query(`SELECT * FROM u LIMIT ", I, "{n}`); });"))]);
  quiet('an allow-listed column', [express(tpl("const SORTS = ['name'];\napp.get('/u', async (req, res) => { const s = SORTS.includes(req.query.sort) ? req.query.sort : 'name'; await db.query(`SELECT * FROM u ORDER BY ", I, "{s}`); });"))]);
  quiet('a tagged template is parameterised', [express(tpl("app.get('/u', async (req, res) => { await sql`SELECT * FROM u WHERE id = ", I, "{req.query.id}`; });"))]);
  fires('prisma unsafe', [{ path: 'app/api/items/route.ts', text: tpl("export async function GET(request) {\n  const q = new URL(request.url).searchParams.get('q');\n  return prisma.$queryRawUnsafe(`SELECT * FROM items WHERE name = '", I, "{q}'`);\n}\n") }], ['SEC-001@app/api/items/route.ts:3']);

  fires('a shell', [express("const { exec } = require('child_process');\napp.post('/run', (req, res) => { exec('ls ' + req.body.dir, () => {}); });")], ['SEC-011@server/app.js:4']);
  quiet('an argument vector', [express("const { spawn } = require('child_process');\napp.post('/run', (req, res) => { spawn('ls', [req.body.dir]); });")]);
  quiet('a constant command', [express("const { exec } = require('child_process');\napp.post('/run', (req, res) => { exec('git status'); });")]);
  fires('eval', [express("app.post('/calc', (req, res) => { res.json(eval(req.body.expr)); });")], ['SEC-010@server/app.js:3']);
  fires('a template engine', [express("const ejs = require('ejs');\napp.get('/r', (req, res) => { res.send(ejs.render(req.query.t)); });")], ['SEC-030@server/app.js:4']);
  fires('a regular expression', [express("app.get('/s', (req, res) => { const re = new RegExp(req.query.q); });")], ['SEC-026@server/app.js:3']);
  fires('reflected HTML', [express(tpl("app.get('/hi', (req, res) => { res.send(`<h1>Hello ", I, "{req.query.name}</h1>`); });"))], ['SEC-033@server/app.js:3']);
  quiet('JSON is not HTML', [express("app.get('/hi', (req, res) => { res.json({ name: req.query.name }); });")]);
}

/* ---- Requests, files and redirects --------------------------------------------------- */
{
  fires('SSRF', [express("app.get('/p', async (req, res) => { const r = await fetch(req.query.url); });")], ['SEC-021@server/app.js:3']);
  quiet('a fixed host', [express(tpl("app.get('/p', async (req, res) => { await fetch(`https://api.example.com/items/", I, "{req.query.id}`); });"))]);
  quiet('a constant base', [express("const BASE = process.env.API;\napp.get('/p', async (req, res) => { await fetch(BASE + '/items/' + req.query.id); });")]);
  quiet('an allow-listed host', [express("const ALLOWED_HOSTS = new Set(['a.example']);\napp.get('/p', async (req, res) => {\n  const url = new URL(req.query.u);\n  if (!ALLOWED_HOSTS.has(url.hostname)) return res.status(400).end();\n  await fetch(url);\n});")]);
  quiet('the browser fetching its own API', [{ path: 'src/Search.tsx', client: true, text: "'use client'\nexport default function S({ q }) { fetch('/api/search?q=' + encodeURIComponent(q)); return null; }\n" }]);

  const guarded = fires('a weak test', [express("app.get('/p', async (req, res) => {\n  const url = req.query.u;\n  if (!url.startsWith('https://')) return res.status(400).end();\n  await fetch(url);\n});")], ['SEC-021@server/app.js:6']);
  assert.strictEqual(guarded[0].verdict, 'needs-validation', 'a value tested before use is something to confirm');
  assert.deepStrictEqual(guarded[0].blocker, { reason: 'guarded', path: 'server/app.js', line: 5 });

  fires('path traversal', [express("const fs = require('fs');\nconst path = require('path');\napp.get('/f', (req, res) => { fs.readFile(path.join(__dirname, 'files', req.query.name), () => {}); });")], ['SEC-022@server/app.js:5']);
  assert.equal(flows([express("const fs = require('fs');\nconst path = require('path');\napp.get('/f', (req, res) => { fs.readFile(path.join(__dirname, 'files', path.basename(req.query.name)), () => {}); });")])[0]?.verdict, 'needs-validation', 'a basename can still be a dot segment');
  quiet('sendFile under a root', [express("app.get('/f', (req, res) => { res.sendFile(req.query.f, { root: 'public' }); });")]);
  fires('an open redirect', [express("app.get('/go', (req, res) => { res.redirect(req.query.next); });")], ['SEC-020@server/app.js:3']);
  quiet('a local redirect', [express("app.get('/go', (req, res) => { res.redirect('/profile/' + req.query.tab); });")]);
}

/* ---- Records and objects ---------------------------------------------------------------- */
{
  const mass = fires('a body written as it came', [express("app.post('/users', async (req, res) => { await User.create(req.body); });")], ['SEC-028@server/app.js:3']);
  assert.strictEqual(mass[0].verdict, 'needs-validation');
  fires('a whole JSON body into prisma', [{ path: 'app/api/posts/route.ts', text: 'export async function POST(request) {\n  const body = await request.json();\n  return prisma.post.create({ data: body });\n}\n' }], ['SEC-028@app/api/posts/route.ts:3']);
  quiet('chosen fields', [express("app.post('/posts', async (req, res) => { const { title, body } = req.body; await Post.create({ title, body, author: req.user.id }); });")]);
  fires('NoSQL operators', [express("app.post('/login', async (req, res) => { await User.findOne({ email: req.body.email, password: req.body.password }); });")], ['SEC-029@server/app.js:3']);
  fires('a deep merge', [express("const _ = require('lodash');\napp.post('/prefs', (req, res) => { _.merge(settings, req.body); });")], ['SEC-027@server/app.js:4']);
}

/* ---- Frameworks ---------------------------------------------------------------------------- */
{
  fires('a server action', [{ path: 'app/actions.ts', text: tpl("'use server'\nexport async function remove(id) {\n  await db.execute(`DELETE FROM posts WHERE id = ", I, "{id}`);\n}\n") }], ['SEC-001@app/actions.ts:3']);
  fires('Hono', [{ path: 'src/index.ts', text: tpl("import { Hono } from 'hono';\nconst app = new Hono();\napp.get('/u', async (c) => { await db.query(`SELECT * FROM u WHERE n = '", I, "{c.req.query('n')}'`); });\n") }], ['SEC-001@src/index.ts:3']);
  fires('Koa', [{ path: 'src/koa.js', text: "router.get('/go', async (ctx) => { ctx.redirect(ctx.query.next); });\n" }], ['SEC-020@src/koa.js:1']);
  fires('NestJS', [{ path: 'src/users.controller.ts', text: tpl("@Controller('users')\nexport class UsersController {\n  @Get()\n  find(@Query('q') q: string) {\n    return this.db.query(`SELECT * FROM users WHERE name = '", I, "{q}'`);\n  }\n}\n") }], ['SEC-001@src/users.controller.ts:5']);
  fires('SvelteKit', [{ path: 'src/routes/api/go/+server.ts', text: "import { redirect } from '@sveltejs/kit';\nexport async function GET({ url }) { redirect(302, url.searchParams.get('next')); }\n" }], ['SEC-020@src/routes/api/go/+server.ts:2']);
  fires('a Supabase edge function', [{ path: 'supabase/functions/proxy/index.ts', text: "Deno.serve(async (req) => {\n  const { target } = await req.json();\n  return fetch(target);\n});\n" }], ['SEC-021@supabase/functions/proxy/index.ts:3']);
  fires('the page URL into the DOM', [{ path: 'web/app.js', client: true, text: "const q = new URLSearchParams(location.search).get('q');\ndocument.getElementById('out').innerHTML = q;\n" }], ['SEC-002@web/app.js:2']);
  fires('a message from another window', [{ path: 'web/embed.js', client: true, text: "window.addEventListener('message', (event) => { box.innerHTML = event.data; });\n" }], ['SEC-002@web/embed.js:1']);
  fires('JSX raw HTML', [{ path: 'src/Page.tsx', client: true, text: "'use client'\nexport default function P() { const q = useSearchParams().get('bio'); return <div dangerouslySetInnerHTML={{ __html: q }} />; }\n" }], ['SEC-002@src/Page.tsx:2']);
}

/* ---- Across functions and files ---------------------------------------------------------------- */
{
  const across = fires('an imported helper', [
    express("const { findUser } = require('./users');\napp.get('/lookup', async (req, res) => { res.json(await findUser(req.query.email)); });"),
    { path: 'server/users.js', text: "const db = require('./db');\nasync function findUser(email) {\n  return db.query(\"SELECT * FROM users WHERE email = '\" + email + \"'\");\n}\nmodule.exports = { findUser };\n" }
  ], ['SEC-001@server/users.js:3']);
  assert.deepStrictEqual(across[0].trace.map(step => `${step.role}:${step.path}:${step.line}`), ['entrypoint:server/app.js:4', 'propagation:server/app.js:4', 'sink:server/users.js:3']);
  assert.strictEqual(across[0].viaHelper, 'file');
  quiet('a helper that parameterises', [
    express("const { findUser } = require('./users');\napp.get('/lookup', async (req, res) => { res.json(await findUser(req.query.email)); });"),
    { path: 'server/users.js', text: "async function findUser(email) { return db.query('SELECT * FROM users WHERE email = $1', [email]); }\nmodule.exports = { findUser };\n" }
  ]);
  fires('a helper in the same file', [express(tpl("function byName(n) { return pool.query(`SELECT * FROM u WHERE n = '", I, "{n}'`); }\napp.get('/u', (req, res) => byName(req.query.n));"))], ['SEC-001@server/app.js:3']);
}

/* ---- Python ---------------------------------------------------------------------------------------- */
{
  const py = text => ({ path: 'api/views.py', text });
  fires('Flask SQL', [py("from flask import request\n@app.route('/s')\ndef s():\n    term = request.args.get('q')\n    cur.execute(f\"SELECT * FROM t WHERE n = '{term}'\")\n")], ['SEC-001@api/views.py:5']);
  quiet('Flask placeholders', [py("from flask import request\n@app.route('/s')\ndef s():\n    cur.execute(\"SELECT * FROM t WHERE n = %s\", (request.args.get('q'),))\n")]);
  fires('a shell with shell=True', [py("@app.post('/p')\ndef p():\n    subprocess.run(f\"ping {request.json['host']}\", shell=True)\n")], ['SEC-011@api/views.py:3']);
  quiet('an argument list', [py("@app.post('/p')\ndef p():\n    subprocess.run(['ping', request.json['host']])\n")]);
  fires('pickle', [py("@app.post('/l')\ndef l():\n    return pickle.loads(request.data)\n")], ['SEC-024@api/views.py:3']);
  fires('a template from input', [py("@app.get('/t')\ndef t():\n    return render_template_string(request.args['t'])\n")], ['SEC-030@api/views.py:3']);
  fires('FastAPI parameters', [{ path: 'app/main.py', text: "from fastapi import FastAPI\napp = FastAPI()\n@app.get('/items')\ndef items(q: str):\n    return db.execute(f\"SELECT * FROM items WHERE name = '{q}'\")\n" }], ['SEC-001@app/main.py:5']);
  quiet('an integer', [py("@app.get('/n')\ndef n():\n    k = int(request.args['n'])\n    os.system('echo ' + str(k))\n")]);
  /* XML: lxml with a parser that resolves entities is XXE; the default parser and defusedxml are not */
  fires('lxml resolving entities', [py("from lxml import etree\nparser = etree.XMLParser(resolve_entities=True)\n@app.post('/x')\ndef x():\n    return etree.fromstring(request.data, parser)\n")], ['SEC-034@api/views.py:5']);
  quiet('lxml by default', [py("from lxml import etree\n@app.post('/x')\ndef x():\n    return etree.fromstring(request.data)\n")]);
  quiet('defusedxml', [py("from defusedxml import lxml as etree\nparser = XMLParser(resolve_entities=True)\n@app.post('/x')\ndef x():\n    return etree.fromstring(request.data, parser)\n")]);
}
/* XML in JavaScript: libxmljs substituting entities */
{
  fires('libxmljs with noent', [express("const libxmljs = require('libxmljs');\napp.post('/x', (req, res) => { res.json(libxmljs.parseXml(req.body.xml, { noent: true })); });")], ['SEC-034@server/app.js:4']);
  quiet('libxmljs without entities', [express("const libxmljs = require('libxmljs');\napp.post('/x', (req, res) => { res.json(libxmljs.parseXml(req.body.xml)); });")]);
}

/* ---- Language models --------------------------------------------------------------------------------- */
{
  const ai = fires('a reply executed', [{ path: 'app/api/run/route.ts', text: tpl("import OpenAI from 'openai';\nconst openai = new OpenAI();\nexport async function POST(req) {\n  const { task } = await req.json();\n  const r = await openai.chat.completions.create({ model: 'gpt-4o', messages: [{ role: 'system', content: `Do ", I, "{task}` }] });\n  eval(r.choices[0].message.content);\n}\n") }], ['AI-001@app/api/run/route.ts:6', 'AI-002@app/api/run/route.ts:5']);
  assert.strictEqual(ai.find(flow => flow.rule === 'AI-001').severity, 'critical');
  assert.strictEqual(ai.find(flow => flow.rule === 'AI-002').verdict, 'needs-validation');
}

/* ---- The endpoint map --------------------------------------------------------------------------------- */
function surfaceOf(files) {
  const { routes } = analyseFlows(files);
  return analyseSurface({ routes, files });
}
{
  // The same request, lookup and policy call. Only the use of the result changes.
  const check = (path, policy, use, lookup = 'const row = await Item.findById(req.params.id);') => {
    const text = [
      "import express from 'express';", policy, 'const app = express();',
      "app.get('/items/:id', requireAuth, async (req, res) => {",
      lookup, use, '  return res.json(row);', '});'
    ].join('\n');
    return surfaceOf([{ path, text }]).raw.filter(f => f.rule === 'ACC-002')
      .map(f => [f.path, f.line, f.verdict]);
  };
  const predicate = 'function canAccess(actor, row) { return row.ownerId === actor.id; }';
  for (const path of ['server/items.js', 'server/items.ts']) {
    const review = [[path, 4, 'needs-validation']];
    assert.deepStrictEqual(check(path, predicate, 'canAccess(req.user, row);'), review, 'discarded ownership result');
    assert.deepStrictEqual(check(path, predicate, 'if (!canAccess(req.user, row)) return res.status(403).end();'), []);
    assert.deepStrictEqual(check(path, predicate, 'if (!canAccess(req.user, row)) logDenied();'), review, 'denial falls through');
    assert.deepStrictEqual(check(path, 'const policy = getPolicy();', 'if (!(await policy.canAccess(req.user.id, row.ownerId))) return res.status(403).json({error: "forbidden"});'), []);
    const early = 'if (!canAccess(req.user, req.params.id)) { res.sendStatus(403); return; }';
    assert.deepStrictEqual(check(path, predicate, 'const row = await Item.findById(req.params.id);', early), []);
    assert.deepStrictEqual(check(path, predicate, 'const row = await Item.findById(req.params.otherId);', early), review);
    assert.deepStrictEqual(check(path, predicate, 'const ok = canAccess(req.user, row); if (!ok) { return res.sendStatus(403); }'), []);
    assert.deepStrictEqual(check(path, predicate, 'if (!canAccess(req.user, row)) res.sendStatus(403);'), review);
    assert.deepStrictEqual(check(path, predicate, 'res.json(row); if (!canAccess(req.user, row)) return res.sendStatus(403);'), review);
    assert.deepStrictEqual(check(path, predicate, 'if (!canAccess(req.user, row)) return res.status(403).json(row);'), review);
    assert.deepStrictEqual(check(path, predicate, 'if (!canAccess(req.user, row)) return res.sendStatus(403); await Item.findById(req.params.otherId);'), review);
    assert.deepStrictEqual(check(path, predicate, 'canAccess(req.user, row);', 'const row = await Item.findOne({id: req.params.id, ownerId: req.user.id});'), []);
    assert.deepStrictEqual(check(path, "import { canAccess } from 'missing-policy';", 'if (!canAccess(req.user, row)) return res.sendStatus(403);'), []);
    assert.deepStrictEqual(check(path, "import { assertOwner } from 'missing-policy';", 'await assertOwner(req.user, row);'), review, 'unresolved assertion');
  }
}

{
  const withAuth = { path: 'server/auth.js', text: "const jwt = require('jsonwebtoken');\nfunction requireAuth(req, res, next) { jwt.verify(req.headers.authorization, KEY); next(); }\nmodule.exports = { requireAuth };\n" };
  const routes = { path: 'server/routes.js', text: [
    "const router = require('express').Router();",
    "router.post('/posts', async (req, res) => { await Post.create({ title: req.body.title }); });",
    "router.delete('/posts/:id', requireAuth, async (req, res) => { await Post.findByIdAndDelete(req.params.id); res.end(); });",
    "router.delete('/notes/:id', requireAuth, async (req, res) => { await Note.deleteOne({ _id: req.params.id, owner: req.user.id }); res.end(); });",
    "router.get('/admin/users', async (req, res) => res.json(await User.find()));",
    "router.post('/webhooks/stripe', async (req, res) => { await Order.create({ paid: true }); });",
    "router.get('/posts', async (req, res) => res.json(await Post.find()));",
    'module.exports = router;', ''
  ].join('\n') };
  const result = surfaceOf([withAuth, routes]);
  const by = rule => result.raw.filter(item => item.rule === rule).map(item => `${item.line}:${item.verdict}`);
  assert.deepStrictEqual(by('ACC-001'), ['2:confirmed'], 'an open handler that writes is found, and confirmed where the project signs users in elsewhere');
  assert.deepStrictEqual(by('ACC-002'), ['3:needs-validation'], 'a record fetched by any id, with no owner check, is something to confirm');
  assert.deepStrictEqual(by('ACC-003'), ['5:confirmed']);
  assert.strictEqual(result.counts.guarded, 2);
  assert(result.surfaces.find(surface => surface.route === '/webhooks/stripe').publicByDesign, 'webhooks are public by design');

  /* A middleware the read cannot tie to a route turns "open" into "confirm the guard". */
  const next = surfaceOf([withAuth, { path: 'middleware.ts', text: "export { default } from 'next-auth/middleware';\nexport const config = { matcher: ['/api/:path*'] };\n" },
    { path: 'app/api/posts/route.ts', text: 'export async function POST(request) { const b = await request.json(); await prisma.post.create({ data: { title: b.title } }); }\n' }]);
  assert.deepStrictEqual(next.raw.map(item => [item.rule, item.verdict, item.blocker.reason]), [['ACC-001', 'needs-validation', 'global-guard']]);

  /* A project with no sign-in anywhere: whether anyone may write is a product decision. */
  const bare = surfaceOf([{ path: 'server/app.js', text: "app.post('/todos', async (req, res) => { await Todo.create({ text: req.body.text }); });\n" }]);
  assert.deepStrictEqual(bare.raw.map(item => [item.rule, item.blocker.reason]), [['ACC-001', 'no-auth-anywhere']]);

  const action = surfaceOf([withAuth, { path: 'app/actions.ts', text: "'use server'\nexport async function remove(id) { await db.post.delete({ where: { id } }); }\nexport async function go(to) { redirect('/done'); }\n" }]);
  assert.deepStrictEqual(action.raw.map(item => `${item.rule}:${item.line}`), ['ACC-004:2'], 'a server action that writes without a session check; one that only redirects is not a finding');

  const edge = surfaceOf([{ path: 'supabase/config.toml', text: '[functions.admin-sync]\nverify_jwt = false\n' },
    { path: 'supabase/functions/admin-sync/index.ts', text: "Deno.serve(async (req) => { await supabase.from('users').delete().neq('id', 0); return new Response('ok'); });\n" }]);
  assert.deepStrictEqual(edge.raw.map(item => item.rule), ['ACC-005']);
}

/* ---- The audit carries it, and still never the code ----------------------------------------------------- */
{
  const canary = 'uranus-canary-7f3c';
  const result = audit.analyse({ files: [
    { path: 'README.md', text: '# x\n' },
    { path: '.gitignore', text: '.env\n' },
    { path: 'package-lock.json', text: '{}' },
    { path: 'test/a.test.js', text: 'x\n' },
    express(tpl("app.get('/u/:id', async (req, res) => {\n  const ", canary.replace(/-/g, '_'), " = req.params.id;\n  await db.query(`SELECT * FROM users WHERE id = ", I, "{", canary.replace(/-/g, '_'), "}`);\n});"))
  ] });
  const finding = result.findings.find(item => item.rule === 'SEC-001');
  assert.strictEqual(finding.verdict, 'confirmed');
  assert.strictEqual(finding.evidence, 'traced');
  assert.strictEqual(finding.reach.auth, 'open');
  assert(!JSON.stringify(result).includes(canary.replace(/-/g, '_')), 'no identifier or text from the code leaves the audit');
  assert.strictEqual(result.engine.name, 'Uranus');
  assert(result.ledger.find(entry => entry.id === 'logic').status === 'not-assessed', 'business logic is said to be out of reach, not clear');
  assert(result.ledger.find(entry => entry.id === 'injection').status === 'covered');
  assert.strictEqual(result.surface.endpoints.length, 1);
}

/* ---- Bounded ------------------------------------------------------------------------------------------ */
{
  const handlers = [];
  for (let index = 0; index < 1500; index += 1) handlers.push(tpl(`app.get('/r${index}', async (req, res) => { const v${index} = req.query.v; await db.query('SELECT $1', [v${index}]); res.json({ ok: `, I, `{v${index}} }); });`));
  const started = Date.now();
  const result = analyseFlows([{ path: 'server/big.js', text: handlers.join('\n') }]);
  assert(Date.now() - started < 8000, 'a 1500-route file is analysed in seconds');
  assert.strictEqual(result.routes.length, 1500);
}

/* ---- Within a time and heap limit -------------------------------------------------------------------- */
{
  const route = (file, index) => ({ path: file, client: false, text: tpl(`const express = require('express');\nconst app = express();\napp.get('/r${index}', async (req, res) => {\n  await db.query(\`SELECT * FROM t WHERE id = `, I, `{req.query.id}\`);\n});\n`) });
  const files = [
    { path: 'public/widget.js', client: true, text: 'export const x = 1;\n' },
    { path: 'lib/util.js', client: false, text: 'export function add(a, b) { return a + b; }\n' },
    route('server/api.js', 1),
    route('routes/users.js', 2)
  ];
  const whole = analyseFlows(files);
  assert.strictEqual(whole.stats.cut, 0);
  assert.strictEqual(whole.stats.limit, undefined, 'a trace with room to spare names no limit');
  /* A limit far off changes nothing: the same flows, in the same order. */
  const roomy = analyseFlows(files, { deadline: Date.now() + 60_000, heapCeiling: Number.MAX_SAFE_INTEGER });
  assert.deepStrictEqual(rulesOf(roomy.flows), rulesOf(whole.flows));
  assert.deepStrictEqual(roomy.flows.map(flow => flow.path), whole.flows.map(flow => flow.path));

  /* The clock runs out after the summaries and two walks: server code was walked first, the rest is cut. */
  let ticks = 0;
  const cutShort = analyseFlows(files, { deadline: 1000, now: () => (++ticks > files.length + 2 ? 2000 : 0) });
  assert.strictEqual(cutShort.stats.limit, 'time');
  assert.strictEqual(cutShort.stats.cut, 2);
  assert.strictEqual(cutShort.stats.javascript, 2, 'only the files walked count as traced');
  assert.deepStrictEqual([...new Set(cutShort.flows.map(flow => flow.path))].sort(), ['routes/users.js', 'server/api.js']);

  /* Past the heap ceiling nothing more is started, and the limit is named as memory. */
  const full = analyseFlows(files, { heapCeiling: 10, heapUsed: () => 11 });
  assert.strictEqual(full.stats.limit, 'memory');
  assert.strictEqual(full.stats.cut, files.length);
  assert.strictEqual(full.stats.functions, 0);
  assert.strictEqual(full.flows.length, 0);

  /* The audit says what the limit left untraced, in the ledger and on the engine line. */
  const bounded = audit.analyse({ files: [{ path: 'README.md', text: '# x\n' }, ...files], trace: { skip: 'memory' } });
  assert.strictEqual(bounded.engine.traced.limit, 'memory');
  assert.strictEqual(bounded.engine.traced.cut, 4);
  const injection = bounded.ledger.find(entry => entry.id === 'injection');
  assert.strictEqual(injection.status, 'patterns');
  assert.match(injection.detail, /needed more memory than this server gives one audit, so every file was checked against the rules instead/);
  assert.strictEqual(bounded.ledger.find(entry => entry.id === 'access').status, 'patterns');
  const partial = audit.analyse({ files: [{ path: 'README.md', text: '# x\n' }, ...files], trace: { deadline: 1000 } });
  assert.strictEqual(partial.engine.traced.limit, 'time', 'a deadline already past cuts every file and says it was time');
  /* The rules still ran on every file: the spliced SQL is reported as a pattern where it was not traced. */
  assert(bounded.findings.some(finding => finding.rule === 'SEC-001' && finding.evidence !== 'traced'));
}

/* ---- A sanitiser clears a value for its own context, and for no other ------------- */
{
  const js = body => ({ path: 'server/app.js', text: `const express = require('express');\nconst { exec } = require('child_process');\nconst fs = require('fs');\nconst path = require('path');\nconst app = express(); const escapeHtml = require('escape-html'); const DOMPurify = require('dompurify'); const mysql = require('mysql2');\n${body}\n` });
  const py = body => ({ path: 'app.py', text: `from flask import Flask, request\nimport os, html, shlex, requests\nfrom urllib.parse import quote_plus\napp = Flask(__name__)\n${body}\n` });
  const sql = call => `app.get('/u', async (req, res) => {\n  const n = ${call};\n  res.json(await db.query("SELECT * FROM users WHERE name = '" + n + "'"));\n});`;
  const shell = call => `app.get('/u', (req, res) => {\n  const n = ${call};\n  exec('convert ' + n, () => res.end());\n});`;
  const page = call => `app.get('/u', (req, res) => {\n  const n = ${call};\n  res.send('<h1>' + n + '</h1>');\n});`;

  /* The wrong context: the value is still the caller's. */
  const encoded = fires('a URL component in SQL', [js(sql('encodeURIComponent(req.query.name)'))], ['SEC-001@server/app.js:8']);
  assert.strictEqual(encoded[0].verdict, 'confirmed');
  assert(encoded[0].trace.some(step => /sanitised for one context/.test(step.note)), 'the trace says the value was sanitised, and for what');
  fires('a URL component in a shell command', [js(shell('encodeURIComponent(req.query.name)'))], ['SEC-011@server/app.js:8']);
  fires('escaped HTML in SQL', [js(sql('escapeHtml(req.query.name)'))], ['SEC-001@server/app.js:8']);
  fires('escaped HTML in a shell command', [js(shell('escapeHtml(req.query.name)'))], ['SEC-011@server/app.js:8']);
  fires('a bare file name in SQL', [js(sql('path.basename(req.query.name)'))], ['SEC-001@server/app.js:8']);
  fires('a bare file name in a shell command', [js(shell('path.basename(req.query.name)'))], ['SEC-011@server/app.js:8']);
  fires('an escaped pattern in a page', [js(page('escapeRegExp(req.query.name)'))], ['SEC-033@server/app.js:8']);
  fires('SQL escaping in a page', [js(page('mysql.escape(req.query.name)'))], ['SEC-033@server/app.js:8']);
  fires('cleaned markup in a shell command', [js(shell('DOMPurify.sanitize(req.query.name)'))], ['SEC-011@server/app.js:8']);
  fires('a markup sanitiser, by its name, in SQL', [js(`const sanitizeHtml = require('sanitize-html');\n${sql('sanitizeHtml(req.query.name)')}`)], ['SEC-001@server/app.js:9']);
  /* Verified encoding is quiet. Stateful and environment-dependent transformations retain review evidence. */
  quiet('a URL component in a link', [js(page('encodeURIComponent(req.query.name)'))]);
  quiet('escaped HTML in a page', [js(page('escapeHtml(req.query.name)'))]);
  assert.equal(fires('cleaned markup in a page', [js(page('DOMPurify.sanitize(req.query.name)'))], ['SEC-033@server/app.js:8'])[0].verdict, 'needs-validation');
  assert.equal(fires('SQL escaping in SQL', [js(sql('mysql.escape(req.query.name)'))], ['SEC-001@server/app.js:8'])[0].verdict, 'needs-validation');
  assert.equal(fires('a bare file name in a path', [js("app.get('/u', (req, res) => {\n  const n = path.basename(req.query.name);\n  res.send(fs.readFileSync(path.join('/srv/uploads', n)));\n});")], ['SEC-022@server/app.js:8'])[0].verdict, 'needs-validation');
  quiet('a number anywhere', [js(sql('parseInt(req.query.id, 10)'))]);
  /* Joined with a value that was not sanitised, the whole is not. */
  fires('a sanitised value beside a raw one', [js("app.get('/u', (req, res) => {\n  res.send('<h1>' + encodeURIComponent(req.query.a) + req.query.b + '</h1>');\n});")], ['SEC-033@server/app.js:7']);

  /* A name that only claims to sanitise: this repository's own is read by its body. */
  const named = fires('a sanitiser that only trims', [js(`function sanitizeInput(v) { return String(v).trim(); }\n${sql('sanitizeInput(req.query.name)')}`)], ['SEC-001@server/app.js:9']);
  assert.strictEqual(named[0].verdict, 'needs-validation', 'a flow through a function named as a sanitiser is a lead to confirm');
  assert.deepStrictEqual(named[0].blocker, { reason: 'guarded', path: 'server/app.js', line: 8 });
  fires('a cleaner that returns what it was given', [js(`const cleanName = v => v;\n${shell('cleanName(req.query.name)')}`)], ['SEC-011@server/app.js:9']);
  quiet('a sanitiser that keeps only letters and digits', [js(`function sanitizeName(v) { return String(v).replace(/[^a-zA-Z0-9_-]/g, ''); }\n${shell('sanitizeName(req.query.name)')}`)]);
  fires('a replace that keeps a quote is not an allow-list', [js(`function sanitizeName(v) { return String(v).replace(/[^a-zA-Z0-9_' -]/g, ''); }\n${sql('sanitizeName(req.query.name)')}`)], ['SEC-001@server/app.js:9']);
  fires('a replace that fills with a quote is not an allow-list', [js(`function sanitizeName(v) { return String(v).replace(/[^a-zA-Z0-9_-]/g, "'"); }\n${sql('sanitizeName(req.query.name)')}`)], ['SEC-001@server/app.js:9']);
  fires('an allow-list replace of the first match only', [js(`function sanitizeName(v) { return String(v).replace(/[^a-zA-Z0-9_-]/, ''); }\n${shell('sanitizeName(req.query.name)')}`)], ['SEC-011@server/app.js:9']);
  quiet('a sanitiser that wraps an HTML escape, in a page', [js(`function sanitize(v) { return escapeHtml(v); }\n${page('sanitize(req.query.name)')}`)]);
  fires('a sanitiser that wraps an HTML escape, in SQL', [js(`function sanitize(v) { return escapeHtml(v); }\n${sql('sanitize(req.query.name)')}`)], ['SEC-001@server/app.js:9']);
  const opaque = fires('an unmodelled package keeps a review lead', [js(`const { sanitize } = require('some-lib');\n${sql('sanitize(req.query.name)')}`)], ['SEC-001@server/app.js:9']);
  assert.deepStrictEqual(opaque[0].blocker, { reason: 'unverified-transform', path: 'server/app.js', line: 8 });

  /* A destination check is read, not believed. */
  const fetches = check => `${check}\napp.get('/p', async (req, res) => {\n  const u = validateUrl(req.query.url);\n  const r = await fetch(u);\n  res.send(await r.text());\n});`;
  const https = fires('a URL check that only asks for https', [js(fetches("function validateUrl(u) { if (!u.startsWith('https://')) throw new Error('https only'); return u; }"))], ['SEC-021@server/app.js:9']);
  assert.strictEqual(https[0].verdict, 'needs-validation');
  quiet('a URL check against an allow-list', [js(fetches("const ALLOWED = new Set(['api.example.com']);\nfunction validateUrl(u) { if (!ALLOWED.has(new URL(u).hostname)) throw new Error('no'); return u; }"))]);

  /* Python, the same. */
  const pySql = call => `@app.route('/u')\ndef u():\n    n = ${call}\n    cur.execute("SELECT * FROM users WHERE name = '" + n + "'")\n    return 'ok'`;
  const pyShell = call => `@app.route('/u')\ndef u():\n    n = ${call}\n    os.system('convert ' + n)\n    return 'ok'`;
  fires('html.escape in SQL', [py(pySql("html.escape(request.args.get('name'))"))], ['SEC-001@app.py:8']);
  fires('shlex.quote in SQL', [py(pySql("shlex.quote(request.args.get('name'))"))], ['SEC-001@app.py:8']);
  fires('quote_plus in a shell command', [py(pyShell("quote_plus(request.args.get('name'))"))], ['SEC-011@app.py:8']);
  fires('a bare file name in a shell command', [py(pyShell("os.path.basename(request.args.get('name'))"))], ['SEC-011@app.py:8']);
  quiet('shlex.quote in a shell command', [py(pyShell("shlex.quote(request.args.get('name'))"))]);
  quiet('a quote nothing places, in a shell command', [py(`from shlex import quote\n${pyShell("quote(request.args.get('name'))")}`)]);
  quiet('html.escape in a page', [py("@app.route('/u')\ndef u():\n    n = html.escape(request.args.get('name'))\n    return '<h1>' + n + '</h1>'")]);
  quiet('a number in SQL', [py("@app.route('/u')\ndef u():\n    n = int(request.args.get('id'))\n    cur.execute('SELECT * FROM users WHERE id = ' + str(n))\n    return 'ok'")]);
  const strip = fires('a sanitiser that only strips', [py(`def sanitize_input(v):\n    return v.strip()\n\n${pySql("sanitize_input(request.args.get('name'))")}`)], ['SEC-001@app.py:11']);
  assert.strictEqual(strip[0].verdict, 'needs-validation');
  fires('a URL check that only asks for https', [py("def validate_url(u):\n    if not u.startswith('https://'):\n        raise ValueError('https')\n    return u\n\n@app.route('/p')\ndef p():\n    u = validate_url(request.args.get('url'))\n    return requests.get(u).text")], ['SEC-021@app.py:13']);
}

/* Same input and sink, changing only the binding, package, member, options or embedding context. */
{
  const route = (declarations, expression, use = "res.send('<p>' + output + '</p>');") => ({
    path: 'server/preview.ts',
    text: [declarations, "app.get('/preview', (req, res) => {", '  const output = ' + expression + ';', '  ' + use, '});'].join('\n')
  });
  const label = 'req.query.label';
  const real = 'import encode from "escape-html";';
  function review(file, additional = []) {
    const findings = flows([file, ...additional]).filter(row => row.rule === 'SEC-033');
    assert.equal(findings.length, 1, file.text);
    assert.equal(findings[0].verdict, 'needs-validation', file.text);
    return findings[0];
  }

  quiet('aliased default encoder', [route(real, `encode(${label})`)]);
  quiet('CommonJS alias', [route('const e = require("escape-html");', `e(${label})`)]);
  quiet('named import alias', [route('import { escape as e } from "lodash";', `e(${label})`)]);
  quiet('constant implementation overrides a promising name', [route('function escapeHtml(v) { return "fixed"; }', `escapeHtml(${label})`)]);
  quiet('unshadowed built-in', [route('', `Number.parseInt(${label}, 10)`)]);
  const data = review(route('function escapeHtml(v) { return v; }', `escapeHtml(${label})`));
  assert.equal(data.blocker.reason, 'guarded');
  review(route('function parseInt(v) { return v; }', `parseInt(${label})`));
  review(route('const adapter = getAdapter();', `adapter.isValidLabel(${label})`));
  review(route('import { sanitize as e } from "tenant-adapter";', `e(${label})`));
  review(route('const escapeHtml = require("escape-html").unmodelled;', `escapeHtml(${label})`));
  review(route('import type { escape as escapeHtml } from "lodash";', `escapeHtml(${label})`));
  review(route('import clean from "sanitize-html";', `clean(${label}, policy)`));
  review(route('function require(id) { return other; } const escapeHtml = require("escape-html");', `escapeHtml(${label})`));
  review(route('const tools = Number; tools.parseInt = adapter;', `Number.parseInt(${label})`));
  review(route('const tools = Number; tools[key] = adapter;', `Number.parseInt(${label})`));
  review(route('import { escape as escapeHtml } from "lodash";',
    `escapeHtml(${label})`, 'let escapeHtml = adapter; res.send("<p>" + output);'));
  review(route('let escapeHtml = require("escape-html"); escapeHtml = other;', `escapeHtml(${label})`));
  review(route('const wrappers = require("./format");', `wrappers.sanitizeLabel(${label})`),
    [{ path: 'server/format.ts', text: 'exports.sanitizeLabel = function(v) { return v; };' }]);
  quiet('imported helper with a constant return', [route('const wrappers = require("./format");', `wrappers.sanitizeLabel(${label})`),
    { path: 'server/format.ts', text: 'exports.sanitizeLabel = function(v) { return "fixed"; };' }]);
  review(route('function sanitizeLabel(v) { return external.transform(v); }', `sanitizeLabel(${label})`));
  review(route(real, `encode(${label})`, "res.send('<script>' + output + '</script>');"));
  review(route(real, `encode(${label})`, `res.send('<a href="' + output + '">go</a>');`));
  quiet('character encoding in fixed text tags', [route(real, `encode(${label})`, "res.send('<section><b>' + output + '</b></section>');")]);
  const blocked = audit.analyse({ files: [route('import { sanitize } from "unmodelled";', `sanitize(${label})`)] }).findings.find(f => f.rule === 'SEC-033');
  assert.equal(blocked?.verdict, 'needs-validation');
  assert.match(blocked.blocker, /could not verify the transform/);
}

require('./helpers/uranus-semantic').checkSemanticAnalysis(audit.analyse);
require('./helpers/uranus-semantic-sql').checkSemanticSql(audit.analyse, audit.analyseFlows);
require('./helpers/uranus-semantic-filesystem').checkSemanticFilesystem(audit.analyse, audit.analyseFlows);
require('./helpers/uranus-semantic-koa')(audit.analyseFlows);
require('./helpers/uranus-semantic-query')(audit.analyseFlows);
require('./helpers/uranus-return-summary').validate(audit.analyse);
const asyncSemantics = require('./helpers/uranus-semantic-async');
asyncSemantics.checkBindings();
for (const spec of asyncSemantics.cases) {
  asyncSemantics.verify(audit.analyseFlows(asyncSemantics.fixture(spec)).flows, spec);
}

require('./helpers/uranus-semantic-dispatch')(audit.analyseFlows);
require('./helpers/uranus-semantic-child-process').checkSemanticChildProcess(audit.analyse);
require('./helpers/uranus-semantic-records').checkSemanticRecords(audit.analyse);
require('./helpers/uranus-semantic-methods').checkSemanticMethods(audit.analyse);

console.log('uranus tests passed');
