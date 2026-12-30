'use strict';

/*
 * Small server programs, each with one question: does a request reach the sink in a form that does harm? `weak` ones have
 * to be reported, whatever test or change stands beside the value; `right` ones are not to be; `stillSaid` are right and
 * reported all the same, with what is said of them now. Written for the rules by whoever wrote the rules, so they show
 * that a proof is not taken for more than it proves, and measure nothing: what was measured was written by others
 * (docs/qualification/uranus-3.2.0-heldout-programs.json).
 */

const [SQL, SHELL, REDIRECT, ADDRESS, FILE, FILTER, PAGE] = ['SEC-001', 'SEC-011', 'SEC-020', 'SEC-021', 'SEC-022', 'SEC-029', 'SEC-033'];
const NO = 'return res.status(400).end();';

/* ---- An Express handler, with everything it may use at hand ------------------------------------------ */

const HEAD = `const express = require('express');
const { exec, execFile, spawn } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const { Pool } = require('pg');
const axios = require('axios');
const { MongoClient } = require('mongodb');
const escapeHtml = require('escape-html');
const pool = new Pool();
const users = new MongoClient('mongodb://localhost').db('a').collection('users');
const ROOT = path.resolve('/srv/files');
const SITE = 'https://shop.example';
const HOSTS = ['a.example', 'b.example'];
const TAG = /^[a-z][a-z0-9]*$/;
const NAMES = new Set(['a', 'b']);
const LIST = ['a', 'b'];
const MAP = { a: 'x', b: 'y' };
const app = express();
app.use(express.json());
`;
const handler = (body, before = '') => ({ 'server.js': `${HEAD}${before}\napp.post('/items/:id', async (req, res) => {\n${body}\n});\napp.listen(3000);\n` });
const NAME = '  const name = req.body.name;\n', TO = '  const to = req.query.to;\n', URL_OF = '  const to = req.body.to;\n  const url = new URL(to);\n', URL_AT = '  const to = req.body.to;\n  const url = new URL(to, SITE);\n';
/* What is done with a value, given as an expression. */
const query = value => `  const rows = await pool.query("select * from t where n = '" + ${value} + "'");\n  res.json(rows);`;
const command = value => `  exec('convert ' + ${value} + ' out.png', () => res.end());`;
const read = value => `  res.send(fs.readFileSync(path.join(ROOT, ${value}), 'utf8'));`;
const send = value => `  res.redirect(${value});`;
const get = value => `  const { data } = await axios.get(${value});\n  res.json(data);`;
const find = filter => `  const user = await users.findOne(${filter});\n  res.json(user);`;
const page = html => `  res.send(\`${html}\`);`;
const rows = sql => `  const rows = await pool.query(${sql});\n  res.json(rows);`;

/* ---- Fastify with its schemas, and Nest with its classes ---------------------------------------------- */

const fastify = route => ({
  'app.js': "import Fastify from 'fastify';\nimport routes from './routes.js';\nconst app = Fastify();\napp.register(routes);\napp.listen({ port: 3000 });\n",
  'routes.js': `import { Pool } from 'pg';\nconst pool = new Pool();\nexport default async function routes(app) {\n  const users = app.mongo.db.collection('users');\n${route}\n}\n`
});
const asked = (schema, taken, answer) => fastify(`  app.post('/a', { schema: ${schema} }, async (request, reply) => {\n    const ${taken};\n    return ${answer};\n  });`);
const nest = (parameters, body, service) => ({
  'main.ts': "import { ValidationPipe } from '@nestjs/common';\nimport { NestFactory } from '@nestjs/core';\nimport { AppModule } from './app.module';\nasync function run() { const app = await NestFactory.create(AppModule); app.useGlobalPipes(new ValidationPipe({ transform: true })); await app.listen(3000); }\nrun();\n",
  'items.controller.ts': `import { Body, Controller, Get, Param, ParseIntPipe, Post, Query } from '@nestjs/common';\nimport { ItemsService } from './items.service';\nimport { ItemDto } from './item.dto';\n@Controller('items')\nexport class ItemsController {\n  constructor(private readonly items: ItemsService) {}\n  @Post()\n  async create(${parameters}) {\n    ${body}\n  }\n}\n`,
  'items.service.ts': `import { Injectable } from '@nestjs/common';\nimport { Pool } from 'pg';\nimport { exec } from 'node:child_process';\n@Injectable()\nexport class ItemsService {\n  private readonly pool = new Pool();\n  ${service}\n}\n`,
  'item.dto.ts': "import { IsInt, IsString, IsIn, IsOptional } from 'class-validator';\nexport class ItemDto {\n  @IsString()\n  name!: string;\n  @IsInt()\n  count!: number;\n  @IsIn(['a', 'b'])\n  kind!: string;\n  @IsOptional()\n  note?: string;\n}\n"
});

const REFUSES = 'function check(value) {\n  if (!NAMES.has(value)) throw new Error(\'unknown\');\n  return value;\n}';
const KNOWN = 'function isKnown(value) {\n  return NAMES.has(value);\n}';
const PARSED = 'const SITES = new Set([\'a.example\']);\nfunction parsed(value) {\n  try {\n    return new URL(value);\n  } catch {\n    return null;\n  }\n}\n';
const SAVE = 'function save(size, name) {\n  exec(`convert ${size} ${name}`);\n}\n';
const koa = (test, use) => ({ 'server.js': `const Koa = require('koa');\nconst { exec } = require('child_process');\nconst app = new Koa();\napp.use(async (ctx) => {\n  const name = ctx.query.name;\n  ${test}\n  ${use}\n});\n` });

const weak = {
  /* ---- What looks like a proof, and is another thing ---- */
  'an escaper with a way out': [PAGE, handler(page('<p>${esc(req.body.name, req.body.raw)}</p>'), 'function esc(value, raw) {\n  if (raw) return value;\n  return value.replace(/[&<>"]/g, sign => `&#${sign.charCodeAt(0)};`);\n}')],
  'another question than whether a list has it': [SQL, handler(`${NAME}  if (!isNew(MAP, name)) ${NO}\n${query('name')}`)],
  'a list that takes what a request holds': [SQL, handler(`${NAME}  const sorts = { ...req.body.sorts, a: 1 };\n  if (!Object.hasOwn(sorts, name)) ${NO}\n${query('name')}`)],
  /* ---- A test that proves nothing of the value that is used ---- */
  'tested after the use': [SQL, handler(`${NAME}${query('name')}\n  if (!NAMES.has(name)) return;`)],
  'written, then tested': [FILE, handler(`${NAME}  fs.writeFileSync(path.join(ROOT, name), 'x');\n  if (!TAG.test(name)) ${NO}\n  res.end();`)],
  'tested in another branch': [SQL, handler(`${NAME}  if (req.body.x) { if (!NAMES.has(name)) return res.end(); }\n${query('name')}`)],
  'tested, and nothing done': [SQL, handler(`${NAME}  if (!NAMES.has(name)) console.log('unknown');\n${query('name')}`)],
  'tested the wrong way': [SQL, handler(`${NAME}  if (NAMES.has(name)) return res.end();\n${query('name')}`)],
  'tested, or an administrator': [SQL, handler(`${NAME}  if (!NAMES.has(name) && !req.body.admin) return res.end();\n${query('name')}`)],
  'another field tested': [SQL, handler(`  if (!NAMES.has(req.body.name)) return res.end();\n${query('req.body.title')}`)],
  'given again after the test': [SQL, handler(`  let name = req.body.name;\n  if (!NAMES.has(name)) return res.end();\n  name = req.body.title;\n${query('name')}`)],
  'tested before it is given': [SQL, handler(`  let name = 'a';\n  const isKnown = NAMES.has(name);\n  name = req.body.name;\n  if (!isKnown) return res.end();\n${query('name')}`)],
  'tested in a callback': [SQL, handler(`${NAME}  LIST.forEach(() => { if (!NAMES.has(name)) return; });\n${query('name')}`)],
  'a loop is left, not the handler': [SQL, handler(`${NAME}  for (const one of LIST) { if (!NAMES.has(name)) break; }\n${query('name')}`)],
  'refused only where another list has it': [SQL, handler(`${NAME}  if (!NAMES.has(name)) { if (LIST.includes(name)) return res.end(); }\n${query('name')}`)],
  'the first of a list is tested': [FILE, handler(`  const names = [].concat(req.query.names);\n  if (!held.has(names[0])) ${NO}\n  for (const name of names) fs.readFileSync(path.join(ROOT, name));\n  res.end();`, "const held = new Set(fs.readdirSync('/srv/files'));\n")],
  'a list of rejected names': [SHELL, handler(`${NAME}  if (['rm', 'sh'].includes(name)) return res.end();\n${command('name')}`)],
  /* ---- A list that is no list of ours ---- */
  'the list comes with the request': [SQL, handler(`${NAME}  const allowed = new Set(req.body.allowed);\n  if (!allowed.has(name)) return res.end();\n${query('name')}`)],
  'a list of the request under the same name': [SQL, handler(`${NAME}  const LIST = req.body.list;\n  if (!LIST.includes(name)) return res.end();\n${query('name')}`)],
  'the list grows by a request': [SQL, handler(`${NAME}  if (!NAMES.has(name)) return res.end();\n${query('name')}`, "app.post('/allow', (req, res) => { NAMES.add(req.body.name); res.end(); });")],
  'the list grows in another file': [SQL, {
    'names.js': "const NAMES = new Set(['a']);\nmodule.exports = { NAMES };\n",
    'admin.js': "const { NAMES } = require('./names');\nexports.allow = (req, res) => { NAMES.add(req.body.name); res.end(); };\n",
    'server.js': `const express = require('express');\nconst { Pool } = require('pg');\nconst pool = new Pool();\nconst { NAMES } = require('./names');\nconst app = express();\napp.post('/items', async (req, res) => {\n${NAME}  if (!NAMES.has(name)) return res.end();\n${query('name')}\n});\n`
  }],
  'a map with the request spread into it': [SQL, handler(`  const map = { ...MAP, ...req.body.map };\n  const name = map[req.body.name];\n${query('name')}`)],
  'a constant key of the request': [SQL, handler(`  const map = req.body.map;\n  const name = map['a'];\n${query('name')}`)],
  'a list that is the value itself': [SQL, handler(`${NAME}  if (!isIn(name)) return res.end();\n${query('name')}`, 'function isIn(value, list = [value]) {\n  return list.includes(value);\n}')],
  'an object whose test takes anything': [SQL, handler(`${NAME}  if (!store.isIn(name)) return res.end();\n${query('name')}`, 'const store = { list: [], isIn(value) { return this.list.includes(value) || NAMES.has(value) || value; } };')],
  /* ---- A pattern that takes more than it seems to ---- */
  'a pattern without its ends': [SQL, handler(`${NAME}  if (!/[a-z]+/.test(name)) return res.end();\n${query('name')}`)],
  'a pattern without its second end': [SQL, handler(`${NAME}  if (!/^[a-z]+/.test(name)) return res.end();\n${query('name')}`)],
  'a pattern of each line': [SQL, handler(`${NAME}  if (!/^[a-z]+$/m.test(name)) return res.end();\n${query('name')}`)],
  'a pattern of all but one sign': [SQL, handler(`${NAME}  if (!/^[^;]+$/.test(name)) return res.end();\n${query('name')}`)],
  'a pattern of anything': [SHELL, handler(`${NAME}  if (!/^.+$/.test(name)) return res.end();\n${command('name')}`)],
  'a pattern with blanks, in a shell': [SHELL, handler(`${NAME}  if (!/^[a-z\\s]+$/.test(name)) return res.end();\n${command('name')}`)],
  'a pattern with a dash first, in a shell': [SHELL, handler(`${NAME}  if (!/^[\\w-]+$/.test(name)) return res.end();\n${command('name')}`)],
  'a pattern with dots, in a path': [FILE, handler(`${NAME}  if (!/^[\\w.]+$/.test(name)) return res.end();\n  fs.rmSync(path.join(ROOT, name), { recursive: true });\n  res.end();`)],
  /* ---- A helper that does not decide ---- */
  'a helper that is asked sometimes': [SQL, handler(`${NAME}  const known = req.body.strict && check(name);\n${query('name')}`, REFUSES)],
  'a helper that refuses, in a branch': [SQL, handler(`${NAME}  if (req.body.strict) check(name);\n${query('name')}`, REFUSES)],
  'a helper whose refusal is swallowed': [SQL, handler(`${NAME}  try { check(name); } catch (error) { console.log(error); }\n${query('name')}`, REFUSES)],
  'a helper whose answer is not taken': [SHELL, handler(`${NAME}  isKnown(name);\n${command('name')}`, KNOWN)],
  'a helper that always agrees': [SQL, handler(`${NAME}  if (!isKnown(name)) return res.end();\n${query('name')}`, 'function isKnown(value) {\n  return true;\n}')],
  'a helper that is replaced': [SQL, handler(`${NAME}  if (!isKnown(name)) return res.end();\n${query('name')}`, `${KNOWN}\nisKnown = () => true;`)],
  'a helper that returns, and does not refuse': [SHELL, handler(`${NAME}  look(name);\n${command('name')}`, 'function look(name) { if (!NAMES.has(name)) return; }')],
  'a helper that writes to a log': [SHELL, handler(`${NAME}  look(name);\n${command('name')}`, "function look(name) { if (!NAMES.has(name)) console.warn('no'); }")],
  /* ---- An address ---- */
  'the site of another address': [REDIRECT, handler(`  const a = new URL(req.body.a);\n  const b = new URL(req.body.b);\n  if (a.origin !== SITE) ${NO}\n${send('b.href')}`)],
  'a part of an address of a known site': [REDIRECT, handler(`${URL_OF}  if (url.origin !== SITE) ${NO}\n${send("url.searchParams.get('next')")}`)],
  'a part of an address of a known host, asked': [ADDRESS, handler(`${URL_OF}  if (!HOSTS.includes(url.host)) ${NO}\n  const { data } = await axios.get(url.searchParams.get('next'));\n  res.json(data);`)],
  'a part of an address of a known host, by its key': [ADDRESS, handler(`${URL_OF}  if (!HOSTS.includes(url.host)) ${NO}\n  const { data } = await axios.get(url['searchParams'].get('next'));\n  res.json(data);`)],
  'an address of a known site, as a path': [FILE, handler(`${URL_OF}  if (url.origin !== SITE) ${NO}\n${read('url.pathname')}`)],
  'an address of a known site, in a statement': [SQL, handler(`${URL_OF}  if (url.origin !== SITE) ${NO}\n${query('to')}`)],
  'an address of a known host, asked and then in a shell': [SHELL, handler(`${URL_OF}  if (!HOSTS.includes(url.host)) ${NO}\n  const target = to;\n  await axios.get(target);\n${command('target')}`)],
  'a local path, in a shell': [SHELL, handler(`${TO}  if (!to.startsWith('/') || to.startsWith('//') || to.includes('\\\\')) ${NO}\n${command('to')}`)],
  'an address of a known host, in a shell': [SHELL, handler(`${URL_OF}  if (!HOSTS.includes(url.host)) ${NO}\n${command('url.href')}`)],
  'a host that ends like ours': [ADDRESS, handler(`${URL_OF}  if (!url.hostname.endsWith('shop.example')) ${NO}\n${get('url')}`)],
  'a host that has ours in it': [ADDRESS, handler(`${URL_OF}  if (!url.host.includes('shop.example')) ${NO}\n${get('url')}`)],
  'a host that ends like one of ours': [ADDRESS, handler(`${URL_OF}  if (!HOSTS.some((host) => url.host.endsWith(host))) ${NO}\n${get('url')}`)],
  'a text that has our host in it': [ADDRESS, handler(`  const to = req.body.to;\n  if (!to.includes('shop.example')) ${NO}\n${get('to')}`)],
  'a text that has one of our hosts in it': [ADDRESS, handler(`  const to = req.body.to;\n  if (!HOSTS.some((host) => to.includes(host))) ${NO}\n${get('to')}`)],
  'a text that begins like our site': [ADDRESS, handler(`  const to = req.body.to;\n  if (!to.startsWith('https://shop.example')) ${NO}\n${get('to')}`)],
  'the site that the request names': [REDIRECT, handler(`${URL_OF}  if (url.origin !== req.headers.origin) ${NO}\n${send('to')}`)],
  'the site of another field': [REDIRECT, handler(`${URL_OF}  const base = new URL(req.body.base);\n  if (url.origin !== base.origin) ${NO}\n${send('to')}`)],
  'only the protocol is tested': [ADDRESS, handler(`${URL_OF}  if (url.protocol !== 'https:') ${NO}\n${get('url')}`)],
  'a base does not hold an address': [REDIRECT, handler(`${URL_AT}${send('url.href')}`)],
  'the site of another field, at once': [REDIRECT, handler(`${TO}  if (new URL(req.query.from, SITE).origin !== SITE) return res.redirect('/');\n${send('to')}`)],
  'a site that begins like ours': [REDIRECT, handler(`${TO}  if (!new URL(to, SITE).origin.startsWith(SITE)) return res.redirect('/');\n${send('to')}`)],
  'parsed, or nothing': [REDIRECT, handler(`  const to = parsed(req.query.to);\n  if (!to) ${NO}\n${send('to.href')}`, PARSED)],
  'an encoded host': [ADDRESS, handler(`${NAME}${get('`https://${encodeURIComponent(name)}/v1`')}`)],
  'one slash, and two begin with one': [REDIRECT, handler(`  const to = req.query.next;\n  if (!to.startsWith('/')) return res.end();\n${send('to')}`)],
  'a local pattern, or a short text': [REDIRECT, handler(`  const to = req.query.next;\n  if (!/^\\/[a-z]/.test(to) && to.length > 3) return res.end();\n${send('to')}`)],
  'a local pattern without its end': [REDIRECT, handler(`${TO}  if (!/^\\/[a-z0-9-]*/.test(to)) return res.redirect('/');\n${send('to')}`)],
  'a local pattern that takes two slashes': [REDIRECT, handler(`${TO}  if (!/^\\/+[a-z0-9.-]+$/.test(to)) return res.redirect('/');\n${send('to')}`)],
  'a slash before the value': [REDIRECT, handler(send('`/${req.query.to}`'))],
  'a slash and the value, added': [REDIRECT, handler(send("'/' + req.query.to + '/edit'"))],
  'a helper that keeps what it should not': [REDIRECT, handler(`${NAME}${send('home(name)')}`, "function home(to) { const url = new URL(to, SITE); if (url.origin === SITE) return '/'; return to; }")],
  /* ---- A type, and what it does not say ---- */
  'text is no proof in a statement': [SQL, handler(`${NAME}  if (typeof name !== 'string') ${NO}\n${query('name')}`)],
  'the other field is text': [FILTER, handler(`  const { a, b } = req.body;\n  if (typeof a !== 'string') ${NO}\n${find('{ a, b }')}`)],
  'no number, but an object': [FILTER, handler(`${NAME}  if (typeof name === 'number') ${NO}\n${find('{ name }')}`)],
  'no text, and it goes on': [FILTER, handler(`${NAME}  if (typeof name !== 'string') res.status(400).end();\n${find('{ name }')}`)],
  'a number, or the text': [SQL, handler(`  const ids = String(req.query.ids).split(',').map((one) => Number(one) || one);\n${rows('`select a from t where id in (${ids.join(\',\')})`')}`)],
  'a list given as it is': [SQL, handler(`  const ids = req.body.ids;\n${rows('`select * from t where id in (${ids.map((id) => id).join(\',\')})`')}`)],
  'a list given by its places': [SQL, handler(`  const ids = req.body.ids;\n${rows('`select * from t where id in (${ids.map((_, at) => ids[at]).join(\',\')})`')}`)],
  'text that a schema asks for': [SQL, asked("{ querystring: { type: 'object', properties: { name: { type: 'string' } } } }", '{ name } = request.query', "pool.query(`select * from t where n = '${name}'`)")],
  'a schema of another field': [SQL, asked("{ querystring: { type: 'object', properties: { size: { type: 'integer' } } } }", '{ size, sort } = request.query', 'pool.query(`select * from t order by ${sort} limit ${size}`)')],
  'a schema of another part': [SQL, asked("{ body: { type: 'object', properties: { size: { type: 'integer' } } } }", '{ size } = request.query', 'pool.query(`select * from t limit ${size}`)')],
  'a schema of the answer': [SQL, asked("{ response: { 200: { type: 'object', properties: { size: { type: 'integer' } } } } }", '{ size } = request.query', 'pool.query(`select * from t limit ${size}`)')],
  'a schema without a type': [FILTER, asked("{ body: { type: 'object', properties: { code: { description: 'a code' } } } }", '{ code } = request.body', 'users.findOne({ code })')],
  'text of a class': [SQL, nest('@Body() item: ItemDto', 'return this.items.find(item.name);', "async find(name: string) { return this.pool.query(`select * from t where n = '${name}'`); }")],
  'a field of a class with no type': [SQL, nest('@Body() item: ItemDto', 'return this.items.find(item.note);', 'async find(note: string) { return this.pool.query(`select * from t order by ${note}`); }')],
  'a pipe on another parameter': [SQL, nest("@Query('size', ParseIntPipe) size: number, @Query('sort') sort: string", 'return this.items.find(sort, size);', 'async find(sort: string, size: number) { return this.pool.query(`select * from t order by ${sort} limit ${size}`); }')],
  'a parameter of Nest in a shell': [SHELL, nest("@Param('name') name: string", 'return this.items.run(name);', 'async run(name: string) { exec(`git log ${name}`); }')],
  'fields taken apart by a decorator': [SQL, { 'server.ts': "import { Body, Controller, Post } from '@nestjs/common';\n@Controller()\nexport class A {\n  @Post('a')\n  a(@Body() { name, size = 3 }: { name: string; size: number }) {\n    return this.db.query(`SELECT a FROM t WHERE name = '${name}'`);\n  }\n}\n" }],
  /* ---- Escaped, for another place ---- */
  'escaped, in a script': [PAGE, handler(`${NAME}${page('<script>var name = ${escapeHtml(name)};</script>')}`)],
  'escaped, as an address': [PAGE, handler(`${NAME}${page('<a href="${escapeHtml(name)}">go</a>')}`)],
  'escaped, and no quotes around it': [PAGE, handler(`${NAME}${page('<input value=${escapeHtml(name)}>')}`)],
  'escaped, in a statement': [SQL, handler(`${NAME}${query('escapeHtml(name)')}`)],
  'escaped once, and once not': [PAGE, handler(`${NAME}  const shown = escapeHtml(name);\n${page('<h1>${shown}</h1><p>${name}</p>')}`)],
  'an escaper of one sign': [PAGE, handler(`${NAME}${page('<h1>${esc(name)}</h1>')}`, "const esc = (value) => String(value).replace(/&/g, '&amp;');")],
  'an escaper of the first sign': [PAGE, handler(`${NAME}${page('<h1>${esc(name)}</h1>')}`, "const esc = (value) => String(value).replace(/</, '&lt;');")],
  'an escaper that leaves quotes, in one': [PAGE, handler(`${NAME}${page('<input value="${esc(name)}">')}`, "const esc = (value) => String(value).replace(/&/g, '&amp;').replace(/</g, '&lt;');")],
  'a state in a script': [PAGE, handler(page('<div></div><script>window.s = ${JSON.stringify(req.body)};</script>'))],
  'a page of Hono, given raw': [PAGE, { 'server.js': "import { Hono } from 'hono';\nimport { raw } from 'hono/html';\nconst app = new Hono();\napp.get('/a', (c) => {\n  return c.html(raw(`<h1>${c.req.query('name')}</h1>`));\n});\n" }],
  /* ---- A path in a directory ---- */
  'a directory without its separator': [FILE, handler(`  const file = path.resolve(ROOT, req.query.f);\n  if (!file.startsWith(ROOT)) ${NO}\n  res.sendFile(file);`)],
  'a path that is not resolved': [FILE, handler(`  const file = ROOT + '/' + req.query.f;\n  if (!file.startsWith(ROOT + path.sep)) ${NO}\n  res.sendFile(file);`)],
  'a directory above': [FILE, handler(`  const file = path.resolve(ROOT, req.query.f);\n  if (!file.startsWith('/srv' + path.sep)) ${NO}\n  res.sendFile(file);`)],
  'outside, and it goes on': [FILE, handler("  const file = path.resolve(ROOT, req.query.f);\n  if (!file.startsWith(ROOT + path.sep)) console.log('outside');\n  res.sendFile(file);")],
  'another path than the one tested': [FILE, handler(`  const file = path.resolve(ROOT, req.query.f);\n  if (!file.startsWith(ROOT + path.sep)) ${NO}\n  res.sendFile(path.join('/srv', req.query.g));`)],
  'the path is made again': [FILE, handler(`  let file = path.resolve(ROOT, req.query.f);\n  if (!file.startsWith(ROOT + path.sep)) ${NO}\n  file = path.join(ROOT, req.query.g);\n  res.sendFile(file);`)],
  'the name begins right': [FILE, handler(`${NAME}  const full = path.join(ROOT, name);\n  if (!name.startsWith('a')) return res.end();\n  res.send(fs.readFileSync(full, 'utf8'));`)],
  'the last part of a path, removed whole': [FILE, handler(`${NAME}  fs.rmSync(path.join(ROOT, path.basename(name)), { recursive: true });\n  res.end();`)],
  'a path of three parts': [FILE, handler("  res.send(load('a', req.query.b));", 'function load(folder, file) {\n  return fs.readFileSync(path.join(ROOT, folder, file));\n}\n')],
  /* ---- Tests in a row, and choices ---- */
  'and another value is tested': [SQL, handler(`  const id = req.query.id;\n  const own = TAG.test(req.query.b) && id;\n${query('own')}`)],
  'and an open pattern': [SQL, handler(`  const id = req.query.id;\n  const own = /[a-z0-9]+/.test(id) && id;\n${query('own')}`)],
  'or the value': [SQL, handler(`  const id = req.query.id;\n  const own = TAG.test(id) || id;\n${query('own')}`)],
  'a choice that gives another value': [SQL, handler(`  const v = req.query.v;\n  const sort = LIST.includes(v) ? req.query.w : null;\n${query('sort')}`)],
  'some of a list': [SHELL, handler(`  const tags = req.body.tags;\n  if (!tags.some((tag) => TAG.test(tag))) ${NO}\n  for (const tag of tags) exec('docker rm ' + tag);\n  res.end();`)],
  'every one of another list': [SHELL, handler(`  const { tags, names } = req.body;\n  if (!tags.every((tag) => TAG.test(tag))) ${NO}\n  for (const name of names) exec('docker rm ' + name);\n  res.end();`)],
  'beside one that is in a list': [SHELL, handler(`  const { walk, stop } = req.query;\n  if (!LIST.includes(walk) || !stop) ${NO}\n  exec(\`play \${walk} \${stop}\`);\n  res.end();`)],
  'beside one in a list, and text': [SHELL, handler(`  const { walk, stop } = req.query;\n  if (!LIST.includes(walk) || typeof stop !== 'string') ${NO}\n  exec(\`play \${stop}\`);\n  res.end();`)],
  'beside a number': [SHELL, handler(`  const id = Number(req.params.id);\n  const stop = req.query.stop;\n  if (!Number.isInteger(id) || stop === '') ${NO}\n  exec(\`play \${stop}\`);\n  res.end();`)],
  /* ---- One value of several, and names like counts ---- */
  'the second of two values': [SHELL, handler('  save(req.query.a, req.query.b);\n  res.end();', SAVE)],
  'the second, and the first is a number': [SHELL, handler('  save(Number(req.query.a), req.query.b);\n  res.end();', SAVE)],
  'spawned with a shell': [SHELL, handler('  tag(Number(req.params.id), req.query.title);\n  res.end();', 'function tag(id, title) {\n  return spawn(`ffmpeg -i ${id} -metadata title="${title}"`, { shell: true });\n}\n')],
  'a list without its empty ones': [SHELL, handler("  const title = [req.query.a, req.query.b].filter(Boolean).join(' ');\n  exec(`tag ${title}`);\n  res.end();")],
  'a field named size': [SHELL, handler('  exec(`convert -resize ${req.query.size} a.jpg`);\n  res.end();')],
  'a field named count': [SQL, handler(rows("'SELECT a FROM t LIMIT ' + req.query.count"))],
  'a field named length': [SQL, handler(`  const { length } = req.query;\n${rows("'SELECT a FROM t LIMIT ' + length")}`)],
  /* ---- Left for the next handler, and refused in name ---- */
  'left for the next handler': [REDIRECT, handler(send('res.locals.to'), 'app.use((req, res, next) => { res.locals.to = req.query.to; next(); });')],
  'left after an open pattern': [REDIRECT, handler(send('res.locals.to'), 'app.use((req, res, next) => { if (!/[0-9a-f]{7}/.test(req.query.to)) return res.end(); res.locals.to = req.query.to; next(); });')],
  'left in spite of a test': [REDIRECT, handler(send('res.locals.to'), "app.use((req, res, next) => { if (!NAMES.has(req.query.to)) console.warn('no'); res.locals.to = req.query.to; next(); });")],
  'a header is set, and it goes on': [SHELL, koa("if (!/^[a-z]+$/.test(name)) ctx.set('x', 'y');", 'exec(`tag ${name}`);')],
  'a status is set, and it goes on': [SQL, { 'server.js': "import { Hono } from 'hono';\nconst app = new Hono();\nconst DAYS = ['a', 'b'];\napp.get('/a/:day', (c) => {\n  const day = c.req.param('day');\n  if (!DAYS.includes(day)) {\n    c.status(404);\n  }\n  return c.json(db.prepare(`SELECT a FROM t WHERE day = '${day}'`).all());\n});\n" }]
};

const right = {
  /* ---- In a list, by a pattern, a number ---- */
  'in a list': [SHELL, handler(`${NAME}  if (!LIST.includes(name)) ${NO}\n${command('name')}`)],
  'in a set': [FILE, handler(`${NAME}  if (!NAMES.has(name)) ${NO}\n${read('name')}`)],
  'in a list beside another': [SHELL, handler(`  const { walk, stop } = req.query;\n  if (!LIST.includes(walk) || !stop) ${NO}\n  exec(\`play \${walk}\`);\n  res.end();`)],
  'by a pattern': [SHELL, handler(`${NAME}  if (!TAG.test(name)) ${NO}\n${command('name')}`)],
  'by a pattern, in a path': [FILE, handler(`${NAME}  if (!/^[a-z0-9-]+$/.test(name)) ${NO}\n${read("name + '.txt'")}`)],
  'every one of a list': [SHELL, handler(`  const tags = req.body.tags;\n  if (!Array.isArray(tags) || !tags.every((tag) => TAG.test(tag))) ${NO}\n  for (const tag of tags) exec('docker rm ' + tag);\n  res.end();`)],
  'by a pattern, and then the value': [SQL, handler(`  const id = req.query.id;\n  const own = TAG.test(id) && id;\n${query('own')}`)],
  'not by a pattern, or the statement': [SQL, handler("  const id = req.query.id;\n  !TAG.test(id) || pool.query(\"SELECT a FROM t WHERE id = '\" + id + \"'\");\n  res.end();")],
  'the value, or null': [SQL, handler(`  const v = req.query.v;\n  const sort = LIST.includes(v) ? v : null;\n${query('sort')}`)],
  'a number': [SQL, handler(`  const id = Number(req.query.id);\n${rows("'select * from users where id = ' + id")}`)],
  'a number, in a shell': [SHELL, handler("  const width = Number.parseInt(req.body.width, 10);\n  exec('convert in.png -resize ' + width + ' out.png', () => res.end());")],
  'a value of a map': [REDIRECT, handler(send("MAP[req.query.next] ?? '/'"))],
  'a column of a map': [SQL, handler(`  const column = MAP[req.query.sort] ?? 'x';\n${rows("'select * from users order by ' + column")}`)],
  'a file of a map': [FILE, handler(`  const full = Object.hasOwn(FILES, req.query.name) ? FILES[req.query.name] : null;\n  if (!full) ${NO}\n  res.send(fs.readFileSync(full, 'utf8'));`, "const FILES = { a: '/srv/files/a.txt', b: '/srv/files/b.txt' };")],
  'the last part of a path': [FILE, handler(read('path.basename(req.query.name)'))],
  /* ---- A helper that decides ---- */
  'a helper that refuses': [SHELL, handler(`${NAME}  check(name);\n${command('name')}`, REFUSES)],
  'a helper that is asked': [SHELL, handler(`${NAME}  if (!isKnown(name)) ${NO}\n${command('name')}`, KNOWN)],
  'refused by a framework': [SHELL, koa('if (!/^[a-z]+$/.test(name)) ctx.throw(400);', 'exec(`tag ${name}`);')],
  /* ---- An address ---- */
  'an address of our site': [REDIRECT, handler(`${URL_OF}  if (url.origin !== SITE) ${NO}\n${send('url.href')}`)],
  'the text of an address of our site': [REDIRECT, handler(`${URL_AT}  if (url.origin !== SITE) ${NO}\n${send('to')}`)],
  'an address of our site, at once': [REDIRECT, handler(`${TO}  if (new URL(to, SITE).origin !== SITE) return res.redirect('/');\n${send('to')}`)],
  'an address that can be read, or ours': [REDIRECT, handler(`  const to = URL.canParse(req.query.to, SITE) ? new URL(req.query.to, SITE) : new URL('/', SITE);\n  if (to.origin !== SITE) return res.redirect('/');\n${send('to.href')}`)],
  'parsed, or nothing, and of a known host': [REDIRECT, handler(`  const to = parsed(req.query.to);\n  if (!to || !SITES.has(to.host)) ${NO}\n${send('to.href')}`, PARSED)],
  'a host of a list': [ADDRESS, handler(`${URL_OF}  if (!HOSTS.includes(url.host)) ${NO}\n${get('url.href')}`)],
  'a host that is one of a list': [ADDRESS, handler(`${URL_OF}  const known = HOSTS.some((host) => url.host === host);\n  if (!known) ${NO}\n${get('url')}`)],
  'a host under ours': [ADDRESS, handler(`${URL_OF}  if (!url.hostname.endsWith('.shop.example')) ${NO}\n${get('url')}`)],
  'an encoded part of a path': [ADDRESS, handler(`${NAME}${get('`https://api.example/v1/${encodeURIComponent(name)}`')}`)],
  'an encoded part behind a slash': [REDIRECT, handler(`${NAME}${send('`/${encodeURIComponent(name)}`')}`)],
  'a word before the value': [REDIRECT, handler(send('`/team/${req.query.to}`'))],
  'a local pattern': [REDIRECT, handler(`${TO}  if (!/^(?:\\/[a-z0-9-]+)+$/.test(to)) return res.redirect('/');\n${send('to')}`)],
  'a helper that falls back': [REDIRECT, handler(`${NAME}${send('home(name)')}`, "function home(to) { if (!to.startsWith('/')) return '/'; const url = new URL(to, SITE); return url.origin === SITE ? url.href : '/'; }")],
  /* ---- A type ---- */
  'text, in a filter': [FILTER, handler(`${NAME}  if (typeof name !== 'string') ${NO}\n${find('{ name }')}`)],
  'made text, in a filter': [FILTER, handler(find('{ name: String(req.body.name) }'))],
  'equal to, in a filter': [FILTER, handler(`${NAME}${find('{ name: { $eq: name } }')}`)],
  'a part of the path, in a filter': [FILTER, handler(find('{ name: req.params.id }'))],
  'text that a schema asks for, in a filter': [FILTER, asked("{ body: { type: 'object', properties: { code: { type: 'string' } } } }", '{ code } = request.body', 'users.findOne({ code })')],
  'a number that a schema asks for': [SQL, asked("{ querystring: { type: 'object', properties: { size: { type: 'integer' } } } }", '{ size } = request.query', 'pool.query(`select * from t limit ${size}`)')],
  'marks for a list': [SQL, handler(`  const ids = req.body.ids;\n  const marks = ids.map((_, at) => \`$\${at + 1}\`).join(', ');\n${rows('`select * from t where id in (${marks})`, ids')}`)],
  'a value that is bound': [SQL, handler(rows("'select * from users where name = $1', [req.query.name]"))],
  'arguments without a shell': [SHELL, handler("  execFile('convert', [req.body.name, 'out.png'], () => res.end());")],
  'spawned without a shell': [SHELL, handler('  tag(Number(req.params.id), req.query.title);\n  res.end();', "function tag(id, title) {\n  return spawn('ffmpeg', ['-i', id, '-metadata', `title=${title}`]);\n}\n")],
  /* ---- Escaped for the place it is in ---- */
  'escaped by a library': [PAGE, handler(`${NAME}${page('<h1>${escapeHtml(name)}</h1>')}`)],
  'escaped by a library, and named': [PAGE, handler(`${NAME}  const shown = escapeHtml(name);\n${page('<h1>${shown}</h1><p>${shown}</p>')}`)],
  'escaped by a function of its own': [PAGE, handler(`${NAME}${page('<h1>${esc(name)}</h1>')}`, "const esc = (value) => String(value).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');")],
  'a state in a script, escaped': [PAGE, handler(page("<div></div><script>window.s = ${JSON.stringify(req.body).replace(/</g, '\\\\u003c')};</script>"))],
  'markup in an answer that is no page': [PAGE, handler("  res.json({ html: '<h1>' + req.query.name + '</h1>' });")],
  /* ---- Left for the next handler ---- */
  'left after a pattern': [REDIRECT, handler(send('res.locals.to'), 'app.use((req, res, next) => { if (!/^[0-9a-f]{7}$/.test(req.query.to)) return res.end(); res.locals.to = req.query.to; next(); });')],
  'left after a test': [REDIRECT, handler(send('res.locals.to'), 'app.use((req, res, next) => { if (!NAMES.has(req.query.to)) return res.end(); res.locals.to = req.query.to; next(); });')],
  'a constant that is left': [REDIRECT, handler(send('res.locals.to'), "app.use((req, res, next) => { res.locals.to = '/home'; next(); });")]
};

/*
 * Right, and said all the same, with the severity and the verdict it has now. A guard on a directory leaves a warning on
 * purpose, since a link in the directory may lead out of it; that it is not taken where the file is sent by Express is a
 * known fault, as it is that a number of Nest's is only a lead where the statement stands in a service.
 */
const DIRECTORY = "function inside(root, name) {\n  const full = path.resolve(root, name);\n  if (!full.startsWith(root + path.sep)) throw new Error('outside');\n  return full;\n}";
const RELATIVE = `  const file = path.resolve(ROOT, req.query.f);\n  const rel = path.relative(ROOT, file);\n  if (rel.startsWith('..') || path.isAbsolute(rel)) ${NO}\n`;
const SEPARATED = `  const file = path.resolve(ROOT, req.query.f);\n  if (!file.startsWith(ROOT + path.sep)) ${NO}\n`;
const stillSaid = {
  'read in a directory, with its separator': ['warning, needs-validation', FILE, handler(`${SEPARATED}  res.send(fs.readFileSync(file, 'utf8'));`)],
  'read in a directory, by the way to it': ['warning, needs-validation', FILE, handler(`${RELATIVE}  res.send(fs.readFileSync(file, 'utf8'));`)],
  'read in a directory, by a helper that refuses': ['warning, needs-validation', FILE, handler("  const full = inside(ROOT, req.query.name);\n  res.send(fs.readFileSync(full, 'utf8'));", DIRECTORY)],
  'sent from a directory, with its separator': ['serious, needs-validation', FILE, handler(`${SEPARATED}  res.sendFile(file);`)],
  'sent from a directory, by the way to it': ['serious, confirmed', FILE, handler(`${RELATIVE}  res.sendFile(file);`)],
  'one slash and not two': ['warning, needs-validation', REDIRECT, handler(`  const to = req.query.next;\n  if (!to.startsWith('/') || to.startsWith('//')) return res.redirect('/');\n${send('to')}`)],
  'a number of a class': ['critical, needs-validation', SQL, nest('@Body() item: ItemDto', 'return this.items.find(item.count);', 'async find(size: number) { return this.pool.query(`select * from t limit ${size}`); }')],
  'a number of a pipe': ['critical, needs-validation', SQL, nest("@Query('size', ParseIntPipe) size: number", 'return this.items.find(size);', 'async find(size: number) { return this.pool.query(`select * from t limit ${size}`); }')]
};

/* ---- What a test of a list says, and what undoes an escape, wherever the value goes then --------------------------- */

/* A program whose database, store and models stand in files that are not read: nothing but the token tracer follows a value here. */
const FAR = `const express = require('express');
const { exec } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const db = require('./db');
const { Item } = require('./models');
const escapeHtml = require('escape-html');
const he = require('he');
const _ = require('lodash');
const ROOT = path.resolve('/srv/files');
const NAMES = new Set(['a', 'b']);
const LIST = ['a', 'b'];
const MAP = { a: 'x', b: 'y' };
const app = express();
app.use(express.json());
`;
const far = (body, before = '') => ({ 'server.js': `${FAR}${before}\napp.post('/items/:id', async (req, res, next) => {\n${body}\n});\napp.listen(3000);\n` });
/* Every sink of the token tracer that a text of a request does harm in, as what is done with a value. */
const USES = {
  statement: [SQL, value => `  res.json(await db.query('SELECT * FROM t ORDER BY ' + ${value}));`],
  command: [SHELL, value => `  exec('convert ' + ${value} + ' out.png', () => res.end());`],
  address: [ADDRESS, value => `  res.json(await fetch(${value}));`],
  redirect: [REDIRECT, value => `  res.redirect(${value});`],
  page: [PAGE, value => `  res.send('<h1>' + ${value} + '</h1>');`],
  filter: [FILTER, value => `  res.json(await Item.findOne({ name: ${value} }));`],
  file: [FILE, value => `  res.send(fs.readFileSync(path.join(ROOT, ${value}), 'utf8'));`]
};
const everywhere = (cases, sinks = Object.keys(USES)) => Object.fromEntries(Object.entries(cases).flatMap(([id, of]) => sinks.map(sink => [`${sink}: ${id}`, [USES[sink][0], of(USES[sink][1])]])));

const GROW = "app.post('/allow', (req, res) => { NAMES.add(req.body.name); LIST.push(req.body.name); MAP[req.body.name] = 1; res.end(); });";
const unproven = {
  'a set that grows': use => far(`${NAME}  if (!NAMES.has(name)) ${NO}\n${use('name')}`, GROW),
  'a list that grows': use => far(`${NAME}  if (!LIST.includes(name)) ${NO}\n${use('name')}`, GROW),
  'a map that grows, asked with `in`': use => far(`${NAME}  if (!(name in MAP)) ${NO}\n${use('name')}`, GROW),
  'a choice by a list that grows': use => far(`${NAME}  const one = LIST.includes(name) ? name : 'a';\n${use('one')}`, GROW),
  'a list of the function, that grows': use => far(`${NAME}  const known = ['a'];\n  known.push(...req.body.more);\n  if (!known.includes(name)) ${NO}\n${use('name')}`),
  'a list that is given again': use => far(`${NAME}  let known = ['a'];\n  known = known.concat(req.body.more);\n  if (!known.includes(name)) ${NO}\n${use('name')}`),
  'a list of a field, that grows': use => ({ 'server.js': `${FAR}class Items {\n  known = ['a'];\n  allow(req, res) { this.known.push(req.body.name); res.end(); }\n  async show(req, res) {\n${NAME}    if (!this.known.includes(name)) ${NO}\n${use('name')}\n  }\n}\nconst items = new Items();\napp.post('/a', (req, res) => items.show(req, res));\n` }),
  'a list that the request sends': use => far(`${NAME}  if (!req.body.known.includes(name)) ${NO}\n${use('name')}`),
  'a set of what the request sends': use => far(`${NAME}  const known = new Set(req.body.known);\n  if (!known.has(name)) ${NO}\n${use('name')}`),
  'a list of the request, taken apart': use => far(`${NAME}  const known = String(req.query.known).split(',');\n  if (!known.includes(name)) ${NO}\n${use('name')}`),
  'a map with what the request sends': use => far(`${NAME}  const known = { ...MAP, ...req.body.known };\n  if (!(name in known)) ${NO}\n${use('name')}`),
  'a list of the request, under the name of ours': use => far(`${NAME}  const LIST = req.body.list;\n  if (!LIST.includes(name)) ${NO}\n${use('name')}`),
  'a list of what is refused': use => far(`${NAME}  if (NAMES.has(name)) ${NO}\n${use('name')}`),
  'a map of what is refused': use => far(`${NAME}  if (name in MAP) ${NO}\n${use('name')}`),
  'a list of what is refused, from elsewhere': use => far(`${NAME}  if (BLOCKED.has(name)) ${NO}\n${use('name')}`, "const { BLOCKED } = require('@acme/names');"),
  'known in one arm, and used after it': use => far(`${NAME}  if (NAMES.has(name)) { count(name); }\n${use('name')}`, 'const count = () => {};'),
  'known elsewhere in one arm, and used after it': use => far(`${NAME}  if (KNOWN.has(name)) { count(name); }\n${use('name')}`, "const { KNOWN } = require('@acme/names');\nconst count = () => {};"),
  'known, or an administrator': use => far(`${NAME}  if (!NAMES.has(name) && !req.body.admin) ${NO}\n${use('name')}`),
  'known, or short': use => far(`${NAME}  if (!NAMES.has(name) && name.length > 9) ${NO}\n${use('name')}`),
  'refused where another list has it': use => far(`${NAME}  if (!NAMES.has(name)) { if (LIST.includes(name)) return res.end(); }\n${use('name')}`),
  'refused, and swallowed': use => far(`${NAME}  try { check(name); } catch (error) { console.log(error); }\n${use('name')}`, REFUSES),
  'asked in a callback': use => far(`${NAME}  LIST.forEach(() => { if (!NAMES.has(name)) return; });\n${use('name')}`),
  'answered, and it goes on': use => far(`${NAME}  if (!NAMES.has(name)) { res.status(400); tell(name); }\n${use('name')}`, 'const tell = one => { console.log(one); };'),
  'a choice that gives another value': use => far(`  const v = req.query.v;\n  const one = LIST.includes(v) ? req.query.w : 'a';\n${use('one')}`),
  'given something else of the request': use => far(`  let name = req.body.name;\n  if (!LIST.includes(name)) name = req.body.other;\n${use('name')}`),
  'the address has a parameter': use => far(`  const url = new URL(req.url, 'http://a.example');\n  if (!url.searchParams.has('name')) ${NO}\n  const name = url.searchParams.get('name');\n${use('name')}`)
};
const proven = {
  'in a set': use => far(`${NAME}  if (!NAMES.has(name)) ${NO}\n${use('name')}`),
  'in a list': use => far(`${NAME}  if (!LIST.includes(name)) ${NO}\n${use('name')}`),
  'a key of a map': use => far(`${NAME}  if (!(name in MAP)) ${NO}\n${use('name')}`),
  'one of the keys of a map': use => far(`${NAME}  if (!Object.keys(MAP).includes(name)) ${NO}\n${use('name')}`),
  'in a list, in the arm': use => far(`${NAME}  if (LIST.includes(name)) {\n${use('name')}\n  } else { res.end(); }`),
  'in a list of the function': use => far(`${NAME}  const known = ['a', 'b'];\n  if (!known.includes(name)) ${NO}\n${use('name')}`),
  'in a list of its kind': use => far(`${NAME}  const known = KINDS[req.params.id] ?? [];\n  if (!known.includes(name)) ${NO}\n${use('name')}`, "const KINDS = { a: ['b'], c: ['d'] };"),
  'in a list from elsewhere': use => far(`${NAME}  if (!KNOWN.has(name)) ${NO}\n${use('name')}`, "const { KNOWN } = require('@acme/names');"),
  'a choice by a list from elsewhere': use => far(`${NAME}  const one = KNOWN.has(name) ? name : 'a';\n${use('one')}`, "const { KNOWN } = require('@acme/names');"),
  'in a list of the settings': use => far(`${NAME}  if (!KNOWN.includes(name)) ${NO}\n${use('name')}`, "const KNOWN = (process.env.NAMES ?? 'a').split(',');"),
  'in a list of a field': use => ({ 'server.js': `${FAR}class Items {\n  known = ['a'];\n  async show(req, res) {\n${NAME}    if (!this.known.includes(name)) ${NO}\n${use('name')}\n  }\n}\nconst items = new Items();\napp.post('/a', (req, res) => items.show(req, res));\n` }),
  'in a list that a function is given': use => far(`${NAME}  if (!isIn(name, LIST)) ${NO}\n${use('name')}`, 'const isIn = (value, list) => list.includes(value);'),
  'in a list, whatever its case': use => far(`${NAME}  if (!LIST.includes(name.toLowerCase())) ${NO}\n${use('name')}`),
  'in a list, without its blanks': use => far(`${NAME}  if (!LIST.includes(name.trim())) ${NO}\n${use('name')}`),
  'ours, where it is in no list': use => far(`  let name = req.body.name;\n  if (!LIST.includes(name)) name = 'a';\n${use('name')}`),
  'the first of ours, where it is in no list': use => far(`  let name = req.body.name;\n  if (!LIST.includes(name)) { name = LIST[0]; }\n${use('name')}`),
  'a constant of ours, where it is in no list': use => far(`  let name = req.body.name;\n  if (!LIST.includes(name)) name = FIRST;\n${use('name')}`, "const FIRST = 'a';"),
  'nothing, or in a list': use => far(`${NAME}  if (name && !LIST.includes(name)) ${NO}\n${use('name')}`),
  'not given, or in a list': use => far(`${NAME}  if (name !== undefined && !LIST.includes(name)) ${NO}\n${use('name')}`),
  'refused by a function that throws': use => far(`${NAME}  if (!LIST.includes(name)) refuse(name);\n${use('name')}`, 'function refuse(name) { throw new Error(`unknown ${name}`); }'),
  'handed to who answers for errors': use => far(`${NAME}  if (!LIST.includes(name)) return next(new Error('unknown'));\n${use('name')}`),
  'each of a loop': use => far(`  for (const name of req.body.names) {\n    if (!LIST.includes(name)) continue;\n${use('name')}\n  }`)
};
/* An address whose host was tested is one to go to, whatever name it has then; it is no text for a page, a path or a shell. */
const CHECKED = `const HOSTS = new Set(['a.example', 'b.example']);
function checked(to) {
  if (!HOSTS.has(new URL(to).hostname)) throw new Error('unknown');
  return to;
}
const load = async (address) => (await fetch(address)).json();
const run = (address) => exec('curl ' + address);
`;
const GOES = ['address', 'redirect'], STAYS = ['statement', 'command', 'page', 'file'];
const AT_ONCE = `${TO}  if (!HOSTS.has(new URL(to).hostname)) ${NO}\n`;
const addressed = {
  'an address, tested at once': use => far(`${AT_ONCE}${use('to')}`, CHECKED),
  'an address, under another name': use => far(`${AT_ONCE}  const target = to;\n${use('target')}`, CHECKED),
  'an address, given back by what tests it': use => far(`  const target = checked(req.query.to);\n${use('target')}`, CHECKED),
  'an address of a set from elsewhere': use => far(`${TO}  if (!KNOWN.has(new URL(to).hostname)) ${NO}\n  const target = to;\n${use('target')}`, "const { KNOWN } = require('@acme/hosts');"),
  'a number of a list, as it was sent': use => far(`  const size = req.query.size;\n  if (![100, 200].includes(Number(size))) ${NO}\n${use('size')}`)
};
Object.assign(weak, everywhere(unproven), everywhere(addressed, STAYS), {
  'address: tested, and decoded then': [ADDRESS, far(`${AT_ONCE}${USES.address[1]('decodeURIComponent(to)')}`, CHECKED)],
  'address: another part of one that was tested': [ADDRESS, far(`${AT_ONCE}  const target = new URL(to).searchParams.get('next');\n${USES.address[1]('target')}`, CHECKED)],
  'command: an address that was tested, handed to a function': [SHELL, far(`${AT_ONCE}  run(to);\n  res.end();`, CHECKED)],
  'command: what begins with a number of a list': [SHELL, far(`  const size = req.query.size;\n  if (![100, 200].includes(parseInt(size, 10))) ${NO}\n${USES.command[1]('size')}`)]
});
Object.assign(right, everywhere(proven), everywhere(addressed, GOES), {
  'address: tested, and handed to a function': [ADDRESS, far(`${AT_ONCE}  res.json(await load(to));`, CHECKED)],
  'command: a number of a list, as it was sent': [SHELL, addressed['a number of a list, as it was sent'](USES.command[1])]
});
/* A text that an address has as a parameter is no other question to a database. */
delete weak['filter: the address has a parameter'];
/* A number is one everywhere. */
STAYS.forEach(sink => { delete weak[`${sink}: a number of a list, as it was sent`]; });
/* Where the list is not seen, what the file system is given is asked for by its type, and a choice by a line's own rule: said before 3.3.0 too. */
['in a list of its kind', 'in a list from elsewhere', 'a choice by a list from elsewhere', 'in a list of the settings'].forEach(id => { delete right[`file: ${id}`]; });
['statement', 'command'].forEach(sink => { delete right[`${sink}: a choice by a list from elsewhere`]; });

/* What gives an escaped text back gives back what the caller sent: nothing that was said of the text before holds any more. */
const undone = {
  'decoded by a library': use => far(`${NAME}${use('he.decode(name)')}`),
  'unescaped by a library': use => far(`${NAME}${use('_.unescape(name)')}`),
  'decoded by a name of the library': use => far(`${NAME}${use('decode(name)')}`, "const { decode } = require('html-entities');"),
  'unescaped by what the library is': use => far(`${NAME}${use('unescape(name)')}`, "const unescape = require('lodash.unescape');"),
  'decoded by what a library that is not known has': use => far(`${NAME}${use('codec.decodeText(name)')}`, "const codec = require('@acme/codec');"),
  'escaped, and decoded': use => far(`${NAME}${use('he.decode(he.escape(name))')}`),
  'escaped, named, and decoded': use => far(`${NAME}  const safe = escapeHtml(name);\n${use('he.unescape(safe)')}`),
  'encoded, and decoded': use => far(`${NAME}${use('decodeURIComponent(encodeURIComponent(name))')}`),
  'escaped, and decoded by a function': use => far(`${NAME}${use('plain(escapeHtml(name))')}`, 'function plain(text) {\n  const all = he.decode(text);\n  return all;\n}'),
  'escaped, and decoded by a function that is not read': use => far(`${NAME}${use('decodeEntities(escapeHtml(name))')}`, "const { decodeEntities } = require('./entities');"),
  'escaped, and its signs put back': use => far(`${NAME}${use("escapeHtml(name).replace(/&lt;/g, '<').replace(/&gt;/g, '>')")}`),
  'escaped, and each sign put back': use => far(`${NAME}${use('escapeHtml(name).replace(/&(lt|gt|amp|quot|#39);/g, (all, sign) => SIGNS[sign])')}`, "const SIGNS = { lt: '<', gt: '>', amp: '&', quot: '\"', '#39': \"'\" };"),
  'letters and digits, decoded': use => far(`${NAME}  if (!/^[A-Za-z0-9]+$/.test(name)) ${NO}\n${use('atob(name)')}`),
  'letters and digits, decoded from bytes': use => far(`${NAME}  if (!/^[\\w-]+$/.test(name)) ${NO}\n  const text = Buffer.from(name, 'base64url').toString('utf8');\n${use('text')}`)
};
/* What is decoded is followed no further than anything else: a list, a number or an escape after it says what it says. */
const redone = {
  'decoded, and in a list': use => far(`  const name = decodeURIComponent(req.body.name);\n  if (!LIST.includes(name)) ${NO}\n${use('name')}`),
  'in a list, and decoded': use => far(`${NAME}  if (!LIST.includes(name)) ${NO}\n${use('he.decode(name)')}`),
  'a number that was decoded': use => far(`${use('Number(decodeURIComponent(req.body.name))')}`),
  'a text of ours, decoded': use => far(`${use("he.decode('&lt;a&gt;')")}`)
};
/* A page is judged where it is put together: what is done with all of it afterwards counts too. */
const SHOWN = '`<p>${escapeHtml(name)}</p>`';
Object.assign(weak, everywhere(undone, Object.keys(USES).filter(sink => sink !== 'filter')), {
  'page: a page, and all of it decoded': [PAGE, far(`${NAME}  res.send(he.decode(${SHOWN}));`)],
  'page: a page, named, and decoded': [PAGE, far(`${NAME}  let html = ${SHOWN};\n  html += '<hr>';\n  res.send(he.decode(html));`)],
  'page: a page, handed to a function that decodes it': [PAGE, far(`${NAME}  show(res, ${SHOWN});`, "function show(res, html) {\n  res.send('<div>' + he.decode(html) + '</div>');\n}")],
  'page: a page of another file, decoded': [PAGE, { ...far(`${NAME}  res.send(he.decode(cell(name)));`, "const { cell } = require('./view');"), 'view.js': "const escapeHtml = require('escape-html');\nexports.cell = name => `<td>${escapeHtml(name)}</td>`;\n" }],
  'page: a page, and its signs put back': [PAGE, far(`${NAME}  res.send(${SHOWN}.replace(/&lt;/g, '<'));`)],
  'page: escaped, and decoded where it is sent': [PAGE, far(`${NAME}  show(res, escapeHtml(name));`, "function show(res, text) {\n  res.send('<p>' + he.decode(text) + '</p>');\n}")],
  'page: escaped, and decoded where it is sent, two calls on': [PAGE, far(`${NAME}  show(res, escapeHtml(name));`, "function answer(res, text) {\n  res.send('<p>' + he.decode(text) + '</p>');\n}\nfunction show(res, text) {\n  answer(res, text);\n}")],
  'page: escaped, and all its signs put back': [PAGE, far(`${NAME}  res.send('<p>' + escapeHtml(name).replaceAll('&lt;', '<').replaceAll('&gt;', '>') + '</p>');`)],
  'page: escaped, and decoded in one arm of a function': [PAGE, far(`${NAME}  res.send('<p>' + shown(escapeHtml(name), req.query.raw) + '</p>');`, 'function shown(text, isRaw) {\n  return isRaw ? text : he.decode(text);\n}')],
  'page: escaped, and decoded where a function goes on': [PAGE, far(`${NAME}  res.send('<p>' + shown(escapeHtml(name), req.query.raw) + '</p>');`, 'function shown(text, isRaw) {\n  if (isRaw) return text;\n  return he.decode(text);\n}')],
  'page: escaped, and decoded where a function ends early': [PAGE, far(`${NAME}  res.send('<p>' + shown(escapeHtml(name), req.query.raw) + '</p>');`, 'function shown(text, isRaw) {\n  if (isRaw) return he.decode(text);\n  return text;\n}')],
  'command: the value or a text, and then trimmed': [SHELL, far("  exec('convert ' + (req.query.name || 'a')?.trim() + ' out.png', () => res.end());")],
  /* What this engine writes for itself, `name as ours$`, proves nothing where a program writes it. */
  'command: a value that is called ours': [SHELL, { 'server.ts': far(`${NAME}  exec('convert ' + (name as ours$) + ' out.png', () => res.end());`)['server.js'] }],
  'redirect: a value that is called an address of the site': [REDIRECT, { 'server.ts': far(`${NAME}  res.redirect(name as site$);`)['server.js'] }],
  'command: encoded by a library': [SHELL, far(`${NAME}${USES.command[1]('he.encode(name)')}`)]
});
/* Each library that is known to escape for a page and to undo it, by the names that it has for the two. */
[['validator', 'unescape', 'escape'], ['lodash', 'unescape', 'escape'], ['html-entities', 'decode', 'encode'], ['html-escaper', 'unescape', 'escape'], ['entities', 'decodeHTML', 'encodeHTML']].forEach(([library, undoes, escapes]) => {
  const by = name => [PAGE, far(`${NAME}${USES.page[1](`library.${name}(name)`)}`, `const library = require('${library}');`)];
  weak[`page: decoded by ${library}`] = by(undoes);
  right[`page: escaped by ${library}`] = by(escapes);
});
Object.assign(right, everywhere(redone), {
  'page: decoded, and escaped then': [PAGE, far(`${NAME}${USES.page[1]('escapeHtml(he.decode(name))')}`)],
  'page: decoded, named, and escaped then': [PAGE, far(`  const name = decodeURIComponent(req.params.id);\n  const shown = he.escape(name);\n${USES.page[1]('shown')}`)],
  'page: decoded and escaped by a function': [PAGE, far(`${NAME}${USES.page[1]('clean(name)')}`, 'function clean(text) {\n  return escapeHtml(he.decode(text));\n}')],
  'page: escaped, and the tags that are allowed put back': [PAGE, far(`${NAME}  res.send('<p>' + escapeHtml(name).replace(/&lt;(\\/?(?:b|i|em))&gt;/g, '<$1>') + '</p>');`)],
  'page: escaped, and the signs of tags taken out': [PAGE, far(`${NAME}  res.send('<p>' + escapeHtml(name).replace(/&lt;/g, '') + '</p>');`)],
  'page: escaped, and what is no sign of a tag put back': [PAGE, far(`${NAME}  res.send('<p>' + escapeHtml(name).replace(/&#39;/g, "'") + '</p>');`)],
  'page: a text of ours decoded beside it': [PAGE, far(`${NAME}  const title = he.decode('Caf&eacute;');\n  res.send(\`<h1>\${title}</h1><p>\${escapeHtml(name)}</p>\`);`)],
  'address: decoded, and encoded again behind a host': [ADDRESS, far(`${NAME}${USES.address[1]('`https://a.example/items/${encodeURIComponent(decodeURIComponent(name))}`')}`)],
  'statement: decoded, and given beside the statement': [SQL, far(`${NAME}  res.json(await db.query('SELECT * FROM t WHERE a = $1', [he.decode(name)]));`)]
});
/* A statement and a command that are put together from what is not a constant are named by a line's own rule, whatever that is: said before 3.3.0 too. */
Object.keys(redone).forEach(id => { ['statement', 'command'].forEach(sink => { delete right[`${sink}: ${id}`]; }); });

/* The same in the other languages, where nothing but the tracer of tokens follows a value. */
const flask = (body, before = '') => ({
  'app.py': `import base64\nimport html\nimport os\nimport db\nfrom urllib.parse import quote, unquote\nfrom flask import Flask, abort, make_response, request\napp = Flask(__name__)\nNAMES = ['a', 'b']\nMAP = {'a': 'x'}\n${before}\n@app.route('/items')\ndef items():\n    name = request.args.get('name')\n${body}\n`
});
const [ANSWERED, ASKED] = [value => `    return make_response('<h1>' + ${value} + '</h1>')`, "    return db.execute('SELECT * FROM t ORDER BY ' + name)"];
const go = body => ({ 'main.go': `package main\n\nimport (\n\t"fmt"\n\t"html"\n\t"net/http"\n\t"net/url"\n)\n\nfunc show(w http.ResponseWriter, r *http.Request) {\n\tname := r.URL.Query().Get("name")\n${body}\n}\n\nfunc main() {\n\thttp.HandleFunc("/items", show)\n}\n` });
const java = body => ({ 'src/main/java/app/Items.java': `package app;\n\nimport org.springframework.web.bind.annotation.*;\n\n@RestController\npublic class Items {\n  @GetMapping("/items")\n  public String show(@RequestParam String name) {\n${body}\n  }\n}\n` });
const php = body => ({ 'items.php': `<?php\n$name = $_GET['name'];\n${body}\n` });
const [REFUSED, ALLOW] = ['    if name not in NAMES:\n        abort(400)\n', "@app.route('/allow')\ndef allow():\n"];
Object.assign(weak, {
  'python: unescaped': [PAGE, flask(ANSWERED('html.unescape(name)'))],
  'python: escaped, and unescaped': [PAGE, flask(ANSWERED('html.unescape(html.escape(name))'))],
  'python: quoted, and unquoted': [PAGE, flask(ANSWERED('unquote(quote(name))'))],
  'python: escaped, and unescaped by a function': [PAGE, flask(ANSWERED('plain(html.escape(name))'), 'def plain(text):\n    return html.unescape(text)\n')],
  'python: escaped, and its signs put back': [PAGE, flask(ANSWERED("html.escape(name).replace('&lt;', '<')"))],
  'python: decoded from bytes, in a shell': [SHELL, flask("    os.system('ls ' + base64.b64decode(name).decode())")],
  'python: a list that grows': [SQL, flask(REFUSED + ASKED, `${ALLOW}    NAMES.append(request.args.get('name'))\n`)],
  'python: a map that grows': [SQL, flask(`    if name not in MAP:\n        abort(400)\n${ASKED}`, `${ALLOW}    MAP[request.args.get('name')] = 1\n`)],
  'python: a list that is added to': [SQL, flask(REFUSED + ASKED, `${ALLOW}    global NAMES\n    NAMES += request.args.getlist('name')\n`)],
  'python: a list that the request sends': [SQL, flask(`    if name not in request.json['known']:\n        abort(400)\n${ASKED}`)],
  'python: a list of the request, under a name': [SQL, flask(`    known = request.json['known']\n    if name not in known:\n        abort(400)\n${ASKED}`)],
  'python: tested, and nothing done': [SQL, flask(`    if name not in NAMES:\n        print(name)\n${ASKED}`)],
  'python: found, and nothing done': [SQL, flask(`    if name in NAMES:\n        print(name)\n${ASKED}`)],
  'python: a list of what is refused': [SQL, flask(`    if name in NAMES:\n        abort(400)\n${ASKED}`)],
  'python: a list of what is refused, on one line': [SQL, flask(`    if name in NAMES: return 'no'\n${ASKED}`)],
  'go: escaped, and unescaped': [PAGE, go('\tfmt.Fprintf(w, "<h1>%s</h1>", html.UnescapeString(html.EscapeString(name)))')],
  'go: unescaped': [PAGE, go('\tfmt.Fprintf(w, "<h1>%s</h1>", html.UnescapeString(name))')],
  'go: encoded, and decoded': [PAGE, go('\tplain, _ := url.QueryUnescape(url.QueryEscape(name))\n\tfmt.Fprintf(w, "<h1>%s</h1>", plain)')],
  'java: escaped, and unescaped': [PAGE, java('    String plain = StringEscapeUtils.unescapeHtml4(StringEscapeUtils.escapeHtml4(name));\n    return "<h1>" + plain + "</h1>";')],
  'java: unescaped': [PAGE, java('    return "<h1>" + HtmlUtils.htmlUnescape(name) + "</h1>";')],
  'java: encoded, and decoded': [PAGE, java('    return "<h1>" + URLDecoder.decode(URLEncoder.encode(name, "UTF-8"), "UTF-8") + "</h1>";')],
  'php: escaped, and unescaped': [PAGE, php("echo '<h1>' . htmlspecialchars_decode(htmlspecialchars($name)) . '</h1>';")],
  'php: escaped, named, and unescaped': [PAGE, php("$safe = htmlentities($name);\necho '<h1>' . html_entity_decode($safe) . '</h1>';")],
  'php: encoded, and decoded': [PAGE, php("echo '<h1>' . urldecode(urlencode($name)) . '</h1>';")],
  'php: slashes added, and taken away': [SQL, php("mysqli_query($db, \"SELECT * FROM t WHERE a = '\" . stripslashes(addslashes($name)) . \"'\");")]
});
Object.assign(right, {
  'python: unescaped, and escaped then': [PAGE, flask(ANSWERED('html.escape(html.unescape(name))'))],
  'python: unquoted, and in a list': [SQL, flask(`    name = unquote(name)\n${REFUSED}${ASKED}`)],
  'python: in a list': [SQL, flask(REFUSED + ASKED)],
  'python: in a list, in the arm': [SQL, flask(`    if name in NAMES:\n    ${ASKED}\n    abort(400)`)],
  'python: in a list, and nothing left there': [SQL, flask("    rows = []\n    if name in NAMES:\n        rows = db.execute('SELECT * FROM t ORDER BY ' + name)\n    return make_response(str(len(rows)))")],
  'python: in a list, or something else': [SQL, flask(`    if name in NAMES:\n        print('known')\n    else:\n        name = 'a'\n${ASKED}`)],
  'python: in no list, and something else then': [SQL, flask(`    if name not in NAMES:\n        print('unknown')\n        name = 'a'\n${ASKED}`)],
  'python: in a list, or the program ends': [SQL, flask(`    if name not in NAMES:\n        os._exit(1)\n${ASKED}`)],
  'python: in a list that the program adds to': [SQL, flask(REFUSED + ASKED, "NAMES.append('c')")],
  'python: ours, where it is in no list': [SQL, flask(`    if name not in NAMES:\n        name = 'a'\n${ASKED}`)],
  'python: in a list from elsewhere': [SQL, flask(`    if name not in KNOWN:\n        abort(400)\n${ASKED}`, 'from settings import KNOWN')],
  'go: unescaped, and escaped then': [PAGE, go('\tfmt.Fprintf(w, "<h1>%s</h1>", html.EscapeString(html.UnescapeString(name)))')],
  'java: unescaped, and escaped then': [PAGE, java('    return "<h1>" + StringEscapeUtils.escapeHtml4(StringEscapeUtils.unescapeHtml4(name)) + "</h1>";')],
  'php: unescaped, and escaped then': [PAGE, php("echo '<h1>' . htmlspecialchars(html_entity_decode($name)) . '</h1>';")]
});

/* ---- What a small change to the rules did not show ------------------------------------------------------- */

/* An Express file with no more at hand than it says itself. */
const small = (head, body) => ({ 'server.js': `const express = require('express');\n${head}const app = express();\n${body}\n` });
const LISTED = `app.get('/a', (req, res) => {\n  list('-l ', req.query.name);\n  res.end();\n});`;
const DEVICES = "const devices = db.collection('devices');\n";
Object.assign(weak, {
  'the whole of an address whose host was tested, in a statement': [SQL, handler(`${URL_OF}  if (url.host !== 'a.example') ${NO}\n${rows('to')}`)],
  'a list of a parameter that is called what the file takes': [SQL, {
    'server.js': "import express from 'express';\nimport { Pool } from 'pg';\nimport * as names from './names.js';\nconst pool = new Pool();\nconst app = express();\nfunction routes(names) {\n  app.get('/a', async (req, res) => {\n    const name = req.query.name;\n    if (!names.NAMES.has(name)) return res.end();\n    res.json(await pool.query(\"select * from t where n = '\" + name + \"'\"));\n  });\n}\nroutes(await import('./other.js'));\nconsole.log(names.NAMES.size);\n",
    'names.js': "export const NAMES = new Set(['a']);\n"
  }],
  'a stage of a collection, whose driver is another file\'s': [FILTER, small("const db = require('./db');\n" + DEVICES, "app.get('/a', async (req, res) => {\n  res.json(await devices.aggregate([{ $match: { name: req.query.name } }]).toArray());\n});")],
  'a collection by the name of what is in it': [FILTER, small("const { MongoClient } = require('mongodb');\nconst db = new MongoClient('mongodb://localhost').db('a');\n" + DEVICES, "app.get('/a', async (req, res) => {\n  const { name } = req.query;\n  res.json(await devices.findOne({ name }));\n});")],
  'a client of its own': [ADDRESS, handler('  const { data } = await web.get(req.query.url);\n  res.json(data);', 'const web = axios.create({ timeout: 1000 });')],
  'a map with what the settings say, where the database is declared': [SQL, handler(`${NAME}  if (!(name in PAGES)) ${NO}\n${query('name')}`, 'const PAGES = { a: 1, ...JSON.parse(process.env.PAGES) };')]
});
Object.assign(right, {
  'in a set, as a text': [SQL, handler(`${NAME}  if (!NAMES.has(String(name))) ${NO}\n${query('name')}`)],
  'by a pattern that is matched': [SQL, handler(`${NAME}  if (!name.match(/^[a-z]+$/)) ${NO}\n${query('name')}`)],
  'in a set, beside a test that does nothing': [SQL, handler(`${NAME}  if (name) {}\n  if (!NAMES.has(name)) ${NO}\n${query('name')}`)],
  'refused by a function of the framework that throws': [SHELL, { 'app/list/route.ts': "import { notFound } from 'next/navigation';\nimport { exec } from 'node:child_process';\nconst NAMES = ['a', 'b'];\nexport async function GET(request: Request) {\n  const name = new URL(request.url).searchParams.get('name') ?? '';\n  if (!NAMES.includes(name)) notFound();\n  exec('ls ' + name);\n  return new Response('done');\n}\n" }],
  'php: escaped, and given to a function whose name only begins like one that undoes it': [PAGE, php("echo '<p>' . stripslashes_deep(htmlspecialchars($name)) . '</p>';")],
  'what a map that is called after requests has': [SQL, handler("  const table = requestTables.get('day');\n  res.json(await pool.query('select * from ' + table));", "const requestTables = new Map([['day', 'days']]);")],
  'what a map whose name ends in request has': [SQL, handler("  const table = subrequest.get('day');\n  res.json(await pool.query('select * from ' + table));", "const subrequest = new Map([['day', 'days']]);")],
  'a plain text, by a line of its own': [PAGE, handler("  res.type('text/plain');\n  res.send(`No ${req.query.name}`);")],
  'a list that looks like a stage, and is written to a log': [FILTER, handler('  audit.note([{ $match: { name: req.query.name } }]);\n  res.end();', "const audit = require('./audit');")],
  'a stage that asks for nothing': [FILTER, handler('  res.json(await users.aggregate([{ $addFields: { asked: req.query.name } }]).toArray());')]
});
Object.assign(stillSaid, {
  'a number of a schema, by a route that is one object': ['serious, needs-validation', SHELL, { 'server.js': "import Fastify from 'fastify';\nimport { exec } from 'node:child_process';\nconst app = Fastify();\napp.route({\n  method: 'GET',\n  url: '/a',\n  schema: { querystring: { type: 'object', properties: { size: { type: 'integer' } } } },\n  handler: async (request, reply) => {\n    exec('head -n ' + request.query.size);\n    return { ok: true };\n  }\n});\n" }],
  'by a pattern that a command may misread, in a statement': ['critical, needs-validation', SQL, handler(`${NAME}  if (!/^[a-z-]+$/.test(name)) ${NO}\n  const [found] = await pool.execute("select * from t where n = '" + name + "'");\n  res.json(found);`)]
});

/* What is said with its proof: the verdict, and the file and the line where the request is read, whatever was written in place of what. */
const traces = {
  'read by a function of another file': ['confirmed from read.js:4', SHELL, {
    ...small("const { exec } = require('node:child_process');\nconst { readName } = require('./read');\n", "app.get('/a', (req, res) => {\n  const name = readName(req);\n  exec('ls ' + name);\n  res.end();\n});"),
    'read.js': "'use strict';\n/* What is asked for. */\nfunction readName(req) {\n  const { name } = req.query;\n  return name;\n}\nmodule.exports = { readName };\n"
  }],
  'read by a function of another file, beside a short field': ['confirmed from read.js:3', SHELL, {
    ...small("const { exec } = require('node:child_process');\nconst { readName } = require('./read');\nfunction link(kind) { return '/a?' + new URLSearchParams({ kind }); }\n", "app.get('/a', (req, res) => {\n  const name = readName(req);\n  exec('ls ' + name);\n  res.redirect(link('b'));\n});"),
    'read.js': "'use strict';\nfunction readName(req) {\n  return req.query.name;\n}\nmodule.exports = { readName };\n"
  }],
  'taken apart over several lines': ['confirmed from server.js:8', SHELL, small("const { exec } = require('node:child_process');\n", "app.get('/a', (req, res) => {\n  const {\n    other,\n    more,\n    name\n  } = req.query;\n  exec('ls ' + name);\n  res.json({ other, more });\n});")],
  'with a default, by a function': ['confirmed from server.js:8', SHELL, small("const { exec } = require('node:child_process');\nfunction pick({ kind = 'a' }) {\n  return kind;\n}\n", "app.get('/a', (req, res) => {\n  const kind = pick(req.query);\n  exec('ls ' + kind);\n  res.end();\n});")],
  'another field than the one that was tested': ['confirmed from server.js:6', SHELL, { 'server.js': "import { Hono } from 'hono';\nimport { exec } from 'node:child_process';\nconst app = new Hono();\napp.get('/a', c => {\n  if (!/^[a-z]+$/.test(c.req.query('kind'))) return c.text('no', 400);\n  exec('ls ' + c.req.query('name'));\n  return c.text('ok');\n});\n" }],
  'an address whose host was tested, by a function that is no request': ['confirmed from server.js:22', SHELL, handler(`${URL_OF}  if (!HOSTS.includes(url.host)) ${NO}\n  exec(budget(to));\n  res.end();`, "const { budget } = require('./budget');")],
  'a second parameter, under three names': ['confirmed from server.js:11', SHELL, small("const cp = require('node:child_process');\nfunction list(a, b) {\n  const x = b;\n  const y = x;\n  const z = y;\n  cp.exec('ls ' + a + z);\n}\n", LISTED)],
  'a second parameter, beside a function that calls itself': ['confirmed from server.js:10', SHELL, small("const cp = require('node:child_process');\nconst walk = v => walk(v);\nfunction list(a, b) {\n  walk(a);\n  cp.exec('ls ' + a + b);\n}\n", LISTED)],
  'a second parameter, beside a name that is given itself': ['confirmed from server.js:10', SHELL, small("const cp = require('node:child_process');\nconst path = require('node:path');\nfunction list(a, b) {\n  const deep = path.join(deep, 'x');\n  cp.exec('ls ' + a + deep + b);\n}\n", LISTED)],
  /* A path of the site is one to send a browser to, and no word for a shell. */
  'by its first signs a path of the site, in a shell': ['needs-validation from server.js:22', SHELL, handler(`${TO}  if (!to.startsWith('/') || to.startsWith('//') || to.startsWith('/\\\\')) ${NO}\n${command('to')}`)],
  /* Only a program that is started takes a dash first for one of its options. */
  'by a pattern that takes a dash first, in a statement': ['needs-validation, and no trace', SQL, handler(`${NAME}  if (!/^[a-z-]+$/.test(name)) ${NO}\n  res.json(await pool.execute("select * from t where n = '" + name + "'"));`)],
  /* A line's own rule names these too, and knows nothing of a request. */
  'decoded by a library, in a statement': ['confirmed from server.js:18', SQL, undone['decoded by a library'](USES.statement[1])],
  'decoded by a library, in a command': ['confirmed from server.js:18', SHELL, undone['decoded by a library'](USES.command[1])],
  'escaped, and decoded, in a command': ['confirmed from server.js:18', SHELL, undone['escaped, and decoded'](USES.command[1])],
  'decoded by what a library that is not known has, in a command': ['needs-validation from server.js:18', SHELL, undone['decoded by what a library that is not known has'](USES.command[1])],
  'letters and digits, decoded, in a statement': ['needs-validation from server.js:18', SQL, undone['letters and digits, decoded'](USES.statement[1])],
  'in a list that grows, in a command': ['needs-validation from server.js:18', SHELL, unproven['a list that grows'](USES.command[1])]
};

/* ---- The ways of a request to a sink ------------------------------------------------------------------- */

const SINKS = {
  filter: [FILTER, 'body', "const mongoose = require('mongoose');\nconst User = mongoose.model('User', new mongoose.Schema({ name: String, pass: String }));\n", v => `const found = await User.findOne({ name: ${v} });\n  res.json(found);`],
  file: [FILE, 'query', "const fs = require('node:fs');\nconst path = require('node:path');\nconst ROOT = '/srv/files';\n", v => `const full = path.join(ROOT, ${v});\n  const text = fs.readFileSync(full, 'utf8');\n  res.send(text);`],
  stream: [FILE, 'query', "const fs = require('node:fs');\nconst { resolve } = require('node:path');\nconst ROOT = '/srv/files';\n", v => `const full = resolve(ROOT, ${v});\n  fs.createReadStream(full).pipe(res);`],
  command: [SHELL, 'body', "const { exec } = require('node:child_process');\n", v => `const line = 'convert ' + ${v} + ' out.png';\n  exec(line, () => res.end());`],
  spawned: [SHELL, 'body', "const { spawn } = require('node:child_process');\n", v => `const child = spawn('tar', ['-tf', ${v}], { shell: true });\n  child.stdout.pipe(res);`],
  statement: [SQL, 'query', "const { Pool } = require('pg');\nconst pool = new Pool();\n", v => `const text = 'select * from users where name = \\'' + ${v} + '\\'';\n  const rows = await pool.query(text);\n  res.json(rows);`],
  address: [ADDRESS, 'query', '', v => `const target = ${v};\n  const answer = await fetch(target);\n  res.send(await answer.text());`],
  redirect: [REDIRECT, 'query', '', v => `const to = ${v};\n  res.redirect(to);`],
  page: [PAGE, 'query', '', v => `const page = '<h1>' + ${v} + '</h1>';\n  res.send(page);`]
};
/* How the field of a request is named at the sink: the lines before it, the expression, the handler's parameters and helpers. */
const FIELDS = {
  'as it is': part => ['', `req.${part}.name`],
  'under a name': part => [`const name = req.${part}.name;\n  `, 'name'],
  'taken apart': part => [`const { name } = req.${part};\n  `, 'name'],
  'under another name': part => [`const { name: wanted } = req.${part};\n  `, 'wanted'],
  'with a default': part => [`const { name = 'x' } = req.${part};\n  `, 'name'],
  'taken apart twice': part => [`const { ${part}: { name } } = req;\n  `, 'name'],
  'in two steps': part => [`const { ${part} } = req;\n  `, `${part}.name`],
  'taken apart in the parameters': part => ['', `${part}.name`, `{ ${part} }, res`],
  'taken apart twice in the parameters': part => ['', 'name', `{ ${part}: { name } }, res`],
  'by its key': part => ['', `req.${part}['name']`],
  'from the part under a name': part => [`const input = req.${part};\n  `, 'input.name'],
  'by a helper that is given the request': part => ['const name = readName(req);\n  ', 'name', 'req, res', `function readName(request) {\n  return request.${part}.name;\n}\n`],
  'by a helper that is given the part': part => [`const name = pick(req.${part}, 'name');\n  `, 'name', 'req, res', 'function pick(record, key) {\n  return record[key];\n}\n'],
  'after another use of the request': part => [`audit(req);\n  const name = req.${part}.name;\n  `, 'name', 'req, res', 'function audit(request) {\n  console.log(request.method);\n}\n'],
  'spread': part => [`const input = { ...req.${part} };\n  `, 'input.name'],
  'from what is left': part => [`const { page, ...input } = req.${part};\n  `, 'input.name'],
  'trimmed': part => [`const name = req.${part}.name.trim();\n  `, 'name'],
  'in a list': part => [`const parts = [req.${part}.name];\n  `, 'parts[0]']
};
const imported = text => text.replace(/const (\{[^}]+\}|\w+) = require\(('[^']+')\);/g, 'import $1 from $2;');
const server = (head, parameters, body, helpers = '') => `const express = require('express');\n${head}const app = express();\n${helpers}app.post('/items', async (${parameters}) => {\n  ${body}\n});\napp.listen(3000);\n`;
/* Where the handler stands. */
const HANDLERS = {
  'a router': (head, body) => `const express = require('express');\n${head}const router = express.Router();\nrouter.get('/items', async function (req, res) {\n  ${body}\n});\nmodule.exports = router;\n`,
  'a function with a name': (head, body) => `const express = require('express');\n${head}const app = express();\nasync function handler(req, res) {\n  ${body}\n}\napp.post('/items', handler);\n`,
  'a wrapper': (head, body) => `const express = require('express');\nconst asyncHandler = require('express-async-handler');\n${head}const app = express();\napp.post('/items', asyncHandler(async (req, res) => {\n  ${body}\n}));\n`,
  'after a middleware': (head, body) => `const express = require('express');\n${head}const app = express();\nconst signedIn = (q, s, next) => next();\napp.post('/items', signedIn, async (req, res) => {\n  ${body}\n});\n`,
  'made by a function': (head, body) => `const express = require('express');\n${head}const app = express();\nfunction makeHandler() {\n  return async (req, res) => {\n    ${body}\n  };\n}\napp.post('/items', makeHandler());\n`,
  'an ES module': (head, body) => `import express from 'express';\n${imported(head)}const app = express();\napp.post('/items', async (req, res) => {\n  ${body}\n});\nexport default app;\n`
};
/* The sink in another file than the route: the handler itself, or a function or a class that it calls. */
const APART = {
  'a controller': (head, body) => ({ 'far.js': `${head}exports.show = async (req, res) => {\n  ${body}\n};\n`, 'server.js': "const express = require('express');\nconst far = require('./far');\nconst app = express();\napp.post('/items', far.show);\n" }),
  'a controller, imported': (head, body) => ({ 'far.js': `${imported(head)}export const show = async (req, res) => {\n  ${body}\n};\n`, 'server.js': "import express from 'express';\nimport { show } from './far.js';\nconst app = express();\napp.post('/items', show);\n" })
};
const CALLED = {
  'a function': (head, body, part) => ({ 'far.js': `${head}async function run(name, res) {\n  ${body}\n}\nmodule.exports = { run };\n`, 'server.js': `const express = require('express');\nconst far = require('./far');\nconst app = express();\napp.post('/items', async (req, res) => {\n  const { name } = req.${part};\n  await far.run(name, res);\n});\n` }),
  'a function, imported': (head, body, part) => ({ 'far.js': `${imported(head)}export async function run(name, res) {\n  ${body}\n}\n`, 'server.js': `import express from 'express';\nimport { run } from './far.js';\nconst app = express();\napp.post('/items', async (req, res) => {\n  const { name } = req.${part};\n  await run(name, res);\n});\n` }),
  'a class': (head, body, part) => ({ 'far.js': `${head}class Far {\n  async run(name, res) {\n    ${body}\n  }\n}\nmodule.exports = Far;\n`, 'server.js': `const express = require('express');\nconst Far = require('./far');\nconst far = new Far();\nconst app = express();\napp.post('/items', async (req, res) => {\n  const { name } = req.${part};\n  await far.run(name, res);\n});\n` })
};
/* Every way to every sink: each has to be reported, in the file of the sink. */
const ways = () => Object.entries(SINKS).flatMap(([sink, [rule, part, head, use]]) => {
  const named = `const name = req.${part}.name;\n  ${use('name')}`;
  return [
    ...Object.entries(FIELDS).map(([how, of]) => { const [lines, value, parameters = 'req, res', helpers] = of(part); return [`${sink}, ${how}`, rule, 'server.js', { 'server.js': server(head, parameters, lines + use(value), helpers) }]; }),
    ...Object.entries(HANDLERS).map(([where, of]) => [`${sink}, ${where}`, rule, 'server.js', { 'server.js': of(head, named) }]),
    ...Object.entries(APART).map(([where, of]) => [`${sink}, ${where}`, rule, 'far.js', of(head, named)]),
    ...Object.entries(CALLED).map(([where, of]) => [`${sink}, ${where}`, rule, 'far.js', of(head, use('name'), part)])
  ];
});

module.exports = { weak, right, stillSaid, traces, ways };
