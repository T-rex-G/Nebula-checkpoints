'use strict';

/*
 * A name is asked for in a list of the program, and then goes into a statement. That is a proof only where the list stays as
 * it was written. `grows`: something puts what a caller sends into it, in each way of doing that, so the statement stays
 * reported. `stays`: the list is only read.
 */
const STATEMENT = "  const rows = await pool.query(\"select * from t where n = '\" + name + \"'\");\n  res.json(rows);\n";
const server = (before, routes) => ({ 'server.js': `const express = require('express');
const _ = require('lodash');
const { Pool } = require('pg');
const pool = new Pool();
const LIST = ['a', 'b'];
${before}
const app = express();
app.use(express.json());
${routes}
app.post('/items', async (req, res) => {
  const name = req.body.name;
  if (!LIST.includes(name)) return res.end();
${STATEMENT}});
` });
const route = body => `app.post('/names', (req, res) => { ${body} res.end(); });`;

const NAMES = "const NAMES = new Set(['a']);\nmodule.exports = { NAMES };\n";
const shared = (taken, names, other) => ({
  'server.js': `const express = require('express');\nconst { Pool } = require('pg');\nconst pool = new Pool();\n${taken}\nconst app = express();\napp.post('/items', async (req, res) => {\n  const name = req.body.name;\n  if (!NAMES.has(name)) return res.end();\n${STATEMENT}});\n`,
  'names.js': names,
  'other.js': other
});
const required = other => shared("const { NAMES } = require('./names');", NAMES, other);

const grows = {
  'pushed': server('', route('LIST.push(req.body.v);')),
  'under another name': server('const known = LIST;', route('known.push(req.body.v);')),
  'by a function that is given it': server('function add(list, v) { list.push(v); }', route('add(LIST, req.body.v);')),
  'by an arrow that is given it': server('const add = (list, v) => { list.push(v); };', route('add(LIST, req.body.v);')),
  'as a part of an object': server('const store = { list: LIST };', route('store.list.push(req.body.v);')),
  'as a part that an object gets': server('const store = {}; store.list = LIST;', route('store.list.push(req.body.v);')),
  'by the text of a key': server('', route("LIST['push'](req.body.v);")),
  'by apply': server('', route('LIST.push.apply(LIST, req.body.v);')),
  'by the prototype': server('', route('Array.prototype.push.call(LIST, req.body.v);')),
  'as what each is handed to': server('', route('req.body.v.forEach(LIST.push, LIST);')),
  'by a bound method': server('const add = LIST.push.bind(LIST);', route('add(req.body.v);')),
  'by an index': server('', route('LIST[LIST.length] = req.body.v;')),
  'taken apart': server('const [first, ...others] = [LIST];', route('first.push(req.body.v);')),
  'as what the file exports': server('exports.LIST = LIST;', route('exports.LIST.push(req.body.v);')),
  'as a field of a class': server('', `class A { constructor() { this.list = LIST; } add(v) { this.list.push(v); } }\nconst a = new A();\n${route('a.add(req.body.v);')}`),
  'by a library': server('', route('_.assign(LIST, req.body.v);')),
  'by a merge': server('', route('_.merge(LIST, req.body);')),
  'as what a function gives': server('const list = () => LIST;', route('list().push(req.body.v);')),
  'as what a parameter is without a value': server('function add(v, list = LIST) { list.push(v); }', route('add(req.body.v);')),
  'in another file, by its name': required("const { NAMES } = require('./names');\nexports.allow = (req, res) => { NAMES.add(req.body.name); res.end(); };\n"),
  'in another file, by the whole of it': required("const names = require('./names');\nexports.allow = (req, res) => { names.NAMES.add(req.body.name); res.end(); };\n"),
  'in another file, at once': required("exports.allow = (req, res) => { require('./names').NAMES.add(req.body.name); res.end(); };\n"),
  'in another file, under another name': required("const { NAMES: known } = require('./names');\nexports.allow = (req, res) => { known.add(req.body.name); res.end(); };\n"),
  'in its own file, by a function that it exports': shared("const { NAMES } = require('./names');", "const NAMES = new Set(['a']);\nfunction allow(v) { NAMES.add(v); }\nmodule.exports = { NAMES, allow };\n",
    "const { allow } = require('./names');\nexports.allow = (req, res) => { allow(req.body.name); res.end(); };\n"),
  'in its own file, by what it exports': shared("const { NAMES } = require('./names');", "exports.NAMES = new Set(['a']);\nexports.allow = v => { exports.NAMES.add(v); };\n",
    "const { allow } = require('./names');\nexports.allow = (req, res) => { allow(req.body.name); res.end(); };\n"),
  'and is asked by the whole of its file': { ...shared("const names = require('./names');", "module.exports.NAMES = new Set(['a']);\nmodule.exports.allow = v => { module.exports.NAMES.add(v); };\n", ''),
    'server.js': shared("const names = require('./names');", '', '')['server.js'].replace('NAMES.has(', 'names.NAMES.has(') },
  'in a file that no request reaches': required("const { NAMES } = require('./names');\nexports.load = rows => { for (const row of rows) NAMES.add(row.name); };\n"),
  'in another module, by a namespace': shared("import { NAMES } from './names.js';", "export const NAMES = new Set(['a']);\n", "import * as names from './names.js';\nexport const allow = (req, res) => { names.NAMES.add(req.body.name); res.end(); };\n"),
  'by a name from a file that is not here': required("const { NAMES } = require('./gone');\nexports.allow = (req, res) => { NAMES.add(req.body.name); res.end(); };\n"),
  'by a function of another file that is given it': {
    ...required("const { NAMES } = require('./names');\nconst { allow } = require('./allow');\nexports.allow = (req, res) => { allow(NAMES, req.body.name); res.end(); };\n"), 'allow.js': 'exports.allow = (names, name) => { names.add(name); };\n'
  }
};
/* The same program, that asks for a name in what `list` stands for. */
const asking = (list, before, at = 'server.js') => ({ [at]: server(before, '')['server.js'].replace('LIST.includes(', `${list}.includes(`) });
const asked = taken => shared(taken, '', '')['server.js'].replace('NAMES.has(', 'names.isKnown(');
const stays = {
  'asked for under five names': asking('five', 'const one = LIST; const two = one; const three = two; const four = three; const five = four;'),
  'counted under another name': server('const known = LIST;\nconsole.log(known.length);', ''),
  'counted by a type': asking('LIST', 'console.log((LIST as string[]).length);', 'server.ts'),
  'counted by what it satisfies': asking('LIST', 'console.log((LIST satisfies string[]).length);', 'server.ts'),
  'counted, and surely there': asking('LIST', 'console.log(LIST!.length);', 'server.ts'),
  'written where it is exported': shared("const { NAMES } = require('./names');", "module.exports = { NAMES: new Set(['a']) };\n", ''),
  'asked by the whole of its file': { ...required(''), 'server.js': shared("const names = require('./names');", '', '')['server.js'].replace('NAMES.has(', 'names.NAMES.has(') },
  'asked by a function of its file': { 'server.js': asked("const names = require('./names');"), 'names.js': "const NAMES = new Set(['a']);\nexports.isKnown = name => NAMES.has(name);\n" },
  'asked by a function of its module': { 'server.js': asked("import * as names from './names.js';"), 'names.js': "const NAMES = new Set(['a']);\nexport const isKnown = name => NAMES.has(name);\n" },
  'given another constant': server('', route("LIST.push('c');")),
  'given to a function of another file that only reads it': { ...shared("const { NAMES } = require('./names');\nconst { count } = require('./count');\nconsole.log(count(NAMES));", NAMES, ''), 'count.js': 'exports.count = names => names.size;\n' },
  'answered with': server('', "app.get('/names', (req, res) => { res.json(LIST); });"),
  'read by a function that is given it': server('function isIn(v, list) { return list.includes(v); }', "app.get('/is', (req, res) => { res.json(isIn(req.query.v, LIST)); });"),
  'spread into another': server("const more = [...LIST, 'c'];", ''),
  'exported': server('module.exports = { LIST };', ''),
  'logged': server('console.log(LIST, LIST.length, LIST.join());', ''),
  'given to a schema': server('', "const Joi = require('joi'); const s = Joi.string().valid(...LIST); const z = require('zod').z.enum(LIST);"),
  'walked': server('for (const n of LIST) console.log(n); LIST.forEach(n => console.log(n));', ''),
  'sorted in place': server('', route('LIST.sort();')),
  'taken by another file that only reads it': required("const { NAMES } = require('./names');\nexports.has = v => NAMES.has(v);\n")
};

/*
 * What is put in decides, and not that something is: each way of it once by what a caller sends, once by a constant and once by
 * what a test has found. [what stands at the top, among the routes, what puts X in, how it is asked]
 */
const RECORD = 'const MAP = { a: 1 };';
const fillings = {
  'put first': ['', '', 'LIST.unshift(X);', 'LIST.includes('],
  'put between': ['', '', 'LIST.splice(0, 0, X);', 'LIST.includes('],
  'put in a place': ['', '', 'LIST[0] = X;', 'LIST.includes('],
  'put in by a loop': ['', '', 'for (const one of [X]) LIST.push(one);', 'LIST.includes('],
  'put in one by one': ['', '', '[X].forEach(one => LIST.push(one));', 'LIST.includes('],
  'put in by a function that has it': ['const allow = one => { if (!LIST.includes(one)) LIST.push(one); };', '', 'allow(X);', 'LIST.includes('],
  'a set of the list': ['const SET = new Set(LIST);', '', 'SET.add(X);', 'SET.has('],
  'a map': ["const MAP = new Map([['a', 1]]);", '', 'MAP.set(X, 1);', 'MAP.has('],
  'a record': [RECORD, '', 'MAP[X] = 1;', 'Object.hasOwn(MAP, '],
  'a record, by a function of the language': [RECORD, '', 'Object.assign(MAP, { [X]: 1 });', 'Object.keys(MAP).includes('],
  'a list that is given again': ["let names = ['a'];", '', 'names = [...names, X];', 'names.includes('],
  'a list that is joined with more': ["let names = ['a'];", '', 'names = names.concat(X);', 'names.includes('],
  'a field': ["const config = { names: ['a'] };", '', 'config.names.push(X);', 'config.names.includes('],
  'a field that is taken out': ["const config = { names: ['a'] };\nconst { names } = config;", '', 'config.names.push(X);', 'names.includes('],
  'what the program has in common': ['', "app.locals.names = ['a'];", 'req.app.locals.names.push(X);', 'req.app.locals.names.includes('],
  'what a session has': ['', "app.use((req, res, next) => { req.session.names = req.session.names || ['a']; next(); });", 'req.session.names.push(X);', 'req.session.names.includes('],
  'records': ["const RECORDS = [{ id: 'a' }];", '', 'RECORDS.push({ id: X });', 'RECORDS.some(one => one.id === '],
  'records, one looked for': ["const RECORDS = [{ id: 'a' }];", '', 'RECORDS.push({ id: X });', 'RECORDS.find(one => one.id === ']
};
const filled = ([before, routes, put, ask], what, first = '') => ({ 'server.js': server(`const KINDS = ['c', 'd'];\n${before}`, `${routes}\n${route(`${first}${put.replace('X', what)}`)}`)['server.js'].replace('LIST.includes(name)', `${ask}name)`) });
Object.entries(fillings).forEach(([id, how]) => {
  grows[`${id}: what is sent`] = filled(how, 'req.body.v');
  stays[`${id}: a constant`] = filled(how, "'c'");
  stays[`${id}: what a test has found`] = filled(how, 'v', 'const { v } = req.body; if (!KINDS.includes(v)) return res.end(); ');
});
/* The list is known by functions of its own file alone, one that asks for a name and one that adds one. */
const kept = what => ({
  'server.js': `${asked("const names = require('./names');")}app.post('/names', (req, res) => { names.allow(${what}); res.end(); });\n`,
  'names.js': "const NAMES = new Set(['a']);\nexports.isKnown = name => NAMES.has(name);\nexports.allow = name => { NAMES.add(name); };\n"
});
const [KIND, IDS] = ["const KINDS = ['c', 'd'];", "const RECORDS = [{ id: 'a' }];"];
const some = (before, body) => ({ 'server.js': server(before, route(body))['server.js'].replace('LIST.includes(name)', 'RECORDS.some(one => one.id === name)') });
Object.assign(grows, {
  'asked and added to by functions of its file: what is sent': kept('req.body.v'),
  'a field of a record is given what is sent': some(IDS, 'RECORDS[0].id = req.body.v;'),
  'by a name that is given what is sent': server("let extra = 'c';", route('extra = req.body.v; LIST.push(extra);')),
  'by what is left of a list that is sent, whatever it is': server(KIND, route('LIST.push(...req.body.v.filter(one => one.length > 1));'))
});
Object.assign(stays, {
  'asked and added to by functions of its file: a constant': kept("'c'"),
  'given another value under a key that is there': { 'server.js': server(RECORD, route('MAP.a = req.body.v;'))['server.js'].replace('LIST.includes(name)', 'Object.hasOwn(MAP, name)') },
  'given what is left of a list that is sent, where a test has found it': server(KIND, route('LIST.push(...req.body.v.filter(one => KINDS.includes(one)));')),
  'given one of another list, taken apart': server(KIND, route('const [first] = KINDS; LIST.push(first);')),
  'given a constant, taken out beside what is sent': server('', route("const { c } = { c: 'c', d: req.body.d }; LIST.push(c);")),
  'given the keys of a map': server("const MORE = { c: process.env.C, d: process.env.D };", route('LIST.push(...Object.keys(MORE));'))
});
/* A list that only its class can change: it is no proof once the class puts in what is sent. */
grows['a list of a class: what is sent'] = filled(["class Names { constructor() { this.all = ['a']; } add(one) { this.all.push(one); } has(one) { return this.all.includes(one); } }\nconst names = new Names();", '', 'names.add(X);', 'names.has('], 'req.body.v');

module.exports = { grows, stays };
