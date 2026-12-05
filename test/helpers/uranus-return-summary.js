'use strict';
const assert = require('node:assert/strict');

// Public worker inputs. Inserting an empty statement leaves return lines and
// JavaScript behavior intact while making the generic body reader own the call.
function fixture(name, explicitBody = false) {
  const prefix = explicitBody ? '; ' : '';
  const fn = (header, body) => header + ' { ' + prefix + body + ' }';
  if (name === 'capacity' || name === 'cold') {
    const modules = [];
    for (let page = 0; page < 13; page++) {
      const lines = ['const title = location.hash;'];
      for (let i = 0; i < 20; i++) {
        const id = 'project' + i;
        lines.push(fn('function ' + id + '(value)', 'return value;'));
        lines.push('document.body.innerHTML = ' + id + '(' + (i % 2 ? '"fixed"' : 'title') + ');');
        if (name === 'capacity') lines.push('document.body.innerHTML = ' + id + '(' + (i % 2 ? 'title' : '"fixed"') + ');');
      }
      modules.push({path: 'cap' + page + '.ts', text: 'export {};\n' + lines.join('\n')});
    }
    return modules;
  }
  let format = fn('export function select(card, wide)', 'return wide ? card.long : card.short;');
  let present = fn('export function present(card, wide)', 'return select(card, wide);');
  let wait = '';
  if (name === 'async') {
    format = fn('export async function select(card, wide)', 'return wide ? card.long : card.short;');
    wait = 'await ';
  }
  if (name === 'capture') {
    present = 'export function present(card, wide) { const captured = card.short; ' +
      fn('function local(row, flag)', 'return flag ? row.long : captured;') + ' return local(card, wide); }';
  }
  if (name === 'write') format = 'export function select(card, wide) { wide = false; return wide ? card.long : card.short; }';
  if (name === 'opaque') format = fn('export function select(card, wide)', 'return wide ? foreign(card.long) : card.short;');
  if (name === 'reject') {
    format = 'export async function select(card, wide) { try { return card.long; } finally { throw 1; } }';
    wait = 'await ';
  }
  if (name === 'swapped') format = fn('export function select(card, wide)', 'return wide ? card.short : card.long;');
  const count = name === 'repeated' ? 12 : 1;
  const files = [{path: 'format.ts', text: format + '\n' + present}];
  for (let i = 0; i < count; i++) files.push({path: 'views/page' + i + '.ts', text: [
    'import {present} from "../format.js";', 'export async function paint(show) {',
    'const headline = location.hash;', 'const subtitle = document.referrer;',
    'const card = {long:headline, short:subtitle};',
    'document.body.innerHTML = ' + wait + 'present(card, true);',
    'document.body.innerHTML = ' + wait + 'present(card, false);',
    'document.body.innerHTML = ' + wait + 'present({long:"fixed", short:subtitle}, true);',
    'document.body.innerHTML = ' + wait + 'present(card, show);', '}'].join('\n')});
  return files;
}
const names = ['repeated', 'capture', 'async', 'write', 'swapped', 'opaque', 'reject'];
function validate(analyse) {
  for (const name of names) {
    const run = generic => analyse({files: fixture(name, generic)});
    const a = run(false), b = run(true);
    const hits = result => result.findings.filter(f => f.rule === 'SEC-002');
    assert.deepEqual(hits(a), hits(b), name + ' differs from generic evaluation');
    const left = a.engine.traced.semantic, right = b.engine.traced.semantic;
    for (const k of ['complete', 'unresolvedOperations', 'unresolvedImports', 'skippedFiles', 'truncatedFiles'])
      assert.equal(left[k], right[k], name + ' coverage ' + k);
    verify(hits(a), left, name);
  }
}
function verify(hits, semantic, name) {
  if (name === 'capacity' || name === 'cold') {
    for (const file of fixture(name)) {
      const sites = hits.filter(f => f.path === file.path);
      assert.equal(sites.length, name === 'cold' ? 10 : 20);
      for (const f of sites) {
        assert.equal(f.verdict, 'confirmed');
        assert.equal(f.trace[0].line, 2);
        if (name === 'cold') assert.equal(f.line % 4, 0);
        else assert([2, 4].includes(f.line % 6));
      }
    }
    assert.equal(semantic.complete, true);
    return;
  }
  for (const row of fixture(name).slice(1)) {
    const at = line => hits.find(f => f.path === row.path && f.line === line);
    const witness = (line, input) => {
      const f = at(line);
      assert.equal(f?.verdict, 'confirmed', name + ' line ' + line);
      assert.deepEqual([f.trace[0].path, f.trace[0].line], [row.path, input], name + ' provenance');
    };
    if (name === 'reject') {
      assert(!hits.some(f => f.verdict === 'confirmed'));
      assert.equal(semantic.complete, false);
    } else if (name === 'write') {
      // The generic guard reader declines a parameter with a recorded write.
      assert.equal(hits.length, 4);
      assert(hits.every(f => f.verdict === 'needs-validation'));
    } else if (name === 'opaque') {
      assert.equal(at(6)?.verdict, 'needs-validation');
      witness(7, 4);
    } else {
      witness(6, name === 'swapped' ? 4 : 3);
      witness(7, name === 'swapped' ? 3 : 4);
      if (name === 'swapped') witness(8, 4);
      else assert.equal(at(8), undefined, name + ' fixed field');
      assert.equal(at(9)?.verdict, 'needs-validation');
    }
  }
}
module.exports = { fixture, names, validate, verify };
