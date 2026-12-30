'use strict';

/*
 * Uranus 3.0.1: HYG-003 judges every manifest by its nearest lock or workspace root, HYG-009 knows more test layouts
 * and no longer counts markup as source, and a committed keystore or password database is a committed credential.
 */
const test = require('node:test');
const assert = require('node:assert');
const { analyse } = require('../apps/api/src/modules/uranus/index.ts');

const deps = JSON.stringify({ name: 'x', dependencies: { express: '^4.0.0' } });
const workspace = JSON.stringify({ name: 'root', private: true, workspaces: ['packages/*'] });
const code = count => Array.from({ length: count }, (_, i) => ({ path: `src/m${i}.py`, text: 'x = 1\n' }));
const hits = (files, rule) => analyse({ files, paths: files.map(file => file.path) }).findings
  .filter(finding => finding.rule === rule).map(finding => finding.path).sort();

test('HYG-003 judges each manifest by the nearest lock at or above it', () => {
  assert.deepEqual(hits([{ path: 'SOURCE/package-lock.json', text: '{}' }, { path: 'SOURCE/lib/package.json', text: deps }], 'HYG-003'), []);
  assert.deepEqual(hits([{ path: 'package-lock.json', text: '{}' }, { path: 'deep/x/package.json', text: deps }], 'HYG-003'), []);
  assert.deepEqual(hits([{ path: 'a/package.json', text: deps }, { path: 'a/yarn.lock', text: '' }, { path: 'b/package.json', text: deps }], 'HYG-003'), ['b/package.json']);
  assert.deepEqual(hits([{ path: 'a/package.json', text: deps }, { path: 'b/package.json', text: deps }], 'HYG-003'), ['a/package.json', 'b/package.json']);
});

test('HYG-003 asks an npm lock which directories it installs, and guesses for no other', () => {
  const npmLock = (...members) => JSON.stringify({ lockfileVersion: 3, packages: { '': { name: 'root' }, ...Object.fromEntries(members.map(dir => [`node_modules/${dir}`, { resolved: dir, link: true }])) } });
  const at = (lock, path, more = []) => hits([{ path: 'package-lock.json', text: lock }, { path, text: deps }, ...more], 'HYG-003');
  assert.deepEqual(at(npmLock('packages/p'), 'packages/p/package.json'), []);
  assert.deepEqual(at(npmLock('packages/p'), 'examples/demo/package.json'), ['examples/demo/package.json'], 'a project the root lock does not install has no lock');
  assert.deepEqual(at(npmLock(), 'examples/demo/package.json', [{ path: 'yarn.lock', text: '' }]), [], 'a second lock beside it may');
  assert.deepEqual(at(npmLock(), 'test/fixtures/app/package.json'), []);
  /* A lock known by its name alone, as one past the reading budget is. */
  assert.deepEqual(hits([{ path: 'package-lock.json' }, { path: 'examples/demo/package.json', text: deps }], 'HYG-003'), []);
  assert.deepEqual(hits([{ path: 'package.json', text: '{"scripts":{"x":"echo \\"workspaces\\": 1"},"dependencies":{"express":"1.0.0"}}' }, { path: 'a/package.json', text: deps }], 'HYG-003'),
    ['a/package.json', 'package.json'], 'the word in a script makes no workspace');
  const patterns = JSON.stringify({ workspaces: { packages: ['./libs/**', 'apps/web-*', '!apps/web-old'] } });
  assert.deepEqual(hits([{ path: 'package.json', text: patterns }, ...['libs/a/b', 'apps/web-shop', 'apps/web-old', 'tools/x'].map(dir => ({ path: `${dir}/package.json`, text: deps }))], 'HYG-003'),
    ['apps/web-old/package.json', 'package.json', 'tools/x/package.json'], 'members are reported once at the root, and what the patterns leave out at its own path');
});

test('HYG-003 takes no lock to cover what the manifest beside it does not name, and no manifest to hold the audit up', () => {
  const beside = (...more) => hits([{ path: 'services/package.json', text: deps }, { path: 'services/yarn.lock', text: '' }, { path: 'services/api/package.json', text: deps }, ...more], 'HYG-003');
  assert.deepEqual(beside(), ['services/api/package.json'], 'read, and no workspace');
  assert.deepEqual(beside({ path: 'services/pnpm-workspace.yaml', text: 'packages: ["*"]' }), []);
  const many = [{ path: 'package.json', text: JSON.stringify({ workspaces: Array.from({ length: 120_000 }, () => 'b') }) },
    ...Array.from({ length: 500 }, (_, i) => ({ path: `p/${i}/package.json`, text: deps }))];
  const from = performance.now();
  assert.equal(hits(many, 'HYG-003').length, 500);
  assert.ok(performance.now() - from < 10_000, `${Math.round(performance.now() - from)} ms`);
});

test('HYG-003 reports an unlocked workspace once, at its root', () => {
  const members = [{ path: 'packages/p/package.json', text: deps }, { path: 'packages/q/package.json', text: deps }];
  assert.deepEqual(hits([{ path: 'package.json', text: workspace }, ...members], 'HYG-003'), ['package.json']);
  assert.deepEqual(hits([{ path: 'package.json', text: workspace }, { path: 'pnpm-lock.yaml', text: '' }, ...members], 'HYG-003'), []);
  assert.deepEqual(hits([{ path: 'web/pnpm-workspace.yaml', text: 'packages: ["*"]' }, { path: 'web/app/package.json', text: deps }], 'HYG-003'), ['web/pnpm-workspace.yaml']);
});

test('HYG-009 recognises tests.py, *.Tests projects, Rust inline tests and testing/ directories', () => {
  assert.deepEqual(hits(code(6), 'HYG-009'), [null]);
  for (const evidence of [
    { path: 'app/tests.py', text: 'def test_x(): pass\n' },
    { path: 'src/Api.Tests/UnitTest1.cs', text: 'class T {}\n' },
    { path: 'Api.Tests.csproj', text: '<Project />\n' },
    { path: 'src/lib.rs', text: 'pub fn f() {}\n#[cfg(test)]\nmod tests {}\n' },
    { path: 'pkg/testing/helpers.go', text: 'package testing\n' }
  ]) assert.deepEqual(hits([...code(6), evidence], 'HYG-009'), [], evidence.path);
  assert.deepEqual(hits([...code(6), { path: 'src/Api.Testsuite/Foo.cs', text: 'class F {}\n' }], 'HYG-009'), [null]);
});

test('a proven guard or sandbox lowers a finding, and nothing less does', () => {
  for (const { id, kind, rule, files, now } of require('./helpers/uranus-candidate-cases.js')) {
    const found = analyse({ files, paths: files.map(file => file.path) }).findings.filter(finding => finding.rule === rule);
    assert.deepEqual(found.map(finding => finding.severity), kind === 'false-positive' ? now : ['serious'], id);
    if (kind === 'false-positive') assert.ok(found.every(finding => finding.verdict === 'needs-validation'), `${id}: what is left is a check to make, never confirmed`);
  }
  /* One finding stands for a line: the page's own markup speaks for it, not the frame beside it. */
  const text = ["const frame = document.createElement('iframe');", "frame.sandbox = '';", 'export function preview(html, render) {',
    '  frame.srcdoc = location.hash; document.body.innerHTML = render(html);', '}'].join('\n');
  assert.deepEqual(analyse({ files: [{ path: 'web/preview.js', text }] }).findings.filter(finding => finding.rule === 'SEC-002').map(({ line, severity }) => [line, severity]), [[4, 'serious']]);
});

test('a waiver is read as before, and in a time its line cannot set', () => {
  const { suppression } = require('../apps/api/src/modules/uranus/domain/audit-text.ts');
  const waived = note => suppression(['one', `two // ${note}`, 'three'], 2, 'SEC-010');
  assert.deepEqual(waived('nv-audit-ignore SEC-010 -- a sandboxed console'), { reason: 'a sandboxed console', line: 2 });
  assert.deepEqual(waived('nv-audit-ignore SEC-005 , SEC-010: both */'), { reason: 'both', line: 2 });
  assert.deepEqual(suppression(['// nv-audit-ignore SEC-010', 'two'], 2, 'SEC-010'), { reason: null, line: 1 }, 'on the line above');
  for (const spelling of ['nv-audit-ignore SEC-010', 'nv-audit-ignore SEC-010 -->', 'nv-audit-ignore   SEC-010   ']) assert.deepEqual(waived(spelling), { reason: null, line: 2 }, spelling);
  for (const other of ['nv-audit-ignore', 'nv-audit-ignore SEC-0101', 'nv-audit-ignore SEC-010 because', 'nv-audit-ignore SEC-010:', 'nv-audit-ignore SEC-010 --','nv-audit-ignore SEC-011 -- another', `nv-audit-ignore SEC-010 -- ${'x'.repeat(201)}`, 'nv-audit-ignore SEC-010 -- a * b']) {
    assert.equal(waived(other), null, other);
  }
  const from = performance.now();
  assert.equal(waived(`nv-audit-ignore SEC-010:${' '.repeat(100_000)}*x`), null);
  /* Of many notes on a line, the first that is one counts: with what follows it, its reason is 161 signs long. */
  const many = 'nv-audit-ignore SEC-010:               x';
  assert.deepEqual([8, 5_000].map(times => waived(many.repeat(times))?.reason.length), [161, 161]);
  assert.deepEqual(waived('nv-audit-ignore SEC-010 because nv-audit-ignore SEC-010 -- a demo'), { reason: 'a demo', line: 2 }, 'one that is none, and one that is');
  assert.ok(performance.now() - from < 1_000, `${Math.round(performance.now() - from)} ms`);
});

test('a requirements file with Windows line ends is read without its comments', () => {
  const { requirementsPackages } = require('../apps/api/src/modules/uranus/domain/dependencies.ts');
  assert.deepEqual(requirementsPackages({ path: 'requirements.txt', base: 'requirements.txt', text: 'flask==2.0.1 # the web server\r\nrequests==2.31.0\r\n' }).map(({ name, spec, line }) => [name, spec, line]),
    [['flask', '==2.0.1', 1], ['requests', '==2.31.0', 2]]);
});

test('HYG-009 does not count markup as source', () => {
  const site = [...Array.from({ length: 6 }, (_, i) => ({ path: `site/p${i}.html`, text: '<p>x</p>\n' })), { path: 'site/a.js', text: 'let a = 1;\n' }];
  assert.deepEqual(hits(site, 'HYG-009'), []);
});

test('a committed keystore or password database is a committed credential, never read', () => {
  const files = [{ path: 'android/app/release.jks' }, { path: 'vault/team.kdbx' }, { path: 'Signing/Release.KEYSTORE' },
    { path: 'test/fixtures/client.p12' }, { path: 'node_modules/pkg/key.pfx' }, { path: 'src/fixtures/a.jks' }];
  const found = analyse({ files, paths: files.map(file => file.path) }).findings.filter(finding => finding.rule === 'SCR-001');
  assert.deepEqual(found.map(finding => finding.path).sort(), ['Signing/Release.KEYSTORE', 'android/app/release.jks', 'vault/team.kdbx']);
  assert.ok(found.every(finding => finding.line === null && finding.severity === 'serious' && finding.verdict === 'needs-validation'));
  assert.ok(found.every(finding => /identified by its extension and not opened/.test(finding.blocker)), 'and says so');
  assert.deepEqual(found.map(finding => finding.detail.credential).sort(),
    ['Keystore file (PKCS#12, Java or BouncyCastle)', 'Keystore file (PKCS#12, Java or BouncyCastle)', 'Password database (KeePass)']);
});
