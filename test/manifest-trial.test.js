'use strict';
/*
 * A manifest that the pinned engine would take hours over does not hold the thread that reads it (manifest-trial.ts). It is
 * tried on the analysis thread, and held back when it does not come back; what else the repository has is read as before,
 * and the scan says that one file was too slow to read and that its inventory is not whole.
 *
 * 3.0.0 took hours over the texts here, and 3.3.0 reads them at once. The trial stays for the ones that nobody has found:
 * so a real thread that never answers stands for the engine wherever it is given one of them.
 */
const assert = require('node:assert/strict');
const { Worker } = require('node:worker_threads');
const { TRIAL, mayBeSlow, triedFirst } = require('../apps/api/src/modules/uranus/application/manifest-trial.ts');
const { coverageOf, notGiven, runOnce } = require('../apps/api/src/modules/uranus/application/scan-worker.ts');
const { BUDGET } = require('../apps/api/src/modules/uranus/application/audit-worker.ts');

const COMMIT = 'c'.repeat(40);
const blanks = ' '.repeat(20_000);
/* Four properties that name one another: 4,000 characters that stand for a text longer than any string. */
const grown = name => `\${${name}}`.repeat(200);
const growing = `<project><properties><a>${grown('b')}</a><b>${grown('c')}</b><c>${grown('d')}</c><d>${'x'.repeat(800)}</d></properties><dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId><version>\${a}</version></dependency></dependencies></project>`;
const dependency = n => `<dependency><groupId>org.example</groupId><artifactId>part-${n}</artifactId><version>1.${n}.0</version></dependency>`;
const pomOf = count => `<project><dependencies>\n${Array.from({ length: count }, (_, n) => dependency(n)).join('\n')}\n</dependencies></project>`;

const unended = `<project><version>${blanks}`;
const twice = `group ${blanks}x`;
/* What the thread does not come back from, by the kind of file it is read as. */
const HANGS = [['pom.xml', unended], ['pom.xml', growing], ['Gemfile', twice]];
class Stuck extends Worker {
  constructor(file, options) {
    const isStuck = options.workerData.files.some(({ path, text }) => HANGS.some(([name, one]) => path.endsWith(name) && text === one));
    super(...(isStuck ? ['for (;;);', { eval: true, resourceLimits: options.resourceLimits, env: {} }] : [file, options]));
  }
}

/* A reader over files, as the broker's: a tree of blob ids, and each blob's text. Files with one text share its id. */
function readerOf(files) {
  const texts = [...new Set(files.map(({ text }) => text))];
  const shaOf = text => (texts.indexOf(text) + 1).toString(16).padStart(40, '0');
  return {
    shaOf,
    reader: {
      marker: 'kept',
      resolveCommit: async () => ({ ref: 'main', commitSha: COMMIT }),
      readTree: async () => ({ entries: files.map(({ path, text }) => ({ path, sha: shaOf(text), size: Buffer.byteLength(text) })), skipped: [], truncated: false }),
      readBlob: async ({ sha }) => ({ text: texts[Number.parseInt(sha, 16) - 1] })
    }
  };
}
async function handedOn(files, options) {
  const { reader, shaOf } = readerOf(files);
  const tried = triedFirst(reader, { spawn: Stuck, ...options });
  assert.equal(tried.reader.marker, 'kept', 'what else the reader has stays');
  await tried.reader.readTree({});
  const texts = await Promise.all(files.map(({ text }) => tried.reader.readBlob({ sha: shaOf(text) })));
  return { given: files.filter((_, at) => typeof texts[at].text === 'string').map(({ path }) => path), held: tried.held.count };
}

async function main() {
  /* ---- What has a sign ------------------------------------------------------------------------------------- */
  const signs = [
    ['pom.xml', `<project><version>${blanks}`, true], ['pom.xml', growing, true], ['pom.xml', pomOf(3), false], ['a/pom.xml', pomOf(400), true],
    ['pom.xml', '<project><properties><a>${b}</a><b>1</b></properties></project>', false], ['Gemfile', `group ${'\n'.repeat(64)}x`, true], ['Gemfile', "gem 'rack'\n", false],
    ['Dockerfile', `FROM ${blanks}x`, true], ['a.csproj', `<Version>${'\t'.repeat(64)}`, true], ['pyproject.toml', '"a",\n'.repeat(5000), true],
    /* No reader of these goes over the whole text at once: a lockfile, a program, a page. */
    ['package-lock.json', blanks, false], ['src/a.js', blanks, false], ['README.md', blanks, false]
  ];
  for (const [path, text, expected] of signs) assert.equal(mayBeSlow({ path, text }), expected, `${path}: ${text.slice(0, 40)}`);

  /* ---- What comes back, and what does not ------------------------------------------------------------------ */
  const slow = { path: 'pom.xml', text: unended };
  const large = Array.from({ length: 12 }, (_, n) => ({ path: `m${n}/pom.xml`, text: pomOf(300 + n) }));
  const from = performance.now();
  const mixed = await handedOn([slow, ...large, { path: 'b/pom.xml', text: growing }, { path: 'src/a.js', text: 'export {};\n' }]);
  assert.deepEqual(mixed, { given: [...large.map(({ path }) => path), 'src/a.js'], held: 2 }, 'the two that do not end, and nothing beside them');
  assert.ok(performance.now() - from < TRIAL.allMs + 10_000, `${Math.round(performance.now() - from)} ms`);
  /* The engine itself comes back from every one of them. */
  const known = HANGS.map(([path, text], n) => ({ path: `k${n}/${path}`, text }));
  assert.deepEqual(await handedOn(known, { spawn: Worker }), { given: known.map(({ path }) => path), held: 0 });
  /* One text under many paths is tried once, and counted wherever it stands. */
  const same = [slow, { path: 'a/pom.xml', text: slow.text }, { path: 'c/pom.xml', text: slow.text }];
  const short = { ...TRIAL, onceMs: 1000 };
  let threads = 0;
  class Counted extends Stuck { constructor(...given) { super(...given); threads += 1; } }
  assert.deepEqual([await handedOn(same, { limits: short, spawn: Counted }), threads], [{ given: [], held: 3 }, 2], 'one thread, and the one that the engine starts after it and ends at once');
  /* As each of the kinds that it stands for: only one of the two readers is slow over this. */
  for (const paths of [['Gemfile', 'packages.config'], ['packages.config', 'Gemfile']]) {
    assert.equal((await handedOn(paths.map(path => ({ path, text: twice })), { limits: short })).held, 2, paths.join());
  }

  /* ---- Bounds ---------------------------------------------------------------------------------------------- */
  /* Past the time of all trials, one with a sign is held back untried, however well it is; what has none is read. */
  let clock = 0;
  const spent = await handedOn([slow, ...large.slice(0, 2), { path: 'Gemfile', text: "gem 'rack'\n" }], { limits: { onceMs: 1000, allMs: 5, atOnce: 1 }, now: () => { clock += 10; return clock; } });
  assert.deepEqual(spent, { given: ['Gemfile'], held: 3 });
  /* A reading that is called off ends as one, not as a manifest that is slow. */
  const stop = new AbortController();
  const stopped = handedOn([slow], { signal: stop.signal });
  setTimeout(() => stop.abort(), 200);
  await assert.rejects(stopped, error => stop.signal.aborted && !/thread|limit/i.test(error.name));
  /* A thread that cannot be started reads nothing: held back, and said. */
  assert.deepEqual(await handedOn(large.slice(0, 1), { spawn: class { constructor() { throw new Error('no thread'); } } }), { given: [], held: 1 });

  /* ---- What the scan says ---------------------------------------------------------------------------------- */
  const audit = { findings: [], coverage: { read: 5, unreadable: 3, skipped: { budget: 1 }, complete: false } };
  assert.deepEqual(notGiven(audit, { time_budget: 1, slow_to_read: 2 }).coverage, { read: 5, unreadable: 0, skipped: { budget: 1, time_budget: 1, slow_to_read: 2 }, complete: false });
  assert.equal(notGiven(audit, { time_budget: 0, slow_to_read: 0 }), audit, 'nothing left out: the audit as it was');
  assert.deepEqual(coverageOf(notGiven(audit, { slow_to_read: 1 }), {}).limits, ['skipped_budget', 'skipped_slow_to_read', 'unreadable_files', 'dependency_advisories_not_checked']);

  const files = [slow, { path: 'package.json', text: '{"name":"a","version":"1.0.0","dependencies":{"left-pad":"1.3.0"}}\n' }, { path: 'src/run.js', text: "const { exec } = require('child_process');\nmodule.exports = (req, res) => exec(`ls ${req.query.dir}`, () => res.end());\n" }];
  const { reader, shaOf } = readerOf(files);
  const calls = [];
  const broker = {
    async call(method, path, lease, body) {
      calls.push({ path, body });
      if (path.endsWith('/claim')) return { status: 200, body: { scanId: 's1', leaseToken: 'lease-token-0123456789abcdef0123456789', commit: COMMIT, budget: { files: 100, bytes: 1_048_576, seconds: 600, attempts: 3 } } };
      if (path.endsWith('/tree')) return { status: 200, body: await reader.readTree() };
      const [, sha] = /\/blob\/([0-9a-f]{40})$/.exec(path) ?? [];
      return { status: 200, body: sha ? await reader.readBlob({ sha }) : {} };
    }
  };
  assert.equal(await runOnce({ broker, worker: 'test', log: () => {}, thread: { spawn: Stuck } }), 'published');
  const { findings, coverage } = calls.find(({ path }) => path.endsWith('/publish')).body;
  assert.deepEqual([coverage.complete, coverage.inventoryComplete, coverage.unreadable, coverage.skipped], [false, false, 0, { slow_to_read: 1 }]);
  assert.ok(coverage.limits.includes('skipped_slow_to_read'));
  assert.ok(findings.some(({ path, ruleId }) => path === 'src/run.js' && ruleId === 'SEC-011'), 'the rest of the repository is checked');
  const { components } = calls.find(({ path }) => path.endsWith('/components')).body;
  assert.deepEqual(components.map(({ name }) => name), ['left-pad']);
  assert.ok(calls.some(({ path }) => path.endsWith(`/blob/${shaOf(slow.text)}`)), 'the file was read, and not skipped without a look');
  assert.ok(TRIAL.allMs < BUDGET.hardMs, 'the trials end before an analysis has to');
  console.log('manifest trial tests passed');
}

main().catch(error => { console.error(error); process.exitCode = 1; });
