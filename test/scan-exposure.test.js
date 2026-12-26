'use strict';
/*
 * The credential pass of a scan (ADR-120, scan-exposure.ts), from a claim that lends a key to the published rows, against a
 * broker of the test's own. Every credential here is made at run time from random bytes: none is real, and the repository
 * holds none. Each case is also searched for the value, a part of it, its encodings, its digest and the lent key.
 */
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { runOnce, readLimits } = require('../apps/api/src/modules/uranus/application/scan-worker.ts');
const { exposureOf, keyFileShare, schemeOf, SECRET_LIMITS } = require('../apps/api/src/modules/uranus/application/scan-exposure.ts');
const { detectInText, plausibleSecret, MAX_CANDIDATES_PER_FILE } = require('../apps/api/src/modules/quasar/domain.ts');

const COMMIT = 'c'.repeat(40);
const LEASE = 'lease-token-0123456789abcdef0123456789';
const lent = seed => ({ key: crypto.createHmac('sha256', 'a master of the test\'s own').update(seed).digest('hex'), keyId: '0a1b2c3d' });
/* One key in some twenty thousand has a word in it that marks a placeholder, `fake` most often, and is rightly not taken for one: it is drawn again. */
const random = length => {
  const value = crypto.randomBytes(length * 2).toString('base64url').replace(/[-_]/g, 'x').slice(0, length);
  return plausibleSecret(value) ? value : random(length);
};
const stripe = () => `${['sk', 'live'].join('_')}_${random(24)}`;
const database = () => `mysql://reports:${random(20)}@db.reports-host.example/app`;
const pem = () => crypto.generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' });

/* A broker of the test's own. Files are {path, text} or {path, binary}, with a size of their own when it matters. */
function broker(files, { key = lent('one asset'), budget = {}, heartbeat = 200, blobDelayMs = 0 } = {}) {
  const calls = [];
  const shaOf = file => file.sha ?? crypto.createHash('sha1').update(`${file.path}\0${file.text ?? 'binary'}`).digest('hex');
  const bySha = new Map(files.map(file => [shaOf(file), file]));
  const contentOf = sha => { const file = bySha.get(sha); return typeof file?.text === 'string' ? { text: file.text } : { binary: true }; };
  return {
    calls,
    shaOf,
    read: () => calls.flatMap(({ path, body }) => (path.endsWith('/blobs') ? body.shas : path.match(/\/blob\/([0-9a-f]{40})$/)?.slice(1) ?? [])).map(sha => bySha.get(sha).path),
    published: () => calls.find(call => call.path.endsWith('/publish'))?.body,
    async call(method, path, lease, body) {
      calls.push({ method, path, lease, body });
      if (path.endsWith('/claim')) {
        return { status: 200, body: { scanId: 's1', leaseToken: LEASE, commit: COMMIT, budget: { files: 5000, bytes: 67108864, seconds: 600, attempts: 3 }, remainingFiles: 5000, remainingBytes: 67108864,
          remainingSeconds: 600, ...budget, ...(key && { exposure: key }) } };
      }
      if (path.endsWith('/heartbeat')) return { status: heartbeat, body: null };
      if (path.endsWith('/tree')) {
        return { status: 200, body: { entries: files.map(file => ({ path: file.path, sha: shaOf(file), size: file.size ?? Buffer.byteLength(file.text ?? 'binary') })), skipped: [], truncated: false } };
      }
      if (blobDelayMs) await new Promise(resolve => setTimeout(resolve, blobDelayMs));
      if (path.endsWith('/blobs')) return { status: 200, body: { blobs: body.shas.map(sha => ({ sha, ...contentOf(sha) })) } };
      const blob = path.match(/\/blob\/([0-9a-f]{40})$/);
      if (blob) return { status: 200, body: contentOf(blob[1]) };
      return { status: 200, body: path.endsWith('/components') ? { kept: true } : null };
    }
  };
}

/* Everything the worker sent or logged, for the leak check; the claim's own answer is not among it. */
async function scan(files, options = {}) {
  const held = broker(files, options);
  const logged = [];
  const outcome = await runOnce({ broker: held, worker: 'test-worker', log: line => logged.push(line), ...(options.heartbeatMs && { heartbeatMs: options.heartbeatMs }) });
  const body = held.published();
  const said = JSON.stringify([held.calls, logged]);
  const credentials = (body?.findings ?? []).filter(finding => finding.ruleId === 'SCR-001');
  return { held, outcome, body, said, credentials, secrets: body?.coverage.secrets, limits: body?.coverage.limits };
}
function unsaid(said, value, what) {
  const text = String(value);
  const forms = [text, text.slice(-12), text.slice(4, 16), Buffer.from(text).toString('hex'), Buffer.from(text).toString('base64').replace(/=+$/, ''),
    ...['sha256', 'sha1', 'md5'].map(name => crypto.createHash(name).update(text).digest('hex'))];
  forms.forEach((form, at) => assert(!said.includes(form), `${what}: form ${at} of the value left the worker`));
}
const places = credentials => credentials.map(({ path, line, evidence }) => [path, line, evidence.secret.rule]).sort((a, b) => (a.join() < b.join() ? -1 : 1));
const plain = { path: 'src/app.js', text: 'export const answer = 42;\n' };

(async () => {
  /* ---- What is a credential, and what is not --------------------------------------------------- */
  const [token, wrapped, waived, tested, url, localUrl, uuid] = [stripe(), stripe(), stripe(), stripe(), database(), `mysql://app:${random(16)}@localhost/app`, crypto.randomUUID()];
  const [serverKey, deployKey] = [pem(), pem()];
  const certificate = `-----BEGIN CERTIFICATE-----\n${random(64)}\n-----END CERTIFICATE-----\n`;
  const files = [
    plain,
    { path: 'config/app.env', text: `APP=fixture\nSTRIPE=${token}\n` },
    { path: 'config/reports.yaml', text: `name: reports\nurl: ${url}\n` },
    { path: 'deploy/secret.yaml', text: `kind: Secret\ndata:\n  token: ${Buffer.from(`STRIPE=${wrapped}\n`).toString('base64')}\n` },
    { path: 'deploy/server.pem', text: serverKey },
    { path: 'deploy/id_ed25519', text: deployKey },
    { path: 'web/.npmrc', text: `//registry.npmjs.org/:_authToken=${uuid}\n` },
    { path: 'android/release.keystore', binary: true },
    /* In a test file, in the form its issuer gives real ones: a lead to look at, not a confirmed credential. */
    { path: 'test/fixtures/keys.js', text: `export const key = '${tested}';\n` },
    /* None of these is a finding. */
    { path: 'deploy/chain.pem', text: certificate },
    { path: '.env.example', text: 'STRIPE_SECRET_KEY=\nTOKEN=your-token-here\n' },
    { path: 'config/local.yaml', text: `url: ${localUrl}\n` },
    { path: 'test/fixtures/old.p12', binary: true },
    { path: 'src/demo.js', text: `// nv-audit-ignore SCR-001 -- a revoked key the demo shows\nexport const key = '${waived}';\n` },
    { path: 'docs/notes.md', text: `A key: ${stripe()}\n` }
  ];
  const first = await scan(files);
  assert.equal(first.outcome, 'published');
  assert.deepEqual(places(first.credentials), [
    ['android/release.keystore', null, 'keystore-file'],
    ['config/app.env', 2, 'stripe-live-key'],
    ['config/reports.yaml', 2, 'database-url-password'],
    ['deploy/id_ed25519', 1, 'private-key'],
    ['deploy/secret.yaml', 3, 'stripe-live-key'],
    ['deploy/server.pem', 1, 'private-key'],
    ['test/fixtures/keys.js', 1, 'stripe-live-key'],
    ['web/.npmrc', 1, 'npmrc-auth-token']
  ]);
  const toValidate = ['android/release.keystore', 'test/fixtures/keys.js'];
  for (const { findingId, evidence, fix, verdict, path, category } of first.credentials) {
    assert.match(findingId, /^xs1-[0-9a-f]{64}$/, 'named by the keyed fingerprint');
    assert.equal(category, 'secrets');
    assert.deepEqual(Object.keys(evidence.secret).filter(name => !['rule', 'count', 'lines', 'encoding'].includes(name)), []);
    assert.match(fix, /^Revoke or replace the credential with its provider first/);
    assert.match(fix, /earlier commits, which this scan does not read/, 'the scan does not claim to have searched the history');
    assert.equal(verdict, toValidate.includes(path) ? 'needs-validation' : 'confirmed');
  }
  const byPath = Object.fromEntries(first.credentials.map(finding => [finding.path, finding]));
  assert.equal(byPath['deploy/secret.yaml'].evidence.secret.encoding, 'base64', 'the line shows no credential, so the evidence says how it was wrapped');
  assert.equal(byPath['config/app.env'].evidence.secret.encoding, undefined);
  assert.equal(byPath['android/release.keystore'].evidence.secret.lines.length, 0);
  assert.match(byPath['android/release.keystore'].evidence.blocker, /was not opened/);
  assert(!first.held.read().includes('android/release.keystore'), 'a keystore is named, never read');
  assert(!first.held.read().includes('docs/notes.md'), 'nor is what the scan does not read said to be searched');
  const inTest = byPath['test/fixtures/keys.js'];
  assert.equal(inTest.severity, 'serious', 'held under a confirmed live key\'s severity until someone has looked');
  assert.match(inTest.evidence.blocker, /^It is in a test file/);
  assert.match(inTest.evidence.check, /If its issuer ever gave it out, replace it/);
  /* What the pass counted: twelve texts searched (not the two stores, nor the .md), one credential waived in the source, and the store in a test directory. */
  assert.deepEqual(first.secrets, { scheme: schemeOf(lent('any')), read: 12, truncated: 0, waived: 1, inTestPaths: 1, keyFiles: 4, keyFilesNotRead: 0 });
  assert.match(first.secrets.scheme, /^xs1:0a1b2c3d:r\d+:e\d+:p2$/, 'a pass that lists others than the first did is another version, so nothing reads as new or gone between them');
  assert.equal(first.body.coverage.complete, true, JSON.stringify(first.body.coverage));
  assert(first.limits.includes(SECRET_LIMITS.notListed), 'what was found and is not listed is said, and is no gap in what was read');
  for (const [what, value] of Object.entries({ token, wrapped, waived, tested, url, localUrl, uuid, serverKey, deployKey, key: lent('one asset').key })) unsaid(first.said, value, what);

  /* ---- The same credential is the same finding; another value, another file or another asset's key is not ------ */
  const idsOf = result => Object.fromEntries(result.credentials.map(finding => [finding.path, finding.findingId]));
  assert.deepEqual(idsOf(await scan(files)), idsOf(first), 'a repeated scan names each the same');
  const moved = files.map(file => (file.path === 'config/app.env' ? { ...file, text: `# moved down\n\n${file.text}` } : file));
  assert.equal(idsOf(await scan(moved))['config/app.env'], idsOf(first)['config/app.env'], 'a credential that moved in its file is the same one');
  const replaced = files.map(file => (file.path === 'config/app.env' ? { ...file, text: `APP=fixture\nSTRIPE=${stripe()}\n` } : file));
  const after = idsOf(await scan(replaced));
  assert.notEqual(after['config/app.env'], idsOf(first)['config/app.env'], 'another value at the same place is another finding: a decision about the first does not cover it');
  assert.equal(after['web/.npmrc'], idsOf(first)['web/.npmrc']);
  const elsewhere = idsOf(await scan(files, { key: lent('another asset') }));
  assert(Object.keys(elsewhere).every(path => elsewhere[path] !== idsOf(first)[path]), 'under another asset\'s key nothing is named the same');
  const copied = await scan([...files, { path: 'config/copy.env', text: `STRIPE=${token}\n` }]);
  assert.notEqual(idsOf(copied)['config/copy.env'], idsOf(copied)['config/app.env'], 'the same credential in two files is two findings: each is decided on its own');

  /* ---- A test file: what is made up is told from what has its issuer's form, and nothing is dropped without a word -------- */
  {
    const live = stripe();
    const hex = length => crypto.randomBytes(length).toString('hex').slice(0, length);
    const [begin, finish] = [`${'-----BEGIN'} PRIVATE KEY-----`, `${'-----END'} PRIVATE KEY-----`];
    /* What is made up, or may well be: the last three are test-mode keys, which say so themselves, whatever the engine's catalogue rates their rules. */
    const madeUp = [
      ['ghp', 'x'.repeat(36)].join('_'), `${['sk', 'test'].join('_')}_${random(24)}`, `mysql://app:${random(16)}@localhost/app`,
      `mysql://reports:${random(20)}@db.reports-host.example/app`, `${begin}\nMIIfixture\n${finish}`,
      `${['shippo', 'test'].join('_')}_${hex(40)}`, `${['access', 'sandbox'].join('-')}-${crypto.randomUUID()}`, `${['FLWSECK', 'TEST'].join('_')}-${hex(32)}-X`
    ];
    /* What is a key's own text, and what only stands beside its header. */
    const code = Array.from({ length: 10 }, (_, n) => `const thing${n} = load('../../apps/api/src/modules/uranus/application/scanexposurereader${n}');`).join('\n');
    const bare = Buffer.from(`${'-----BEGIN'} OPENSSH PRIVATE KEY-----`).toString('base64');
    const noKey = {
      'test/code-between.js': `const HEAD = '${begin}';\n${code}\nconst FOOT = '${finish}';\n`, 'test/certificate-after.js': `const HEAD = '${begin}';\n${code}\n${certificate}`,
      'test/no-end.js': `const HEAD = '${begin}';\n${code}\n`, 'test/header-in-base64.js': `const head = "${bare}";\n${code}\n`
    };
    let blob;
    do blob = Buffer.concat([Buffer.from([0, 0, 0, 32]), crypto.randomBytes(32)]).toString('base64'); while (!/\d/.test(blob));
    const putty = `PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nComment: deploy\nPublic-Lines: 2\n${random(64)}\n${random(16)}\nPrivate-Lines: 1\n${blob}\nPrivate-MAC: ${hex(64)}\n`;
    const ring = `-----BEGIN PGP PRIVATE KEY BLOCK-----\nVersion: GnuPG v2\n\n${random(40_000).match(/.{1,64}/g).join('\n')}\n-----END PGP PRIVATE KEY BLOCK-----\n`;
    const quoted = Buffer.from(pem()).toString('base64').match(/.{1,76}/g).join('" +\n  "');
    /* PuTTY's key of one line of 48, one whose end is out of reach, and one in base64, in quoted pieces. */
    const keys = { 'test/keys/deploy.ppk': putty, 'test/keys/ring.pem': ring, 'test/quoted.js': `const key = "${quoted}";\n` };
    const filesOf = texts => Object.entries(texts).map(([path, body]) => ({ path, text: body }));
    const told = await scan([plain, ...madeUp.map((value, n) => ({ path: `test/made-up-${n}.js`, text: `const made = \`${value}\`;\n` })), ...filesOf(noKey), ...filesOf(keys)]);
    assert.deepEqual(told.credentials.map(({ path }) => path).sort(), Object.keys(keys).sort(), 'the keys are listed, and nothing else');
    assert.deepEqual([told.secrets.inTestPaths, told.body.coverage.complete, told.limits.includes(SECRET_LIMITS.notListed)], [madeUp.length + Object.keys(noKey).length, true, true], 'the rest is counted, and said');
    for (const value of madeUp) unsaid(told.said, value.split('\n')[0].length > 30 ? value : value.slice(-20), 'one made up');
    for (const value of [blob, ring, quoted]) unsaid(told.said, value, 'a key in a test file');
    const clean = await scan([plain, { path: 'test/a.js', text: 'export const nothing = 1;\n' }]);
    assert(!clean.limits.includes(SECRET_LIMITS.notListed), 'with nothing set aside, nothing is said to be');
    const aside = await scan([plain, { path: 'test/a.js', text: `const key = '${live}'; // nv-audit-ignore SCR-001 -- revoked\n` }]);
    assert.deepEqual([aside.credentials.length, aside.secrets.waived, aside.secrets.inTestPaths], [0, 1, 0], 'one its source waives is counted as waived there too');
    /* The same value in the product and in its test, and one blob under both paths: each place is a finding of its own, and only the test's is in doubt. */
    const [text, sha] = [`KEY=${live}\n`, 'd'.repeat(40)];
    for (const both of [[{ path: 'config/a.env', text }, { path: 'test/a.env', text }], [{ path: 'config/a.env', text, sha }, { path: 'test/a.env', text, sha }]]) {
      const twice = await scan([plain, ...both]);
      assert.deepEqual(twice.credentials.map(({ path, verdict, severity }) => [path, verdict, severity]).sort(), [['config/a.env', 'confirmed', 'critical'], ['test/a.env', 'needs-validation', 'serious']]);
      assert.equal(new Set(twice.credentials.map(finding => finding.findingId)).size, 2, 'a decision about one never covers the other');
    }
    const rotated = async value => (await scan([plain, { path: 'test/a.env', text: `KEY=${value}\n` }])).credentials[0].findingId;
    assert.equal(await rotated(live), await rotated(live));
    assert.notEqual(await rotated(live), await rotated(stripe()), 'a replaced one is another finding');
    /* Key files are read there as anywhere, after the product's own, and one that could not be is said. */
    const key = pem();
    const certs = await scan([plain, { path: 'test/certs/server.pem', text: key }]);
    assert.deepEqual(certs.credentials.map(({ path, verdict, evidence }) => [path, verdict, evidence.secret.rule]), [['test/certs/server.pem', 'needs-validation', 'private-key']]);
    unsaid(certs.said, key, 'a key in a test directory');
    const unread = await scan([plain, { path: 'test/certs/server.key', binary: true }]);
    assert.deepEqual([unread.secrets.keyFilesNotRead, unread.body.coverage.complete], [1, false]);
    const crowded = await scan([plain, ...['a', 'b'].map(name => ({ path: `test/${name}.pem`, text: pem() })), { path: 'z/server.pem', text: pem() }], { budget: { remainingFiles: 10 } });
    assert.deepEqual([crowded.credentials.map(({ path }) => path), crowded.secrets.keyFilesNotRead], [['z/server.pem'], 2], 'the product\'s are read first');
    /* A search cut short there leaves the scan incomplete too: what it lists may not be all there is. */
    const dump = await scan([plain, { path: 'test/fixtures/dump.js', text: Array.from({ length: MAX_CANDIDATES_PER_FILE + 1 }, (_, n) => `const k${n} = '${stripe()}';`).join('\n') }]);
    assert.deepEqual([dump.secrets.truncated, dump.body.coverage.complete, dump.limits.includes(SECRET_LIMITS.truncated)], [1, false, true]);
  }

  /* ---- Places: one finding a credential, however often it stands ------------------------------- */
  {
    const [a, b] = [stripe(), stripe()];
    const lines = await scan([plain, { path: 'config/pair.env', text: `ONE=${a} TWO=${b}\nAGAIN=${a}\n# nv-audit-ignore SCR-001 -- shown in the guide\nGUIDE=${a}\n` }]);
    const marks = lines.credentials.map(finding => finding.evidence.secret).sort((x, y) => y.count - x.count);
    assert.deepEqual(marks, [{ rule: 'stripe-live-key', count: 2, lines: [1, 2] }, { rule: 'stripe-live-key', count: 1, lines: [1] }],
      'two on one line are two findings, one on two lines is one, and a waived place is not counted');
    unsaid(lines.said, a, 'the first'); unsaid(lines.said, b, 'the second');
    const often = await scan([plain, { path: 'config/often.env', text: Array.from({ length: 30 }, (_, n) => `K${n}=${a}`).join('\n') }]);
    const { lines: named, ...counted } = often.credentials[0].evidence.secret;
    assert.deepEqual([often.credentials.length, named.length, counted], [1, 20, { rule: 'stripe-live-key', count: 30, truncated: true }], 'thirty places, twenty named, and said so');
    assert.equal(often.body.coverage.complete, true, 'a credential named at twenty of its places leaves nothing unfound');
  }

  /* ---- A search that stops at its bound says so, and leaves the scan incomplete ---------------- */
  {
    const many = Array.from({ length: MAX_CANDIDATES_PER_FILE + 1 }, stripe);
    const crowded = await scan([plain, { path: 'config/dump.env', text: many.map((value, n) => `K${n}=${value}`).join('\n') }]);
    assert.equal(crowded.credentials.length, MAX_CANDIDATES_PER_FILE);
    assert.equal(crowded.secrets.truncated, 1);
    assert(crowded.limits.includes(SECRET_LIMITS.truncated));
    assert.equal(crowded.body.coverage.complete, false, 'an absence in a file whose search was cut proves nothing');
    many.forEach((value, n) => unsaid(crowded.said, value, `credential ${n}`));
  }

  /* ---- A lockfile's checksums are not credentials, and do not stop the search ------------------ */
  {
    const digest = encoding => crypto.randomBytes(32).toString(encoding);
    const lock = Array.from({ length: 900 }, (_, n) => `name-${n} = { hex = "${digest('hex')}", sum = "h1:${digest('base64')}", path = "vendor/some/long/lowercase/path/n${n}" }`);
    const hidden = stripe();
    const raw = stripe();
    const text = [`first = ${raw}`, ...lock, `last = "${Buffer.from(`KEY=${hidden}\n`).toString('base64')}"`].join('\n');
    assert.equal(detectInText({ text }).truncated, true, 'the detectors alone stop among the checksums');
    const locked = await scan([plain, { path: 'config/locked.toml', text }]);
    assert.deepEqual(places(locked.credentials), [['config/locked.toml', 1, 'stripe-live-key'], ['config/locked.toml', 902, 'stripe-live-key']],
      'what stands before them and what is encoded after them are both found, each at its line');
    assert.deepEqual([locked.secrets.truncated, locked.body.coverage.complete], [0, true]);
    unsaid(locked.said, hidden, 'the encoded one'); unsaid(locked.said, raw, 'the first');
    /* Text in base64 past the bound is still a search cut short. */
    const words = Array.from({ length: 300 }, (_, n) => `w${n} = "${Buffer.from(`an ordinary sentence, number ${n}, written out`).toString('base64')}"`);
    const cut = await scan([plain, { path: 'config/words.toml', text: words.join('\n') }]);
    assert.deepEqual([cut.secrets.truncated, cut.body.coverage.complete], [1, false]);
  }

  /* ---- The credential is what is named, not the text around it --------------------------------- */
  {
    const one = async (path, text) => { const result = await scan([plain, { path, text }]); return result.credentials.map(finding => [finding.findingId, finding.evidence.secret.rule, finding.evidence.secret.count]); };
    /* A private key's detector knows its header, the same for every key: the name is made from the key itself. */
    const [oldKey, newKey] = [pem(), pem()];
    const [[old]] = await one('deploy/server.pem', oldKey);
    assert.equal((await one('deploy/server.pem', `# rotated never\n${oldKey.replaceAll('\n', '\r\n')}`))[0][0], old, 'the same key, moved and with other line ends');
    assert.notEqual((await one('deploy/server.pem', newKey))[0][0], old, 'another key in the same file is another finding');
    const both = await one('deploy/server.pem', `${oldKey}${newKey}`);
    assert.deepEqual([both.length, both.some(([id]) => id === old)], [2, true], 'two keys in one file are two findings');
    const inJson = key => JSON.stringify({ private_key: key });
    const [[written]] = await one('config/account.json', inJson(oldKey));
    assert.notEqual((await one('config/account.json', inJson(newKey)))[0][0], written, 'so for one written in JSON');
    assert.equal((await one('config/account.json', inJson(oldKey.replaceAll('\n', '\r\n'))))[0][0], written, 'whose line ends are not the key either');
    const ring = await scan([plain, { path: 'deploy/ring.pem', text: Array.from({ length: 21 }, pem).join('') }]);
    assert.deepEqual([ring.credentials.length, ring.body.coverage.complete], [20, false], 'the detectors place twenty headers of a kind: a key past them is not named, and the scan says so');
    const wrapped = key => `data:\n  tls.key: ${Buffer.from(key).toString('base64')}\n`;
    assert.notEqual((await one('deploy/tls.yaml', wrapped(oldKey)))[0][0], (await one('deploy/tls.yaml', wrapped(newKey)))[0][0], 'and one in base64');
    /* A URL's match runs on to the next space: its name is made from the credential and its host. */
    const password = random(20);
    const url = `https://svc:${password}@repo.corp.example`;
    const [[before]] = await one('config/db.json', `{"url":"${url}/x","retries":1}`);
    assert.equal((await one('config/db.json', `{"url":"${url}/x","retries":2,"more":[]}`))[0][0], before, 'an edit beside it changes nothing');
    const locked = await one('package-lock.json', JSON.stringify({ packages: Array.from({ length: 30 }, (_, n) => ({ resolved: `${url}/a${n}.tgz` })) }, null, 1));
    assert.deepEqual(locked.map(([, rule, count]) => [rule, count]), [['authenticated-url', 30]], 'one token in thirty places is one finding');
    /* A named variable's match holds its name and quotes. */
    const plainValue = random(32);
    assert.equal((await one('config/a.env', `NEON_API_KEY=${plainValue}\n`))[0][0], (await one('config/a.env', `NEON_API_KEY = "${plainValue}"\n`))[0][0]);
    /* Two detectors that know one credential name it once, by the closer of the two. */
    const [npm, docker] = [`npm_${random(36)}`, `dckr_pat_${random(27)}`];
    assert.deepEqual((await one('config/ci.env', `NPM_TOKEN=${npm}\n`)).map(([, rule]) => rule), ['npm-token']);
    assert.deepEqual((await one('.dockerconfigjson', JSON.stringify({ auths: { 'docker.io': { auth: Buffer.from(`bot:${docker}`).toString('base64') } } }))).map(([, rule]) => rule), ['docker-hub-token']);
    const github = `ghp_${random(36)}`;
    assert.deepEqual((await one('config/remote.yaml', `remote: https://bot:${github}@github.example/x.git\n`)).map(([, rule]) => rule), ['github-token']);
  }

  /* ---- A name takes in all of the credential, wherever the detector's match stops -------------- */
  {
    const read = async (path, text) => {
      const { credentials, body, secrets, said } = await scan([plain, { path, text }]);
      return { said, secrets, complete: body.coverage.complete, ids: credentials.map(finding => finding.findingId), marks: credentials.map(finding => [finding.evidence.secret.rule, finding.evidence.secret.lines]) };
    };
    /* Two texts that differ in the credential alone are two findings, and the first read again is the first. */
    const apart = async (path, make, one, other, what) => {
      const [first, again, second] = [await read(path, make(one)), await read(path, make(one)), await read(path, make(other))];
      assert.equal(first.ids.length, 1, `${what}: ${JSON.stringify(first.marks)}`);
      assert.deepEqual(first.ids, again.ids, what);
      assert.notEqual(first.ids[0], second.ids[0], `${what}: another credential took the first one's name`);
      unsaid(first.said, one, what);
    };
    /* Base64 is wrapped at 64 or 76 columns: its first line holds the key's header and what every key of its kind starts with. */
    const rsa = type => crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey.export({ type, format: 'pem' });
    const lines = (text, width, between) => text.match(new RegExp(`.{1,${width}}`, 'g')).join(between);
    const wrappedAt = (width, between = '\n') => key => lines(Buffer.from(key).toString('base64'), width, between);
    const [pkcs8, pkcs8Next, pkcs1, pkcs1Next] = [rsa('pkcs8'), rsa('pkcs8'), rsa('pkcs1'), rsa('pkcs1')];
    await apart('deploy/key.txt', wrappedAt(76), pkcs8, pkcs8Next, 'a key wrapped at 76 columns');
    await apart('deploy/key.txt', wrappedAt(64), pkcs1, pkcs1Next, 'a key wrapped at 64');
    await apart('deploy/key.yaml', key => `data:\n  key: |\n    ${wrappedAt(76, '\n    ')(key)}\nother: 1\n`, pkcs8, pkcs8Next, 'one indented in YAML');
    await apart('config/key.json', key => JSON.stringify({ key: wrappedAt(76)(key) }), pkcs8, pkcs8Next, 'one with its line ends written out');
    await apart('src/key.js', key => `const key = "${wrappedAt(76, '" +\n  "')(key)}";\n`, pkcs8, pkcs8Next, 'one in quoted pieces, whose end is not in the run');
    const pair = await read('deploy/pair.txt', `${wrappedAt(76)(pkcs8)}\n#\n${wrappedAt(76)(pkcs8Next)}\n`);
    assert.equal(new Set(pair.ids).size, 2, 'two wrapped keys in one file are two findings');
    const inYaml = after => read('deploy/key.yaml', `data:\n  key: |\n    ${wrappedAt(76, '\n    ')(pkcs8)}\n${after}\n`);
    assert.deepEqual((await inYaml('other: 1')).ids, (await inYaml('other: 2\nmore: 3')).ids, 'an edit after a wrapped key changes nothing');
    const ring = await read('deploy/ring.txt', wrappedAt(76)(Array.from({ length: 21 }, pem).join('')));
    assert(ring.ids.length >= 20, 'twenty keys of one wrapped run are read');
    assert.equal(ring.complete, false, 'and the scan does not say it found every one');
    /* A key too long to see the end of, under a heading of its own. */
    const armour = body => `-----BEGIN PGP PRIVATE KEY BLOCK-----\nVersion: GnuPG v2\n\n${lines(body, 64, '\n')}\n-----END PGP PRIVATE KEY BLOCK-----\n`;
    await apart('deploy/ring.pem', armour, random(40_000), random(40_000), 'a long PGP key');
    /* A named variable's value, past the first character its detector does not take. */
    const named = 'SESSION_SECRET';
    await apart('config/a.env', value => `${named}=nebula-session-signing-key:${value}\n`, random(20), random(20), 'a value with a colon');
    await apart('config/a.js', value => `const ${named} = "nebula-session-signing-key!\\"${value}";\n`, random(20), random(20), 'a quoted value with a quote in it');
    await apart('deploy/v.yaml', value => `v: ${Buffer.from(`${named}=nebula-session-signing-key:${value}\n`).toString('base64')}\n`, random(20), random(20), 'and one in base64');
    /* A password with an @ in it, as people write them. */
    await apart('config/b.env', value => `U=mysql://app:Winter@!${value}@db.corp.example/app\n`, random(20), random(20), 'a password with an @');

    /* One unspaced line, as minified JSON is, with two URLs: the detector's match takes both for one. */
    const [a, b, c] = [random(20), random(20), random(20)];
    const minified = (one, other) => `{"a":"https://ci:${one}@mirror.corp.example/x","b":"https://ci:${other}@registry.corp.example/x"}\n`;
    const two = await read('config/urls.json', minified(a, b));
    assert.deepEqual([two.ids.length, two.complete], [2, true]);
    unsaid(two.said, a, 'the first URL'); unsaid(two.said, b, 'the second');
    const next = await read('config/urls.json', minified(a, c));
    assert.deepEqual([next.ids.includes(two.ids[0]) || next.ids.includes(two.ids[1]), new Set([...two.ids, ...next.ids]).size], [true, 3], 'the second replaced is a new finding, and the first is the same');
    assert.equal((await read('config/urls.txt', `https://ci:${a}@one.corp.example/,https://ci:${b}@two.corp.example/`)).ids.length, 2, 'so for a list with commas');
    const encoded = await read('deploy/urls.yaml', `v: ${Buffer.from(minified(a, b)).toString('base64')}\n`);
    assert.deepEqual(encoded.marks, [['authenticated-url', [1]], ['authenticated-url', [1]]], 'and in base64');
    const dozens = await read('config/dozens.json', `[${Array.from({ length: 60 }, () => `"https://ci:${random(20)}@h.corp.example/"`).join(',')}]`);
    assert.deepEqual([dozens.ids.length, dozens.complete], [MAX_CANDIDATES_PER_FILE, false], 'past the detectors\' bound the scan says it did not find all');

    /* Whether a URL is the machine's own is asked of its own host, not of what stands beside it. */
    const live = `postgres://app:${a}@db.corp.example/app`;
    const local = `postgres://app:${b}@localhost/app`;
    assert.deepEqual((await read('config/c.env', `DATABASE_URL=${live} # local: postgres://postgres:postgres@localhost/app\n`)).marks, [['authenticated-url', [1]]], 'a live URL beside a local one');
    assert.deepEqual((await read('config/c.env', `# x\rPROD=${live}\nDEV=${local}\n`)).marks, [['authenticated-url', [2]]], 'and in a file with an old line end');
    assert.deepEqual((await read('config/c.json', `{"resolved":"https://ci:${a}@registry.corp.example/@redis/client/-/client-1.0.0.tgz"}`)).marks, [['authenticated-url', [1]]], 'a package named @redis/ is no host');
    for (const host of ['localhost', 'localhost:5432', '127.0.0.1', '[::1]', '[::1]:5432', 'db', 'localhost?sslmode=disable']) {
      assert.deepEqual((await read('config/c.env', `U=postgres://app:${b}@${host}${host.includes('?') ? '' : '/app'}\n`)).ids, [], `${host} is the machine itself`);
    }

    /* Two detectors know one token at different places: a waiver at one says nothing of the other. */
    const token = crypto.randomUUID();
    const npmrc = await read('web/.npmrc', `//registry.corp.example/:_authToken=${token} # nv-audit-ignore SCR-001\n\nregistry=https://svc:${token}@registry.corp.example/\n`);
    assert.deepEqual([npmrc.marks, npmrc.secrets.waived], [[['authenticated-url', [3]]], 1]);
    const both = Array.from({ length: 20 }, () => `//registry.corp.example/:_authToken=${token} https://svc:${token}@registry.corp.example/ # nv-audit-ignore SCR-001`);
    const past = await read('web/.npmrc', `${both.join('\n')}\n\nregistry=https://svc:${token}@registry.corp.example/\n`);
    assert.equal(past.complete, false, 'a twenty-first place that only one of the two knows was not judged');
    /* A long directive is read as the engine reads it: one that names seventy more rules waives, and one with a reason too long to be one does not. */
    const rules = Array.from({ length: 70 }, (_, n) => `SEC-${100 + n}`).join(', ');
    for (const key of [lent('one asset'), null]) {
      for (const [directive, listed] of [[`SCR-001, ${rules}`, 0], [`SCR-001, ${rules} -- ${'a'.repeat(201)}`, 1]]) {
        const far = await scan([plain, { path: 'config/far.env', text: `K=${stripe()} # nv-audit-ignore ${directive}\n` }], { key });
        assert.equal(far.credentials.length, listed, directive.slice(-12));
      }
    }
  }

  /* ---- The second search of a file full of checksums adds only what it decoded ----------------- */
  {
    const sums = Array.from({ length: 300 }, (_, n) => `s${n} = "h1:${crypto.randomBytes(32).toString('base64')}"`).join('\n');
    const password = crypto.randomBytes(24).toString('hex').slice(0, 32).replace(/^../, 'Qz');
    const address = `postgres://app:${password}@db.corp.example/app`;
    const once = await scan([plain, { path: 'config/sums.toml', text: `url = "${address}"\n${sums}\n` }]);
    assert.deepEqual(places(once.credentials), [['config/sums.toml', 1, 'authenticated-url']], 'no second credential is made of what was blanked out');
    /* The same credential as written and, waived, in base64 further down: the first still stands. */
    const secret = random(40);
    const assignment = `aws_secret_access_key=${secret}`;
    const twice = await scan([plain, { path: 'config/twice.toml', text: `${assignment}\n${sums}\nold = "${Buffer.from(`${assignment}\n`).toString('base64')}" # nv-audit-ignore SCR-001 -- an old copy\n` }]);
    assert.deepEqual(places(twice.credentials), [['config/twice.toml', 1, 'aws-secret-access-key']]);
    const early = await scan([plain, { path: 'config/early.toml', text: `old = "${Buffer.from(`${assignment}\n`).toString('base64')}"\n${sums}\n` }]);
    assert.deepEqual(early.credentials.map(finding => finding.evidence.secret), [{ rule: 'aws-secret-access-key', count: 1, lines: [1], encoding: 'base64' }], 'one place is counted once');
  }

  /* ---- A waiver covers the places it is written at, and only those ----------------------------- */
  {
    const value = stripe();
    const many = Array.from({ length: 20 }, (_, n) => `K${n}=${value} # nv-audit-ignore SCR-001`);
    const past = await scan([plain, { path: 'config/many.env', text: [...many, `LAST=${value}`].join('\n') }]);
    assert.equal(past.body.coverage.complete, false, 'a place past those the detector names was not judged, and the scan says so');
    const some = await scan([plain, { path: 'config/some.env', text: Array.from({ length: 25 }, (_, n) => `K${n}=${value}${n < 5 || n >= 20 ? ' # nv-audit-ignore SCR-001' : ''}`).join('\n') }]);
    assert.deepEqual(some.credentials.map(({ evidence: { secret } }) => [secret.count, secret.lines.length, secret.truncated]), [[14, 14, true]],
      'of the twenty places judged, five are waived and the one under them: the rest are not counted as standing');
    const slowKey = await scan([plain, { path: 'web/.npmrc', text: `//registry.npmjs.org/:_authToken=${crypto.randomUUID()} # nv-audit-ignore SCR-001:${' '.repeat(20_000)}*x\n` }]);
    assert.equal(slowKey.credentials.length, 1, 'a key file is read the same way');
    /* A line made to be slow to read as a waiver (days, at this length) is read at once, by the engine and by the pass. */
    for (const key of [lent('one asset'), null]) {
      const slow = await scan([plain, { path: 'config/slow.env', text: `# nothing\nK=${value} # nv-audit-ignore SCR-001:${' '.repeat(20_000)}*x\n` }], { key });
      assert.deepEqual(slow.credentials.map(({ path, line }) => [path, line]), [['config/slow.env', 2]], 'and it is no waiver');
      assert.equal(slow.body.coverage.complete, true);
    }
    const spaced = await scan([plain, { path: 'config/spaced.env', text: `K=${value} # nv-audit-ignore SCR-001${' '.repeat(20)}-- shown in the guide\n` }]);
    assert.deepEqual([spaced.credentials.length, spaced.secrets.waived], [0, 1], 'one written with many spaces still waives');
  }

  /* ---- Thousands of named stores do not push a live key out ------------------------------------ */
  {
    const stores = Array.from({ length: 5001 }, (_, n) => ({ path: `k/${String(n).padStart(4, '0')}.jks`, binary: true }));
    const crowded = await scan([...stores, { path: 'src/pay.js', text: `export const key = '${stripe()}';\n` }]);
    assert(crowded.credentials.some(finding => finding.path === 'src/pay.js' && finding.severity === 'critical'), 'the live key is published');
    assert(crowded.limits.includes(SECRET_LIMITS.truncated));
  }
  /* Nor do thousands of lesser credentials: the engine's own finding stands for a file the pass had no room for. */
  {
    const lesser = Array.from({ length: 101 }, (_, file) => ({ path: `a/${String(file).padStart(3, '0')}.env`, text: Array.from({ length: 50 }, (_, n) => `K${n}=${['sk', 'test'].join('_')}_${random(24)}`).join('\n') }));
    const crowded = await scan([...lesser, { path: 'z/pay.env', text: `LIVE=${stripe()}\n` }]);
    assert(crowded.credentials.some(finding => finding.path === 'z/pay.env' && finding.severity === 'critical'), 'the live key is published');
  }

  /* ---- Key files: bounded, and what was not read is said --------------------------------------- */
  {
    const bundle = await scan([plain, { path: 'certs/bundle.pem', text: `${certificate.repeat(700)}${pem()}` }]);
    assert.deepEqual([bundle.credentials.length, bundle.body.coverage.complete], [1, true], 'a bundle of certificates is read, and the key in it found');
    const grown = await scan([plain, { path: 'certs/bundle.pem', text: `${pem()}${'# a certificate\n'.repeat(33_000)}` }]);
    assert(!grown.held.read().includes('certs/bundle.pem'));
    assert.deepEqual([grown.secrets.keyFilesNotRead, grown.body.coverage.complete], [1, false], 'a key file too large to read is not said to be searched');
    const deck = { path: 'slides/launch.key', binary: true, size: 5_000_000 };
    const large = await scan([plain, deck]);
    assert(!large.held.read().includes(deck.path), 'a slide deck is not a key file');
    assert.deepEqual([large.secrets.keyFilesNotRead, large.body.coverage.complete], [0, true]);
    const binary = await scan([plain, { path: 'certs/server.key', binary: true }]);
    assert.deepEqual([binary.secrets.keyFiles, binary.secrets.keyFilesNotRead, binary.body.coverage.complete], [0, 1, false]);
    assert(binary.limits.includes(SECRET_LIMITS.notRead), 'a key file that is not text was not searched, and the scan says so');
    /* A budget nearly spent: the engine's reads and the pass's stay inside it, and the key files wait. */
    const tight = await scan(files, { budget: { remainingFiles: 5 } });
    assert.equal(tight.outcome, 'published');
    assert(new Set(tight.held.read()).size <= 5, `no more than the five files left: ${tight.held.read()}`);
    assert.deepEqual([tight.secrets.keyFiles, tight.secrets.keyFilesNotRead], [0, 4]);
    const some = await scan(files, { budget: { remainingFiles: 20 } });
    assert(new Set(some.held.read()).size <= 20);
    assert.deepEqual([some.secrets.keyFiles, some.secrets.keyFilesNotRead], [2, 2], 'a tenth of what is left, in path order');
    /* Past the reading time no key file is asked for. */
    const late = await scan(files, { budget: { remainingSeconds: 60 } });
    assert.equal(late.secrets.keyFiles, 0);
    assert.equal(late.body.coverage.unreadable, 0, 'and what was not asked for is not called unreadable');
  }

  /* ---- Without a key: no pass, and the engine's own findings as before ------------------------- */
  {
    const bare = await scan(files, { key: null });
    assert.equal(bare.secrets, undefined);
    assert(bare.credentials.length && bare.credentials.every(finding => /^[0-9a-f]{24}$/.test(finding.findingId) && finding.evidence.secret === undefined));
    assert(!bare.held.read().some(path => /\.pem$|id_ed25519|\.npmrc$/.test(path)));
    /* A key that is not one lends nothing. */
    for (const exposure of [null, 'a'.repeat(64), {}, { key: 'short', keyId: '0a1b2c3d' }, { key: 'A'.repeat(64), keyId: '0a1b2c3d' }, { key: 'a'.repeat(64), keyId: 'x' }]) {
      assert.equal(exposureOf({ exposure }), null, JSON.stringify(exposure));
    }
    assert.deepEqual(readLimits({ remainingFiles: 1000, remainingBytes: 1e6 }), readLimits({ remainingFiles: 1000, remainingBytes: 1e6 }, { files: 0, bytes: 0 }));
    assert.deepEqual(keyFileShare({ files: 9, bytes: 100 }), { files: 0, bytes: 10 });
    assert.deepEqual(keyFileShare({ files: 1e6, bytes: 1e12 }), { files: 100, bytes: 4 * 1024 * 1024 });
  }

  /* ---- Safe refusal: a lease lost during the pass publishes nothing ---------------------------- */
  {
    const lost = await scan(files, { heartbeat: 409, heartbeatMs: 5, blobDelayMs: 40 });
    assert.equal(lost.outcome, 'stopped');
    assert.equal(lost.body, undefined);
    unsaid(lost.said, token, 'a stopped scan');
  }

  /* ---- A file made to be slow keeps the lease: one search ends well inside a renewal's twenty seconds -------------- */
  {
    const hostile = [
      Array.from({ length: 400 }, () => `x=${'A'.repeat(600)}${Buffer.from(random(450)).toString('base64')}`).join('\n'),
      `${'mysql://u:p'.repeat(40_000)}`,
      '-----BEGIN '.repeat(45_000)
    ].map(text => text.slice(0, 512 * 1024));
    const slowest = Math.max(...hostile.map(text => { const from = performance.now(); detectInText({ text }); return performance.now() - from; }));
    assert(slowest < 10_000, `one search took ${Math.round(slowest)} ms`);
    /* And the pass itself, over lines written to be read as waivers for hours, and one run that decodes to thousands of keys. */
    const waivers = count => `nv-audit-ignore SCR-001:${' '.repeat(15)}x`.repeat(count);
    const tokens = Array.from({ length: 10 }, stripe).flatMap(value => Array(20).fill(`"${value}"`)).join(',');
    const headers = Buffer.from(`${'-----BEGIN'} PRIVATE KEY-----\n`.repeat(8000)).toString('base64');
    const from = performance.now();
    /* And a value that brackets follow, whose end is looked for: an expression that began at each of them took a minute here. */
    const closing = { path: 'src/closing.sh', text: `aws_secret_access_key=${random(40)}${')'.repeat(200_000)}x\n` };
    const held = await scan([plain, { path: 'src/waivers.js', text: `${waivers(11_000)}y\n${tokens}\n` }, { path: 'src/headers.js', text: `${waivers(2_500)}y "${headers}"\n` }, closing]);
    assert(held.body.findings.some(({ path }) => path === closing.path), 'and the credential before them is found');
    assert(performance.now() - from < 20_000, `the pass took ${Math.round(performance.now() - from)} ms`);
    assert.equal(held.outcome, 'published');
    assert.equal(held.body.coverage.complete, false, 'keys past the twenty read are not said to be found');
  }
  console.log('scan exposure tests passed');
})().catch(error => { console.error(error); process.exitCode = 1; });
