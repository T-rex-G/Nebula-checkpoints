'use strict';

/*
 * The NX-4/NX-5 local vertical slice in a real browser (ADR-112, ADR-113).
 *
 * Everything runs here, against PostgreSQL and a deterministic GitHub
 * simulator; nothing reaches GitHub or an identity provider:
 *
 *   PostgreSQL (NV_TEST_DATABASE_URL): a database of the run's own, migrated,
 *     with the server's runtime role, the native reader and the asset writer
 *     granted exactly what they hold in a deployment.
 *   nv-github-sim on 127.0.0.1, nv-control-plane on 127.0.0.1, the
 *     TypeScript server in account mode on localhost -- another site than the
 *     simulator's, as github.com is another site than the product's -- and
 *     the scan worker, a separate process that sees the broker only.
 *
 * Two accounts sign in with tokens signed by keys made here. In Chromium,
 * the first connects GitHub through the simulator's install and authorize
 * pages (the SameSite=Strict session cookie is left out of GitHub's
 * cross-site redirects, and the plane's resume page brings it back),
 * selects a repository, scans it and reads the findings and coverage; the
 * second cannot claim the same installation, nor read the first's assets or
 * scans. The owner has the repository scanned on its own (ADR-123): signed
 * pushes, repeated and out of order, bring one scan of where the branch is;
 * a move no push told of is found by a look; a push taken just before the
 * plane is killed is scanned once it is started again. An operator's local
 * file of advisories changes, and what is said of the packages the last scan
 * listed changes with it, with no scan made (ADR-125). A record of this
 * repository's own build is added, an advisory recalls the results that rest
 * on its runtime and no other, and the patched build brings them back, with
 * the plane killed in between (ADR-127). A builder signs such a record by a key
 * made here, which the operator names in a file, and takes back while all of it
 * runs. The workspace's first page is left
 * open through all of it (ADR-128): it follows the push, an advisory and the
 * end of the access by itself, and its figures are those of the other pages.
 * Both accounts follow
 * the activity through all of it (ADR-124): each is told of every record of
 * its own workspace and of no other, and a session ended ends its stream. A signed delivery
 * through the server's webhook narrows the installation; an unsigned one
 * changes nothing. Disconnecting fences the repository, a scan is then
 * refused, and automatic scans end. Each page has no critical or serious axe
 * violation.
 *
 * Needs the release (or NV_SLICE_PROFILE=debug) binaries of nv-control-plane
 * and nv-github-sim, the built web (node scripts/build-web.js) and Chromium.
 * A missing piece is a failure, never a skip. With NV_SLICE_SCREENSHOTS set,
 * the pages are captured there, with synthetic data only.
 */
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const { execFileSync, spawn } = require('node:child_process');
const { Client } = require('pg');
const { chromium } = require('playwright');
const { default: AxeBuilder } = require('@axe-core/playwright');
const { runMigrations } = require('../../apps/api/src/platform/persistence/migrations.ts');
const { accountPagePolicy } = require('../../apps/api/src/modules/identity-access/http/account-page-route.ts');
const { CORRELATION_HEADER } = require('../../packages/contracts/src/api-envelope.ts');
const grantsTool = require('../../scripts/db-role-grants.js');
const { imageTree } = require('../../scripts/image-tree.js');
const { freePort } = require('../../test/helpers/free-port');
const { followAdvisories, measureAdvisories, PACKAGES } = require('./advisory-change.cjs');
const { followAssurance, followSignatures } = require('./assurance.cjs');
const { measure, measuredRepositories, spread } = require('./continuous-measure.cjs');
const { follow } = require('./follower.cjs');
const { followInvestigation } = require('./investigation.cjs');
const { watchOverview } = require('./overview.cjs');

const ROOT = path.join(__dirname, '..', '..');
const ADMIN = process.env.NV_TEST_DATABASE_URL;
// Databases and roles are created on this service: only one on this machine
// (as scripts/qualify-candidate-archive.js holds it), never a real database.
const LOOPBACK_HOSTS = Object.freeze(['localhost', '127.0.0.1', '::1', '[::1]']);
const PROFILE = process.env.NV_SLICE_PROFILE || 'release';
const SHOTS = process.env.NV_SLICE_SCREENSHOTS;
/* How many more repositories to follow and measure (continuous-measure.cjs); none unless asked for. */
const MEASURE = Number(process.env.NV_SLICE_MEASURE || 0);
const TAG = crypto.randomBytes(5).toString('hex');
const DATABASE = `nv_slice_${TAG}`;
const ROLES = { owner: `nv_slice_owner_${TAG}`, runtime: `nv_slice_runtime_${TAG}`, reader: `nv_slice_reader_${TAG}`, writer: `nv_slice_writer_${TAG}` };
const ISSUER = 'https://fixture-slice.clerk.accounts.dev';
const PUBLISHABLE = `pk_test_${Buffer.from('fixture-slice.clerk.accounts.dev$').toString('base64')}`;
/* A synthetic repository Uranus finds a command injection in; no customer source. */
const VULNERABLE = [
  "const { exec } = require('child_process');",
  "const app = require('express')();",
  "app.get('/run', (req, res) => {",
  '  exec(req.query.cmd, (error, out) => res.send(out));',
  '});',
  ''
].join('\n');
const OUTCOME_CONNECTED = 'GitHub is connected. The installation was verified.';
const OUTCOME_REFUSED = 'The connection was refused, so nothing was connected.';

const children = [];
const pages = [];
const followers = [];
let logs = '';
const secretOf = () => crypto.randomBytes(24).toString('hex');
const encode = value => Buffer.from(JSON.stringify(value)).toString('base64url');
const urlAs = (role, password) => { const url = new URL(ADMIN); url.pathname = `/${DATABASE}`; url.username = role; url.password = password; url.searchParams.set('sslmode', 'disable'); return url.toString(); };

async function onDatabase(url, work) { const client = new Client({ connectionString: url }); await client.connect(); try { return await work(client); } finally { await client.end(); } }

function start(name, command, args, env, cwd = ROOT) {
  const child = spawn(command, args, { cwd, env: { PATH: process.env.PATH, HOME: process.env.HOME, ...env }, stdio: ['ignore', 'pipe', 'pipe'] });
  children.push(child);
  const said = chunk => { logs += String(chunk).split('\n').filter(Boolean).map(line => `[${name}] ${line}\n`).join(''); };
  child.stdout.on('data', said);
  child.stderr.on('data', said);
  return child;
}

async function listening(port, child, name) {
  const deadline = Date.now() + 30000;
  for (;;) {
    if (child.exitCode !== null) throw new Error(`${name} exited before listening`);
    const open = await new Promise(resolve => { const socket = net.connect(port, '127.0.0.1', () => { socket.end(); resolve(true); }); socket.on('error', () => resolve(false)); });
    if (open) return;
    if (Date.now() >= deadline) throw new Error(`${name} did not listen on ${port}`);
    await new Promise(resolve => setTimeout(resolve, 100));
  }
}

function binary(name) {
  const file = path.join(ROOT, 'target', PROFILE, name);
  assert(fs.existsSync(file), `${file} is missing: cargo build --locked ${PROFILE === 'release' ? '--release ' : ''}-p ${name} --bin ${name}`);
  return file;
}

async function provision() {
  const passwords = Object.fromEntries(Object.keys(ROLES).map(key => [key, secretOf()]));
  await onDatabase(ADMIN, async admin => {
    await admin.query(`CREATE ROLE ${ROLES.owner} LOGIN PASSWORD '${passwords.owner}' NOSUPERUSER CREATEROLE`);
    await admin.query(`CREATE DATABASE ${DATABASE} OWNER ${ROLES.owner}`);
  });
  await onDatabase(urlAs(ROLES.owner, passwords.owner), async owner => {
    /* Provisioning (ADR-111 §4): no role but those granted it may create temporary tables. */
    await owner.query(`REVOKE TEMPORARY ON DATABASE ${DATABASE} FROM PUBLIC`);
    await runMigrations(owner, { directory: path.join(ROOT, 'db/migrations'), logger: null });
    await owner.query(`CREATE ROLE ${ROLES.runtime} LOGIN PASSWORD '${passwords.runtime}'`);
    for (const statement of (await grantsTool.main(['statements', ROLES.runtime, ROLES.owner, DATABASE])).statements) await owner.query(statement);
    for (const key of ['reader', 'writer']) await owner.query(`CREATE ROLE ${ROLES[key]} LOGIN PASSWORD '${passwords[key]}' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS`);
    /* What the plane holds each of its connections to: it refuses to start on anything else. */
    for (const statement of (await grantsTool.main(['native', ROLES.reader, ROLES.writer])).statements) await owner.query(statement);
  });
  return passwords;
}

async function deprovision() {
  await onDatabase(ADMIN, async admin => {
    await admin.query(`DROP DATABASE IF EXISTS ${DATABASE} WITH (FORCE)`);
    for (const role of [ROLES.runtime, ROLES.reader, ROLES.writer, ROLES.owner]) await admin.query(`DROP ROLE IF EXISTS ${role}`);
  });
}

function scenario(origin) {
  const files = name => [{ path: 'README.md', content: `# ${name}\n` }, { path: 'src/app.js', content: 'export const answer = 42;\n' }];
  return {
    app_id: 42, app_slug: 'nebulavisory-dev', client_id: 'Iv1simclient', client_secret: null,
    setup_url: `${origin}/api/assets/v1/connections/github/setup`,
    users: [{ id: 900, login: 'octo-owner', installations: [7] }],
    install_as: { user: 900, installation: 7 },
    installations: [{
      id: 7, account: { id: 900, login: 'octo-owner', type: 'User' }, repository_selection: 'selected',
      permissions: { contents: 'read', metadata: 'read' }, suspended: false, repositories: [101, 102, ...measuredRepositories(MEASURE).map(one => one.id)]
    }],
    repositories: [
      { id: 101, full_name: 'octo-owner/alpha', default_branch: 'main', private: true, files: [...files('alpha'), { path: 'src/run.js', content: VULNERABLE }] },
      { id: 102, full_name: 'octo-owner/beta', default_branch: 'main', private: false, files: files('beta') },
      ...measuredRepositories(MEASURE)
    ],
    token_overreach: false,
    /* GitHub's install and authorize pages wait for a click, so the browser leaves them as a navigation GitHub's site began. */
    confirm_pages: true
  };
}

/* The built account page at the workspace's addresses, mounting the built shell for `state` as the page does once signed in. */
async function openShell(page, shell, state) {
  const built = fs.readFileSync(path.join(ROOT, 'dist', 'web', 'account.html'), 'utf8')
    .replace(/<script type="module"[^>]*><\/script>/g, '')
    .replace('__NV_CLERK_PUBLISHABLE_KEY__', '')
    .replace('</head>', '<script type="module" src="/__slice-harness.js"></script></head>');
  const policy = accountPagePolicy(ISSUER, false);
  await page.route(url => url.pathname === '/workspace' || url.pathname.startsWith('/workspace/'), route => route.fulfill({
    status: 200, contentType: 'text/html', headers: { 'content-security-policy': policy, 'cache-control': 'no-cache' }, body: built
  }));
  await page.route('**/__slice-harness.js', route => route.fulfill({ status: 200, contentType: 'text/javascript', body: `
    import { mountWorkspaceShell } from '/build/${shell}';
    const api = async (method, where, body) => {
      const headers = { 'x-nv': '1' };
      if (body !== undefined) headers['content-type'] = 'application/json';
      const response = await fetch(where, { method, headers, credentials: 'same-origin', cache: 'no-store', redirect: 'error', body: body === undefined ? undefined : JSON.stringify(body) });
      let read = null;
      try { read = await response.json(); } catch { read = null; }
      return { status: response.status, body: read };
    };
    const host = document.getElementById('nvWorkspace');
    document.body.dataset.view = 'workspace';
    host.hidden = false;
    window.__shell = mountWorkspaceShell(host, { api, signOut: () => {}, reauthenticate: () => {} });
    window.__shell.update(${JSON.stringify(state)});
  ` }));
}

async function accessible(page, label) {
  /*
   * From the top, where nothing lies under the bar along it: a button scrolled almost wholly behind the bar's own is counted
   * as too small. Contrast is read once nothing is half faded in: every animation in the workspace ends, and is put at its end
   * rather than waited for, since a page that has drawn its last frame may leave one unfinished for good.
   */
  await page.evaluate(() => window.scrollTo({ top: 0, behavior: 'instant' }));
  await page.evaluate(() => { for (const one of document.getAnimations()) one.finish(); });
  const result = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa']).analyze();
  const grave = result.violations.filter(violation => ['critical', 'serious'].includes(violation.impact));
  assert.deepEqual(grave.map(violation => `${violation.id}: ${violation.nodes.map(node => `${node.target.join(' ')} (${node.failureSummary})`).join(', ')}`), [], `${label}: no critical or serious axe violation`);
}

/* The facts of a band whose value does not stand level with the values of the others in its row, by caption. */
async function unevenFacts(page) {
  return page.evaluate(() => [...document.querySelectorAll('.ws-stats')].flatMap(band => {
    const facts = [...band.querySelectorAll(':scope > .ws-stat')].map(fact => ({
      caption: fact.querySelector('dt').textContent, top: fact.getBoundingClientRect().top, value: fact.querySelector('dd').getBoundingClientRect().top
    }));
    return facts.filter(one => facts.some(other => other.top === one.top && other.value !== one.value)).map(one => one.caption);
  }));
}

/* The fields shown whose placeholder is cut off: what it says is wider than the room inside the field's padding. */
async function clippedPlaceholders(page) {
  return page.evaluate(() => {
    const pen = document.createElement('canvas').getContext('2d');
    /* A field that is only its sign until it is used draws no hint, so none of it is cut off. */
    return [...document.querySelectorAll('#wsMain input[placeholder]')].filter(field => field.offsetParent !== null && getComputedStyle(field, '::placeholder').opacity !== '0').filter(field => {
      const style = getComputedStyle(field);
      pen.font = `${style.fontStyle} ${style.fontWeight} ${style.fontSize} ${style.fontFamily}`;
      /* From its outer width: the inner one of a text field leaves the padding out already, in this browser. */
      return pen.measureText(field.placeholder).width > field.offsetWidth - ['paddingLeft', 'paddingRight', 'borderLeftWidth', 'borderRightWidth'].reduce((sum, side) => sum + parseFloat(style[side]), 0);
    }).map(field => field.placeholder);
  });
}

/*
 * The page as captured, and at a phone's width: nothing wider than the screen, whatever it holds, every band's values
 * level in their rows and no placeholder cut off. A whole page is captured from its top, so the bar along the top is
 * drawn there and not over whatever was scrolled to; a page already at a phone's width is captured once.
 */
async function shoot(page, name) {
  const wide = page.viewportSize();
  const whole = async file => {
    /* To the end and back first, two frames each way: what lies below the fold at a phone's width is painted before it is captured. */
    await page.evaluate(async () => {
      const painted = () => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
      window.scrollTo({ top: document.documentElement.scrollHeight, behavior: 'instant' });
      await painted();
      window.scrollTo({ top: 0, behavior: 'instant' });
      await painted();
    });
    await page.screenshot({ path: path.join(SHOTS, file), fullPage: true });
  };
  const laidOut = async width => {
    assert.deepEqual(await unevenFacts(page), [], `${name}: at ${width} px a fact's value does not stand level with the others in its row`);
    assert.deepEqual(await clippedPlaceholders(page), [], `${name}: at ${width} px a field's placeholder is cut off`);
  };
  await laidOut(wide?.width);
  if (SHOTS) {
    fs.mkdirSync(SHOTS, { recursive: true });
    await whole(`slice-${name}.png`);
  }
  try {
    /* A phone, then the narrowest screen the design holds: nothing wider than either. */
    for (const width of [390, 320]) {
      await page.setViewportSize({ width, height: 844 });
      /* A chart is drawn to the width that it has, and is told of a new one in the frame after: what counts is what stands then. */
      const [overflow, widest] = await page.evaluate(async () => {
        await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
        const beyond = [...document.querySelectorAll('body *')].filter(one => one.getBoundingClientRect().right > window.innerWidth + 1);
        return [document.documentElement.scrollWidth - window.innerWidth, beyond.slice(0, 5).map(one => `${one.tagName} ${one.getAttribute('class')}`)];
      });
      assert(overflow <= 0, `${name}: at ${width} px the page is ${overflow} px wider than the screen: ${widest.join(', ')}`);
      await laidOut(width);
      if (SHOTS && wide?.width !== width) await whole(`slice-${name}-${width === 390 ? 'narrow' : width}.png`);
    }
  } finally {
    if (wide) await page.setViewportSize(wide);
  }
}

async function main() {
  assert(ADMIN, 'NV_TEST_DATABASE_URL must name a disposable local PostgreSQL test service');
  assert(LOOPBACK_HOSTS.includes(new URL(ADMIN).hostname), 'NV_TEST_DATABASE_URL must name a loopback test server, never a real database');
  const [planeBinary, simBinary] = [binary('nv-control-plane'), binary('nv-github-sim')];
  const shell = fs.readdirSync(path.join(ROOT, 'dist', 'web', 'build')).find(name => /^WorkspaceShell-[\w-]+\.js$/.test(name));
  assert(shell, 'No built WorkspaceShell chunk in dist/web/build: run node scripts/build-web.js');
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'nv-slice-'));
  const secret = (name, value) => { const file = path.join(work, name); fs.writeFileSync(file, value, { mode: 0o600 }); return file; };
  /* What each site publishes, read by the plane at each probe in place of any host (NV_SITE_PROBE=fixture, refused in production): in a directory its own user may read. */
  const lab = fs.mkdtempSync(path.join(os.tmpdir(), 'nv-slice-sites-'));
  fs.chmodSync(lab, 0o755);
  const published = path.join(lab, 'sites.json');
  const publish = sites => fs.writeFileSync(published, JSON.stringify(sites), { mode: 0o644 });
  publish({});
  /* The operator's own feed of advisories: named from the start, and not there until step 7. */
  const advisories = path.join(lab, 'advisories.json');
  /* And their own file of the builders that are trusted: not there until step 8. */
  const builders = path.join(lab, 'builders.json');
  /* The product runs from what the image holds and nothing beside it, so a file left out of the image stops this run. */
  const image = imageTree();
  let browser = null;
  try {
    const passwords = await provision();
    const [simPort, planePort, serverPort] = [await freePort(), await freePort(), await freePort()];
    const ORIGIN = `http://localhost:${serverPort}`;
    const SIM = `http://127.0.0.1:${simPort}`;
    const PLANE = `http://127.0.0.1:${planePort}`;
    const clientSecret = secretOf();
    const webhookSecret = secretOf();
    const app = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const keyFile = secret('app.pem', app.privateKey.export({ type: 'pkcs1', format: 'pem' }));
    const world = scenario(ORIGIN);
    world.client_secret = clientSecret;
    const signing = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const jwks = JSON.stringify({ keys: [{ ...signing.publicKey.export({ format: 'jwk' }), kid: 'ins_slice', alg: 'RS256', use: 'sig' }] });

    const sim = start('sim', simBinary, [], { NV_SIM_LISTEN: `127.0.0.1:${simPort}`, NV_SIM_SCENARIO_FILE: secret('scenario.json', JSON.stringify(world)), NV_SIM_APP_KEY_FILE: keyFile });
    await listening(simPort, sim, 'the simulator');
    /*
     * The plane, the server and the worker as a deployment runs them: one host (scripts/genesis-host.js), which gives each
     * process only its own variables, makes the worker's secret, starts them in order and measures their memory.
     */
    const settings = {
      NV_HOST_PLANE_BINARY: planeBinary, NV_HOST_PLANE_PORT: String(planePort), NV_HOST_MEASURE_MS: '1000', NV_SCAN_WORKER_NAME: 'slice-worker',
      NV_NATIVE_AUTHORITY_DATABASE_URL: urlAs(ROLES.reader, passwords.reader), NV_NATIVE_ASSETS_DATABASE_URL: urlAs(ROLES.writer, passwords.writer),
      NV_GITHUB_APP_ID: '42', NV_GITHUB_APP_SLUG: 'nebulavisory-dev', NV_GITHUB_CLIENT_ID: 'Iv1simclient',
      NV_GITHUB_CLIENT_SECRET_FILE: secret('client-secret', clientSecret), NV_GITHUB_PRIVATE_KEY_FILE: keyFile, NV_GITHUB_WEBHOOK_SECRET_FILE: secret('webhook-secret', webhookSecret),
      NV_GITHUB_API_BASE: SIM, NV_GITHUB_WEB_BASE: SIM, NV_GITHUB_ALLOW_LOOPBACK_HTTP: '1', NV_PUBLIC_ORIGIN: ORIGIN,
      NODE_ENV: 'test', PORT: String(serverPort), SESSION_SECRET: crypto.randomBytes(40).toString('hex'), NV_DB_INSECURE: '1',
      NV_DATABASE_MIGRATION_MODE: 'verify', NV_DEPLOYMENT_PROFILE: 'local',
      DATABASE_URL: urlAs(ROLES.runtime, passwords.runtime), NV_IDENTITY_PROVIDER: 'clerk', NV_CLERK_ISSUER: ISSUER, NV_CLERK_AUTHORIZED_PARTIES: ORIGIN,
      NV_CLERK_JWKS: jwks, NV_CLERK_PUBLISHABLE_KEY: PUBLISHABLE, NV_SITE_PROBE: 'fixture', NV_SITE_PROBE_FIXTURES: published,
      NV_ADVISORY_FEED_FILE: advisories, NV_PROVENANCE_TRUST_FILE: builders
    };
    const launch = async () => {
      const started = start('host', process.execPath, ['scripts/genesis-host.js'], settings, image);
      await listening(planePort, started, 'the control plane');
      await listening(serverPort, started, 'the server');
      return started;
    };
    let host = await launch();
    /* The plane killed with no warning: the host stops the rest and exits, as it tells its platform to start it again, and it is. */
    const restart = async whileDown => {
      const planes = execFileSync('ps', ['-o', 'pid=,args=', '--ppid', String(host.pid)], { encoding: 'utf8' }).split('\n').filter(line => line.includes(planeBinary));
      assert.equal(planes.length, 1, `the host runs one plane: ${JSON.stringify(planes)}`);
      const gone = new Promise(resolve => host.once('exit', resolve));
      process.kill(Number.parseInt(planes[0], 10), 'SIGKILL');
      assert.notEqual(await gone, 0, 'the host does not go on without its plane');
      await whileDown();
      host = await launch();
    };
    assert.equal(PLANE, `http://127.0.0.1:${planePort}`);

    /*
     * What was asked in the last minute, by the open pages and by this run alike: an account has 300 a minute for all of
     * them (rate-admission.ts). A page that is refused keeps what it has and waits for its reader, so once half of that
     * is used the run looks less often itself, and the pages keep their room.
     */
    const requests = [];
    const lately = () => { while (requests[0] < Date.now() - 60000) requests.shift(); return requests.length; };
    /* The server, as the page and GitHub reach it. */
    const ask = async (route, { cookie, method = 'GET', body, headers = {} } = {}) => {
      requests.push(Date.now());
      const sent = { 'x-nv': '1', ...headers };
      if (cookie) sent.cookie = cookie;
      if (body !== undefined && !sent['content-type']) sent['content-type'] = 'application/json';
      const response = await fetch(`${ORIGIN}${route}`, { method, headers: sent, body: typeof body === 'string' || body === undefined ? body : JSON.stringify(body), redirect: 'manual', signal: AbortSignal.timeout(20000) });
      const text = await response.text();
      /* Refused for asking too often, as a fast run may be: it asks again when it is told to, like any caller. */
      if (response.status === 429) {
        console.log(`slice asked too often: ${method} ${route}, again in ${response.headers.get('retry-after')} s`);
        await new Promise(resolve => setTimeout(resolve, Number(response.headers.get('retry-after')) * 1000));
        return ask(route, { cookie, method, body, headers });
      }
      let parsed = text;
      try { parsed = JSON.parse(text); } catch { /* not JSON */ }
      return { status: response.status, body: parsed, setCookie: response.headers.get('set-cookie') || '', reference: response.headers.get(CORRELATION_HEADER) || '' };
    };
    const now = () => Math.floor(Date.now() / 1000);
    const signIn = async (sub, sid, held) => {
      const head = `${encode({ alg: 'RS256', typ: 'JWT', kid: 'ins_slice' })}.${encode({ iss: ISSUER, azp: ORIGIN, sub, sid, iat: now() - 1, nbf: now() - 10, exp: now() + 59, v: 2, jti: crypto.randomBytes(8).toString('hex') })}`;
      const token = `${head}.${crypto.sign('sha256', Buffer.from(head), signing.privateKey).toString('base64url')}`;
      const answer = await ask('/api/account/session', { method: 'POST', body: { token }, ...(held && { cookie: held }) });
      assert.equal(answer.status, 200, JSON.stringify(answer.body));
      const cookie = answer.setCookie.split(';')[0];
      const account = await ask('/api/account', { cookie });
      assert.equal(account.status, 200);
      return { cookie, value: cookie.slice(cookie.indexOf('=') + 1), state: { kind: 'signed-in', email: `${sub}@example.test`, body: account.body } };
    };
    const owner = await signIn('user_sliceOwner', 'sess_owner');
    const other = await signIn('user_sliceOther', 'sess_other');
    const contract = await ask('/api/workspaces/current/contract', { cookie: owner.cookie });
    assert.equal(contract.status, 200);
    for (const capability of ['workspace.assets', 'management.integrations', 'security.code']) {
      assert(JSON.stringify(contract.body).includes(capability), `the contract names ${capability}`);
    }

    browser = await chromium.launch(process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH ? { executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH } : {});
    /* A browser that the kernel ends for want of memory otherwise reads as a page that went elsewhere. */
    browser.on('disconnected', () => { logs += '[browser] gone\n'; });
    const open = async who => {
      const context = await browser.newContext({ baseURL: ORIGIN, serviceWorkers: 'block' });
      context.on('request', request => { if (request.url().startsWith(`${ORIGIN}/api/`)) requests.push(Date.now()); });
      /* Nothing leaves this machine: the identity provider's scripts and anything else not on loopback are refused. */
      await context.route(url => !['localhost', '127.0.0.1'].includes(url.hostname), route => route.abort());
      await context.addCookies([{ name: 'nv_account', value: who.value, domain: 'localhost', path: '/', httpOnly: true, secure: false, sameSite: 'Strict' }]);
      const page = await context.newPage();
      pages.push(page);
      page.on('console', message => { logs += `[page] ${message.type()}: ${message.text()}\n`; });
      page.on('pageerror', error => { logs += `[page] error: ${error.message}\n`; });
      page.on('crash', () => { logs += '[page] its process ended\n'; });
      await openShell(page, shell, who.state);
      const arrivals = [];
      page.on('request', request => {
        if (!request.isNavigationRequest() || !/\/connections\/github\/(setup|callback)/.test(request.url())) return;
        request.allHeaders().then(headers => arrivals.push({ url: request.url(), cookie: /nv_account=/.test(headers.cookie || '') }), () => {});
      });
      return { context, page, arrivals };
    };
    /*
     * Connect from the Integrations page through the simulator's Install and Authorize pages, and back. The plane's last
     * redirect lands on the account page, which needs the identity provider; the landed address is opened again through
     * the harness, as the account page would show it once signed in.
     */
    const connectThrough = async page => {
      await page.goto('/workspace/management/integrations');
      await page.getByRole('heading', { level: 1, name: 'Integrations' }).waitFor();
      await page.getByRole('button', { name: /^Connect (GitHub|another account)$/ }).click();
      await page.waitForURL(url => url.origin === SIM && url.pathname.endsWith('/installations/new'));
      await page.getByRole('link', { name: 'Install' }).click();
      await page.waitForURL(url => url.origin === SIM && url.pathname === '/login/oauth/authorize');
      await page.getByRole('link', { name: 'Authorize' }).click();
      await page.waitForURL(url => url.pathname === '/workspace/management/integrations' && url.searchParams.has('connection'));
      const landed = new URL(page.url());
      await page.goto(`${landed.pathname}${landed.search}`);
      return landed.searchParams.get('connection');
    };

    /* 1. The owner connects GitHub: the simulator's install and authorize pages, and back, cross-site. */
    const first = await open(owner);
    assert.equal(await connectThrough(first.page), 'connected');
    await first.page.locator('.ws-notice', { hasText: OUTCOME_CONNECTED }).waitFor();
    for (const step of ['setup', 'callback']) {
      const seen = first.arrivals.filter(arrival => arrival.url.includes(`/connections/github/${step}`));
      assert(seen.some(arrival => !arrival.url.includes('resumed=1') && !arrival.cookie), `GitHub's redirect to ${step} arrives without the Strict cookie: ${JSON.stringify(seen)}`);
      assert(seen.some(arrival => arrival.url.includes('resumed=1') && arrival.cookie), `the resumed ${step} carries the cookie: ${JSON.stringify(seen)}`);
    }
    await first.page.getByRole('heading', { level: 3, name: 'octo-owner' }).waitFor();
    await accessible(first.page, 'Integrations');
    await shoot(first.page, 'integrations');

    /* 2. The other account cannot claim the installation the owner's workspace holds. */
    const second = await open(other);
    assert.equal(await connectThrough(second.page), 'refused');
    await second.page.locator('.ws-notice', { hasText: OUTCOME_REFUSED }).waitFor();
    const theirs = await ask('/api/assets/v1/overview', { cookie: other.cookie });
    assert.equal(theirs.status, 200);
    assert(!JSON.stringify(theirs.body).includes('octo-owner/alpha'), 'the other workspace sees none of the owner\'s repositories');

    /* 3. The owner selects one repository; the other stays unselected. */
    await first.page.goto('/workspace/assets');
    await first.page.getByRole('button', { name: 'Select octo-owner/alpha' }).click();
    await first.page.getByRole('button', { name: 'Deselect octo-owner/alpha' }).waitFor();
    await first.page.getByRole('button', { name: 'Select octo-owner/beta' }).waitFor();
    await accessible(first.page, 'Assets');
    await shoot(first.page, 'assets');

    /* 4. A scan of the selected repository, run by the worker through the broker, and its findings and coverage. */
    await first.page.goto('/workspace/security/code');
    await first.page.getByRole('button', { name: 'Start a scan' }).click();
    await first.page.getByRole('heading', { level: 2, name: 'Scan of octo-owner/alpha' }).waitFor();
    /*
     * While the scan is still going its chip is live and pulses three times, never forever; the scan may already have
     * finished when its heading appears, and a finished scan's chip is not live and does not pulse.
     */
    const chip = await first.page.evaluate(() => ({
      live: document.querySelector('section[aria-labelledby="wsScanTitle"] .ws-chip[data-live]') !== null,
      pulses: document.getAnimations().filter(one => one.animationName === 'ws-live').map(one => one.effect.getComputedTiming().iterations)
    }));
    assert(chip.live ? chip.pulses.length >= 1 && chip.pulses.every(count => count === 3) : chip.pulses.length === 0,
      `a live chip pulses three times and stops, and a chip that is not live does not pulse: ${JSON.stringify(chip)}`);
    await first.page.getByRole('heading', { level: 2, name: 'Findings' }).waitFor({ timeout: 90000 });
    await first.page.getByRole('heading', { level: 2, name: 'Coverage' }).waitFor();
    /* What few ask for is one press away: the scan's times, and what the broker recorded beside what the scanner reports. */
    for (const line of ['Its times and its rules', 'As the broker recorded']) await first.page.locator('summary', { hasText: line }).click();
    const shown = await first.page.locator('#wsMain').innerText();
    assert(shown.includes('src/run.js'), `the finding names its file:\n${shown}`);
    assert(!shown.includes('exec(req.query.cmd'), 'no source text is shown');
    assert(/The broker released the text of \d+ of the \d+ files? listed at this commit/.test(shown), `the broker's own record is shown apart from the scanner's:\n${shown}`);
    /* A state is a word in ink beside a glyph in its tone: finished is neutral, not a verdict; coverage says complete or not. */
    const scanChip = first.page.locator('section[aria-labelledby="wsScanTitle"] .ws-chip[data-tone]');
    assert.equal((await scanChip.innerText()).trim(), 'Finished', 'the scan\'s chip says it finished');
    assert.equal(await scanChip.getAttribute('data-tone'), 'neutral', 'a finished scan is not drawn as a clean result');
    assert.equal(await scanChip.locator('svg').count(), 1, 'the scan\'s chip has its glyph');
    const coverageChip = first.page.locator('section[aria-labelledby="wsCoverageTitle"] .ws-chip[data-tone]');
    assert(/^(Complete|Incomplete)$/.test((await coverageChip.innerText()).trim()), `the coverage chip says whether coverage is complete: ${await coverageChip.innerText()}`);
    assert.equal(await coverageChip.locator('svg').count(), 1, 'the coverage chip has its glyph');
    /* A scan with a result has gone through every step, and its chip says so in a word; how long from request to finish; how much was read, its numbers beside a meter. */
    const measures = await first.page.evaluate(() => ({
      steps: document.querySelectorAll('.ws-steps').length,
      meters: document.querySelectorAll('.ws-meter').length,
      hidden: [...document.querySelectorAll('.ws-meter')].every(one => one.getAttribute('aria-hidden') === 'true')
    }));
    assert.equal(measures.steps, 0, `a finished scan draws no steps: ${JSON.stringify(measures)}`);
    assert(measures.meters >= 1 && measures.hidden, `coverage has a meter, hidden beside its numbers: ${JSON.stringify(measures)}`);
    assert(/Request to finish/i.test(shown) && /Eligible files read\s*\d+ of \d+/i.test(shown), `the scan's time and what it read are said in numbers:\n${shown}`);
    await accessible(first.page, 'Code Security');
    await shoot(first.page, 'code-security');
    const overview = await ask('/api/assets/v1/overview', { cookie: owner.cookie });
    const alpha = JSON.stringify(overview.body).match(/"assetId":"([0-9a-f-]{36})"[^}]*"fullName":"octo-owner\/alpha"/) || JSON.stringify(overview.body).match(/"fullName":"octo-owner\/alpha"[^}]*"assetId":"([0-9a-f-]{36})"/);
    assert(alpha, `the overview names alpha's asset: ${JSON.stringify(overview.body)}`);
    const scans = await ask(`/api/code-security/v1/scans?assetId=${alpha[1]}`, { cookie: owner.cookie });
    assert.equal(scans.status, 200);
    const scanId = JSON.stringify(scans.body).match(/"scanId":"([0-9a-f-]{36})"/)[1];
    const scan = await ask(`/api/code-security/v1/scans/${scanId}`, { cookie: owner.cookie });
    assert.equal(scan.status, 200);
    assert(JSON.stringify(scan.body).includes('"succeeded"'), JSON.stringify(scan.body));
    /* The worker's claim held to the broker's records: it read no more than was released, and released no more than reserved. */
    const { read } = scan.body.coverage;
    const { filesReleased, filesReserved, bytesReleased, bytesReserved } = scan.body.coverage.broker;
    assert(read >= 1 && read <= filesReleased && filesReleased <= filesReserved && bytesReleased <= bytesReserved,
      `the broker's record bounds the claim: ${JSON.stringify(scan.body.coverage)}`);
    assert(!JSON.stringify(scan.body).includes('exec(req.query.cmd'), 'no source text is stored or served');
    /* Evidence (041): kept through the broker, the plane's checks and the store, and read back; every step in released text. */
    const evidenced = (scan.body.findings || []).filter(finding => finding.evidence && finding.evidence.v === 1);
    assert(evidenced.length >= 1, `the findings carry their evidence: ${JSON.stringify(scan.body.findings)}`);
    assert(evidenced.flatMap(finding => finding.evidence.trace).every(step => step.path === 'src/run.js' && step.line >= 1),
      `every trace step names the released file: ${JSON.stringify(evidenced.map(finding => finding.evidence))}`);
    assert.equal(scan.body.coverage.policy.name, 'uranus-selection', `coverage is counted under a named policy: ${JSON.stringify(scan.body.coverage)}`);
    const classed = Object.values(scan.body.coverage.classes).reduce((sum, counts) => sum + counts.released, 0);
    assert(classed >= 1 && classed <= filesReleased, `the classes' releases are within the broker's: ${JSON.stringify(scan.body.coverage)}`);
    /* The Findings page: its summary, each count out of what it counts; a finding opened shows how it was found. */
    await first.page.goto('/workspace/findings');
    await first.page.getByRole('heading', { level: 2, name: 'Findings summary' }).waitFor();
    const listed = await first.page.locator('#wsMain').innerText();
    assert(/in 1 repository/.test(listed), `the open count says what it is out of:\n${listed}`);
    /* The posture as tiles, and what is open split by severity: the bar hidden, its parts making up the whole, the legend saying every severity. */
    const posture = await first.page.evaluate(() => ({
      tiles: document.querySelectorAll('.ws-kpis .ws-kpi').length,
      open: Number(document.querySelector('.ws-kpis .ws-kpi-figure').textContent),
      /* The bar that has the severities' legend: how much of the repositories was read is another bar on this page. */
      parts: [...document.querySelectorAll('.ws-split-block:has(.ws-split-legend) .ws-part')].map(part => Number(part.style.flexGrow)),
      hidden: document.querySelector('.ws-split-block:has(.ws-split-legend) .ws-parts').getAttribute('aria-hidden'),
      legend: [...document.querySelectorAll('.ws-split-legend li')].map(item => ({ count: Number(/\d+/.exec(item.textContent)[0]), name: item.querySelector('button')?.getAttribute('aria-label') ?? null })),
      fresh: document.querySelectorAll('.ws-kpis .ws-kpi')[1].textContent,
      due: [...document.querySelectorAll('.ws-kpis .ws-kpi')].map(tile => tile.textContent).find(text => text.startsWith('Overdue')) || null,
      /* Each tile's top and its figure's top: tiles that share a row have their figures on one line. */
      rows: [...document.querySelectorAll('.ws-kpis .ws-kpi')].map(tile => [tile.getBoundingClientRect().top, tile.querySelector('.ws-kpi-main').getBoundingClientRect().top])
    }));
    assert.equal(posture.tiles, 6, `the posture is six tiles: ${JSON.stringify(posture)}`);
    /* The worker published the days it applied, so each open finding's day is known: a figure, never "Unknown". */
    assert(posture.due && /\d/.test(posture.due) && !posture.due.includes('Unknown'), `what is overdue is counted on known days: ${JSON.stringify(posture.due)}`);
    assert(posture.open >= 1 && posture.parts.reduce((sum, part) => sum + part, 0) === posture.open, `the split's parts sum to what is open: ${JSON.stringify(posture)}`);
    assert.equal(posture.hidden, 'true', 'the bar is hidden from a screen reader: its legend says the same');
    assert(posture.legend.length === 3 && posture.legend.reduce((sum, one) => sum + one.count, 0) === posture.open
      && posture.legend.every(one => (one.count ? one.name.endsWith(`of ${posture.open} open: see them`) : one.name === null)), `the legend says every severity out of what is open: ${JSON.stringify(posture)}`);
    /* A first scan is compared with nothing, so the tile for what is new gives no figure rather than a 0 that claims a comparison. */
    assert(posture.fresh.includes('Unknown') && posture.fresh.includes('No earlier scan to compare') && !/\d/.test(posture.fresh), `what is new is not counted on a first scan: ${JSON.stringify(posture.fresh)}`);
    const uneven = posture.rows.filter(([top, figure]) => posture.rows.some(([other, theirs]) => other === top && theirs !== figure));
    assert.deepEqual(uneven, [], `the figures of tiles in one row stand level: ${JSON.stringify(posture.rows)}`);
    assert(listed.includes('src/run.js') && !listed.includes('exec(req.query.cmd'), 'the finding is listed, and no source text');
    await first.page.locator('.ws-finding-row').first().click();
    await first.page.getByRole('heading', { level: 3, name: 'How it was found' }).waitFor();
    const opened = await first.page.locator('#wsMain').innerText();
    assert(/A traced flow|A pattern|A fact the file states|An endpoint/.test(opened), `the evidence is said:\n${opened}`);
    /* Opened, the finding's heading has focus, so it is said; it rose into place once, and nothing moves forever. */
    const entered = await first.page.evaluate(() => ({
      focused: document.activeElement && document.activeElement.id,
      moving: document.getAnimations().map(one => ({ name: one.animationName || one.transitionProperty, iterations: one.effect.getComputedTiming().iterations }))
    }));
    assert.equal(entered.focused, 'wsFindingTitle', 'focus lands on the opened finding\'s heading');
    assert(entered.moving.some(one => one.name === 'ws-rise') && entered.moving.every(one => Number.isFinite(one.iterations)), `the detail rises once, nothing repeats: ${JSON.stringify(entered)}`);
    await accessible(first.page, 'Findings');
    await shoot(first.page, 'findings');
    /* Asked for reduced motion: closed and opened again, the finding still takes focus and nothing moves. */
    await first.page.emulateMedia({ reducedMotion: 'reduce' });
    await first.page.locator('.ws-finding-row').first().click();
    await first.page.locator('#wsFindingDetail').waitFor({ state: 'detached' });
    await first.page.locator('.ws-finding-row').first().click();
    await first.page.getByRole('heading', { level: 3, name: 'How it was found' }).waitFor();
    const still = await first.page.evaluate(() => ({ focused: document.activeElement && document.activeElement.id, moving: document.getAnimations().length }));
    assert.deepEqual(still, { focused: 'wsFindingTitle', moving: 0 }, 'with reduced motion focus still moves, and nothing else does');
    await first.page.emulateMedia({ reducedMotion: 'no-preference' });
    /* The dark appearance, chosen at load from the colour scheme: the same page holds contrast there too. */
    await first.page.emulateMedia({ colorScheme: 'dark' });
    await first.page.goto('/workspace/findings');
    assert.equal(await first.page.evaluate(() => document.documentElement.dataset.theme), 'dark', 'the page loaded in its dark appearance');
    await first.page.locator('.ws-finding-row').first().click();
    await first.page.getByRole('heading', { level: 3, name: 'How it was found' }).waitFor();
    await accessible(first.page, 'Findings, dark');
    await shoot(first.page, 'findings-dark');
    await first.page.emulateMedia({ colorScheme: 'light' });
    await first.page.goto('/workspace/reports');
    await first.page.getByRole('heading', { level: 2, name: 'Assessment report' }).waitFor();
    await accessible(first.page, 'Reports');
    await shoot(first.page, 'reports');
    await first.page.goto('/workspace');
    await first.page.getByRole('heading', { level: 2, name: 'Finding lifecycle' }).waitFor();
    await first.page.getByRole('list', { name: 'Key figures' }).waitFor();
    /* The page's heading took focus from the page, so a screen reader says it, and draws no ring; the next control, reached by a key, does. */
    const heading = await first.page.evaluate(() => ({ heading: document.activeElement.matches('h1.ws-title:focus-visible'), ring: getComputedStyle(document.activeElement).outlineStyle }));
    assert.deepEqual(heading, { heading: true, ring: 'none' }, 'the page\'s heading has focus and draws no ring');
    await first.page.keyboard.press('Tab');
    const next = await first.page.evaluate(() => ({ control: document.activeElement.matches('.ws :focus-visible'), ring: getComputedStyle(document.activeElement).outlineStyle }));
    assert.deepEqual(next, { control: true, ring: 'solid' }, 'the control after the heading is ringed');
    await shoot(first.page, 'overview');
    /* The menu on a phone: it slides in once and stops, holds contrast while open, and Escape closes it with focus back on its button. */
    const desk = first.page.viewportSize();
    await first.page.setViewportSize({ width: 390, height: 844 });
    await first.page.getByRole('button', { name: 'Menu' }).click();
    await first.page.locator('#wsNav').waitFor();
    const drawer = await first.page.evaluate(() => document.getAnimations().map(one => ({ name: one.animationName, iterations: one.effect.getComputedTiming().iterations })));
    assert(drawer.some(one => one.name === 'ws-drawer') && drawer.every(one => Number.isFinite(one.iterations)), `the menu slides in once, and nothing repeats: ${JSON.stringify(drawer)}`);
    await accessible(first.page, 'Menu');
    await shoot(first.page, 'menu');
    await first.page.keyboard.press('Escape');
    await first.page.locator('#wsNav').waitFor({ state: 'hidden' });
    assert(await first.page.evaluate(() => document.activeElement.matches('.ws-menu')), 'closed with Escape, the menu gives focus back to its button');
    await first.page.setViewportSize(desk);

    /* Findings as they stand (042): the first scan's, each one a first sighting; an owner's decision, kept and read back. */
    const standing = await ask(`/api/code-security/v1/findings?assetId=${alpha[1]}`, { cookie: owner.cookie });
    assert.equal(standing.status, 200, JSON.stringify(standing.body));
    assert(standing.body.tracked.length >= 1 && standing.body.tracked.every(one => one.trend === 'first_scan' && one.occurrences === 1),
      `a first scan's findings are first sightings: ${JSON.stringify(standing.body.tracked.map(one => [one.trend, one.occurrences]))}`);
    assert.equal(standing.body.assetsScanned, 1);
    /* A scan that ended waits for no other attempt: the bridge carries the plane's retryAt as it is, null. */
    assert(standing.body.assets.every(one => one.latestScan && one.latestScan.retryAt === null), JSON.stringify(standing.body.assets));
    const target = standing.body.tracked[0];
    const until = new Date(Date.now() + 30 * 86400000).toISOString().slice(0, 10);
    const decisionPath = `/api/code-security/v1/assets/${alpha[1]}/findings/${target.findingId}/decisions`;
    const decided = await ask(decisionPath, { method: 'POST', cookie: owner.cookie, headers: { 'idempotency-key': 'slice-decision-0001' },
      body: { disposition: 'accepted_risk', reason: 'Synthetic fixture: reviewed in the slice.', expiresOn: until } });
    assert.equal(decided.status, 201, JSON.stringify(decided.body));
    assert.equal(decided.body.decision.byYou, true);
    const retried = await ask(decisionPath, { method: 'POST', cookie: owner.cookie, headers: { 'idempotency-key': 'slice-decision-0001' },
      body: { disposition: 'accepted_risk', reason: 'Synthetic fixture: reviewed in the slice.', expiresOn: until } });
    assert.equal(retried.body.decision.decisionId, decided.body.decision.decisionId, 'a retry is the same decision');
    const refusedDecision = await ask(decisionPath, { method: 'POST', cookie: owner.cookie, body: { disposition: 'accepted_risk', reason: 'no day' } });
    assert.equal(refusedDecision.status, 400, 'an accepted risk needs the day it lapses');
    const history = await ask(decisionPath, { cookie: owner.cookie });
    assert.deepEqual(history.body.decisions.map(one => one.disposition), ['accepted_risk']);
    const after = await ask(`/api/code-security/v1/findings?assetId=${alpha[1]}`, { cookie: owner.cookie });
    assert.equal(after.body.tracked.find(one => one.findingId === target.findingId).disposition.state, 'accepted_risk');
    assert.notEqual((await ask(decisionPath, { method: 'POST', cookie: other.cookie, body: { disposition: 'false_positive', reason: 'not mine' } })).status, 201,
      'another workspace cannot decide');

    /* Activity: the plane's own record, newest first; the decision is the owner's, the scan's steps the service's, and no principal is named. */
    const activity = await ask('/api/assets/v1/activity', { cookie: owner.cookie });
    assert.equal(activity.status, 200, JSON.stringify(activity.body));
    const triaged = activity.body.events.filter(one => one.stage === 'triage');
    assert(triaged.length >= 1 && triaged.every(one => one.actor === 'you' && one.fullName === 'octo-owner/alpha' && one.findingId === target.findingId),
      `the decision is the owner's own and names its repository and its finding (045): ${JSON.stringify(triaged)}`);
    assert(activity.body.events.every(one => (one.stage === 'triage') === (one.findingId !== null)), 'only a decision names a finding');
    assert(activity.body.events.some(one => one.actor === 'service'), 'the scan\'s steps are the service\'s');
    /* The record's own id, for a scan's steps its commit and the stage it had reached (043), for a result what it changed (ADR-124), for a decision its finding (045): none names a principal or a connection. */
    const EVENT_KEYS = ['actor', 'advisories', 'assetId', 'at', 'change', 'claims', 'commit', 'decision', 'eventId', 'findingId', 'fullName', 'reason', 'scanId', 'scanStage', 'stage'];
    assert(activity.body.events.every(one => JSON.stringify(Object.keys(one).sort()) === JSON.stringify(EVENT_KEYS)),
      'an event carries exactly these fields: no principal, correlation or connection id leaves the plane');
    const theirActivity = await ask('/api/assets/v1/activity', { cookie: other.cookie });
    assert.equal(theirActivity.status, 200);
    assert(!JSON.stringify(theirActivity.body).includes('octo-owner/alpha'), 'another workspace reads none of the owner\'s activity');
    assert.equal((await ask('/api/assets/v1/activity')).status, 401, 'signed out, there is no activity to read');
    await first.page.goto('/workspace/activity');
    await first.page.getByRole('heading', { level: 2, name: 'Recorded activity' }).waitFor();
    const recorded = await first.page.locator('#wsMain').innerText();
    assert(recorded.includes('Finding decision: accepted as a risk') && recorded.includes('The service'), `the page says what happened and who:\n${recorded}`);
    /* The filters are buttons, pressed while shown, each with how many of the records read it holds; a first read marks nothing new. */
    const refusedOnly = first.page.getByRole('button', { name: /^Refused \d+$/ });
    await refusedOnly.click();
    assert.equal(await refusedOnly.getAttribute('aria-pressed'), 'true', 'the filter shown is pressed');
    const refusedCount = Number((await refusedOnly.innerText()).match(/\d+$/)[0]);
    assert.equal(await first.page.locator('.ws-activity-item').count(), refusedCount, 'a filter shows as many records as its figure says');
    assert.equal(await first.page.locator('[data-new]').count(), 0, 'a first read marks nothing new');
    await accessible(first.page, 'Activity');
    const everything = first.page.getByRole('button', { name: /^Everything \d+$/ });
    await everything.click();
    assert.equal(await everything.getAttribute('aria-pressed'), 'true');
    const rowsBefore = await first.page.locator('.ws-activity-item').count();
    /* A decision recorded since: a read again finds it, keeps every row it had, and marks only the new one. */
    const reopened = await ask(decisionPath, { method: 'POST', cookie: owner.cookie, headers: { 'idempotency-key': 'slice-decision-0002' },
      body: { disposition: 'open', reason: 'Synthetic fixture: reopened in the slice.' } });
    assert.equal(reopened.status, 201, JSON.stringify(reopened.body));
    await first.page.getByRole('button', { name: 'Refresh', exact: true }).click();
    await first.page.getByText('1 new since the last refresh.').waitFor();
    const found = await first.page.evaluate(() => ({
      rows: document.querySelectorAll('.ws-activity-item').length,
      marked: [...document.querySelectorAll('.ws-activity-item[data-new]')].map(one => one.innerText),
      moving: document.getAnimations().map(one => ({ name: one.animationName, iterations: one.effect.getComputedTiming().iterations }))
    }));
    assert.equal(found.rows, rowsBefore + 1, 'the read again adds the one record made since');
    assert(found.marked.length === 1 && found.marked[0].includes('Finding decision: reopened') && found.marked[0].includes('New since the last refresh'),
      `only the record made since is marked new: ${JSON.stringify(found.marked)}`);
    assert(found.moving.every(one => Number.isFinite(one.iterations)), `nothing repeats: ${JSON.stringify(found.moving)}`);
    await accessible(first.page, 'Activity, read again');
    await shoot(first.page, 'activity');

    /*
     * Neural over what was really scanned: every record drawn is one the service holds, the finding is joined to its scan
     * by the record that holds it, and the two accounts' graphs are apart.
     */
    const graphPath = `/api/code-security/v1/assets/${alpha[1]}/relationships`;
    const related = await ask(graphPath, { cookie: owner.cookie });
    assert.equal(related.status, 200, JSON.stringify(related.body));
    assert.equal((await ask(graphPath, { cookie: other.cookie })).status, 404, 'another workspace reads none of its relations');
    await first.page.goto(`/workspace/neural?open=${alpha[1]}&view=map&fold=none`);
    await first.page.locator(`.ws-map-card[data-node^="finding:${alpha[1]}/"]`).first().waitFor();
    const drawn = await first.page.locator('.ws-map-card[data-node]').evaluateAll(cards => cards.map(one => one.getAttribute('data-node')));
    const hub = (await ask('/api/assets/v1/overview', { cookie: owner.cookie })).body;
    const kept = new Set([...related.body.nodes.map(one => one.id), ...hub.connections.map(one => `connection:${one.connectionId}`), ...hub.repositories.map(one => `repository:${one.assetId}`)]);
    assert(drawn.length > 5 && drawn.every(id => kept.has(id)), `the map draws only records the service returned: ${JSON.stringify(drawn.filter(id => !kept.has(id)))}`);
    await accessible(first.page, 'Neural, map');
    await shoot(first.page, 'neural-map');
    await first.page.goto(`/workspace/neural?open=${alpha[1]}&view=list&fold=none&node=finding:${alpha[1]}/${target.findingId}`);
    const relations = first.page.getByRole('complementary', { name: 'Details', exact: true }).locator('.ws-neural-relations > li');
    await relations.filter({ hasText: 'Found by' }).filter({ hasText: 'held by the scan\'s findings' }).waitFor();
    await relations.filter({ hasText: 'Decided as' }).first().waitFor();
    await accessible(first.page, 'Neural, a finding');
    await shoot(first.page, 'neural-finding');
    await first.page.goto(`/workspace/neural?open=${alpha[1]}&view=timeline`);
    await first.page.getByRole('region', { name: 'Today', exact: true }).locator('.ws-neural-row').first().waitFor();
    await shoot(first.page, 'neural-timeline');

    /*
     * A site, from a name to what it shows and back to nothing read. What it publishes is written to the lab's file; no
     * host is asked. A record not there yet proves nothing; the value is published as it was issued; no check is chosen
     * for the owner; one that cannot be read says so and never reads as clean; and a policy revoked ends what may be read.
     */
    const SITE = 'example-fixture.com';
    const day = days => new Date(Date.now() + days * 86400000).toISOString().replace(/\.\d{3}Z$/, 'Z');
    await first.page.goto('/workspace/assets/sites');
    await first.page.getByRole('textbox', { name: 'Name' }).fill(SITE);
    await first.page.getByRole('button', { name: 'Register', exact: true }).click();
    const site = first.page.getByRole('region', { name: SITE, exact: true });
    await site.getByRole('button', { name: 'Issue a challenge' }).click();
    await site.getByRole('heading', { name: 'Publish this DNS TXT record' }).waitFor();
    const [record, , value] = await site.locator('.ws-facts .ws-id-full').allInnerTexts();
    assert(record.endsWith(`.${SITE}`) && value.length > 20, `the challenge names where and what to publish: ${record}`);
    await site.getByRole('button', { name: 'Verify' }).click();
    await site.getByRole('alert').getByText('Nothing was found where the challenge asks', { exact: false }).waitFor();
    const shows = { txt: { [record]: [value], [`_dmarc.${SITE}`]: ['v=DMARC1; p=none'] }, certificate: { subject: `CN=${SITE}`, issuer: 'CN=Fixture CA', notBefore: day(-60), notAfter: day(7), names: [SITE] } };
    publish({ [SITE]: shows });
    await site.getByRole('button', { name: 'Verify' }).click();
    await site.getByText('Proof stands until').waitFor();
    const checks = site.getByRole('group', { name: 'Checks it allows' }).getByRole('checkbox');
    assert.deepEqual(await checks.evaluateAll(boxes => boxes.map(box => box.checked)), [false, false, false], 'no check is chosen for the owner');
    for (const check of await checks.all()) await check.check();
    await accessible(first.page, 'Domains & sites, proven');
    await shoot(first.page, 'site-proven');
    await site.getByRole('button', { name: 'Approve policy' }).click();
    await site.getByRole('button', { name: 'Revoke policy' }).waitFor();
    await site.getByRole('button', { name: 'Observe now: TLS certificate' }).click();
    await site.getByText('The certificate last read ends within 14 days').first().waitFor();
    await site.getByRole('button', { name: 'Observe now: DNS email policy' }).click();
    await site.getByText('No SPF record is published').first().waitFor();
    publish({ [SITE]: { ...shows, unavailable: true } });
    await site.getByRole('button', { name: 'Observe now: Security headers' }).click();
    await site.getByText('Could not be read this time', { exact: false }).first().waitFor();
    await accessible(first.page, 'Domains & sites, observed');
    await shoot(first.page, 'site-observed');
    const kin = (await ask('/api/assets/v1/sites', { cookie: owner.cookie })).body.sites;
    assert.deepEqual(kin.map(one => [one.target, one.state, one.policy.classes.length, one.observations.length]), [[SITE, 'verified', 3, 2]], JSON.stringify(kin));
    assert.deepEqual((await ask('/api/assets/v1/sites', { cookie: other.cookie })).body.sites, [], 'another workspace sees none of its sites');
    await first.page.goto('/workspace/neural?experience=assessments&view=map&fold=none');
    await first.page.locator('.ws-map-card[data-node^="proof:"]').waitFor();
    const assessed = await first.page.locator('.ws-map-card[data-node]').evaluateAll(cards => cards.map(one => [one.getAttribute('data-node').split(':')[0], one.getAttribute('aria-label')]));
    assert.deepEqual(['site', 'proof', 'policy', 'check'].map(kind => assessed.filter(([one]) => one === kind).length), [1, 1, 1, 3], JSON.stringify(assessed));
    assert.equal(assessed.filter(([one]) => one === 'finding').length, kin[0].findings.length, 'each finding once');
    const unread = assessed.find(([kind, said]) => kind === 'check' && said.includes('Security headers'))[1];
    assert(unread.includes('not read successfully') && !unread.includes('nothing found'), `a check that could not be read is not clean: ${unread}`);
    await accessible(first.page, 'Neural, assessments');
    await shoot(first.page, 'neural-assessments');
    await first.page.goto(`/workspace/assets/sites?site=${kin[0].assetId}`);
    await site.getByRole('button', { name: 'Revoke policy' }).click();
    await site.getByText('No policy is approved, so nothing about this site is read.').waitFor();
    const late = await ask(`/api/assets/v1/sites/${kin[0].assetId}/observe`, { method: 'POST', cookie: owner.cookie, body: { class: 'tls_certificate' } });
    assert.deepEqual([late.status, late.body.code], [409, 'SITE_OBSERVATION_NO_POLICY'], 'revoked, nothing more is read');
    await shoot(first.page, 'site-revoked');

    /* 5. Neither the signed-out nor the other account reads it. */
    assert.equal((await ask('/api/assets/v1/overview')).status, 401);
    assert.notEqual((await ask(`/api/code-security/v1/scans/${scanId}`, { cookie: other.cookie })).status, 200, 'another workspace\'s scan is not found');
    const borrowed = await ask('/api/code-security/v1/scans', { method: 'POST', cookie: other.cookie, body: { assetId: alpha[1] } });
    assert(borrowed.status >= 400 && borrowed.status < 500, `another workspace cannot scan the owner's repository: ${borrowed.status}`);

    /* What GitHub delivers, signed as GitHub signs it unless a signature is given, through the server as GitHub reaches it. */
    const deliver = (event, payload, { id = crypto.randomUUID(), signature } = {}) => {
      const body = JSON.stringify(payload);
      return ask('/integrations/github/webhook', { method: 'POST', body, headers: {
        'content-type': 'application/json', 'x-github-event': event, 'x-github-delivery': `slice-${id}`,
        'x-hub-signature-256': signature ?? `sha256=${crypto.createHmac('sha256', webhookSecret).update(body).digest('hex')}`
      } });
    };

    /*
     * 6. Automatic scans (ADR-123), from the owner's word to a finding that is gone. Off until the owner turns them on. Then a
     * push told twice, and one told after a later one, bring a single scan, of where the branch is; a move no push told of
     * is found by the look; the plane killed as soon as it has taken a push loses nothing; and a day on, a schedule scans the
     * same commit again.
     */
    const watchPath = `/api/code-security/v1/assets/${alpha[1]}/watch`;
    const watchNow = async (who = owner) => (await ask('/api/code-security/v1/watches', { cookie: who.cookie })).body.watches.find(one => one.assetId === alpha[1]);
    const scansNow = async () => (await ask(`/api/code-security/v1/scans?assetId=${alpha[1]}`, { cookie: owner.cookie })).body.scans;
    const eventually = async (what, look) => {
      for (const deadline = Date.now() + 90000; ;) {
        const found = await look();
        if (found) return found;
        if (Date.now() >= deadline) throw new Error(`${what} never came: ${JSON.stringify([await watchNow(), await scansNow()])}`);
        await new Promise(resolve => setTimeout(resolve, lately() > 150 ? 2000 : 500));
      }
    };
    /* The run's own database, as its own superuser. */
    const asAdmin = work => onDatabase(urlAs(new URL(ADMIN).username, decodeURIComponent(new URL(ADMIN).password)), work);
    /*
     * The minutes kept between automatic scans, passed at once: the next look is then an hour off, so only a push brings it
     * on; or due, as it is once that hour has passed with no push; or due with a day passed for the schedule too.
     */
    const timePasses = look => asAdmin(async admin => {
      await admin.query("UPDATE nv_code_scans SET requested_at = requested_at - interval '10 minutes' WHERE finished_at IS NOT NULL");
      await admin.query(`UPDATE nv_asset_watches SET not_before = now(), next_look_at = now() + $1::int4 * interval '1 hour', last_scheduled_at = last_scheduled_at - $2::int4 * interval '1 day'
                          WHERE ended_at IS NULL`, [look === 'an hour off' ? 1 : 0, look === 'a day on' ? 1 : 0]);
    });
    /* The repository changes at GitHub; answered with the commit its branch is then at, asked as the app asks. */
    const commitNow = async files => {
      const patched = await fetch(`${SIM}/_sim/repositories/101`, { method: 'POST', body: JSON.stringify({ files }) });
      assert.equal(patched.status, 204, await patched.text());
      const claims = `${encode({ alg: 'RS256', typ: 'JWT' })}.${encode({ iss: '42', iat: now() - 30, exp: now() + 300 })}`;
      const jwt = `${claims}.${crypto.sign('sha256', Buffer.from(claims), app.privateKey).toString('base64url')}`;
      const asked = { accept: 'application/vnd.github+json', 'user-agent': 'nv-slice', 'x-github-api-version': '2022-11-28' };
      const minted = await fetch(`${SIM}/app/installations/7/access_tokens`, { method: 'POST', headers: { ...asked, authorization: `Bearer ${jwt}` } });
      const { token } = await minted.json();
      assert(token, `the simulator mints a token: ${minted.status}`);
      const head = await (await fetch(`${SIM}/repos/octo-owner/alpha/commits/heads/main`, { headers: { ...asked, authorization: `Bearer ${token}` } })).json();
      assert.match(head.sha, /^[0-9a-f]{40}$/, JSON.stringify(head));
      return head.sha;
    };
    const push = (before, after, over) => deliver('push', { ref: 'refs/heads/main', before, after, created: false, deleted: false, forced: false,
      repository: { id: 101, full_name: 'octo-owner/alpha', pushed_at: now() }, installation: { id: 7 } }, over);
    const plain = { path: 'README.md', content: '# alpha\n' };
    const moved = { path: 'src/job.js', content: VULNERABLE };

    const [{ commit: scanned }] = await scansNow();
    assert.equal(await watchNow(), undefined, 'nothing is scanned on its own before its owner asks');
    assert.equal((await push(scanned, scanned)).status, 202, 'a push to a repository nobody asked for is taken and does nothing');
    for (const [method, body] of [['POST', { onPush: true, every: null }], ['POST', { paused: true }], ['DELETE', undefined], ['GET', undefined]]) {
      const theirs = await ask(watchPath, { method, cookie: other.cookie, body });
      assert(theirs.status >= 400 && theirs.status < 500, `another workspace's ${method} is refused: ${theirs.status}`);
    }
    /* From here on both accounts follow what is recorded (ADR-124), the owner in a page of their own as well, left open to the end. */
    const followedBy = who => follow({ origin: ORIGIN, cookie: who.cookie, workspace: who.state.body.workspace.id });
    const following = { owner: followedBy(owner), other: followedBy(other) };
    followers.push(following.owner, following.other);
    /*
     * One more page of the owner's, opened while a third of the minute's requests is left: to follow the activity is a
     * request as well, and a page that is refused it asks for it a minute later (use-live-activity.ts), and shows until
     * then what it had. On a fast machine this run and its open pages had used all 300 when the next one was opened.
     */
    const another = async () => {
      while (lately() > 200) await new Promise(resolve => setTimeout(resolve, 500));
      const page = await first.context.newPage();
      pages.push(page);
      await openShell(page, shell, owner.state);
      return page;
    };
    const live = await another();
    await live.goto('/workspace/activity?show=all');
    await live.getByText('New records appear here as they are written', { exact: false }).waitFor();
    await eventually('both streams', async () => following.owner.opened && following.other.opened);
    const recordedFrom = Date.now();
    /* The first page, in a page of its own, left open to the end as well (ADR-128). */
    const front = await another();
    const overviewPage = await watchOverview({ ask, cookie: owner.cookie, stranger: other.cookie, asset: alpha[1], page: front, eventually, accessible, shoot });

    await first.page.goto(`/workspace/security/code?asset=${alpha[1]}`);
    const own = first.page.getByRole('region', { name: 'Continuous monitoring' });
    await own.getByText('Off. This repository is scanned only when you ask.').waitFor();
    await own.getByRole('button', { name: 'Turn on for 90 days' }).click();
    await own.getByText('Scanned when main moves, until', { exact: false }).waitFor();
    await eventually('the first look', async () => (await watchNow()).lastOutcome === 'no_new_commit');
    assert.equal((await scansNow()).length, 1, 'the commit already scanned is not scanned again');

    /* The finding's file is mended and the fault put in another, over two commits; the later push is told first and twice, the earlier one last. */
    const middle = await commitNow([plain]);
    const latest = await commitNow([plain, moved]);
    await timePasses('an hour off');
    const told = Date.now();
    const twice = crypto.randomUUID();
    for (const answer of [await push(middle, latest, { id: twice }), await push(middle, latest, { id: twice }), await push(scanned, middle)]) assert.equal(answer.status, 202, JSON.stringify(answer.body));
    assert.equal((await push(middle, 'f'.repeat(40), { signature: `sha256=${'0'.repeat(64)}` })).status, 401, 'an unsigned push is refused');
    const succeeded = (trigger, commit) => async () => (await scansNow()).find(one => one.trigger === trigger && one.commit === commit && one.state === 'succeeded');
    const pushed = await eventually('the scan the push brought', succeeded('push', latest));
    const took = at => `${((Date.parse(at) - told) / 1000).toFixed(1)} s`;
    console.log(`slice automatic scan: from the push told of, queued after ${took(pushed.requestedAt)}, published after ${took(pushed.finishedAt)}`);
    assert.equal((await scansNow()).length, 2, 'three deliveries of two moves bring one scan');
    const { events } = (await ask(watchPath, { cookie: owner.cookie })).body;
    assert.deepEqual(events.map(one => [one.source, one.after, one.state, one.outcome]), [['delivery', middle, 'settled', 'scan_queued'], ['delivery', latest, 'settled', 'scan_queued']],
      `each move is kept once, and each is answered: ${JSON.stringify(events)}`);
    /* The page left open shows it without a reload; what it changed is said: the finding mended, and the one that is new. */
    await first.page.getByRole('region', { name: 'Scans of octo-owner/alpha' }).getByText('after a push', { exact: false }).waitFor();
    const since = (await ask(`/api/code-security/v1/findings?assetId=${alpha[1]}`, { cookie: owner.cookie })).body;
    assert(since.resolved.some(one => one.path === 'src/run.js' && one.state === 'no_longer_found'), `the mended finding is no longer found: ${JSON.stringify(since.resolved)}`);
    assert(since.tracked.length >= 1 && since.tracked.every(one => one.path === 'src/job.js' && one.trend === 'new'), `the fault put in is new: ${JSON.stringify(since.tracked.map(one => [one.path, one.trend]))}`);
    await own.getByText('Changes the service learned of').click();
    await own.getByRole('listitem').first().waitFor();
    await accessible(first.page, 'Code Security, automatic scans');
    await shoot(first.page, 'automatic-scans');
    await overviewPage.pushed();

    /* A move no push told of: the look finds it, and says so. */
    const untold = await commitNow([plain, moved, { path: 'src/more.js', content: 'export const more = 1;\n' }]);
    await timePasses('due');
    await eventually('the scan the look brought', succeeded('catch_up', untold));
    /* The plane killed as soon as it has answered for a push, before it looks: started again, it scans what the push told of. */
    const survived = await commitNow([plain, { path: 'src/more.js', content: 'export const more = 2;\n' }, ...PACKAGES]);
    await timePasses('an hour off');
    assert.equal((await push(untold, survived)).status, 202);
    /* Read while no plane runs: one started again answers it within moments. */
    await restart(async () => {
      const { rows } = await asAdmin(admin => admin.query("SELECT after_sha FROM nv_asset_events WHERE state = 'pending'"));
      assert.deepEqual(rows, [{ after_sha: survived }], 'the push taken is still there to be answered');
    });
    await eventually('the scan of the push taken before the plane was killed', succeeded('push', survived));
    /* A schedule as well, by the owner's hand on the page left open through all of it: a day on, the commit is scanned again though the branch has not moved. */
    await own.getByLabel('And on a schedule').selectOption({ label: 'Yes, every day' });
    await own.getByRole('button', { name: 'Save, for 90 days' }).click();
    await own.getByText('Scanned when main moves, and every day, until', { exact: false }).waitFor();
    await timePasses('a day on');
    await eventually('the scan of the schedule', succeeded('schedule', survived));
    const acts = (await ask('/api/assets/v1/activity', { cookie: owner.cookie })).body.events.filter(one => one.stage === 'watch' || /^admitted_/.test(one.reason));
    assert.deepEqual(acts.map(one => [one.reason, one.actor]).reverse(),
      [['watch_set', 'you'], ['admitted_push', 'service'], ['admitted_catch_up', 'service'], ['admitted_push', 'service'], ['watch_changed', 'you'], ['admitted_schedule', 'service']],
      `the owner turned it on and changed it, and the service did the rest: ${JSON.stringify(acts)}`);

    /* 7. What is known of the packages changes, and the code does not (ADR-125). */
    const rowsOf = (text, values) => asAdmin(async admin => (await admin.query(text, values)).rows);
    const packages = await another();
    /* The plane's own program as an operator runs it: beside the one that serves, with the address of its database and nothing else. */
    const program = args => execFileSync(planeBinary, args, { env: { PATH: process.env.PATH, NV_NATIVE_ASSETS_DATABASE_URL: settings.NV_NATIVE_ASSETS_DATABASE_URL }, encoding: 'utf8' });
    const lags = await followAdvisories({ file: advisories, program, ask, cookie: owner.cookie, stranger: other.cookie, asset: alpha[1], page: packages, eventually, query: rowsOf, accessible, shoot });
    console.log(`slice advisory change: ${JSON.stringify({ changes: lags.length, inPlaceToJudgedMs: lags.map(one => one.judged), inPlaceToSeenMs: lags.map(one => one.seen) })}`);

    /* 8. An earlier result, asked about again when what it rests on changes (ADR-127). */
    const recall = await followAssurance({
      file: advisories, ask, cookie: owner.cookie, stranger: other.cookie, asset: alpha[1], fullName: 'octo-owner/alpha', page: packages, eventually, query: rowsOf, restart, accessible, shoot
    });
    console.log(`slice earlier results: ${JSON.stringify(recall)}`);
    /* And a record that its builder signed, told as that for as long as the operator trusts the key. */
    const vouched = await followSignatures({ file: builders, ask, cookie: owner.cookie, stranger: other.cookie, asset: alpha[1], fullName: 'octo-owner/alpha', page: packages, eventually, query: rowsOf, accessible, shoot });
    console.log(`slice signed records: ${JSON.stringify(vouched)}`);
    await packages.close();
    /* 9. The first page follows an advisory as well, and counts nothing of a repository once its access has ended (ADR-128). */
    const advised = await overviewPage.advised({ file: advisories, scans: async () => (await rowsOf('SELECT count(*)::int AS scans, sum(files_served)::int AS files FROM nv_code_scans'))[0] });
    console.log(`slice overview: ${JSON.stringify({ advisoryInPlaceToSeenMs: advised.seenMs })}`);
    /* 10. One advisory, and one finding, followed through the records they touch (ADR-129), on a page left open to the end. */
    const neural = await another();
    const investigation = await followInvestigation({
      file: advisories, ask, cookie: owner.cookie, stranger: other.cookie, asset: alpha[1], fullName: 'octo-owner/alpha', finding: target.findingId, page: neural, eventually, query: rowsOf, restart, accessible, shoot
    });
    console.log(`slice investigation: ${JSON.stringify({ advisoryInPlaceToSeenMs: investigation.seenMs, records: investigation.records, relations: investigation.relations })}`);

    if (MEASURE) {
      const child = pid => execFileSync('ps', ['-o', 'pid=,args=', '--ppid', String(pid)], { encoding: 'utf8' }).split('\n').filter(Boolean).map(line => [Number.parseInt(line, 10), line]);
      const { spent } = await measure({
        count: MEASURE, ask, cookie: owner.cookie, eventually, timePasses,
        deliver: (id, name, one) => deliver('push', { ref: 'refs/heads/main', before: one.before, after: one.after, repository: { id, full_name: name, pushed_at: now() }, installation: { id: 7 } }, { id: one.id }),
        change: (id, files) => fetch(`${SIM}/_sim/repositories/${id}`, { method: 'POST', body: JSON.stringify({ files }) }),
        query: rowsOf,
        processes: () => Object.fromEntries([['plane', planeBinary], ['server', 'apps/api'], ['worker', 'worker']].flatMap(([name, mark]) => child(host.pid).filter(([, line]) => line.includes(mark)).slice(0, 1).map(([pid]) => [name, pid])))
      });
      await measureAdvisories({ file: advisories, count: MEASURE, query: rowsOf, spent, eventually, spread });
    }

    /*
     * What was recorded meanwhile was told, all of it, though the plane was killed and the server with it: each stream
     * connected again from where it was, and holds what the database holds of its own workspace and nothing else.
     */
    const auditOf = async who => (await asAdmin(admin => admin.query('SELECT audit_id::text AS id, (extract(epoch FROM at) * 1000)::int8 AS at FROM nv_asset_audit WHERE workspace_id = $1::uuid',
      [who.state.body.workspace.id]))).rows.map(one => ({ id: one.id, at: Number(one.at) }));
    const missing = async () => (await auditOf(owner)).filter(one => one.at >= recordedFrom && !following.owner.told.has(one.id));
    await eventually('every record told', async () => (await missing()).length === 0);
    for (const [who, seen] of [[owner, following.owner], [other, following.other]]) {
      const theirs = new Set((await auditOf(who)).map(one => one.id));
      assert.deepEqual([...seen.told.keys()].filter(id => !theirs.has(id)), [], 'a stream tells of its own workspace alone');
    }
    assert(following.owner.opened > 1, 'the stream was cut off with the plane, and opened again');
    const came = (await auditOf(owner)).filter(one => one.at >= recordedFrom).map(one => following.owner.told.get(one.id) - one.at);
    console.log(`slice live activity: ${JSON.stringify({ recorded: came.length, lost: 0, connections: following.owner.opened, toldAgain: following.owner.repeated, recordedToTold: spread(came) })}`);
    /* The page left open holds them too, with no reload, and says what a result changed. */
    const records = live.getByRole('region', { name: 'Recorded activity' });
    await records.getByText('Scan requested: made on its own, on its schedule', { exact: false }).first().waitFor();
    await records.getByText(/New since [0-9a-f]{7}: \d+\. Verified resolved since [0-9a-f]{7}: \d+\./).first().waitFor();
    await records.getByText('New records appear here as they are written', { exact: false }).waitFor();
    await accessible(live, 'Activity, followed');
    await shoot(live, 'activity-followed');
    await live.close();
    /* A session that ends takes its stream with it. */
    const leaving = await signIn('user_sliceOther', 'sess_leaving');
    const left = followedBy(leaving);
    followers.push(left);
    await eventually('its stream', async () => left.opened);
    /* Confirmed, as a page does every few minutes, it goes on under another cookie: the stream with it, and nothing is said of an end. */
    const confirmed = await signIn('user_sliceOther', 'sess_leaving', leaving.cookie);
    assert.notEqual(confirmed.cookie, leaving.cookie);
    left.cookie = confirmed.cookie;
    await eventually('its stream under the new one', async () => left.opened > 1 || left.ended);
    assert(!left.ended, 'a session confirmed has not ended');
    const signedOut = await ask('/api/account/session', { method: 'DELETE', cookie: confirmed.cookie });
    assert(signedOut.status >= 200 && signedOut.status < 300, `signed out: ${signedOut.status}`);
    const leftAt = Date.now();
    await eventually('the end of its stream', async () => left.ended);
    assert(Date.now() - leftAt < 10000, 'told within a step or two');

    /* 8. GitHub's other deliveries: unsigned changes nothing; signed, a removed repository is removed. */
    const removal = { action: 'removed', installation: { id: 7 }, repositories_removed: [{ id: 102 }] };
    const unsigned = await deliver('installation_repositories', removal, { signature: `sha256=${'0'.repeat(64)}` });
    assert(unsigned.status >= 400 && unsigned.status < 500, `an unsigned delivery is refused: ${unsigned.status}`);
    const signed = await deliver('installation_repositories', removal);
    assert(signed.status >= 200 && signed.status < 300, `a signed delivery is applied: ${signed.status} ${JSON.stringify(signed.body)}`);
    /* The server's log and the plane's both name each by the reference its answer carried, and the plane's says what became of the one whose signature held. */
    const written = () => logs.split('\n').map(line => line.slice(line.indexOf('{'))).filter(line => line.startsWith('{')).map(line => { try { return JSON.parse(line); } catch { return {}; } });
    for (const [answer, status, became] of [[unsigned, 401, []], [signed, 202, ['applied']]]) {
      assert.match(answer.reference, /^nvx-[0-9a-f]{16}$/);
      await eventually(`the log's lines of a delivery answered ${status}`, async () => {
        const all = written();
        const thePlane = all.map(line => line.fields ?? {}).filter(fields => fields.reference === answer.reference);
        return all.some(line => line.correlationId === answer.reference && line.s === status)
          && thePlane.some(fields => fields.route === '/api/assets/v1/webhooks/github' && fields.status === status)
          && JSON.stringify(thePlane.flatMap(fields => fields.became ?? [])) === JSON.stringify(became);
      });
    }
    /* So does how the owner's connection at GitHub ended, of which its answer, a redirect like any other, told nothing. */
    assert(written().some(({ fields }) => fields?.message === 'a connection came back from GitHub' && fields.outcome === 'connected'), 'the log says that the connection was made');
    const narrowed = await ask('/api/assets/v1/overview', { cookie: owner.cookie });
    assert.match(JSON.stringify(narrowed.body), /"fullName":"octo-owner\/beta"[^}]*"presence":"removed"|"presence":"removed"[^}]*"fullName":"octo-owner\/beta"/, JSON.stringify(narrowed.body));

    /* 9. Disconnecting fences the repository: a scan is then refused, and automatic scans end with the access they rested on. */
    await first.page.goto('/workspace/management/integrations');
    await first.page.getByRole('button', { name: 'Disconnect, octo-owner' }).click();
    /* The question rises once and settles, and holds contrast in front of the dimmed page. */
    await first.page.getByRole('dialog').waitFor();
    const question = await first.page.evaluate(() => document.getAnimations().map(one => ({ name: one.animationName, iterations: one.effect.getComputedTiming().iterations })));
    assert(question.some(one => one.name === 'ws-dialog') && question.every(one => Number.isFinite(one.iterations)), `the question rises once, and nothing repeats: ${JSON.stringify(question)}`);
    await accessible(first.page, 'Disconnect question');
    if (SHOTS) await first.page.screenshot({ path: path.join(SHOTS, 'slice-question.png') });
    await first.page.getByRole('dialog').getByRole('button', { name: 'Disconnect' }).click();
    await first.page.getByRole('button', { name: 'Disconnect, octo-owner' }).waitFor({ state: 'detached', timeout: 20000 });
    const fenced = await ask('/api/code-security/v1/scans', { method: 'POST', cookie: owner.cookie, body: { assetId: alpha[1] } });
    assert.equal(fenced.status, 409, JSON.stringify(fenced.body));
    assert(['SCAN_NOT_SELECTED', 'SCAN_REFUSED'].includes(fenced.body.code), JSON.stringify(fenced.body));
    const over = await watchNow();
    assert.deepEqual([over.state, over.endedReason], ['ended', 'access_ended'], JSON.stringify(over));
    const before = (await scansNow()).length;
    assert.equal((await push(survived, 'a'.repeat(40))).status, 202);
    assert.deepEqual([(await ask(watchPath, { cookie: owner.cookie })).body.events.length, (await scansNow()).length], [events.length + 2, before], 'a push after that is not kept, and brings nothing');
    await shoot(first.page, 'disconnected');
    await overviewPage.ended();
    await investigation.over();
    /* Its records are kept, and Neural says they are history: what it holds today is not known. */
    await first.page.goto(`/workspace/neural?open=${alpha[1]}&view=list`);
    await first.page.getByRole('button', { name: /^Not known \d+$/ }).click();
    await first.page.getByText('No verified access covers this repository now', { exact: false }).waitFor();
    await accessible(first.page, 'Neural, disconnected');
    await shoot(first.page, 'neural-disconnected');

    await browser.close();
    browser = null;
    console.log('native vertical slice passed: connect (cross-site, resumed), claim refused, select, scan, findings, coverage, relations, a site proven, observed and revoked, automatic scans (pushes repeated and out of order, a push missed, the plane killed, a schedule), advisories changed and the code not, earlier results recalled and restored, a signed record told and its key taken back, an advisory and a finding followed, webhook, disconnect');
  } catch (error) {
    for (const page of pages) {
      const text = await page.locator('body').innerText({ timeout: 2000 }).catch(() => '(unreadable)');
      logs += `[page] at ${page.url()}:\n${text}\n`;
    }
    console.error(logs);
    throw error;
  } finally {
    await Promise.all(followers.map(one => one.stop()));
    if (browser) await browser.close().catch(() => {});
    /* Each process asked to stop, and waited for: the host stops its own in turn before the database is removed. */
    await Promise.all(children.map(child => (child.exitCode !== null || child.signalCode !== null ? null : new Promise(resolve => {
      child.once('exit', resolve);
      child.kill('SIGTERM');
      setTimeout(resolve, 15000).unref();
    }))));
    const measured = logs.split('\n').filter(line => line.includes('"host-memory-peak"'));
    if (measured.length) console.log(`slice memory: ${measured.at(-1).replace(/^\[host\] /, '')}`);
    await deprovision().catch(error => console.error(`The slice's database was not removed: ${error.message}`));
    fs.rmSync(work, { recursive: true, force: true });
    fs.rmSync(lab, { recursive: true, force: true });
    fs.rmSync(image, { recursive: true, force: true });
  }
}

main().catch(error => { console.error(error); process.exitCode = 1; });
