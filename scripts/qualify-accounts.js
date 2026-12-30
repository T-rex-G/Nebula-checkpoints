'use strict';

/*
 * G1a qualification of a deployment's accounts (ADR-102), in a real browser,
 * against the deployment's own Clerk development instance.
 *
 *   node scripts/qualify-accounts.js --origin https://<deployment> \
 *     --alpha <name>+clerk_test@example.com --beta <name>+clerk_test@example.com \
 *     [--report <file.json>] [--chromium <path to a Chromium binary>] [--proxy <HTTPS proxy URL>]
 *
 * Two synthetic accounts sign in through the account page as a person would,
 * and the run checks what the server must hold whatever the page does:
 *
 *   page       /account carries the instance's publishable key and the page
 *              policy Clerk documents, and nothing wider; the file is not
 *              served by its name; the application keeps its own policy
 *   cookie     the session cookie is HTTP-only, same-site Strict, host-only,
 *              and over HTTPS Secure under the __Host- name
 *   replay     a token the server has exchanged is refused the second time
 *   rotation   a confirmation issues a new session value and the old one
 *              stops working at once
 *   isolation  each account opens its own personal workspace and cannot read
 *              the other's, by its identifier or otherwise
 *   sign-out   signing out ends the server's session -- a copy of the cookie
 *              taken before is refused -- and Clerk's
 *   binding    signing in again opens the same workspace
 *   two tabs   a sign-out sent with a value another tab's confirmation has
 *              replaced still ends the session: the value that confirmation
 *              set opens nothing afterwards
 *   browser    no policy violation and no page error along the way
 *
 * Synthetic accounts only: each address must be a Clerk test address
 * (+clerk_test), which a development instance verifies with its fixed test
 * code, so no mailbox, password or key is involved. Clerk's bot screening
 * stands in front of sign-up, so the accounts are created beforehand
 * (dashboard or Backend API), not by this run. Tokens and cookie values stay
 * in memory, compared and never written out; the report holds outcomes only.
 */

const fs = require('node:fs');

const TEST_CODE = '424242';
const STEP_TIMEOUT_MS = 45_000;
const APP_HEADER = { 'x-nv': '1' };

function usage(message) {
  const error = new Error(`${message}\nUsage: node scripts/qualify-accounts.js --origin <url> --alpha <address> --beta <address> [--report <file>] [--chromium <path>] [--proxy <url>]`);
  error.usage = true;
  return error;
}

function parseArgs(argv) {
  const options = {};
  for (let index = 0; index < argv.length; index += 1) {
    const flag = argv[index];
    if (!['--origin', '--alpha', '--beta', '--report', '--chromium', '--proxy'].includes(flag)) throw usage(`Unknown argument: ${flag}`);
    const value = argv[index + 1];
    if (!value || value.startsWith('--')) throw usage(`${flag} needs a value`);
    options[flag.slice(2)] = value;
    index += 1;
  }
  let origin;
  try { origin = new URL(options.origin || ''); } catch { throw usage('--origin must be the deployment\'s origin'); }
  const local = ['localhost', '127.0.0.1'].includes(origin.hostname);
  if (origin.origin !== String(options.origin).replace(/\/+$/, '') || (origin.protocol !== 'https:' && !(local && origin.protocol === 'http:'))) {
    throw usage('--origin must be an https origin, or http on localhost');
  }
  for (const who of ['alpha', 'beta']) {
    if (!/^[a-z0-9._-]+\+clerk_test@[a-z0-9.-]+\.[a-z]{2,}$/i.test(options[who] || '')) throw usage(`--${who} must be a Clerk test address (name+clerk_test@domain)`);
  }
  if (options.alpha.toLowerCase() === options.beta.toLowerCase()) throw usage('--alpha and --beta must be two different accounts');
  if (options.proxy) {
    let proxy = null;
    try { proxy = new URL(options.proxy); } catch { proxy = null; }
    if (!proxy || !['http:', 'https:'].includes(proxy.protocol)) throw usage('--proxy must be an http(s) proxy URL');
  }
  return Object.freeze({
    origin: origin.origin, secure: origin.protocol === 'https:', alpha: options.alpha, beta: options.beta,
    report: options.report || '', chromium: options.chromium || '', proxy: options.proxy || ''
  });
}

/* The instance's Frontend API, read from a development publishable key as the page reads it. */
function frontendApiOf(publishableKey) {
  const match = /^pk_test_([A-Za-z0-9+/=_-]+)$/.exec(publishableKey || '');
  const host = match ? Buffer.from(match[1], 'base64').toString('utf8').replace(/\$$/, '') : '';
  return /^[a-z0-9-]+\.clerk\.accounts\.dev$/.test(host) ? `https://${host}` : '';
}

/* What the page policy lacks, or holds beyond, Clerk's documented set for this instance. */
function policyFindings(policy, frontendApi) {
  const directives = new Map(String(policy || '').split(';').map(part => part.trim()).filter(Boolean)
    .map(part => { const [name, ...sources] = part.split(/\s+/); return [name, sources]; }));
  const expected = {
    'default-src': ["'self'"],
    'script-src': ["'self'", frontendApi, 'https://challenges.cloudflare.com', 'https://*.protect.clerk.com'],
    'connect-src': ["'self'", frontendApi, 'https://*.protect.clerk.com:*'],
    'img-src': ["'self'", 'data:', 'https://img.clerk.com'],
    'frame-src': ['https://challenges.cloudflare.com', 'https://*.protect.clerk.com'],
    'worker-src': ["'self'", 'blob:'],
    'object-src': ["'none'"],
    'base-uri': ["'none'"],
    'form-action': ["'self'"],
    'frame-ancestors': ["'none'"]
  };
  const findings = [];
  for (const [name, sources] of Object.entries(expected)) {
    const held = directives.get(name);
    if (!held) { findings.push(`${name} is missing`); continue; }
    const extra = held.filter(source => !sources.includes(source));
    const lacking = sources.filter(source => !held.includes(source));
    if (extra.length) findings.push(`${name} also admits ${extra.join(' ')}`);
    if (lacking.length) findings.push(`${name} lacks ${lacking.join(' ')}`);
  }
  if (/unsafe-eval/.test(policy)) findings.push('the policy admits evaluation');
  if ((directives.get('script-src') || []).includes("'unsafe-inline'")) findings.push('the policy admits inline script');
  return findings;
}

function recorder() {
  const checks = [];
  return {
    checks,
    check(name, ok, detail) {
      checks.push({ name, ok: Boolean(ok), detail: String(detail || '') });
      console.log(`${ok ? 'ok  ' : 'FAIL'}  ${name}${detail ? ` -- ${detail}` : ''}`);
    }
  };
}

async function run(options, deps = {}) {
  const { chromium, request } = deps.playwright || require('@playwright/test');
  /* A browser does not read the shell's proxy settings: where one is needed, it is named. */
  const proxy = options.proxy ? { server: options.proxy, bypass: 'localhost,127.0.0.1' } : undefined;
  const { checks, check } = recorder();
  const browser = await chromium.launch({ ...(options.chromium ? { executablePath: options.chromium } : {}), ...(proxy ? { proxy } : {}) });
  const outsider = await request.newContext({ baseURL: options.origin, ...(proxy ? { proxy } : {}), extraHTTPHeaders: APP_HEADER });
  const cookieName = options.secure ? '__Host-nv_account' : 'nv_account';
  const troubles = [];
  try {
    /* The page and its policy, as any visitor receives them. */
    const served = await outsider.get('/account', { maxRedirects: 0 });
    const html = await served.text();
    const publishableKey = (/<meta name="nv-clerk-publishable-key" content="([^"]*)">/.exec(html) || [])[1] || '';
    const frontendApi = frontendApiOf(publishableKey);
    check('page: /account is the account page with the instance\'s publishable key', served.status() === 200 && Boolean(frontendApi), frontendApi || `status ${served.status()}`);
    const findings = policyFindings(served.headers()['content-security-policy'], frontendApi);
    check('page: the policy is Clerk\'s documented set and nothing wider', findings.length === 0, findings.join('; '));
    const raw = await outsider.get('/account.html', { maxRedirects: 0 });
    check('page: the built file is not served by its name', raw.status() === 404, `status ${raw.status()}`);
    const app = await outsider.get('/', { maxRedirects: 0 });
    check('page: the application keeps its own policy', !/clerk/.test(app.headers()['content-security-policy'] || ''), '');

    async function session(email) {
      const context = await browser.newContext({ viewport: { width: 1280, height: 820 } });
      const page = await context.newPage();
      page.on('console', message => { if (message.text().startsWith('nv-csp ')) troubles.push(`${email}: ${message.text()}`); });
      page.on('pageerror', error => troubles.push(`${email}: page error ${error.message}`));
      await page.addInitScript(() => globalThis.document.addEventListener('securitypolicyviolation', event => console.log(`nv-csp ${event.violatedDirective} ${event.blockedURI}`)));
      const call = (method, path, body) => page.evaluate(async ([method, path, body, header]) => {
        const response = await fetch(path, { method, headers: { ...header, 'content-type': 'application/json' }, credentials: 'same-origin', cache: 'no-store', body: body ? JSON.stringify(body) : undefined });
        let parsed = null;
        try { parsed = await response.json(); } catch { parsed = null; }
        return { status: response.status, body: parsed };
      }, [method, path, body, APP_HEADER]);
      const cookie = async () => (await context.cookies(options.origin)).find(entry => entry.name === cookieName) || null;
      const signIn = async () => {
        await page.goto(`${options.origin}/account`);
        const identifier = page.locator('input[name=identifier]');
        await identifier.waitFor({ timeout: STEP_TIMEOUT_MS });
        await identifier.fill(email);
        await page.getByRole('button', { name: 'Continue', exact: true }).click();
        const code = page.locator('input[autocomplete="one-time-code"], input[name=code]').first();
        await code.waitFor({ timeout: STEP_TIMEOUT_MS });
        await code.click();
        await page.keyboard.type(TEST_CODE, { delay: 40 });
        await page.locator('#acctTitle', { hasText: 'Your workspace' }).waitFor({ timeout: STEP_TIMEOUT_MS });
        return String(await page.locator('.acct-fact-value.acct-mono').textContent()).trim();
      };
      const freshToken = () => page.evaluate(() => globalThis.Clerk.session.getToken({ skipCache: true }));
      const withCookie = async (value, path) => {
        const response = await outsider.get(path, { headers: { cookie: `${cookieName}=${value}` }, maxRedirects: 0 });
        return response.status();
      };
      /* A sign-out sent as another tab would send it, with the value given. */
      const signOutWith = async value => (await outsider.delete('/api/account/session', { headers: { cookie: `${cookieName}=${value}` }, maxRedirects: 0 })).status();
      /* A confirmation sent as another tab would send it, with the value given: what it answered and the value it set, read from its own answer. */
      const confirmWith = async (value, token) => {
        const tab = await request.newContext({ baseURL: options.origin, ...(proxy ? { proxy } : {}), extraHTTPHeaders: APP_HEADER });
        try {
          const response = await tab.post('/api/account/session', { headers: { cookie: `${cookieName}=${value}`, 'content-type': 'application/json' }, data: { token }, maxRedirects: 0 });
          const set = response.headersArray().filter(header => header.name.toLowerCase() === 'set-cookie').map(header => header.value)
            .find(line => line.startsWith(`${cookieName}=`));
          let body = null;
          try { body = await response.json(); } catch { body = null; }
          return { status: response.status(), body, value: set ? set.slice(cookieName.length + 1).split(';')[0] : '' };
        } finally { await tab.dispose().catch(() => {}); }
      };
      /* The browser holds the value given, as it would had it set it. */
      const holdValue = value => context.addCookies([{ name: cookieName, value, url: options.origin, httpOnly: true, sameSite: 'Strict', secure: Boolean(options.secure) }]);
      return { context, page, call, cookie, signIn, freshToken, withCookie, signOutWith, confirmWith, holdValue };
    }

    /* Alpha signs in: its workspace, as the page shows it and as the server names it. */
    const alpha = await session(options.alpha);
    const alphaWorkspace = await alpha.signIn();
    const alphaAccount = await alpha.call('GET', '/api/account');
    check('alpha: signs in and opens a personal workspace it owns',
      alphaAccount.status === 200 && alphaAccount.body.workspace.id === alphaWorkspace && alphaAccount.body.workspace.kind === 'personal' && alphaAccount.body.workspace.role === 'owner',
      `status ${alphaAccount.status}`);

    const issued = await alpha.cookie();
    check('cookie: HTTP-only, same-site Strict, host-only, path /' + (options.secure ? ', Secure under __Host-' : ''),
      Boolean(issued) && issued.httpOnly && issued.sameSite === 'Strict' && issued.path === '/' && !issued.domain.startsWith('.') && (!options.secure || issued.secure),
      issued ? `${issued.name} httpOnly=${issued.httpOnly} sameSite=${issued.sameSite} secure=${issued.secure}` : 'no session cookie');

    /* A token is exchanged once; the exchange that confirms the session issues a new value and retires the old one. */
    const before = issued ? issued.value : '';
    const token = await alpha.freshToken();
    const confirmed = await alpha.call('POST', '/api/account/session', { token });
    const again = await alpha.call('POST', '/api/account/session', { token });
    check('replay: an exchanged token is refused the second time', confirmed.status === 200 && again.status === 409 && again.body.code === 'ACCOUNT_TOKEN_USED',
      `first ${confirmed.status}, second ${again.status} ${again.body && again.body.code}`);
    const after = await alpha.cookie();
    const oldStatus = await alpha.withCookie(before, '/api/account');
    const newStatus = after ? await alpha.withCookie(after.value, '/api/account') : 0;
    check('rotation: the confirmation issues a new session value and the old one stops working', Boolean(after) && after.value !== before && oldStatus === 401 && newStatus === 200,
      `old ${oldStatus}, new ${newStatus}`);

    /* The provider's token is the class the server accepts: only the names of its claims are reported. */
    const sample = JSON.parse(Buffer.from(String(await alpha.freshToken()).split('.')[1] || '', 'base64url').toString('utf8'));
    check('token class: the provider issues version-2 session tokens, bound to a session, with no audience or actor',
      sample.v === 2 && /^sess_/.test(String(sample.sid)) && !('aud' in sample) && !('client_id' in sample) && !('scope' in sample) && !('act' in sample),
      `claims ${Object.keys(sample).sort().join(',')}`);

    /* Two confirmations of one session at once, as two tabs send them, leave one live value and one end. */
    const racing = await alpha.cookie();
    const tokens = [await alpha.freshToken(), await alpha.freshToken()];
    const raced = racing ? await Promise.all(tokens.map(value => alpha.confirmWith(racing.value, value))) : [];
    const opens = await Promise.all(raced.map(answer => (answer.value ? alpha.withCookie(answer.value, '/api/account') : 0)));
    const ends = new Set(raced.map(answer => answer.body && answer.body.session && answer.body.session.expiresAt));
    check('renewal: two confirmations at once leave one live session value, and the session keeps its one end',
      raced.length === 2 && raced.every(answer => answer.status === 200) && opens.filter(status => status === 200).length === 1 && ends.size === 1,
      `answers ${raced.map(answer => answer.status).join('/')}, values that open ${opens.filter(status => status === 200).length}, ends ${ends.size}`);
    const survivor = raced[opens.indexOf(200)];
    if (survivor) await alpha.holdValue(survivor.value);

    /* Beta: its own workspace, and nothing of alpha's. */
    const beta = await session(options.beta);
    const betaWorkspace = await beta.signIn();
    const betaCurrent = await beta.call('GET', '/api/workspaces/current');
    check('isolation: beta opens a workspace of its own', betaWorkspace !== alphaWorkspace && betaCurrent.status === 200 && betaCurrent.body.workspace.id === betaWorkspace, '');
    const crossBeta = await beta.call('GET', `/api/workspaces/${alphaWorkspace}`);
    const crossAlpha = await alpha.call('GET', `/api/workspaces/${betaWorkspace}`);
    check('isolation: neither account can read the other\'s workspace', crossBeta.status === 404 && crossAlpha.status === 404,
      `beta->alpha ${crossBeta.status}, alpha->beta ${crossAlpha.status}`);

    /* Signing out ends the server's session and Clerk's; a copy of the cookie taken before is refused. */
    const held = await alpha.cookie();
    const early = await alpha.freshToken();
    await alpha.page.getByRole('button', { name: 'Sign out', exact: true }).click();
    await alpha.page.locator('#acctTitle', { hasText: 'Sign in to' }).waitFor({ timeout: STEP_TIMEOUT_MS });
    const copied = held ? await alpha.withCookie(held.value, '/api/account') : 0;
    const clerkSession = await alpha.page.evaluate(() => Boolean(globalThis.Clerk && globalThis.Clerk.session));
    check('sign-out: a copy of the cookie taken before is refused, and Clerk\'s session is gone', Boolean(held) && copied === 401 && !clerkSession, `copy ${copied}, clerk session ${clerkSession}`);
    /* A token issued before the sign-out -- an exchange on its way as the person signed out -- opens nothing. */
    const late = await alpha.confirmWith('', early);
    check('sign-out: a token issued before it opens nothing afterwards', late.status === 401 && late.body && late.body.code === 'ACCOUNT_SIGNED_OUT' && !late.value,
      `status ${late.status} ${late.body && late.body.code}`);

    /* Signing in again opens the same workspace: the account is bound to its provider subject, not to a session. */
    const again2 = await alpha.signIn();
    check('binding: signing in again opens the same workspace', again2 === alphaWorkspace, '');

    /*
     * Two tabs: one confirms the session while the other signs out with the
     * value it held before that confirmation reached it. The sign-out ends the
     * session; the value the confirmation set opens nothing, and a token issued
     * before the sign-out opens nothing either.
     */
    const stale = await alpha.cookie();
    const before2 = await alpha.freshToken();
    /* Tokens minted in the same second carry the same claims and so the same signature: the other tab's is minted a second later. */
    await alpha.page.waitForTimeout(1100);
    const otherToken = await alpha.freshToken();
    const otherTab = stale && otherToken !== before2 ? await alpha.confirmWith(stale.value, otherToken) : { status: 0, value: '' };
    const liveBefore = otherTab.value ? await alpha.withCookie(otherTab.value, '/api/account') : 0;
    const staleOut = stale ? await alpha.signOutWith(stale.value) : 0;
    const liveAfter = otherTab.value ? await alpha.withCookie(otherTab.value, '/api/account') : 0;
    const reopened = await alpha.confirmWith(otherTab.value, before2);
    check('two tabs: a sign-out with a value another tab\'s confirmation replaced ends the session',
      otherTab.status === 200 && liveBefore === 200 && staleOut === 204 && liveAfter === 401 && reopened.status === 401 && !reopened.value,
      `confirmation ${otherTab.status}, its value before ${liveBefore}, stale sign-out ${staleOut}, its value after ${liveAfter}, earlier token ${reopened.status}`);

    await beta.page.getByRole('button', { name: 'Sign out', exact: true }).click();
    await beta.page.locator('#acctTitle', { hasText: 'Sign in to' }).waitFor({ timeout: STEP_TIMEOUT_MS });
    await alpha.page.getByRole('button', { name: 'Sign out', exact: true }).click();
    await alpha.page.locator('#acctTitle', { hasText: 'Sign in to' }).waitFor({ timeout: STEP_TIMEOUT_MS });
    check('browser: no policy violation and no page error', troubles.length === 0, troubles.join('; '));
  } finally {
    await outsider.dispose().catch(() => {});
    await browser.close().catch(() => {});
  }
  return checks;
}

async function main(argv = process.argv.slice(2), deps = {}) {
  const options = parseArgs(argv);
  let checks;
  try {
    checks = await run(options, deps);
  } catch (error) {
    checks = [{ name: 'run', ok: false, detail: String(error && error.message ? error.message.split('\n')[0] : error) }];
    console.log(`FAIL  run -- ${checks[0].detail}`);
  }
  const report = { ok: checks.every(check => check.ok), origin: options.origin, at: new Date().toISOString(), checks };
  if (options.report) fs.writeFileSync(options.report, `${JSON.stringify(report, null, 2)}\n`);
  console.log(report.ok ? `account qualification passed: ${checks.length} checks` : `account qualification FAILED: ${checks.filter(check => !check.ok).length} of ${checks.length} checks`);
  return report;
}

if (require.main === module) {
  main().then(report => { process.exitCode = report.ok ? 0 : 1; }, error => { console.error(error.usage ? error.message : error); process.exitCode = 2; });
}

module.exports = { main, parseArgs, frontendApiOf, policyFindings };
