/*
 * Domains and sites as the workspace shows them (mission section 6, ADR-119): the plane's sites read as the plane
 * writes them (GET /api/assets/v1/sites and the routes under it), and every state, method, check, finding and refusal
 * said in plain words. No DOM here.
 *
 * A site is a name this workspace registers, proves it controls, and approves passive checks of. Nothing here reads a
 * site itself: the plane does, and only for a name proven and a check approved. The answers are read strictly, as the
 * asset overview is (assets-model.ts): an answer this page does not understand is not shown as an empty one. A site's
 * observations and findings are optional in the answer, and absent means none were recorded.
 */
import { NO_ANSWER } from '../assets/assets-model.ts';
import type { Answer, Look } from '../assets/assets-model.ts';

export const SITES_PATH = '/api/assets/v1/sites';
export const SITES_PAGE = '/workspace/assets/sites';
export const sitePath = (assetId: string): string => `${SITES_PATH}/${encodeURIComponent(assetId)}`;
export const siteActionPath = (assetId: string, action: 'challenge' | 'verify' | 'policy' | 'observe'): string => `${sitePath(assetId)}/${action}`;

export const SITE_KINDS = Object.freeze(['domain', 'host'] as const);
export type SiteKind = (typeof SITE_KINDS)[number];
export const SITE_STATES = Object.freeze(['pending', 'verified', 'expired', 'removed'] as const);
export type SiteState = (typeof SITE_STATES)[number];
export const METHODS = Object.freeze(['dns_txt', 'https_well_known'] as const);
export type Method = (typeof METHODS)[number];
/* The passive checks, in the order the page lists them. */
export const CLASSES = Object.freeze(['tls_certificate', 'dns_email_policy', 'security_headers'] as const);
export type CheckClass = (typeof CLASSES)[number];
/* Most severe first. */
export const SITE_SEVERITIES = Object.freeze(['high', 'medium', 'low'] as const);
export type SiteSeverity = (typeof SITE_SEVERITIES)[number];

export interface SitePolicy {
  readonly policyId: string;
  readonly classes: readonly CheckClass[];
  readonly intervalSeconds: number;
  readonly dailyBudget: number;
  readonly approvedAt: string;
  readonly expiresAt: string;
  readonly expired: boolean;
}
export interface Observation { readonly class: CheckClass; readonly observedAt: string; readonly result: Readonly<Record<string, unknown>> }
export interface SiteFinding { readonly rule: string; readonly class: CheckClass; readonly severity: SiteSeverity; readonly evidence: unknown; readonly observedAt: string }
export interface Site {
  readonly assetId: string;
  readonly kind: SiteKind;
  readonly target: string;
  readonly state: SiteState;
  readonly verifiedMethod: string | null;
  readonly verifiedAt: string | null;
  readonly verifiedUntil: string | null;
  readonly epoch: number;
  readonly registeredAt: string;
  readonly policy: SitePolicy | null;
  readonly observations: readonly Observation[];
  readonly findings: readonly SiteFinding[];
}

/* What a challenge asks to be published: a TXT record at a DNS name, or a file's body at an HTTPS address. */
export type Instructions = { readonly name: string; readonly value: string } | { readonly url: string; readonly body: string };
export interface Challenge { readonly challengeId: string; readonly method: Method; readonly expiresAt: string; readonly instructions: Instructions }
export interface Observed { readonly observationId: string; readonly class: CheckClass; readonly state: 'recorded' | 'unavailable'; readonly result: Readonly<Record<string, unknown>> | null }

/* ---- Reading ---- */

const isRecord = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value);
const isText = (value: unknown): value is string => typeof value === 'string' && value.length > 0;
const isCount = (value: unknown): value is number => typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
const oneOf = <T extends string>(values: readonly T[], value: unknown): value is T => values.some(one => one === value);
const orNull = (value: unknown): value is string | null => value === null || isText(value);
/* Every item read, or null when any one of them is not what the plane writes. Absent is none. */
const every = <T>(list: unknown, read: (one: unknown) => T | null): readonly T[] | null => {
  if (list === undefined) return [];
  if (!Array.isArray(list)) return null;
  const read_ = list.map(read);
  return read_.every((one): one is T => one !== null) ? read_ : null;
};

function readPolicy(one: unknown): SitePolicy | null {
  if (!isRecord(one) || !Array.isArray(one.classes) || !one.classes.every(value => oneOf(CLASSES, value))) return null;
  const { policyId, intervalSeconds, dailyBudget, approvedAt, expiresAt, expired } = one;
  if (!isText(policyId) || !isCount(intervalSeconds) || !isCount(dailyBudget) || !isText(approvedAt) || !isText(expiresAt) || typeof expired !== 'boolean') return null;
  return { policyId, classes: one.classes as CheckClass[], intervalSeconds, dailyBudget, approvedAt, expiresAt, expired };
}

const readObservation = (one: unknown): Observation | null =>
  (isRecord(one) && oneOf(CLASSES, one.class) && isText(one.observedAt) && isRecord(one.result) ? { class: one.class, observedAt: one.observedAt, result: one.result } : null);

const readFinding = (one: unknown): SiteFinding | null =>
  (isRecord(one) && isText(one.rule) && oneOf(CLASSES, one.class) && oneOf(SITE_SEVERITIES, one.severity) && isText(one.observedAt)
    ? { rule: one.rule, class: one.class, severity: one.severity, evidence: one.evidence ?? null, observedAt: one.observedAt } : null);

/* One site as the plane writes it, or null. */
export function readSiteRecord(one: unknown): Site | null {
  if (!isRecord(one)) return null;
  const { assetId, kind, target, state, verifiedMethod, verifiedAt, verifiedUntil, epoch, registeredAt } = one;
  if (!isText(assetId) || !oneOf(SITE_KINDS, kind) || !isText(target) || !oneOf(SITE_STATES, state) || !isCount(epoch) || !isText(registeredAt)) return null;
  if (!orNull(verifiedMethod) || !orNull(verifiedAt) || !orNull(verifiedUntil)) return null;
  const policy = one.policy === null ? null : readPolicy(one.policy);
  const observations = every(one.observations, readObservation);
  const findings = every(one.findings, readFinding);
  if ((one.policy !== null && !policy) || !observations || !findings) return null;
  return { assetId, kind, target, state, verifiedMethod, verifiedAt, verifiedUntil, epoch, registeredAt, policy, observations, findings };
}

/* The list (`{sites}`), or null. */
export function readSites(body: unknown): readonly Site[] | null {
  return isRecord(body) && Array.isArray(body.sites) ? every(body.sites, readSiteRecord) : null;
}

/* The list with whether this deployment reads sites at all (`checks`), or null. */
export interface SiteList { readonly checks: 'on' | 'off'; readonly sites: readonly Site[] }
export function readSiteList(body: unknown): SiteList | null {
  const sites = readSites(body);
  if (!sites || !isRecord(body) || (body.checks !== 'on' && body.checks !== 'off')) return null;
  return { checks: body.checks, sites };
}

/* One site (`{site}`, as registering, reading, verifying and changing a policy answer), or null. */
export const readSite = (body: unknown): Site | null => (isRecord(body) ? readSiteRecord(body.site) : null);

/* An issued challenge, or null: its instructions must be the ones its method publishes. */
export function readChallenge(body: unknown): Challenge | null {
  if (!isRecord(body) || !isText(body.challengeId) || !oneOf(METHODS, body.method) || !isText(body.expiresAt) || !isRecord(body.instructions)) return null;
  const { name, value, url, body: served } = body.instructions;
  const head = { challengeId: body.challengeId, method: body.method, expiresAt: body.expiresAt };
  if (body.method === 'dns_txt') return isText(name) && isText(value) ? { ...head, instructions: { name, value } } : null;
  return isText(url) && isText(served) ? { ...head, instructions: { url, body: served } } : null;
}

/* What one observation came back with, or null. */
export function readObserved(body: unknown): Observed | null {
  if (!isRecord(body) || !isText(body.observationId) || !oneOf(CLASSES, body.class)) return null;
  if (body.state === 'recorded' && isRecord(body.result)) return { observationId: body.observationId, class: body.class, state: 'recorded', result: body.result };
  return body.state === 'unavailable' ? { observationId: body.observationId, class: body.class, state: 'unavailable', result: null } : null;
}

/* ---- Words and looks ---- */

const KIND_LABELS: Readonly<Record<SiteKind, string>> = Object.freeze({ domain: 'Domain', host: 'Host' });
export const kindLabel = (kind: SiteKind): string => KIND_LABELS[kind];
/* What each kind is, and how it is proven: said beside the choice. */
export const KIND_HELP: Readonly<Record<SiteKind, string>> = Object.freeze({
  domain: 'A domain, such as example.com, is proven by a DNS TXT record you publish.',
  host: 'A host, such as www.example.com, is proven by a DNS TXT record or by a file you serve over HTTPS.'
});

const STATE_LABELS: Readonly<Record<SiteState, string>> = Object.freeze({ pending: 'Not yet proven', verified: 'Verified', expired: 'Proof expired', removed: 'Removed' });
const STATE_SENTENCES: Readonly<Record<SiteState, string>> = Object.freeze({
  pending: 'Control of this name has not been proven, so nothing about it is read.',
  verified: 'This workspace proved it controls this name. Only the checks its monitoring policy allows are read.',
  expired: 'The proof of control has expired, so nothing about it is read until it is proven again.',
  removed: 'This site was removed from the workspace. Nothing about it is read.'
});
const STATE_LOOKS: Readonly<Record<SiteState, Look>> = Object.freeze({
  pending: { tone: 'pending', glyph: 'ring' },
  verified: { tone: 'good', glyph: 'check' },
  expired: { tone: 'serious', glyph: 'alert' },
  removed: { tone: 'neutral', glyph: 'dash' }
});
export const stateLabel = (state: SiteState): string => STATE_LABELS[state];
export const stateSentence = (state: SiteState): string => STATE_SENTENCES[state];
export const stateLook = (state: SiteState): Look => STATE_LOOKS[state];

const METHOD_LABELS: Readonly<Record<Method, string>> = Object.freeze({ dns_txt: 'DNS TXT record', https_well_known: 'File served over HTTPS' });
export const methodLabel = (method: string): string => (oneOf(METHODS, method) ? METHOD_LABELS[method] : method);

/* The ways a kind of site can be proven: a domain only by DNS, a host by DNS or an HTTPS file. */
export const methodsFor = (kind: SiteKind): readonly Method[] => (kind === 'domain' ? ['dns_txt'] : METHODS);

const CLASS_WORDS: Readonly<Record<CheckClass, { readonly label: string; readonly reads: string }>> = Object.freeze({
  tls_certificate: { label: 'TLS certificate', reads: 'The certificate the site presents: who issued it, the names it covers and its dates.' },
  dns_email_policy: { label: 'DNS email policy', reads: 'The SPF and DMARC records the name publishes in DNS.' },
  security_headers: { label: 'Security headers', reads: 'The security headers the site\'s home page sends.' }
});
export const classLabel = (one: CheckClass): string => CLASS_WORDS[one].label;
export const classReads = (one: CheckClass): string => CLASS_WORDS[one].reads;

const SEVERITY_LABELS: Readonly<Record<SiteSeverity, string>> = Object.freeze({ high: 'High', medium: 'Medium', low: 'Low' });
const SEVERITY_LOOKS: Readonly<Record<SiteSeverity, Look>> = Object.freeze({
  high: { tone: 'serious', glyph: 'alert' }, medium: { tone: 'warning', glyph: 'alert' }, low: { tone: 'info', glyph: 'dot' }
});
export const severityLabel = (severity: SiteSeverity): string => SEVERITY_LABELS[severity];
export const severityLook = (severity: SiteSeverity): Look => SEVERITY_LOOKS[severity];

/* The product's rules, said where sites are registered and observed. */
export const SITE_RULES = Object.freeze([
  'Only names this workspace has proven it controls are observed, and only with the checks you approve for each.',
  'Every observation is a passive read of the site\'s own name: its certificate, its published DNS records, or the headers of its home page. Nothing is sent to it but those reads, and nothing on it is tested.',
  'No scan of arbitrary addresses is offered: nothing is read for a name this workspace has not proven.'
]);

/* Said wherever proving or observing would be offered, on a deployment that reads no site. */
export const CHECKS_OFF = 'Site checks are off in this deployment. You can register a name, but control of it cannot be proven, and nothing about it can be observed, until they are turned on. Publish nothing for it yet.';

/* ---- Policy terms ---- */

const HOUR = 3600;
const DAY = 86_400;
/* The plane's bounds (nv_authority::site Terms): an interval of an hour to a week, 1 to 24 observations a day, a life of up to 90 days. */
const WEEK_HOURS = 168;
const MOST_A_DAY = 24;
const LONGEST_DAYS = 90;
/* What the form asks, in the units it asks them: hours, observations a day, days. */
export const POLICY_LIMITS = Object.freeze({
  intervalHours: { min: 1, max: WEEK_HOURS },
  dailyBudget: { min: 1, max: MOST_A_DAY },
  lifetimeDays: { min: 1, max: LONGEST_DAYS }
});
export interface PolicyForm {
  readonly classes: readonly CheckClass[];
  readonly intervalHours: string;
  readonly dailyBudget: string;
  readonly lifetimeDays: string;
}
export interface PolicyBody { readonly classes: readonly CheckClass[]; readonly intervalSeconds: number; readonly dailyBudget: number; readonly lifetimeSeconds: number }
export type PolicyField = keyof PolicyForm;
export type PolicyCheck =
  | { readonly ok: true; readonly body: PolicyBody }
  | { readonly ok: false; readonly problems: Readonly<Partial<Record<PolicyField, string>>> };
/* Each check once a day, for a month. */
export const POLICY_DEFAULTS: PolicyForm = Object.freeze({ classes: CLASSES, intervalHours: '24', dailyBudget: '3', lifetimeDays: '30' });

/* A whole number written in decimal digits: matches "24"; refuses "", "1.5", "-1", "1e3", " 3".
   https://regex101.com/?flavor=javascript&regex=%5E%5Cd%7B1%2C6%7D%24&testString=24%0A1.5%0A-1%0A1e3%0A%203 */
const WHOLE = /^\d{1,6}$/;
const within = (text: string, limit: { readonly min: number; readonly max: number }): number | null => {
  const value = WHOLE.test(text) ? Number(text) : Number.NaN;
  return value >= limit.min && value <= limit.max ? value : null;
};

/* The form's terms as the plane takes them, or what is wrong with each field, in words. */
export function checkPolicy(form: PolicyForm): PolicyCheck {
  const interval = within(form.intervalHours, POLICY_LIMITS.intervalHours);
  const budget = within(form.dailyBudget, POLICY_LIMITS.dailyBudget);
  const lifetime = within(form.lifetimeDays, POLICY_LIMITS.lifetimeDays);
  const range = (limit: { readonly min: number; readonly max: number }): string => `Enter a whole number from ${limit.min} to ${limit.max}.`;
  const problems: Partial<Record<PolicyField, string>> = {
    ...(form.classes.length ? {} : { classes: 'Choose at least one check.' }),
    ...(interval === null ? { intervalHours: range(POLICY_LIMITS.intervalHours) } : {}),
    ...(budget === null ? { dailyBudget: range(POLICY_LIMITS.dailyBudget) } : {}),
    ...(lifetime === null ? { lifetimeDays: range(POLICY_LIMITS.lifetimeDays) } : {})
  };
  if (interval === null || budget === null || lifetime === null || !form.classes.length) return { ok: false, problems };
  return { ok: true, body: { classes: CLASSES.filter(one => form.classes.includes(one)), intervalSeconds: interval * HOUR, dailyBudget: budget, lifetimeSeconds: lifetime * DAY } };
}

const plural = (count: number, one: string): string => `${count} ${one}${count === 1 ? '' : 's'}`;
/* How often a policy lets each check be read: "every hour", "every 6 hours", "every 2 days". */
export function intervalText(seconds: number): string {
  if (seconds % DAY === 0) return seconds === DAY ? 'every day' : `every ${plural(seconds / DAY, 'day')}`;
  if (seconds % HOUR === 0) return seconds === HOUR ? 'every hour' : `every ${plural(seconds / HOUR, 'hour')}`;
  return `every ${plural(seconds, 'second')}`;
}
/* A policy's terms in one sentence, its dates left to the page. */
export const termsText = (policy: SitePolicy): string =>
  `${policy.classes.map(classLabel).join(', ')}: each at most ${intervalText(policy.intervalSeconds)}, and at most ${plural(policy.dailyBudget, 'observation')} a day in all.`;

/* The checks that may be read now: a verified site's, under a policy that has not ended. */
export const allowedClasses = (site: Site): readonly CheckClass[] =>
  (site.state === 'verified' && site.policy && !site.policy.expired ? site.policy.classes : []);

/* ---- Observations ---- */

const FACT_LABELS: Readonly<Record<string, string>> = Object.freeze({
  subject: 'Subject', issuer: 'Issuer', notBefore: 'Valid from', notAfter: 'Valid until', names: 'Names it covers',
  spf: 'SPF records', dmarc: 'DMARC records', status: 'Home page answered with status'
});
const factValue = (value: unknown): string => {
  if (Array.isArray(value)) return value.length ? value.map(String).join(', ') : 'None published';
  return typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean' ? String(value) : JSON.stringify(value);
};
/* A recorded result's facts in words, each header by its own name; a fact this page has no label for is said by its name. */
export function resultFacts(result: Readonly<Record<string, unknown>>): readonly (readonly [string, string])[] {
  return Object.entries(result).flatMap(([name, value]): (readonly [string, string])[] => (name === 'headers' && isRecord(value)
    ? Object.entries(value).map(([header, sent]) => [header, factValue(sent)] as const)
    : [[FACT_LABELS[name] ?? name, factValue(value)] as const]));
}
export const UNREADABLE_RESULT = 'Could not be read: the site did not answer, or what it answered could not be read. Nothing was concluded from it.';

/* The newest observation of each check, in the checks' order. */
export function latestObservations(site: Site): readonly Observation[] {
  return CLASSES.flatMap(one => {
    const newest = site.observations.filter(seen => seen.class === one).sort((a, b) => b.observedAt.localeCompare(a.observedAt))[0];
    return newest ? [newest] : [];
  });
}

/* ---- Findings ---- */

interface Explained { readonly title: string; readonly why: string; readonly fix: string }
const FINDINGS: Readonly<Record<string, Explained>> = Object.freeze({
  certificate_expired: { title: 'The certificate has expired',
    why: 'The certificate the site presents is past its end date, so browsers warn visitors or refuse to connect.',
    fix: 'Renew the certificate and install the new one on the server now.' },
  certificate_expiring: { title: 'The certificate expires soon',
    why: 'The certificate the site presents ends within the coming weeks.',
    fix: 'Renew it before it ends, or check that automatic renewal is working.' },
  certificate_expiring_soon: { title: 'The certificate expires within days',
    why: 'The certificate the site presents ends within days; once it does, browsers warn visitors or refuse to connect.',
    fix: 'Renew it and install the new one now.' },
  certificate_name_mismatch: { title: 'The certificate does not name this site',
    why: 'The certificate the site presents does not cover this name, so browsers tell visitors the connection is not private.',
    fix: 'Install a certificate whose names include this one.' },
  hsts_missing: { title: 'Strict-Transport-Security is not sent',
    why: 'Without it, a browser can be led to reach the site over unencrypted HTTP.',
    fix: 'Send Strict-Transport-Security with a max-age of at least one year (31536000).' },
  hsts_short: { title: 'Strict-Transport-Security lasts too short a time',
    why: 'Its max-age is short, so browsers forget to insist on HTTPS soon after a visit.',
    fix: 'Raise its max-age to at least one year (31536000).' },
  csp_missing: { title: 'No Content-Security-Policy is sent',
    why: 'Nothing limits where the site\'s pages may load scripts and other content from, so injected content runs freely.',
    fix: 'Send a Content-Security-Policy that names only the sources your pages need.' },
  nosniff_missing: { title: 'X-Content-Type-Options: nosniff is not sent',
    why: 'Browsers may treat a file as another type than the one declared, and run it.',
    fix: 'Send X-Content-Type-Options: nosniff.' },
  framing_unrestricted: { title: 'Any site may frame this one',
    why: 'Nothing stops another site showing this one inside a frame, which can trick visitors into clicking what they cannot see.',
    fix: 'Send Content-Security-Policy frame-ancestors, or X-Frame-Options: DENY or SAMEORIGIN.' },
  spf_missing: { title: 'No SPF record is published',
    why: 'Receivers cannot tell which servers may send mail for this name, so forged mail is harder to refuse.',
    fix: 'Publish one TXT record starting v=spf1 that lists the servers sending your mail and ends with -all or ~all.' },
  spf_multiple: { title: 'More than one SPF record is published',
    why: 'Two or more v=spf1 records make the SPF check fail for every message from this name.',
    fix: 'Merge them into a single v=spf1 record.' },
  spf_permissive: { title: 'The SPF record lets any server send mail',
    why: 'The record allows mail for this name from anywhere (for example +all), so it protects nothing.',
    fix: 'List the servers that send your mail and end the record with -all or ~all.' },
  dmarc_missing: { title: 'No DMARC record is published',
    why: 'Receivers have no policy for mail that fails SPF or DKIM, and you receive no reports of it.',
    fix: 'Publish a TXT record at _dmarc of this name starting v=DMARC1, with p=none at first to collect reports.' },
  dmarc_monitor_only: { title: 'DMARC only monitors',
    why: 'The policy is p=none, so mail that fails the checks is still delivered.',
    fix: 'Once reports show your own mail passing, move to p=quarantine, then p=reject.' }
});
/* A finding's title, why it matters and what to do; a rule with no words here is said by its name. */
export const explainFinding = (rule: string): Explained => FINDINGS[rule] ?? {
  title: rule.replaceAll('_', ' '),
  why: 'The service recorded this finding, and this page has no explanation for it.',
  fix: 'Read the evidence below, then observe the site again once it is addressed.'
};

/* What a finding's evidence says, as text. */
export function evidenceText(evidence: unknown): string {
  if (evidence === null || evidence === undefined) return '';
  return isRecord(evidence) ? Object.entries(evidence).map(([name, value]) => `${name}: ${factValue(value)}`).join('; ') : factValue(evidence);
}

export interface FindingGroup { readonly severity: SiteSeverity; readonly findings: readonly SiteFinding[] }
/* Most severe first; within a severity, by check, then rule, then newest. A severity with none is left out. */
export function groupFindings(findings: readonly SiteFinding[]): readonly FindingGroup[] {
  const order = (a: SiteFinding, b: SiteFinding): number => CLASSES.indexOf(a.class) - CLASSES.indexOf(b.class)
    || a.rule.localeCompare(b.rule) || b.observedAt.localeCompare(a.observedAt);
  return SITE_SEVERITIES.map(severity => ({ severity, findings: findings.filter(one => one.severity === severity).sort(order) }))
    .filter(group => group.findings.length > 0);
}

export const findingCounts = (site: Site): Readonly<Record<SiteSeverity, number>> =>
  ({ high: site.findings.filter(one => one.severity === 'high').length, medium: site.findings.filter(one => one.severity === 'medium').length,
    low: site.findings.filter(one => one.severity === 'low').length });

/* What a site's findings amount to, never reading as clean when nothing was read. */
export function findingSummary(site: Site): string {
  if (site.state !== 'verified') return 'Not observed';
  if (!site.observations.length && !site.findings.length) return 'Not observed yet';
  const counts = findingCounts(site);
  if (!site.findings.length) return 'Nothing found in what was read';
  return SITE_SEVERITIES.filter(severity => counts[severity] > 0).map(severity => `${counts[severity]} ${severityLabel(severity).toLowerCase()}`).join(', ');
}

/* ---- Refusals ---- */

const REFUSALS: Readonly<Record<string, string>> = Object.freeze({
  SITE_REQUEST_INVALID: 'The request was not one the service accepts for a site. Reload the page and try again.',
  SITE_TARGET_EMPTY: 'Enter the domain or host name.',
  SITE_TARGET_TOO_LONG: 'That name is too long: a name is at most 253 characters.',
  SITE_TARGET_USERINFO: 'Enter the name alone, without a user name before it.',
  SITE_TARGET_PATH: 'Enter the name alone, without https://, a path, a query or a fragment: for https://www.example.com/shop, enter www.example.com.',
  SITE_TARGET_IP_LITERAL: 'An IP address is not a site. Enter the name the site is reached by.',
  SITE_TARGET_PORT: 'Enter the name without a port number.',
  SITE_TARGET_WILDCARD: 'A wildcard such as *.example.com is not a site. Enter one name.',
  SITE_TARGET_TRAILING_DOT: 'Enter the name without the dot at its end.',
  SITE_TARGET_CHARACTER: 'Use only letters, digits, hyphens and dots. Enter an international name in its xn-- form.',
  SITE_TARGET_LABEL_LENGTH: 'Each part of the name between dots must be 1 to 63 characters long.',
  SITE_TARGET_HYPHEN: 'No part of the name may start or end with a hyphen.',
  SITE_TARGET_SINGLE_LABEL: 'Enter a full name of two parts or more, such as example.com.',
  SITE_TARGET_TOP_LEVEL: 'The last part of the name is not a top-level domain.',
  SITE_TARGET_RESERVED: 'That name is reserved and is never a public site, so it cannot be registered.',
  SITE_TARGET_LAB_ONLY: 'Names kept for testing can be registered only in a local lab, not in this workspace.',
  SITE_METHOD_UNFIT: 'A domain can be proven only by a DNS TXT record. Choose DNS TXT record.',
  SITE_POLICY_TERMS: 'Those terms are outside what a policy allows: each check once, every 1 hour to 7 days, 1 to 24 observations a day, for up to 90 days.',
  SITE_EXISTS: 'This workspace has registered that name already.',
  SITE_NOT_VERIFIED: 'Prove control of the site first: a monitoring policy is approved only for a verified site.',
  SITE_TICKET_USED: 'That observation was recorded already. The site below shows it.',
  SITE_OBSERVATION_STALE: 'The site or its policy changed while it was being read, so the result was not kept. Observe it again.',
  SITE_CHALLENGE_REQUIRED: 'There is no open challenge to verify. Issue a challenge first.',
  SITE_OBSERVATION_SITE_REMOVED: 'The site was removed, so it is not observed.',
  SITE_OBSERVATION_NOT_VERIFIED: 'Prove control of the site before it is observed.',
  SITE_OBSERVATION_PROOF_EXPIRED: 'The proof of control has expired. Issue a new challenge and verify it before observing.',
  SITE_OBSERVATION_NO_POLICY: 'Approve a monitoring policy before observing the site.',
  SITE_OBSERVATION_POLICY_EXPIRED: 'The monitoring policy has ended. Approve a new one before observing.',
  SITE_CHECKS_OFF: CHECKS_OFF,
  SITE_VERIFICATION_ABSENT: 'Nothing was published where the challenge asks. A challenge is read once, so issue a new one, publish its value exactly as shown, wait until it can be seen, then verify.',
  SITE_VERIFICATION_MISMATCH: 'Something was published there, but not this challenge\'s value. A challenge is read once, so issue a new one, replace what is there with its value, then verify.',
  SITE_VERIFICATION_EXPIRED: 'The challenge expired before it was verified. Issue a new challenge.',
  SITE_VERIFICATION_CONSUMED: 'That challenge was used already, or a newer one replaced it. Issue a new challenge.',
  SITE_VERIFICATION_WRONG_TARGET: 'The challenge is for another name or place than this site\'s. Issue a new challenge for this site.',
  SITE_OBSERVATION_SCOPE_EXPANSION: 'An observation reads the site\'s own name and nothing else, and this one would have reached further, so it was refused.',
  SITE_OBSERVATION_CLASS_NOT_ALLOWED: 'The monitoring policy does not include that check. Approve a policy that includes it first.',
  ASSET_OWNER_ONLY: 'Only this workspace\'s owner can manage its sites.',
  SITE_OBSERVATION_TOO_SOON: 'That check was read less than the policy\'s interval ago. Try again later.',
  SITE_OBSERVATION_BUDGET_SPENT: 'Today\'s observations under the policy are used up. Try again tomorrow.',
  SITE_VERIFICATION_UNAVAILABLE: 'The name could not be read just now, so nothing was decided. A challenge is read once, so issue a new one, publish its value, then verify.',
  ACCOUNT_SIGNED_OUT: 'You are signed out, so nothing changed. Sign in again, then try again.',
  ACCOUNT_REVERIFY: 'Confirm your sign-in again, then try again. Nothing changed.',
  ASSET_NOT_FOUND: 'This workspace has no such site.',
  ASSETS_UNAVAILABLE: 'Sites cannot be reached just now, so nothing changed. Try again.'
});
export const REFUSAL_CODES: readonly string[] = Object.freeze(Object.keys(REFUSALS));

/* What a refusal says: its code's own words, or one plain fallback with the status and the support reference. */
export function refusalText(answer: Answer): string {
  const body = isRecord(answer.body) ? answer.body : {};
  const code = typeof body.code === 'string' ? body.code : '';
  if (Object.hasOwn(REFUSALS, code)) return REFUSALS[code] ?? '';
  const reference = isText(body.correlationId) ? ` Support reference: ${body.correlationId}.` : '';
  return `The request was not completed (status ${answer.status}), so nothing is known to have changed. Try again.${reference}`;
}

/* Whether an answer to verifying says its challenge is used up: every verdict of a read does, and an outage or a lapsed session does not. */
export const spendsChallenge = (answer: Answer): boolean =>
  isRecord(answer.body) && typeof answer.body.code === 'string' && answer.body.code.startsWith('SITE_VERIFICATION_');

const OK_FROM = 200;
const OK_BELOW = 300;
export type SiteRead<T> = { readonly kind: 'ready'; readonly value: T } | { readonly kind: 'failed'; readonly said: string };
/* A read's answer as a value, or why there is none in this page's words: no answer, a refusal, or an answer that could not be read. */
export function readAnswer<T>(answer: Answer | null, read: (body: unknown) => T | null, unreadable: string): SiteRead<T> {
  if (!answer) return { kind: 'failed', said: NO_ANSWER };
  if (answer.status < OK_FROM || answer.status >= OK_BELOW) return { kind: 'failed', said: refusalText(answer) };
  const value = read(answer.body);
  return value === null ? { kind: 'failed', said: unreadable } : { kind: 'ready', value };
}
