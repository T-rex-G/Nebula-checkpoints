/*
 * Domains and sites as the workspace shows them (mission section 6, ADR-119): the plane's sites read as the plane
 * writes them (GET /api/assets/v1/sites and the routes under it), and every state, method, check, finding and refusal
 * said in plain words. No DOM here.
 *
 * A site is a name this workspace registers, proves it controls, and approves passive checks of. Nothing here reads a
 * site itself: the plane does, and only for a name proven and a check approved. The answers are read strictly, as the
 * asset overview is (assets-model.ts): an answer this page does not understand is not shown as an empty one. A site's
 * observations, findings, checks not judged, standing of each check and open challenge are optional in the answer, and
 * absent means none.
 */
import { NO_ANSWER } from '../assets/assets-model.ts';
import type { Answer, Look } from '../assets/assets-model.ts';

export const SITES_PATH = '/api/assets/v1/sites';
export const SITES_PAGE = '/workspace/assets/sites';
export const sitePath = (assetId: string): string => `${SITES_PATH}/${encodeURIComponent(assetId)}`;
export const siteActionPath = (assetId: string, action: 'challenge' | 'verify' | 'policy' | 'observe'): string => `${sitePath(assetId)}/${action}`;
/* What was tried of one check, newest first, a page at a time; `before` is the cursor the page before gave. */
const HISTORY_SIZE = 10;
export const historyPath = (assetId: string, one: CheckClass, before: string | null = null): string =>
  `${sitePath(assetId)}/observations?${new URLSearchParams({ class: one, limit: String(HISTORY_SIZE), ...(before ? { before } : {}) }).toString()}`;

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
  /* Read on its own at its interval, because the owner said so; otherwise only when somebody asks. */
  readonly scheduled: boolean;
}
export interface Observation { readonly observationId: string; readonly class: CheckClass; readonly observedAt: string; readonly result: Readonly<Record<string, unknown>> }
/* `findingId` names the same problem of the site from one read to the next; `observationId` the read that shows it. */
export interface SiteFinding {
  readonly findingId: string;
  readonly observationId: string;
  readonly rule: string;
  readonly class: CheckClass;
  readonly severity: SiteSeverity;
  readonly evidence: unknown;
  readonly observedAt: string;
}
/* One try at a check, whatever came of it; `endedAt` is null for one under way or never finished. */
export const ATTEMPT_STATES = Object.freeze(['recorded', 'unavailable', 'stale', 'abandoned', 'under_way'] as const);
export type AttemptState = (typeof ATTEMPT_STATES)[number];
export interface Attempt { readonly observationId: string; readonly state: AttemptState; readonly admittedAt: string; readonly endedAt: string | null; readonly scheduled: boolean }
/* Where a check stands: whether its last successful read is what the site shows now, or why not; and when it may be read next. */
export interface Check {
  readonly class: CheckClass;
  readonly current: boolean;
  readonly reason: string | null;
  readonly due: boolean;
  readonly nextDue: string | null;
  readonly lastAttempt: Attempt | null;
}
/* One try as a check's history keeps it, with what was read and what that showed then. */
export interface PastAttempt extends Attempt {
  readonly result: Readonly<Record<string, unknown>> | null;
  readonly findings: readonly SiteFinding[];
  readonly unjudged: readonly Unjudged[];
}
export interface HistoryPage { readonly attempts: readonly PastAttempt[]; readonly nextCursor: string | null }
/* A check that was read and that no rule could judge in full, and why: finding nothing in it is not a clean result. */
export interface Unjudged { readonly class: CheckClass; readonly reason: string }
/* The challenge still open to be read: never its value, which was shown once. */
export interface OpenChallenge { readonly method: Method; readonly expiresAt: string }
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
  readonly unjudged: readonly Unjudged[];
  readonly checks: readonly Check[];
  readonly challenge: OpenChallenge | null;
  /* The operator of the deployment stopped its reads: nothing is read until they lift that. */
  readonly suspended: boolean;
  /* When its owner proved it; `verifiedAt` moves on when a proof is found still published. */
  readonly provenAt: string | null;
  /* What this deployment reads of it now: control_proof, and the checks. */
  readonly reads: readonly (typeof READS)[number][];
}
const READS = Object.freeze(['control_proof', ...CLASSES] as const);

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
  const { policyId, intervalSeconds, dailyBudget, approvedAt, expiresAt, expired, scheduled } = one;
  if (!isText(policyId) || !isCount(intervalSeconds) || !isCount(dailyBudget) || !isText(approvedAt) || !isText(expiresAt)) return null;
  if (typeof expired !== 'boolean' || typeof scheduled !== 'boolean') return null;
  return { policyId, classes: one.classes as CheckClass[], intervalSeconds, dailyBudget, approvedAt, expiresAt, expired, scheduled };
}

const readObservation = (one: unknown): Observation | null =>
  (isRecord(one) && isText(one.observationId) && oneOf(CLASSES, one.class) && isText(one.observedAt) && isRecord(one.result)
    ? { observationId: one.observationId, class: one.class, observedAt: one.observedAt, result: one.result } : null);

const readFinding = (one: unknown): SiteFinding | null =>
  (isRecord(one) && isText(one.findingId) && isText(one.observationId) && isText(one.rule) && oneOf(CLASSES, one.class) && oneOf(SITE_SEVERITIES, one.severity)
    && isText(one.observedAt)
    ? { findingId: one.findingId, observationId: one.observationId, rule: one.rule, class: one.class, severity: one.severity, evidence: one.evidence ?? null, observedAt: one.observedAt }
    : null);

const readAttempt = (one: unknown): Attempt | null =>
  (isRecord(one) && isText(one.observationId) && oneOf(ATTEMPT_STATES, one.state) && isText(one.admittedAt) && orNull(one.endedAt) && typeof one.scheduled === 'boolean'
    ? { observationId: one.observationId, state: one.state, admittedAt: one.admittedAt, endedAt: one.endedAt, scheduled: one.scheduled } : null);

function readCheck(one: unknown): Check | null {
  if (!isRecord(one) || !oneOf(CLASSES, one.class)) return null;
  const { current, reason, due, nextDue } = one;
  if (typeof current !== 'boolean' || typeof due !== 'boolean' || !orNull(reason) || !orNull(nextDue)) return null;
  const lastAttempt = one.lastAttempt === null ? null : readAttempt(one.lastAttempt);
  /* A check not current says why, and one that is has no reason. */
  if (current === (reason !== null) || (one.lastAttempt !== null && !lastAttempt)) return null;
  return { class: one.class, current, reason, due, nextDue, lastAttempt };
}

const readUnjudged = (one: unknown): Unjudged | null =>
  (isRecord(one) && oneOf(CLASSES, one.class) && isText(one.reason) ? { class: one.class, reason: one.reason } : null);

const readOpen = (one: unknown): OpenChallenge | null =>
  (isRecord(one) && oneOf(METHODS, one.method) && isText(one.expiresAt) ? { method: one.method, expiresAt: one.expiresAt } : null);

/* One site as the plane writes it, or null. */
export function readSiteRecord(one: unknown): Site | null {
  if (!isRecord(one)) return null;
  const { assetId, kind, target, state, verifiedMethod, verifiedAt, verifiedUntil, epoch, registeredAt, suspended, provenAt } = one;
  const reads = every(one.reads, read => (oneOf(READS, read) ? read : null));
  if (typeof suspended !== 'boolean' || !orNull(provenAt) || !Array.isArray(one.reads) || !reads) return null;
  if (!isText(assetId) || !oneOf(SITE_KINDS, kind) || !isText(target) || !oneOf(SITE_STATES, state) || !isCount(epoch) || !isText(registeredAt)) return null;
  if (!orNull(verifiedMethod) || !orNull(verifiedAt) || !orNull(verifiedUntil)) return null;
  const policy = one.policy === null ? null : readPolicy(one.policy);
  const observations = every(one.observations, readObservation);
  const findings = every(one.findings, readFinding);
  const unjudged = every(one.unjudged, readUnjudged);
  const checks = every(one.checks, readCheck);
  const challenge = readOpen(one.challenge);
  if ((one.policy !== null && !policy) || !observations || !findings || !unjudged || !checks || (!challenge && (one.challenge ?? null) !== null)) return null;
  return { assetId, kind, target, state, verifiedMethod, verifiedAt, verifiedUntil, epoch, registeredAt, policy, observations, findings, unjudged, checks, challenge, suspended, provenAt, reads };
}

function readPast(one: unknown): PastAttempt | null {
  const attempt = readAttempt(one);
  if (!attempt || !isRecord(one)) return null;
  const { result } = one;
  const findings = every(one.findings, readFinding);
  const unjudged = every(one.unjudged, readUnjudged);
  /* Only a read that was recorded keeps a result, and it always does. */
  if (!findings || !unjudged || (attempt.state === 'recorded') !== isRecord(result)) return null;
  return { ...attempt, result: isRecord(result) ? result : null, findings, unjudged };
}

/* A page of one check's history (`{observations, nextCursor}`), or null. */
export function readHistory(body: unknown): HistoryPage | null {
  if (!isRecord(body) || !Array.isArray(body.observations) || !orNull(body.nextCursor)) return null;
  const attempts = every(body.observations, readPast);
  return attempts && { attempts, nextCursor: body.nextCursor };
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
  pending: 'Control of this name has not been proven. Nothing about it is read but the DNS record or file its challenge names, when you choose Verify.',
  verified: 'This workspace proved it controls this name. A check its policy allows is read when you choose Observe now, and on its own only if the policy says so.',
  expired: 'The proof of control has expired, so no check of it is read until it is proven again. Anything shown below was last read while the proof stood.',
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

/* How long a proof stands (nv_authority::asset's proof age for a site), said before it is made. */
export const PROOF_LASTS = 'A proof lasts seven days. Prove it again before it ends to keep observing the site.';
/* How a proof goes on under a policy read on its own (nv_authority::site RENEWAL_WINDOW_MICROS). */
const PROOF_RENEWS = 'While the policy reads this site on its own, leave what you published in place: it is looked for in the two days before the proof ends, and the proof goes on if it is still there.';
/* Said wherever reading would be offered, once the operator stopped it. */
export const SUSPENDED = 'The operator of this deployment has suspended reads of this site. Nothing about it is read, on its own or when asked, until they lift that. What is shown below was read before.';
/* Said there of a site this deployment does not read, where it reads others. */
export const NOT_READ_HERE = 'This deployment does not read this site, so control of it cannot be proven and nothing about it can be observed here. Publish nothing for it. Its operator chooses which sites are read.';

/* Whether control of a site can be proven here, now; and whether anything of it is read at all. */
export const provable = (site: Site): boolean => !site.suspended && site.state !== 'removed' && site.reads.includes('control_proof');
export const isRead = (site: Site): boolean => !site.suspended && site.reads.length > 0;

const DAY_MS = 86_400_000;
const PROOF_DAYS = 90;
/* The day a new challenge is needed, whatever keeps the proof (nv_authority::site MAX_PROOF_LIFE_MICROS). */
const proofLimit = (site: Site): number => (site.provenAt ? Date.parse(site.provenAt) + PROOF_DAYS * DAY_MS : Number.NaN);
/* Whether a site's proof is looked for on its own: only while it stands and can still be carried on, under a policy its owner approved for that. */
const renews = (site: Site): boolean => provable(site) && site.state === 'verified' && site.policy?.scheduled === true && !site.policy.expired
  && site.verifiedUntil !== null && Date.parse(site.verifiedUntil) < proofLimit(site);
/* What keeps a site's proof, and until when no more, as `when` writes it. */
export const proofText = (site: Site, when: (at: string) => string): string =>
  (renews(site) ? `${PROOF_RENEWS} From ${when(new Date(proofLimit(site)).toISOString())} you prove control again.` : PROOF_LASTS);

/* Whether the challenge whose value this page still shows is the one open: false once it ended, or a newer one took its place. */
export const stillOpen = (site: Site, issued: Challenge): boolean =>
  site.challenge?.method === issued.method && site.challenge.expiresAt === issued.expiresAt;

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
  high: { tone: 'serious', glyph: 'alert', severity: 'high' }, medium: { tone: 'warning', glyph: 'alert', severity: 'medium' }, low: { tone: 'info', glyph: 'dot', severity: 'low' }
});
export const severityLabel = (severity: SiteSeverity): string => SEVERITY_LABELS[severity];
export const severityLook = (severity: SiteSeverity): Look => SEVERITY_LOOKS[severity];

/* The product's rules, said where sites are registered and observed. */
export const SITE_RULES = Object.freeze([
  'Only names this workspace has proven it controls are observed, and only with the checks you approve for each.',
  'Every observation is a passive read of the site\'s own name: its certificate, its published DNS records, or the headers of its home page. It is made when you choose Observe now, and on its own only for a site whose policy you approved for that. Nothing is sent to the site but those reads, and nothing on it is tested.',
  'No scan of arbitrary addresses is offered. For a name not yet proven, only the DNS record or file its challenge names is read, when you choose Verify.'
]);

/* Said wherever proving or observing would be offered, on a deployment that reads no site. */
export const CHECKS_OFF = 'Site checks are off in this deployment. You can register a name, but control of it cannot be proven, and nothing about it can be observed, until they are turned on. Publish nothing for it yet.';

/* ---- Policy terms ---- */

const HOUR = 3600;
const DAY = 86_400;
/* The plane's bounds (nv_authority::site Terms): an interval of an hour to a week, 1 to 24 observations in any 24 hours, a life of up to 90 days. */
const WEEK_HOURS = 168;
const MOST_A_DAY = 24;
const LONGEST_DAYS = 90;
/* What the form asks, in the units it asks them: hours, observations in any 24 hours, days. */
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
  readonly scheduled: boolean;
}
export interface PolicyBody {
  readonly classes: readonly CheckClass[]; readonly intervalSeconds: number; readonly dailyBudget: number; readonly lifetimeSeconds: number; readonly scheduled: boolean;
}
export type PolicyField = keyof PolicyForm;
export type PolicyCheck =
  | { readonly ok: true; readonly body: PolicyBody }
  | { readonly ok: false; readonly problems: Readonly<Partial<Record<PolicyField, string>>> };
/* Each check chosen once a day, for a month, and only when asked. Which checks, and reading on its own, are the owner's to choose: neither is chosen for them. */
export const POLICY_DEFAULTS: PolicyForm = Object.freeze({ classes: Object.freeze([]), intervalHours: '24', dailyBudget: '3', lifetimeDays: '30', scheduled: false });

/* The form as it opens for a site: the terms that stand, so an owner who changes one keeps the others; or the defaults. */
export function policyForm(site: Site): PolicyForm {
  const { policy } = site;
  if (policy) {
    const days = Math.round((Date.parse(policy.expiresAt) - Date.parse(policy.approvedAt)) / DAY_MS);
    return {
      classes: policy.classes, intervalHours: String(Math.round(policy.intervalSeconds / HOUR)), dailyBudget: String(policy.dailyBudget), lifetimeDays: String(Math.max(days, 1)),
      scheduled: policy.scheduled
    };
  }
  return POLICY_DEFAULTS;
}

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
  const classes = CLASSES.filter(one => form.classes.includes(one));
  return { ok: true, body: { classes, intervalSeconds: interval * HOUR, dailyBudget: budget, lifetimeSeconds: lifetime * DAY, scheduled: form.scheduled } };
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
  `${policy.classes.map(classLabel).join(', ')}: each at most ${intervalText(policy.intervalSeconds)}, and at most ${plural(policy.dailyBudget, 'observation')} in any 24 hours in all. ${
    policy.scheduled ? 'Read on its own as often as that, and when you choose Observe now.' : 'Read only when you choose Observe now.'}`;

/* The checks that may be read now: a verified site's, under a policy that has not ended, that this deployment reads and its operator has not suspended. */
export const allowedClasses = (site: Site): readonly CheckClass[] =>
  (site.state === 'verified' && !site.suspended && site.policy && !site.policy.expired ? site.policy.classes.filter(one => site.reads.includes(one)) : []);

/* ---- Where a site is on its way: registered, proven, approved, observed ---- */

const SOON_MS = 172_800_000;
/* Whether a proof that stands ends within two days, as the plane's own look for it begins. */
export const proofEndsSoon = (site: Site, now: number): boolean => site.state === 'verified' && site.verifiedUntil !== null && Date.parse(site.verifiedUntil) - now <= SOON_MS;
/* Whether its owner has to prove it, now or within two days: never proven, ended, or about to end with nothing keeping it. */
export const needsProof = (site: Site, now: number): boolean => site.state === 'pending' || site.state === 'expired' || (proofEndsSoon(site, now) && !renews(site));

export interface SiteStep {
  readonly id: 'registered' | 'proven' | 'approved' | 'observed'; readonly title: string; readonly detail: string;
  readonly state: 'done' | 'current' | 'attention' | 'upcoming' | 'unavailable';
}
type StepWords = Pick<SiteStep, 'state' | 'detail'>;
function provenStep(site: Site, now: number, reading: boolean): StepWords {
  if (site.state === 'verified' && !needsProof(site, now)) {
    return { state: 'done', detail: proofEndsSoon(site, now) ? 'The proof ends soon, and goes on if what you published is still there.' : 'Control of this name is proven.' };
  }
  if (!reading || !provable(site)) return { state: 'unavailable', detail: 'Nothing of this site is read here now, so control of it cannot be proven.' };
  if (site.state === 'verified') return { state: 'attention', detail: 'The proof ends within two days. Prove control again to keep observing the site.' };
  if (site.state === 'expired') return { state: 'attention', detail: 'The proof has ended, so nothing is read. Prove control again.' };
  return { state: 'current', detail: site.challenge ? 'Publish what the challenge showed, then choose Verify.' : 'Issue a challenge, publish what it shows, then choose Verify.' };
}
/* What was approved, and not whether it is read now: that is the next step's to say. An ended proof ends no policy. */
function approvedStep(site: Site): StepWords {
  const stands = site.policy !== null && !site.policy.expired;
  if (site.state !== 'verified') return stands ? { state: 'done', detail: 'The policy stands, and applies again once control is proven.' } : { state: 'upcoming', detail: 'Comes once control is proven.' };
  if (!site.policy) return { state: 'current', detail: 'Choose which checks may be read, how often and for how long.' };
  if (!stands) return { state: 'attention', detail: 'The policy has ended, so nothing is read. Approve new terms.' };
  return { state: 'done', detail: site.policy.scheduled ? 'You approved its checks to be read on their own, and when you ask.' : 'You approved its checks to be read when you choose Observe now.' };
}
function observedStep(site: Site, reading: boolean): StepWords {
  if (site.state !== 'verified') return { state: 'upcoming', detail: 'Comes once control is proven.' };
  if (!site.policy || site.policy.expired) return { state: 'upcoming', detail: 'Comes once a policy stands.' };
  const allowed = reading ? allowedClasses(site) : [];
  if (!allowed.length) return { state: 'unavailable', detail: 'None of the checks the policy allows is read here now.' };
  const waiting = allowed.filter(one => !site.checks.some(seen => seen.class === one && seen.current)).length;
  /* Approved, and not read by this deployment: said, never counted as read. */
  const closed = site.policy.classes.length - allowed.length;
  const notHere = closed ? ` ${plural(closed, 'check')} the policy allows ${closed === 1 ? 'is' : 'are'} not read here.` : '';
  if (!waiting) return closed ? { state: 'unavailable', detail: `Each check read here has a current reading.${notHere}` } : { state: 'done', detail: 'Every check the policy allows has a current reading.' };
  return { state: 'current', detail: `${plural(waiting, 'check')} without a current reading. ${site.policy.scheduled ? 'Each is read on its own when it is due, or when you choose Observe now.' : 'Choose Observe now.'}${notHere}` };
}
/* The way from a name to what it shows, each step as this site's record has it. `reading` is whether this deployment reads sites at all. */
export const siteSteps = (site: Site, now: number, reading: boolean): readonly SiteStep[] => [
  { id: 'registered', title: 'Registered', state: 'done', detail: 'Its name is in this workspace.' },
  { id: 'proven', title: 'Control proven', ...provenStep(site, now, reading) },
  { id: 'approved', title: 'Policy approved', ...approvedStep(site) },
  { id: 'observed', title: 'Observed', ...observedStep(site, reading) }
];

/* ---- Observations ---- */

const FACT_LABELS: Readonly<Record<string, string>> = Object.freeze({
  subject: 'Subject', issuer: 'Issuer', notBefore: 'Valid from', notAfter: 'Valid until', names: 'Names it covers',
  spf: 'SPF records', dmarc: 'DMARC records', status: 'Home page answered with status', cut: 'Kept only in part'
});
const factValue = (value: unknown): string => {
  if (Array.isArray(value)) return value.length ? value.map(String).join(', ') : 'None published';
  return typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean' ? String(value) : JSON.stringify(value);
};
const factLabel = (name: string): string => FACT_LABELS[name] ?? name;
/*
 * A recorded result's facts in words, each header by its own name; a fact this page has no label for is said by its
 * name. `cut` lists the facts longer than what is kept, each said by its own label.
 */
export function resultFacts(result: Readonly<Record<string, unknown>>): readonly (readonly [string, string])[] {
  return Object.entries(result).flatMap(([name, value]): (readonly [string, string])[] => {
    if (name === 'headers' && isRecord(value)) return Object.entries(value).map(([header, sent]) => [header, factValue(sent)] as const);
    return [[factLabel(name), name === 'cut' && Array.isArray(value) ? value.map(one => factLabel(String(one))).join(', ') : factValue(value)] as const];
  });
}
export const UNREADABLE_RESULT = 'Could not be read this time: no answer came back, or none that could be read. Nothing was concluded from it.';

/* Why a check that was read was not judged in full, by the plane's reason; one with no words here is said by its name. */
const UNJUDGED_WORDS: Readonly<Record<string, string>> = Object.freeze({
  home_page_status: 'Its headers were not judged: the home page did not answer with success, so what it sent is not what visitors get.',
  certificate_start: 'Whether the certificate is valid yet was not judged: its start date was absent or could not be read.',
  certificate_end: 'Whether the certificate has expired was not judged: its end date was absent or could not be read.',
  certificate_names: 'Whether the certificate names this site was not judged: its names were absent or could not be read.',
  email_records: 'Whether the name publishes an SPF and a DMARC record was not judged in full: a list of them was absent or could not be read.',
  fact_cut: 'Not judged in full: what was read is longer than what is kept, or not all of it is text, and what a rule looks for may be in the part left out.'
});
export const unjudgedText = (one: Unjudged): string => UNJUDGED_WORDS[one.reason] ?? `Not judged in full: ${one.reason.replaceAll('_', ' ')}.`;
/* How many checks were not judged in full: a check with two reasons is one check. */
export const unjudgedChecks = (site: Site): number => new Set(site.unjudged.map(one => one.class)).size;

/* The newest observation of each check, in the checks' order. */
export function latestObservations(site: Site): readonly Observation[] {
  return CLASSES.flatMap(one => {
    const newest = site.observations.filter(seen => seen.class === one).sort((a, b) => b.observedAt.localeCompare(a.observedAt))[0];
    return newest ? [newest] : [];
  });
}

/* Why a check's last successful read is not what the site shows now (nv_authority::site NotCurrent), and what follows. */
const NOT_CURRENT: Readonly<Record<string, string>> = Object.freeze({
  never_read: 'It has not been read successfully, so nothing is known of it.',
  proof_ended: 'The proof of control has ended, so what was read is history. Prove control again, then observe.',
  no_policy: 'No monitoring policy stands, so what was read is history. Approve one, then observe.',
  policy_expired: 'The monitoring policy has ended, so what was read is history. Approve a new one, then observe.',
  class_not_allowed: 'The monitoring policy does not include this check, so what was read is history.',
  policy_replaced: 'It was last read under an earlier policy. Observe it again under this one.',
  proof_renewed: 'Control was proven again since it was last read. Observe it again.',
  last_read_failed: 'The latest try did not succeed, so what was read before it may no longer be so.',
  aged: 'It was last read more than 30 days ago. Observe it again.'
});
export const notCurrentText = (one: Check): string =>
  (one.reason ? NOT_CURRENT[one.reason] ?? `What was read is not what the site shows now: ${one.reason.replaceAll('_', ' ')}.` : '');
/* The checks allowed or ever tried that have no current reading. */
export const notCurrent = (site: Site): readonly Check[] => site.checks.filter(one => !one.current);

/* What a try came to. */
const ATTEMPTS: Readonly<Record<AttemptState, string>> = Object.freeze({
  recorded: 'Read.',
  unavailable: UNREADABLE_RESULT,
  stale: 'Not kept: the site, its policy or the owner who asked changed while it was being read.',
  abandoned: 'Never finished: no answer was recorded, and nothing was concluded from it.',
  under_way: 'Being read now.'
});
export const attemptText = (state: AttemptState): string => ATTEMPTS[state];

/* Whether a check may be read at `now`: the plane's word when it was asked, moved on by the time it gave. */
export const mayRead = (one: Check, now: number): boolean => one.due || (one.nextDue !== null && Date.parse(one.nextDue) <= now);

/* ---- Findings ---- */

interface Explained { readonly title: string; readonly why: string; readonly fix: string }
const FINDINGS: Readonly<Record<string, Explained>> = Object.freeze({
  certificate_expired: { title: 'The certificate last read has expired',
    why: 'The certificate the site presented when it was last read is now past its end date. While it is still in use, browsers warn visitors or refuse to connect.',
    fix: 'Renew the certificate and install the new one now. If you have already, observe the site again.' },
  certificate_expiring: { title: 'The certificate last read ends within 14 days',
    why: 'Once it ends, browsers warn visitors or refuse to connect. Automatic renewal has usually replaced a certificate by now.',
    fix: 'Renew it and install the new one now. If you have already, observe the site again.' },
  certificate_expiring_soon: { title: 'The certificate last read ends within 30 days',
    why: 'It is still valid, and will need to be replaced before it ends.',
    fix: 'Check that automatic renewal is working, or plan to renew it. If you have already, observe the site again.' },
  certificate_not_yet_valid: { title: 'The certificate last read is not valid yet',
    why: 'Its start date is still to come. Until then, browsers warn visitors or refuse to connect.',
    fix: 'Install a certificate that is valid now, or check the clock of whatever issued this one. If you have already, observe the site again.' },
  certificate_name_mismatch: { title: 'The certificate last read does not name this site',
    why: 'The certificate the site presented when it was last read does not cover this name, so browsers tell visitors the connection is not private.',
    fix: 'Install a certificate whose names include this one. If you have already, observe the site again.' },
  hsts_missing: { title: 'Strict-Transport-Security is not sent',
    why: 'Without it, a browser can be led to reach the site over unencrypted HTTP.',
    fix: 'Send Strict-Transport-Security with a max-age of at least one year (31536000).' },
  hsts_short: { title: 'Strict-Transport-Security is too short or cannot be read',
    why: 'Its max-age is under 180 days, or is missing or not a number. Browsers soon forget to insist on HTTPS after a visit, or never learn to.',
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
    why: 'This name states no policy for mail that fails SPF or DKIM. For a name under another, receivers fall back to the parent domain\'s policy, if it has one, which was not read here.',
    fix: 'Unless the parent domain\'s policy covers it, publish a TXT record at _dmarc of this name: v=DMARC1; p=none; rua=mailto: and the address to receive reports at. Tighten p once the reports show your own mail passing.' },
  dmarc_multiple: { title: 'More than one DMARC record is published',
    why: 'Receivers that find two or more DMARC records apply none of them, so the name has no working policy.',
    fix: 'Keep a single v=DMARC1 record at _dmarc of this name.' },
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

/* Whether anything was read of a site: an expired proof keeps what was last read, and a name not proven has none. */
export const wasRead = (site: Site): boolean => (site.state === 'verified' || site.state === 'expired') && (site.observations.length > 0 || site.findings.length > 0);

/*
 * What is said before and after a site's findings: that its proof ended since they were read, the checks no rule could
 * judge in full, and, of a proven site, the checks with no current reading.
 */
export function summaryEnds(site: Site): { readonly before: string; readonly after: string } {
  const unjudged = unjudgedChecks(site);
  const expired = site.state === 'expired';
  const old = expired ? 0 : notCurrent(site).length;
  return {
    before: expired ? 'Proof expired. Last read: ' : '',
    after: `${unjudged ? `; ${plural(unjudged, 'check')} not judged in full` : ''}${old ? `; ${plural(old, 'check')} with no current reading` : ''}`
  };
}

/* What a site's findings amount to, never reading as clean when nothing was read or not all of it could be judged. */
export function findingSummary(site: Site): string {
  if (!wasRead(site)) return site.state === 'verified' ? 'Not observed yet' : 'Not observed';
  const counts = findingCounts(site);
  const { before, after } = summaryEnds(site);
  const found = SITE_SEVERITIES.filter(severity => counts[severity] > 0).map(severity => `${counts[severity]} ${severityLabel(severity).toLowerCase()}`).join(', ');
  const none = before ? 'nothing found' : 'Nothing found in what was read';
  return `${before}${found || none}${after}`;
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
  SITE_POLICY_TERMS: 'Those terms are outside what a policy allows: each check once, every 1 hour to 7 days, 1 to 24 observations in any 24 hours, for up to 90 days.',
  SITE_EXISTS: 'This workspace has registered that name already.',
  SITE_LIMIT: 'This workspace has 100 sites, the most it may have. Remove one before registering another.',
  SITE_DAILY_LIMIT: 'This workspace has registered sites, issued challenges and approved policies as often as it may in 24 hours. Try again later. You can still revoke a policy or remove a site.',
  SITE_VERIFICATION_UNDER_WAY: 'This site is being verified already. Wait for that answer, then try again.',
  SITE_VERIFICATION_LIMIT: 'This name, or this workspace\'s names together, were read for proofs as often as 24 hours allow. Leave what you published in place, and try again tomorrow. Issuing a new challenge does not change this.',
  SITE_READS_UNDER_WAY: 'As many sites are being read as may be at once. Nothing was read or counted. Try again in a moment.',
  SITE_READ_LIMIT: 'This name, this workspace or this deployment has been read as often as it may be for now. Nothing was read or counted. Try again later.',
  SITE_SUSPENDED: 'The operator of this deployment has suspended reads of this site. Nothing was read. Ask the operator why.',
  SITE_NOT_VERIFIED: 'Prove control of the site first: a monitoring policy is approved only for a verified site.',
  SITE_TICKET_USED: 'That observation was recorded already. The site below shows it.',
  SITE_OBSERVATION_STALE: 'The site or its policy changed while it was being read, so the result was not kept. Observe it again once the policy\'s interval has passed.',
  SITE_CHALLENGE_REQUIRED: 'There is no open challenge to verify. Issue a challenge first.',
  SITE_OBSERVATION_SITE_REMOVED: 'The site was removed, so it is not observed.',
  SITE_OBSERVATION_NOT_VERIFIED: 'Prove control of the site before it is observed.',
  SITE_OBSERVATION_PROOF_EXPIRED: 'The proof of control has expired. Issue a new challenge and verify it before observing.',
  SITE_OBSERVATION_NO_POLICY: 'Approve a monitoring policy before observing the site.',
  SITE_OBSERVATION_POLICY_EXPIRED: 'The monitoring policy has ended. Approve a new one before observing.',
  SITE_CHECKS_OFF: 'This deployment does not read this site, or not this check of it. Nothing was read or counted. Its operator chooses what is read.',
  SITE_VERIFICATION_ABSENT: 'Nothing was found where the challenge asks. Publish its value exactly as it was shown, wait until it can be seen there, then verify again. A challenge can be read twenty times in all.',
  SITE_VERIFICATION_MISMATCH: 'Something was found there, but not this challenge\'s value. Replace it with the value exactly as it was shown, wait until the change can be seen, then verify again. A challenge can be read twenty times in all.',
  SITE_VERIFICATION_EXPIRED: 'The challenge expired before it was verified. Issue a new challenge.',
  SITE_VERIFICATION_CONSUMED: 'That challenge was used already, or a newer one replaced it. Issue a new challenge.',
  SITE_VERIFICATION_WRONG_TARGET: 'The challenge is for another name or place than this site\'s. Issue a new challenge for this site.',
  SITE_OBSERVATION_SCOPE_EXPANSION: 'An observation reads the site\'s own name and nothing else, and this one would have reached further, so it was refused.',
  SITE_OBSERVATION_CLASS_NOT_ALLOWED: 'The monitoring policy does not include that check. Approve a policy that includes it first.',
  ASSET_OWNER_ONLY: 'Only this workspace\'s owner can manage its sites.',
  SITE_OBSERVATION_TOO_SOON: 'That check was tried less than the policy\'s interval ago, and a try counts whether or not it could be read. Try again once the interval has passed.',
  SITE_OBSERVATION_BUDGET_SPENT: 'The observations the policy allows in any 24 hours are used up. One more is allowed once the earliest of them is 24 hours old.',
  SITE_VERIFICATION_UNAVAILABLE: 'The name could not be read just now, so nothing was decided. Leave what you published in place, and verify again in a little while. A challenge can be read twenty times in all.',
  ACCOUNT_SIGNED_OUT: 'You are signed out, so nothing changed. Sign in again, then try again.',
  ACCOUNT_REVERIFY: 'Confirm your sign-in again, then try again. Nothing changed.',
  ASSET_NOT_FOUND: 'This workspace has no such site.',
  ASSETS_UNAVAILABLE: 'Sites cannot be reached just now, so it is not known whether anything changed. Try again.'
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
