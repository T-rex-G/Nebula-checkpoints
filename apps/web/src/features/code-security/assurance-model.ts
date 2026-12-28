/*
 * What was claimed of a repository, and whether it still stands (NX-7, ADR-127): read strictly, as the plane writes it
 * (nv-authority-pg's assurance_view.rs), and put into words. Two things are never mixed: what a check came to, which
 * does not change, and what may be said of it now. A pass that something recalled is said to have passed then, and to be
 * checked again; it is never shown as a pass. What nobody observed is said to be not observed, and what an advisory
 * names is said to be named, not to be reachable. Nor is anything called complete that the service cut short, or said to
 * hold that it has not asked about since something changed. And what a record states is its author's word: it is worded
 * as stated, and never marked or counted as a check this service made.
 */
import { ASSETS_PAGE, INTEGRATIONS_PAGE } from '../assets/assets-model.ts';
import type { Look } from '../assets/assets-model.ts';
import { readFeed } from './known-model.ts';
import type { Feed } from './known-model.ts';

export const ASSURANCE_PATH = '/api/code-security/v1/assurance';
export const assetAssurancePath = (assetId: string): string => `/api/code-security/v1/assets/${encodeURIComponent(assetId)}/assurance`;
export const recordsPath = (assetId: string): string => `${assetAssurancePath(assetId)}/records`;
export const REVOKE_PATH = `${ASSURANCE_PATH}/policies/revoke`;
/* The longest record the service takes (assurance_record.rs). */
export const RECORD_LIMIT = 32_768;

export const LAYERS = Object.freeze(['declared', 'resolved', 'installed', 'deployed'] as const);
export type Layer = (typeof LAYERS)[number];
export const OUTCOMES = Object.freeze(['pass', 'fail', 'unknown'] as const);
export type Outcome = (typeof OUTCOMES)[number];
export const STATES = Object.freeze(['current', 'stale', 'requalifying', 'unknown', 'replaced'] as const);
export type State = (typeof STATES)[number];
const WHYS = Object.freeze([
  'access_ended', 'advisory_affects', 'component_changed', 'revision_moved', 'engine_changed', 'policy_revoked', 'advisory_gone', 'aged',
  'push_told', 'branch_changed', 'advisory_may_affect', 'not_observed', 'rules_unsaid', 'source_missing', 'source_unread', 'source_old', 'not_covered'
] as const);
type Why = (typeof WHYS)[number];

/* Why a result does not stand as it is, and what that is about. */
export interface Reason {
  readonly why: Why; readonly layer: Layer | null; readonly kind: string | null; readonly name: string | null;
  readonly then: string | null; readonly now: string | null; readonly advisory: string | null; readonly fixed: string | null;
  /* Why a part was not observed, as the record says it. */
  readonly foundIn: string | null;
  /* Whether `then` is only where a declared range starts: which version of it is used is not known. */
  readonly ranged: boolean;
  /* Of an inventory's packages, how many the feed of advisories covers and how many there are; no first number where it does not say. */
  readonly covered: number | null; readonly of: number | null;
}
/* One part of a build at the version it was seen at; none where nobody observed it, and then `foundIn` says why. `part` is its name however a record spells it. */
export interface Part {
  readonly layer: Layer; readonly kind: string; readonly name: string; readonly part: string; readonly version: string | null; readonly foundIn: string;
  readonly watched: boolean; readonly observedAt: string;
}
export interface QualificationRecord {
  readonly recordId: string; readonly name: string; readonly digest: string; readonly artifact: string | null;
  readonly policyId: string; readonly policyVersion: number; readonly submittedAt: string; readonly byYou: boolean;
  /* Whether a scan of this service was of the commit that it names, in this repository: all that is known here of a record beside its author's word. */
  readonly revisionScanned: boolean;
}
export interface ClaimChange { readonly seq: number; readonly at: string; readonly state: State; readonly because: readonly Reason[]; readonly replacedBy: string | null }
export interface Claim {
  readonly claimId: string; readonly key: string; readonly title: string; readonly scope: string; readonly outcome: Outcome; readonly revision: string;
  readonly engine: string; readonly engineVersion: string | null; readonly engineDigest: string | null; readonly observedAt: string; readonly freshUntil: string;
  readonly scanId: string | null; readonly record: QualificationRecord | null; readonly restsOn: readonly Part[];
  /* Null before the service first asked whether it stands, and while something has changed that it has not asked about yet. */
  readonly state: State | null; readonly since: string | null; readonly because: readonly Reason[]; readonly replacedBy: string | null;
  readonly changes: readonly ClaimChange[];
}
export interface AssuredRepository {
  readonly assetId: string; readonly fullName: string; readonly access: boolean;
  /* Whether it is selected and still listed, and so in the figures: what was checked of one that was given up is kept and in none of them. */
  readonly counted: boolean;
  /* Whether its results were asked about with everything as it is now, and when they last were. */
  readonly asked: boolean; readonly reviewedAt: string | null;
  /* Whether a record says what a build of it is made of. What that is, what each result rests on and what became of it are told of one repository alone. */
  readonly recorded: boolean;
  /* Whether the packages of its latest scan are still to be compared with the feed that came last. Where they never were, no result of it says so. */
  readonly uncompared: boolean;
  readonly claims: readonly Claim[]; readonly parts: readonly Part[];
  /* Whether more was claimed of it than is told, and whether it has more parts. */
  readonly truncated: boolean; readonly partsTruncated: boolean;
}
export interface NamedAdvisory { readonly id: string; readonly aliases: readonly string[]; readonly severity: string | null; readonly summary: string; readonly withdrawn: boolean }
export interface Assurance {
  readonly feed: Feed | null; readonly assets: readonly AssuredRepository[]; readonly advisories: ReadonlyMap<string, NamedAdvisory>; readonly truncated: boolean;
}

/* ---- Reading: undefined is not what the plane writes, and refuses the whole answer ---- */

type Fields = Record<string, unknown>;
const isRecord = (value: unknown): value is Fields => typeof value === 'object' && value !== null && !Array.isArray(value);
const isText = (value: unknown): value is string => typeof value === 'string' && value.length > 0;
const isBool = (value: unknown): value is boolean => typeof value === 'boolean';
const isCount = (value: unknown): value is number => typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
const textOrNull = (value: unknown): value is string | null => value === null || isText(value);
const oneOf = <T extends string>(values: readonly T[], value: unknown): value is T => values.some(one => one === value);
const every = <T>(value: unknown, read: (one: unknown) => T | undefined): readonly T[] | undefined => {
  if (!Array.isArray(value)) return undefined;
  const all = value.map(read);
  return all.every((one): one is T & {} => one !== undefined) ? all : undefined;
};

function readReason(one: unknown): Reason | undefined {
  if (!isRecord(one)) return undefined;
  const { why, layer = null, kind = null, name = null, then = null, now = null, advisory = null, fixed = null, foundIn = null, ranged = false, covered = null, of = null } = one;
  if (!oneOf(WHYS, why) || !(layer === null || oneOf(LAYERS, layer)) || !isBool(ranged)) return undefined;
  if (!textOrNull(kind) || !textOrNull(name) || !textOrNull(then) || !textOrNull(now) || !textOrNull(advisory) || !textOrNull(fixed) || !textOrNull(foundIn)) return undefined;
  if (!(covered === null || isCount(covered)) || !(of === null || isCount(of))) return undefined;
  /* What is not covered is a part of a build, or so many of an inventory's packages. */
  if (why === 'not_covered' && (name === null) === (of === null)) return undefined;
  return { why, layer, kind, name, then, now, advisory, fixed, foundIn, ranged, covered, of };
}

function readPart(one: unknown): Part | undefined {
  if (!isRecord(one)) return undefined;
  const { layer, kind, name, part, version, foundIn, watched, observedAt } = one;
  if (!oneOf(LAYERS, layer) || !isText(kind) || !isText(name) || !isText(part) || !textOrNull(version) || !isText(foundIn) || !isBool(watched) || !isText(observedAt)) return undefined;
  return { layer, kind, name, part, version, foundIn, watched, observedAt };
}

function readRecord(one: unknown): QualificationRecord | null | undefined {
  if (one === null) return null;
  if (!isRecord(one)) return undefined;
  const { recordId, name, digest, artifact, policyId, policyVersion, submittedAt, byYou, revisionScanned } = one;
  if (!isText(recordId) || !isText(name) || !isText(digest) || !textOrNull(artifact) || !isText(policyId) || !isCount(policyVersion) || !isText(submittedAt)) return undefined;
  if (!isBool(byYou) || !isBool(revisionScanned)) return undefined;
  return { recordId, name, digest, artifact, policyId, policyVersion, submittedAt, byYou, revisionScanned };
}

function readChange(one: unknown): ClaimChange | undefined {
  if (!isRecord(one)) return undefined;
  const { seq, at, state, replacedBy } = one;
  const because = every(one.because, readReason);
  if (!isCount(seq) || !isText(at) || !oneOf(STATES, state) || !because || !textOrNull(replacedBy)) return undefined;
  return { seq, at, state, because, replacedBy };
}

function readClaim(one: unknown): Claim | undefined {
  if (!isRecord(one) || !isRecord(one.evidence)) return undefined;
  const { claimId, key, title, scope, outcome, revision, engine, engineVersion, engineDigest, observedAt, freshUntil, state, since, replacedBy } = one;
  const { scanId } = one.evidence;
  const record = readRecord(one.evidence.record);
  const because = every(one.because, readReason);
  const restsOn = every(one.restsOn, readPart);
  const changes = every(one.changes, readChange);
  if (!isText(claimId) || !isText(key) || !isText(title) || !isText(scope) || !oneOf(OUTCOMES, outcome) || !isText(revision) || !isText(engine)) return undefined;
  if (!textOrNull(engineVersion) || !textOrNull(engineDigest) || !isText(observedAt) || !isText(freshUntil) || !textOrNull(since) || !textOrNull(replacedBy)) return undefined;
  if (!(state === null || oneOf(STATES, state)) || !textOrNull(scanId) || record === undefined || (scanId === null) === (record === null)) return undefined;
  if (!because || !restsOn || !changes) return undefined;
  /* What does not stand has a reason, or the answer is not whole. */
  if (state !== null && state !== 'current' && state !== 'replaced' && because.length === 0) return undefined;
  return {
    claimId, key, title, scope, outcome, revision, engine, engineVersion, engineDigest, observedAt, freshUntil, scanId, record, restsOn, state, since, because, replacedBy, changes
  };
}

function readAsset(one: unknown): AssuredRepository | undefined {
  if (!isRecord(one)) return undefined;
  const { assetId, fullName, access, counted, asked, reviewedAt, recorded, uncompared, truncated, partsTruncated } = one;
  const claims = every(one.claims, readClaim);
  const parts = every(one.parts, readPart);
  if (!isText(assetId) || !isText(fullName) || !isBool(access) || !isBool(asked) || !textOrNull(reviewedAt) || !isBool(truncated) || !isBool(partsTruncated)) return undefined;
  if (!claims || !parts || !isBool(counted) || !isBool(recorded) || !isBool(uncompared)) return undefined;
  /* Where not everything was asked about, nothing stands, or the answer is not one. */
  if (!asked && claims.some(claim => claim.state === 'current')) return undefined;
  return { assetId, fullName, access, counted, asked, reviewedAt, recorded, uncompared, claims, parts, truncated, partsTruncated };
}

function readNamed(one: unknown): NamedAdvisory | undefined {
  if (!isRecord(one)) return undefined;
  const { id, severity, summary, withdrawn } = one;
  const aliases = every(one.aliases, alias => (isText(alias) ? alias : undefined));
  if (!isText(id) || !textOrNull(severity) || typeof summary !== 'string' || !isBool(withdrawn) || !aliases) return undefined;
  return { id, aliases, severity, summary, withdrawn };
}

export function readAssurance(body: unknown): Assurance | null {
  if (!isRecord(body) || !isBool(body.truncated)) return null;
  const feed = readFeed(body.feed);
  const assets = every(body.assets, readAsset);
  const advisories = every(body.advisories, readNamed);
  if (feed === undefined || !assets || !advisories) return null;
  return { feed, assets, advisories: new Map(advisories.map(one => [one.id, one])), truncated: body.truncated };
}

/* What became of a record handed in: whether it had been before. */
export const readTaken = (body: unknown): { readonly again: boolean } | null => (isRecord(body) && isText(body.recordId) && isBool(body.again) ? { again: body.again } : null);

/* ---- What may be said of a claim now ------------------------------------------- */

interface Verdict { readonly label: string; readonly look: Look }
const look = (tone: Look['tone'], glyph: Look['glyph']): Look => Object.freeze({ tone, glyph });
/* What is not known is in ink: it is no warning, and the tone of one would say how grave it is. */
const NOT_KNOWN = look('neutral', 'dash');
const STANDS: Readonly<Record<Outcome, Verdict>> = Object.freeze({
  pass: { label: 'Holds', look: look('good', 'check') },
  fail: { label: 'Failed', look: look('critical', 'cross') },
  unknown: { label: 'Could not say', look: NOT_KNOWN }
});
/* The same where a record says so: nothing it rests on is known to have changed, and nobody here checked it. */
const STATED: Readonly<Record<Outcome, Verdict>> = Object.freeze({
  pass: { label: 'Holds as stated', look: look('neutral', 'dot') },
  fail: { label: 'Failed as stated', look: look('critical', 'cross') },
  unknown: STANDS.unknown
});
const OTHERWISE: Readonly<Record<Exclude<State, 'current'>, Verdict>> = Object.freeze({
  stale: { label: 'To check again', look: look('serious', 'alert') },
  requalifying: { label: 'Being checked again', look: look('pending', 'ring') },
  unknown: { label: 'Not known', look: NOT_KNOWN },
  replaced: { label: 'Replaced by a newer check', look: look('neutral', 'dash') }
});
export const UNASKED: Verdict = Object.freeze({ label: 'Being asked about', look: look('pending', 'ring') });

export function verdictAs(state: State | null, outcome: Outcome, isStated: boolean): Verdict {
  if (state === null) return UNASKED;
  if (state !== 'current') return OTHERWISE[state];
  return (isStated ? STATED : STANDS)[outcome];
}
export const verdictOf = ({ state, outcome, record }: Pick<Claim, 'state' | 'outcome' | 'record'>): Verdict => verdictAs(state, outcome, record !== null);
export const holds = ({ state, outcome }: Pick<Claim, 'state' | 'outcome'>): boolean => state === 'current' && outcome === 'pass';

const CAME: Readonly<Record<Outcome, string>> = Object.freeze({ pass: 'passed', fail: 'failed', unknown: 'could not say' });
/* The check of a scan's packages by the feed of advisories: it is made of the inventory once, and compared again with each feed. */
const BY_FEED = 'scan.dependencies';
/* That none was named then is said by no feed that covered them all, so nowhere is it told as a pass. */
export const isNoneNamed = ({ key, outcome }: { readonly key?: unknown; readonly outcome?: unknown }): boolean => key === BY_FEED && outcome === 'pass';
/* Only the newest inventory of a repository is compared again, and only while the repository may be read. */
const isCompared = ({ state, because }: Claim): boolean => state !== 'replaced' && !because.some(one => one.why === 'access_ended');
/* What it came to, when, at which commit and by what, and whose word that is: never what may be said of it now. */
export function cameText(claim: Claim, when: (at: string) => string): string {
  if (isNoneNamed(claim)) {
    const those = `Its packages are those of the scan of ${when(claim.observedAt)}, at commit ${shortSha(claim.revision)}`;
    return isCompared(claim) ? `${those}, and are compared again whenever the feed of advisories changes.` : `${those}.`;
  }
  const engine = `${claim.engine}${claim.engineVersion ? ` ${claim.engineVersion}` : ''}`;
  return `${claim.record ? 'The record says that it' : 'It'} ${CAME[claim.outcome]} on ${when(claim.observedAt)}, at commit ${shortSha(claim.revision)}, by ${engine}.`;
}

/* What this service knows by itself of the commit that a record names. It is said beside the author's word, and makes no result of the record any surer. */
export const commitText = ({ revisionScanned }: Pick<QualificationRecord, 'revisionScanned'>): string => (revisionScanned
  ? 'This service has scanned the commit that the record names: it is one of this repository.'
  : 'This service has not scanned the commit that the record names, so whether it is one of this repository is not known here.');

/* The first characters of a commit or a digest, enough to tell one from another by eye. */
const SHORT = 7;
export const shortSha = (sha: string): string => sha.replace('sha256:', '').slice(0, SHORT);

/* ---- Why, and what to do -------------------------------------------------------- */

const LAYER_WORDS: Readonly<Record<Layer, string>> = Object.freeze({
  declared: 'declared', resolved: 'as it was resolved', installed: 'installed in the build', deployed: 'deployed'
});
export const LAYER_LABELS: Readonly<Record<Layer, string>> = Object.freeze({ declared: 'Declared', resolved: 'Resolved', installed: 'Installed', deployed: 'Deployed' });
const partOf = ({ name, layer }: Reason): string => `${name ?? 'a part'}${layer ? `, ${LAYER_WORDS[layer]}` : ''}`;
/* A version, and where it was read: one that a lockfile resolved is not one that was seen installed. */
const versionOf = ({ name, then, layer, ranged }: Reason): string =>
  (ranged ? `${name}, from ${then} on as declared` : `${name} ${then}${layer ? `, ${LAYER_WORDS[layer]}` : ''}`);
/* The version of an engine as it is, and the digest of its rules by its first characters. */
const DIGEST_LENGTH = 64;
const rulesName = (name: string): string => (name.length === DIGEST_LENGTH ? shortSha(name) : name);
const NOBODY_SAYS = 'so nobody would say if an advisory named what it rests on';
/* What the feed does not cover: one part of a build, or some of an inventory's packages, or it does not say which. */
function uncoveredText({ name, covered, of }: Reason): string {
  if (name !== null) return `The feed of advisories does not say that it covers ${name}, ${NOBODY_SAYS}.`;
  const all = `${of} ${of === 1 ? 'package' : 'packages'}`;
  if (covered === null) return `The feed of advisories does not say which packages it covers, so nobody would say if an advisory named one of its ${all}.`;
  return `The feed of advisories covers ${covered || 'none'} of its ${all}, so nobody would say if an advisory named ${covered ? 'one of the others' : 'one of them'}.`;
}

/* Each reason in a sentence. */
type When = (at: string) => string;
const REASON_WORDS: Readonly<Record<Why, (reason: Reason, claim: Claim, when: When) => string>> = Object.freeze({
  access_ended: () => 'The workspace may not read this repository now: its access ended, or has to be proven again.',
  advisory_affects: reason =>
    `${reason.advisory} names ${versionOf(reason)}, which it rests on.${reason.fixed ? ` Fixed in ${reason.fixed}.` : ' No fixed version is known here.'}`,
  advisory_may_affect: reason => `${reason.advisory} may name ${versionOf(reason)}, which it rests on. Whether it does is not known.`,
  /* Two builds of one moment are neither the later. */
  component_changed: reason => `${partOf(reason)}, was ${reason.then} when this was checked, and a record that is no older has it at ${reason.now}.`,
  revision_moved: ({ then, now }) => `The branch has moved on, from ${shortSha(then ?? '')} to ${shortSha(now ?? '')}.`,
  engine_changed: ({ then, now }) => `It was checked by other rules${then ? ` (${rulesName(then)})` : ''} than those in force now${now ? ` (${rulesName(now)})` : ''}.`,
  policy_revoked: ({ then }) => `The policy it was made under was taken back: ${then}.`,
  advisory_gone: () => 'No advisory names these versions any more, which is what it failed for or could not say.',
  aged: (_, claim, when) => `It was to be relied on until ${when(claim.freshUntil)}.`,
  push_told: ({ then, now }) => `A push says that the branch went to ${shortSha(now ?? '')}, and nobody has looked there since. This is of ${shortSha(then ?? '')}.`,
  branch_changed: ({ then, now }) => `The default branch is ${now} now, and nobody has looked there yet. This is of ${then}.`,
  /* Of the check: it may have been seen since, and this result rests on that no more than before. */
  not_observed: reason => `${partOf(reason)}, was not observed when this was checked.${reason.foundIn ? ` The record says: ${reason.foundIn}` : ''}`,
  rules_unsaid: () => 'For minutes nobody has said by which rules this service checks, so whether these are still those is not known.',
  source_missing: () => `This deployment has no feed of advisories, ${NOBODY_SAYS}.`,
  source_unread: () => `Nobody has compared it with the feed of advisories for minutes, ${NOBODY_SAYS}.`,
  source_old: () => 'What the feed of advisories has of what it rests on is more than a week old: what became known since is not in it.',
  not_covered: uncoveredText
});
export const reasonText = (reason: Reason, claim: Claim, when: When): string => REASON_WORDS[reason.why](reason, claim, when);

export interface NextStep { readonly text: string; readonly link: { readonly to: string; readonly text: string } | null }
const FEED_STEP = 'Whoever runs this deployment gives it a current feed of advisories.';
/* The feed itself may be there and be current: what is late is the reading of it, or the comparing. */
const FEED_LATE_STEP = 'Whoever runs this deployment finds out why the feed is not read, or not compared.';
const FEED_WIDER_STEP = 'Whoever runs this deployment has the feed cover these packages too. Nothing has to be scanned or checked again for that.';
/* The runtime goes by the name of a package of npm, and no source that this service can be given has all that is known of it (ADR-125, second addendum). */
const RUNTIME_STEP = 'No source that this service can be given has every advisory of Node.js, so no feed covers the runtime. Whoever runs it compares its version with the security releases that the Node.js project announces.';
const isOfRuntime = ({ why, kind, name }: Reason): boolean => why === 'not_covered' && kind === 'npm' && name === 'node';
const RULES_STEP = 'Whoever runs this deployment finds out why the service does not say by which rules it checks.';
const scans = (assetId: string): NextStep['link'] => ({ to: `/workspace/security/code/scans?repo=${encodeURIComponent(assetId)}`, text: 'Open its scans' });
const packages = (assetId: string): NextStep['link'] => ({ to: `/workspace/security/code/dependencies?repo=${encodeURIComponent(assetId)}`, text: 'Open its dependencies' });

/* What the owner does next, by the gravest reason; nothing where nothing is asked of them. */
export function nextStep(claim: Claim, assetId: string): NextStep | null {
  const [first] = claim.because;
  if (claim.state === 'requalifying') return { text: 'A scan is under way. Nothing is asked of you until it ends.', link: scans(assetId) };
  if (!first || claim.state === 'current' || claim.state === 'replaced') return null;
  if (first.why === 'access_ended') return { text: 'Verify the connection again, and select the repository if it is not.', link: { to: INTEGRATIONS_PAGE, text: 'Open Integrations' } };
  if (first.why === 'rules_unsaid') return { text: RULES_STEP, link: null };
  if (first.why.startsWith('source_')) return { text: first.why === 'source_unread' ? FEED_LATE_STEP : FEED_STEP, link: null };
  if (first.why === 'not_covered') return { text: claim.because.some(isOfRuntime) ? RUNTIME_STEP : FEED_WIDER_STEP, link: claim.scanId ? packages(assetId) : null };
  return claim.scanId ? scanStep(first, claim.because, assetId) : recordStep(first);
}

/* For what the service scans by itself, where the owner has it follow the branch: the branch or the rules are others (ADR-123). */
const SCANNED_ANEW: ReadonlySet<Why> = new Set<Why>(['revision_moved', 'engine_changed', 'push_told', 'branch_changed']);
function scanStep(reason: Reason, because: readonly Reason[], assetId: string): NextStep {
  if (reason.why === 'advisory_affects') return { text: `Move to ${reason.fixed ? `${reason.name} ${reason.fixed}` : `a version of ${reason.name} that is not named`}, then scan again.`, link: packages(assetId) };
  /* A lockfile says more only of a range. Of a version that was read, what is not known is whether the advisory means it. */
  if (reason.why === 'advisory_may_affect') {
    const text = reason.ranged ? 'Commit its lockfile, which says what that is resolved to, then scan again.'
      : `Find out whether ${reason.name} ${reason.then} is affected. If it is, or you cannot tell, move to another version, then scan again.`;
    return { text, link: packages(assetId) };
  }
  /* What one more scan lists would wait for the same comparison. */
  if (because.some(({ why }) => why === 'source_unread')) return { text: FEED_LATE_STEP, link: null };
  return { text: `Scan the repository again.${SCANNED_ANEW.has(reason.why) ? ' With automatic scans on, the service does so itself.' : ''}`, link: scans(assetId) };
}

const AGAIN = 'check again, and add the new record here.';
const RECORD_STEPS: Readonly<Partial<Record<Why, (reason: Reason) => string>>> = Object.freeze({
  advisory_affects: ({ name, fixed }) => `Build with ${fixed ? `${name} ${fixed} or later` : `a version of ${name} that is not named`}, ${AGAIN}`,
  advisory_may_affect: ({ name, then }) => `Find out whether ${name} ${then} is affected. If it is, or you cannot tell, build with another, ${AGAIN}`,
  component_changed: () => `Look at which of the two it should be, ${AGAIN}`,
  policy_revoked: () => 'Make the check again under the policy that is in force, and add the new record here.',
  not_observed: reason => `Look at ${partOf(reason)}, ${AGAIN}`
});
const recordStep = (reason: Reason): NextStep => ({ text: RECORD_STEPS[reason.why]?.(reason) ?? 'Make the check again, and add the new record here.', link: null });

/* What is known of an advisory that a reason names. */
export function advisoryText(reason: Reason, advisories: Assurance['advisories']): string | null {
  const known = reason.advisory ? advisories.get(reason.advisory) : undefined;
  if (!known) return null;
  const said = [known.severity ? `rated ${known.severity}` : null, known.aliases.length ? `also ${known.aliases.join(', ')}` : null].filter(Boolean).join('; ');
  return `${known.id}${said ? ` (${said})` : ''}${known.summary ? `: ${known.summary}` : ''}`;
}
export const NAMED_NOT_REACHED = 'An advisory names a version. Whether the fault can be reached in this repository is not said here.';

/* ---- A repository at a glance ----------------------------------------------------- */

/* `stated` of those that hold do so by a record's word alone, and so do `failedStated` of those that failed. */
export interface Tally { readonly holds: number; readonly stated: number; readonly failed: number; readonly failedStated: number; readonly again: number; readonly unasked: number; readonly unknown: number; readonly all: number }
export function tally(claims: readonly Claim[]): Tally {
  const newest = claims.filter(one => one.state !== 'replaced');
  const count = (is: (one: Claim) => boolean): number => newest.filter(is).length;
  const fails = (one: Claim): boolean => one.state === 'current' && one.outcome === 'fail';
  const counted = {
    holds: count(holds),
    stated: count(one => holds(one) && one.record !== null),
    failed: count(fails),
    failedStated: count(one => fails(one) && one.record !== null),
    again: count(one => one.state === 'stale' || one.state === 'requalifying'),
    unasked: count(one => one.state === null)
  };
  return { ...counted, unknown: newest.length - counted.holds - counted.failed - counted.again - counted.unasked, all: newest.length };
}

/* Whether results are left out that nothing took the place of. Those that were replaced are told last, so where one of them is told no other is missing. */
export const isCut = ({ claims, truncated }: Pick<AssuredRepository, 'claims' | 'truncated'>): boolean => truncated && !claims.some(one => one.state === 'replaced');

/* The same in a sentence, as the Dependencies page says it. */
export const UNCOMPARED = 'The packages of its latest scan have not been compared with the feed of advisories as it is now. Until they are, whether an advisory names one of them is not known here.';

/* Whether what became of a result is told from its beginning. Whatever is said of one has a first change; where none is told, all were left out. */
export const isHistoryCut = ({ state, changes }: Pick<Claim, 'state' | 'changes'>): boolean => (changes.length ? changes.at(-1)?.seq !== 1 : state !== null);

/* How many of so many are so by a record's word: a check that nobody here made is never counted as one that this service did. */
const whoseWord = (stated: number, all: number): string => {
  if (!stated) return '';
  return stated === all ? ' as stated' : `, ${stated} as stated`;
};

/* The gravest of it first, and that all is well only where all of it is here, was asked about, was compared with the feed, and was checked by this service. */
export function tallyVerdict({ claims, asked, uncompared, truncated }: Pick<AssuredRepository, 'claims' | 'asked' | 'uncompared' | 'truncated'>): Verdict {
  const { holds: held, stated, failed, failedStated, again, unasked, unknown, all } = tally(claims);
  if (again) return { label: `${again} to check again`, look: look('serious', 'alert') };
  if (failed) return { label: `${failed} failed${whoseWord(failedStated, failed)}`, look: look('critical', 'cross') };
  if (unasked || !asked) return UNASKED;
  if (!all) return { label: 'Nothing checked', look: look('neutral', 'dash') };
  if (unknown) return { label: `${unknown} not known`, look: NOT_KNOWN };
  const whose = whoseWord(stated, held);
  const cut = isCut({ claims, truncated });
  if (cut || uncompared) return { label: `${held} ${held === 1 ? 'holds' : 'hold'}${whose}, ${cut ? 'not all are listed' : 'packages not compared yet'}`, look: NOT_KNOWN };
  return { label: `${held === 1 ? 'It holds' : `All ${held} hold`}${whose}`, look: stated ? look('neutral', 'dot') : look('good', 'check') };
}

/*
 * The service asks again within seconds. For longer than this it could not, and that is said: counted from the first read
 * that said that it is still to ask to the latest that said so, for that they were last asked about long ago says only that
 * nothing changed, and while nobody reads nothing is known of the service.
 */
const OVERDUE_MS = 300_000;
export const overdueText = (toldAt: string | null, readAt: string | null): string | null => (!toldAt || !readAt || Date.parse(readAt) - Date.parse(toldAt) < OVERDUE_MS ? null
  : 'Something under these results has changed, and for minutes the service has not been able to ask about them again. Until it has, none is said to hold.');
/* What the details of a repository are read again for: whatever is said of its results is another than it was. */
export const asOf = ({ asked, reviewedAt, claims }: AssuredRepository): string => [asked, reviewedAt, ...claims.map(({ claimId, state }) => `${claimId} ${state}`)].join(' ');
/* Whether the page asks again by itself: something is about to be known. Packages are compared only with a feed that is read, and only of a repository that may be. */
export const isOpen = ({ access, asked, uncompared, claims }: AssuredRepository, feed: Pick<Feed, 'lookedAt'> | null): boolean =>
  !asked || (uncompared && access && (feed?.lookedAt ?? false)) || claims.some(one => one.state === null || one.state === 'requalifying');

/* The order they are read in: what asks for something first, and by name within that. */
const URGENCY: readonly ((claim: Claim) => boolean)[] = Object.freeze([
  one => one.state === 'stale', one => one.state === 'requalifying', one => one.state === 'current' && one.outcome === 'fail', one => !holds(one)
]);
const rankOf = (claim: Claim): number => {
  const place = URGENCY.findIndex(is => is(claim));
  return place < 0 ? URGENCY.length : place;
};
export const inOrder = (claims: readonly Claim[]): readonly Claim[] =>
  claims.filter(one => one.state !== 'replaced').sort((a, b) => rankOf(a) - rankOf(b) || a.title.localeCompare(b.title));

/* What may be said of a result now, as the page is narrowed by it; one that a newer check took the place of is of none of them. */
export const STANDINGS = Object.freeze(['again', 'failed', 'unknown', 'stated', 'holds'] as const);
export type Standing = (typeof STANDINGS)[number];
export function standingAs(state: State | null, outcome: Outcome, isStated: boolean): Standing | null {
  if (state === 'replaced') return null;
  if (state === 'stale' || state === 'requalifying') return 'again';
  if (state === 'current' && outcome === 'fail') return 'failed';
  if (!holds({ state, outcome })) return 'unknown';
  return isStated ? 'stated' : 'holds';
}
export const standingOf = ({ state, outcome, record }: Pick<Claim, 'state' | 'outcome' | 'record'>): Standing | null => standingAs(state, outcome, record !== null);
/* What a record alone says to hold is apart from what this service checked, and never with its mark. */
const STANDING_VIEW: Readonly<Record<Standing, Verdict>> = Object.freeze({
  again: OTHERWISE.stale, failed: STANDS.fail, unknown: OTHERWISE.unknown, stated: { label: 'Hold as stated', look: STATED.pass.look }, holds: { label: 'Hold', look: STANDS.pass.look }
});
const claimsOf = (repositories: readonly Pick<AssuredRepository, 'claims'>[]): readonly Claim[] => repositories.flatMap(one => one.claims);
export const standings = (repositories: readonly Pick<AssuredRepository, 'claims'>[]): readonly (Verdict & { readonly key: Standing; readonly count: number; readonly isUnsure: boolean })[] =>
  STANDINGS.map(key => ({ key, ...STANDING_VIEW[key], isUnsure: key === 'unknown', count: claimsOf(repositories).filter(one => standingOf(one) === key).length }));

/* All of them in a sentence, with whose word it is where that is a record's alone. One that is being asked about is not said to stand, nor that it does not. */
export function standingText(repositories: readonly Pick<AssuredRepository, 'claims'>[]): string {
  const { holds: held, stated, unasked, all } = tally(claimsOf(repositories));
  if (!all) return 'No check has a result yet, so nothing can be relied on or not.';
  if (unasked === all) return `${all === 1 ? 'The only earlier result is' : `All ${all} earlier results are`} being asked about, and until that is done none is said to stand.`;
  const whose = stated ? `, ${stated === held ? 'by a record\'s word alone' : `${stated} of them by a record's word alone`}` : '';
  if (all === 1) return `The only earlier result ${held ? 'still stands' : 'does not stand now'}${whose}.`;
  return `${held || 'None'} of ${all} earlier results still ${held > 1 ? 'stand' : 'stands'}${whose}${unasked ? `; ${unasked} ${unasked === 1 ? 'is' : 'are'} being asked about` : ''}.`;
}
/*
 * The same over a page that also tells of repositories that are in no figure: how many those are, and that what is said is
 * not of them. Theirs are results too, so that there are none is said of the others alone. Narrowed to a kind, the page shows none of theirs.
 */
export function countedText(repositories: readonly Pick<AssuredRepository, 'claims' | 'counted'>[], isNarrowed = false): string {
  const counted = repositories.filter(one => one.counted);
  const left = repositories.length - counted.length;
  if (!left) return standingText(counted);
  const kept = `${left === 1 ? '1 repository is' : `${left} repositories are`} no longer selected or listed: what was checked of ${left === 1 ? 'it' : 'them'} is ${isNarrowed ? 'not shown while a kind is chosen' : 'kept below'}, and is not counted.`;
  if (!counted.length) return kept;
  return `${tally(claimsOf(counted)).all ? standingText(counted) : 'No repository that is selected and listed now has a result yet.'} ${kept}`;
}

/* The repositories in the order they are read in: the one that asks for something first, then by name. */
export const byUrgency = <T extends Pick<AssuredRepository, 'claims' | 'fullName'>>(repositories: readonly T[]): readonly T[] => {
  const rank = ({ claims }: T): number => Math.min(URGENCY.length + 1, ...claims.filter(one => one.state !== 'replaced').map(rankOf));
  return [...repositories].sort((a, b) => rank(a) - rank(b) || a.fullName.localeCompare(b.fullName));
};

/* What the page's address narrows it to; anything else in it is no narrowing. */
export const standingNamed = (search: string): Standing | null => {
  const named = new URLSearchParams(search).get('state');
  return oneOf(STANDINGS, named) ? named : null;
};

/* The parts of a build, one line each, with what is known of it in each of the four layers: a layer no record names is null. */
export interface PartRow { readonly kind: string; readonly name: string; readonly watched: boolean; readonly layers: Readonly<Record<Layer, Part | null>> }
export function partRows(parts: readonly Part[]): readonly PartRow[] {
  const each = [...new Map(parts.map(one => [`${one.kind} ${one.part}`, one])).values()];
  return each.map(({ kind, part, name, watched }) => {
    const at = (layer: Layer): Part | null => parts.find(one => one.kind === kind && one.part === part && one.layer === layer) ?? null;
    return { kind, name, watched, layers: { declared: at('declared'), resolved: at('resolved'), installed: at('installed'), deployed: at('deployed') } };
  }).sort((a, b) => a.name.localeCompare(b.name) || a.kind.localeCompare(b.kind));
}
export const partText = (part: Part | null): string => {
  if (!part) return 'Not stated';
  return part.version ?? 'Not observed';
};

/* The policies a repository's newest records were made under, each once, that its owner may take back. */
export function policiesOf(claims: readonly Claim[]): readonly { readonly id: string; readonly version: number }[] {
  const revoked = (one: Claim): boolean => one.because.some(reason => reason.why === 'policy_revoked');
  const made = claims.flatMap(one => (one.record && one.state !== 'replaced' && !revoked(one) ? [{ id: one.record.policyId, version: one.record.policyVersion }] : []));
  return [...new Map(made.map(one => [`${one.id} ${one.version}`, one])).values()];
}

/* A file handed in: the document it holds, or why it is not sent. */
export function readFile(text: string): { readonly document: unknown } | { readonly problem: string } {
  if (new TextEncoder().encode(text).byteLength > RECORD_LIMIT) return { problem: 'The file is longer than 32 KiB, the most a record may be.' };
  try {
    const document: unknown = JSON.parse(text);
    return isRecord(document) ? { document } : { problem: 'The file holds no qualification record.' };
  } catch {
    return { problem: 'The file is not JSON.' };
  }
}

export const EMPTY_STEP = Object.freeze({ to: ASSETS_PAGE, text: 'Open Assets' });
