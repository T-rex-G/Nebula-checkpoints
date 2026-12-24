/*
 * What was claimed of a repository, and whether it still stands (NX-7, ADR-127): read strictly, as the plane writes it
 * (nv-authority-pg's assurance_view.rs), and put into words. Two things are never mixed: what a check came to, which
 * does not change, and what may be said of it now. A pass that something recalled is said to have passed then, and to be
 * checked again; it is never shown as a pass. What nobody observed is said to be not observed, and what an advisory
 * names is said to be named, not to be reachable. Nor is anything called complete that the service cut short, or said to
 * hold that it has not asked about since something changed.
 */
import { ASSETS_PAGE, INTEGRATIONS_PAGE } from '../assets/assets-model.ts';
import type { Look } from '../assets/assets-model.ts';
import { problemText, readFeed } from './known-model.ts';
import type { Feed } from './known-model.ts';

export const ASSURANCE_PATH = '/api/code-security/v1/assurance';
export const assetAssurancePath = (assetId: string): string => `/api/code-security/v1/assets/${encodeURIComponent(assetId)}/assurance`;
export const recordsPath = (assetId: string): string => `${assetAssurancePath(assetId)}/records`;
export const REVOKE_PATH = `${ASSURANCE_PATH}/policies/revoke`;
/* The longest record the service takes (assurance_record.rs). */
export const RECORD_LIMIT = 32_768;

export const LAYERS = Object.freeze(['declared', 'resolved', 'installed', 'deployed'] as const);
export type Layer = (typeof LAYERS)[number];
const OUTCOMES = Object.freeze(['pass', 'fail', 'unknown'] as const);
type Outcome = (typeof OUTCOMES)[number];
const STATES = Object.freeze(['current', 'stale', 'requalifying', 'unknown', 'replaced'] as const);
type State = (typeof STATES)[number];
const WHYS = Object.freeze([
  'access_ended', 'advisory_affects', 'component_changed', 'revision_moved', 'engine_changed', 'policy_revoked', 'advisory_gone', 'aged',
  'advisory_may_affect', 'not_observed', 'source_missing', 'source_unread', 'source_old'
] as const);
type Why = (typeof WHYS)[number];

/* Why a result does not stand as it is, and what that is about. */
export interface Reason {
  readonly why: Why; readonly layer: Layer | null; readonly kind: string | null; readonly name: string | null;
  readonly then: string | null; readonly now: string | null; readonly advisory: string | null; readonly fixed: string | null;
  /* What keeps the feed's file from being read. */
  readonly problem: string | null;
}
/* One part of a build at the version it was seen at; none where nobody observed it, and then `foundIn` says why. */
export interface Part {
  readonly layer: Layer; readonly kind: string; readonly name: string; readonly version: string | null; readonly foundIn: string;
  readonly watched: boolean; readonly observedAt: string;
}
export interface QualificationRecord {
  readonly recordId: string; readonly name: string; readonly digest: string; readonly artifact: string | null;
  readonly policyId: string; readonly policyVersion: number; readonly submittedAt: string; readonly byYou: boolean;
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
  /* Whether its results were asked about with everything as it is now, and when they last were. */
  readonly asked: boolean; readonly reviewedAt: string | null;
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
  const { why, layer = null, kind = null, name = null, then = null, now = null, advisory = null, fixed = null, problem = null } = one;
  if (!oneOf(WHYS, why) || !(layer === null || oneOf(LAYERS, layer))) return undefined;
  if (!textOrNull(kind) || !textOrNull(name) || !textOrNull(then) || !textOrNull(now) || !textOrNull(advisory) || !textOrNull(fixed) || !textOrNull(problem)) return undefined;
  return { why, layer, kind, name, then, now, advisory, fixed, problem };
}

function readPart(one: unknown): Part | undefined {
  if (!isRecord(one)) return undefined;
  const { layer, kind, name, version, foundIn, watched, observedAt } = one;
  if (!oneOf(LAYERS, layer) || !isText(kind) || !isText(name) || !textOrNull(version) || !isText(foundIn) || !isBool(watched) || !isText(observedAt)) return undefined;
  return { layer, kind, name, version, foundIn, watched, observedAt };
}

function readRecord(one: unknown): QualificationRecord | null | undefined {
  if (one === null) return null;
  if (!isRecord(one)) return undefined;
  const { recordId, name, digest, artifact, policyId, policyVersion, submittedAt, byYou } = one;
  if (!isText(recordId) || !isText(name) || !isText(digest) || !textOrNull(artifact) || !isText(policyId) || !isCount(policyVersion) || !isText(submittedAt) || !isBool(byYou)) return undefined;
  return { recordId, name, digest, artifact, policyId, policyVersion, submittedAt, byYou };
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
  const { assetId, fullName, access, asked, reviewedAt, truncated, partsTruncated } = one;
  const claims = every(one.claims, readClaim);
  const parts = every(one.parts, readPart);
  if (!isText(assetId) || !isText(fullName) || !isBool(access) || !isBool(asked) || !textOrNull(reviewedAt) || !isBool(truncated) || !isBool(partsTruncated)) return undefined;
  if (!claims || !parts) return undefined;
  /* Where not everything was asked about, nothing stands, or the answer is not one. */
  if (!asked && claims.some(claim => claim.state === 'current')) return undefined;
  return { assetId, fullName, access, asked, reviewedAt, claims, parts, truncated, partsTruncated };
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
const STANDS: Readonly<Record<Outcome, Verdict>> = Object.freeze({
  pass: { label: 'Holds', look: look('good', 'check') },
  fail: { label: 'Failed', look: look('critical', 'cross') },
  unknown: { label: 'Could not say', look: look('warning', 'dash') }
});
const OTHERWISE: Readonly<Record<Exclude<State, 'current'>, Verdict>> = Object.freeze({
  stale: { label: 'To check again', look: look('serious', 'alert') },
  requalifying: { label: 'Being checked again', look: look('pending', 'ring') },
  unknown: { label: 'Not known', look: look('warning', 'dash') },
  replaced: { label: 'Replaced by a newer check', look: look('neutral', 'dash') }
});
const UNASKED: Verdict = Object.freeze({ label: 'Being asked about', look: look('pending', 'ring') });

export function verdictOf({ state, outcome }: Pick<Claim, 'state' | 'outcome'>): Verdict {
  if (state === null) return UNASKED;
  return state === 'current' ? STANDS[outcome] : OTHERWISE[state];
}
export const holds = ({ state, outcome }: Pick<Claim, 'state' | 'outcome'>): boolean => state === 'current' && outcome === 'pass';

const CAME: Readonly<Record<Outcome, string>> = Object.freeze({ pass: 'It passed', fail: 'It failed', unknown: 'It could not say' });
/* What it came to, when, at which commit and by what: never what may be said of it now. */
export function cameText(claim: Claim, when: (at: string) => string): string {
  const engine = `${claim.engine}${claim.engineVersion ? ` ${claim.engineVersion}` : ''}`;
  return `${CAME[claim.outcome]} on ${when(claim.observedAt)}, at commit ${shortSha(claim.revision)}, by ${engine}.`;
}

/* The first characters of a commit or a digest, enough to tell one from another by eye. */
const SHORT = 7;
export const shortSha = (sha: string): string => sha.replace('sha256:', '').slice(0, SHORT);

/* ---- Why, and what to do -------------------------------------------------------- */

const LAYER_WORDS: Readonly<Record<Layer, string>> = Object.freeze({
  declared: 'declared', resolved: 'as it was resolved', installed: 'installed in the build', deployed: 'deployed'
});
export const LAYER_LABELS: Readonly<Record<Layer, string>> = Object.freeze({ declared: 'Declared', resolved: 'Resolved', installed: 'Installed', deployed: 'Deployed' });
const partOf = ({ name, layer }: Reason): string => `${name ?? 'a part'}${layer ? `, ${LAYER_WORDS[layer]}` : ''}`;
/* The version of an engine as it is, and the digest of its rules by its first characters. */
const DIGEST_LENGTH = 64;
const rulesName = (name: string): string => (name.length === DIGEST_LENGTH ? shortSha(name) : name);
const NOBODY_SAYS = 'so nobody would say if an advisory named what it rests on';

/* Why a part was not observed, as the record itself says it. */
function observedNote(reason: Reason, claim: Claim): string {
  const part = claim.restsOn.find(one => one.layer === reason.layer && one.kind === reason.kind && one.name === reason.name);
  return part ? ` The record says: ${part.foundIn}` : '';
}

/* Each reason in a sentence. */
type When = (at: string) => string;
const REASON_WORDS: Readonly<Record<Why, (reason: Reason, claim: Claim, when: When) => string>> = Object.freeze({
  access_ended: () => 'The workspace may not read this repository now: its access ended, or has to be proven again.',
  advisory_affects: ({ advisory, name, then, fixed }) =>
    `${advisory} names ${name} ${then}, which it rests on.${fixed ? ` Fixed in ${fixed}.` : ' No fixed version is known here.'}`,
  advisory_may_affect: ({ advisory, name, then }) => `${advisory} may name ${name} ${then}, which it rests on. Whether it does is not known.`,
  component_changed: reason => `${partOf(reason)}, was ${reason.then} when this was checked, and has been seen at ${reason.now} since.`,
  revision_moved: ({ then, now }) => `The branch has moved on, from ${shortSha(then ?? '')} to ${shortSha(now ?? '')}.`,
  engine_changed: ({ then, now }) => `It was checked by other rules${then ? ` (${rulesName(then)})` : ''} than those in force now${now ? ` (${rulesName(now)})` : ''}.`,
  policy_revoked: ({ then }) => `The policy it was made under was taken back: ${then}.`,
  advisory_gone: () => 'No advisory names these versions any more, which is what it failed for or could not say.',
  aged: (_, claim, when) => `It was to be relied on until ${when(claim.freshUntil)}.`,
  not_observed: (reason, claim) => `Nobody observed ${partOf(reason)}.${observedNote(reason, claim)}`,
  source_missing: () => `This deployment has no feed of advisories, ${NOBODY_SAYS}.`,
  source_unread: ({ problem }) => (problem
    ? `The feed of advisories as it is now cannot be read: ${problemText(problem)}. Whether one in it names what this rests on is not known.`
    : `The feed of advisories is not read any more, ${NOBODY_SAYS}.`),
  source_old: () => 'The feed of advisories is more than a week old: what became known since is not in it.'
});
export const reasonText = (reason: Reason, claim: Claim, when: When): string => REASON_WORDS[reason.why](reason, claim, when);

export interface NextStep { readonly text: string; readonly link: { readonly to: string; readonly text: string } | null }
const FEED_STEP = 'Whoever runs this deployment gives it a current feed of advisories.';
const scans = (assetId: string): NextStep['link'] => ({ to: `/workspace/security/code/scans?repo=${encodeURIComponent(assetId)}`, text: 'Open its scans' });
const packages = (assetId: string): NextStep['link'] => ({ to: `/workspace/security/code/dependencies?repo=${encodeURIComponent(assetId)}`, text: 'Open its dependencies' });

/* What the owner does next, by the gravest reason; nothing where nothing is asked of them. */
export function nextStep(claim: Claim, assetId: string): NextStep | null {
  const [first] = claim.because;
  if (claim.state === 'requalifying') return { text: 'A scan is under way. Nothing is asked of you until it ends.', link: scans(assetId) };
  if (!first || claim.state === 'current' || claim.state === 'replaced') return null;
  if (first.why === 'access_ended') return { text: 'Verify the connection again, and select the repository if it is not.', link: { to: INTEGRATIONS_PAGE, text: 'Open Integrations' } };
  if (first.why.startsWith('source_')) return { text: FEED_STEP, link: null };
  return claim.scanId ? scanStep(first, assetId) : recordStep(first);
}

function scanStep(reason: Reason, assetId: string): NextStep {
  if (reason.why === 'advisory_affects') return { text: `Move to ${reason.fixed ? `${reason.name} ${reason.fixed}` : `a version of ${reason.name} that is not named`}, then scan again.`, link: packages(assetId) };
  if (reason.why === 'advisory_may_affect') return { text: 'Find out which version is installed, or commit its lockfile, then scan again.', link: packages(assetId) };
  return { text: 'Scan the repository again. With automatic scans on, the service does so itself.', link: scans(assetId) };
}

const AGAIN = 'check again, and add the new record here.';
const RECORD_STEPS: Readonly<Partial<Record<Why, (reason: Reason) => string>>> = Object.freeze({
  advisory_affects: ({ name, fixed }) => `Build with ${fixed ? `${name} ${fixed} or later` : `a version of ${name} that is not named`}, ${AGAIN}`,
  advisory_may_affect: ({ name, then }) => `Find out whether ${name} ${then} is affected. If it is, or you cannot tell, build with another, ${AGAIN}`,
  component_changed: () => `Look at which of the two it should be, ${AGAIN}`,
  policy_revoked: () => 'Make the check again under the policy that is in force, and add the new record here.',
  not_observed: reason => `Look at ${partOf(reason)}, and add a record that says what is there.`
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

export interface Tally { readonly holds: number; readonly failed: number; readonly again: number; readonly unasked: number; readonly unknown: number; readonly all: number }
export function tally(claims: readonly Claim[]): Tally {
  const newest = claims.filter(one => one.state !== 'replaced');
  const count = (is: (one: Claim) => boolean): number => newest.filter(is).length;
  const counted = {
    holds: count(holds),
    failed: count(one => one.state === 'current' && one.outcome === 'fail'),
    again: count(one => one.state === 'stale' || one.state === 'requalifying'),
    unasked: count(one => one.state === null)
  };
  return { ...counted, unknown: newest.length - counted.holds - counted.failed - counted.again - counted.unasked, all: newest.length };
}

/* The gravest of it first, and that all is well only where all of it is here and was asked about. */
export function tallyVerdict({ claims, asked, truncated }: Pick<AssuredRepository, 'claims' | 'asked' | 'truncated'>): Verdict {
  const { holds: held, failed, again, unasked, unknown, all } = tally(claims);
  if (again) return { label: `${again} to check again`, look: look('serious', 'alert') };
  if (failed) return { label: `${failed} failed`, look: look('critical', 'cross') };
  if (unasked || !asked) return UNASKED;
  if (!all) return { label: 'Nothing checked', look: look('neutral', 'dash') };
  if (unknown) return { label: `${unknown} not known`, look: look('warning', 'dash') };
  if (truncated) return { label: `${held} ${held === 1 ? 'holds' : 'hold'}, not all are listed`, look: look('warning', 'dash') };
  return { label: held === 1 ? 'It holds' : `All ${held} hold`, look: look('good', 'check') };
}

/* The service asks again within seconds. For longer than this it could not, and that is said. */
const OVERDUE_MS = 300_000;
export function overdueText({ asked, reviewedAt }: Pick<AssuredRepository, 'asked' | 'reviewedAt'>, now: number, when: When): string | null {
  if (asked || !reviewedAt || now - Date.parse(reviewedAt) < OVERDUE_MS) return null;
  return `Something has changed since these results were last asked about, on ${when(reviewedAt)}, and the service has not been able to ask about them again. Until it has, none is said to hold.`;
}
/* Whether the page asks again by itself for a while: something is about to be known. */
export const isOpen = ({ asked, claims }: AssuredRepository): boolean => !asked || claims.some(one => one.state === null || one.state === 'requalifying');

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

/* The parts of a build, one line each, with what is known of it in each of the four layers: a layer no record names is null. */
export interface PartRow { readonly kind: string; readonly name: string; readonly watched: boolean; readonly layers: Readonly<Record<Layer, Part | null>> }
export function partRows(parts: readonly Part[]): readonly PartRow[] {
  const names = [...new Map(parts.map(one => [`${one.kind} ${one.name}`, one])).values()];
  return names.map(({ kind, name, watched }) => {
    const at = (layer: Layer): Part | null => parts.find(one => one.kind === kind && one.name === name && one.layer === layer) ?? null;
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
