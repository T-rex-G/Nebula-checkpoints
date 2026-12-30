/*
 * What was claimed of a repository, and whether it still stands (NX-7, ADR-127): read strictly, as the plane writes it
 * (nv-authority-pg's assurance_view.rs), and put into words. Two things are never mixed: what a check came to, which
 * does not change, and what may be said of it now. A pass that something recalled is said to have passed then, and to be
 * checked again; it is never shown as a pass. What nobody observed is said to be not observed, and what an advisory
 * names is said to be named, not to be reachable. Nor is anything called complete that the service cut short, or said to
 * hold that it has not asked about since something changed. And what a record states is its author's word: it is worded
 * as stated, and never marked or counted as a check this service made. Where the author signed it, by a key that whoever
 * runs this deployment trusts, it is worded as signed and by whom, with a mark of its own (NX-9): that says who the author
 * is, and nothing more. Checked here, signed and stated are three things on every page.
 */
import { ASSETS_PAGE, INTEGRATIONS_PAGE } from '../assets/assets-model.ts';
import type { Look } from '../assets/assets-model.ts';
import { readFeed } from './known-model.ts';
import type { Feed } from './known-model.ts';

export const ASSURANCE_PATH = '/api/code-security/v1/assurance';
export const assetAssurancePath = (assetId: string): string => `/api/code-security/v1/assets/${encodeURIComponent(assetId)}/assurance`;
export const recordsPath = (assetId: string): string => `${assetAssurancePath(assetId)}/records`;
export const REVOKE_PATH = `${ASSURANCE_PATH}/policies/revoke`;
/* The longest record the service takes (assurance_record.rs), and the longest envelope around one (the plane's assurance.rs). */
export const RECORD_LIMIT = 32_768;
export const ENVELOPE_LIMIT = 65_536;

export const LAYERS = Object.freeze(['declared', 'resolved', 'installed', 'deployed'] as const);
export type Layer = (typeof LAYERS)[number];
export const OUTCOMES = Object.freeze(['pass', 'fail', 'unknown'] as const);
export type Outcome = (typeof OUTCOMES)[number];
export const STATES = Object.freeze(['current', 'stale', 'requalifying', 'unknown', 'replaced'] as const);
export type State = (typeof STATES)[number];
const WHYS = Object.freeze([
  'access_ended', 'advisory_affects', 'component_changed', 'revision_moved', 'engine_changed', 'policy_revoked', 'signature_uncounted', 'advisory_gone', 'aged',
  'push_told', 'branch_changed', 'advisory_may_affect', 'not_observed', 'rules_unsaid', 'source_missing', 'source_unread', 'source_old', 'not_covered'
] as const);
type Why = (typeof WHYS)[number];
/* Why a signature does not count: its key was taken back; it is not named, or not for this repository and that time; or nobody has read for minutes which are. */
const UNCOUNTED = Object.freeze(['revoked', 'unlisted', 'unsaid'] as const);
const TRUSTED = 'trusted';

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
  /* Whether the record that says so has a signature that counts. */
  readonly signed: boolean;
}
/* By whose signature a record was taken, when it was received, and whether that counts now and since when; where its key was taken back, as of when and why. */
export interface RecordSignature {
  readonly signer: string; readonly keyId: string; readonly receivedAt: string; readonly standing: typeof TRUSTED | (typeof UNCOUNTED)[number]; readonly since: string;
  readonly revokedSince: string | null; readonly revokedWhy: string | null;
}
export interface QualificationRecord {
  readonly recordId: string; readonly name: string; readonly digest: string; readonly artifact: string | null;
  readonly policyId: string; readonly policyVersion: number; readonly submittedAt: string; readonly byYou: boolean;
  /* Whether a scan of this service was of the commit that it names, in this repository: all that is known here of a record beside its author's word. */
  readonly revisionScanned: boolean;
  /* Null where nobody signed it. */
  readonly signature: RecordSignature | null;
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
  /* Whose signature it is, and why it does not count. */
  if (why === 'signature_uncounted' && (then === null || !oneOf(UNCOUNTED, now))) return undefined;
  return { why, layer, kind, name, then, now, advisory, fixed, foundIn, ranged, covered, of };
}

function readPart(one: unknown): Part | undefined {
  if (!isRecord(one)) return undefined;
  const { layer, kind, name, part, version, foundIn, watched, observedAt, signed } = one;
  if (!oneOf(LAYERS, layer) || !isText(kind) || !isText(name) || !isText(part) || !textOrNull(version) || !isText(foundIn) || !isBool(watched) || !isText(observedAt)) return undefined;
  return isBool(signed) ? { layer, kind, name, part, version, foundIn, watched, observedAt, signed } : undefined;
}

function readSignature(one: unknown): RecordSignature | null | undefined {
  if (one === null) return null;
  if (!isRecord(one)) return undefined;
  const { signer, keyId, receivedAt, standing, since, revokedSince, revokedWhy } = one;
  if (!isText(signer) || !isText(keyId) || !isText(receivedAt) || !isText(since) || !textOrNull(revokedSince) || !textOrNull(revokedWhy)) return undefined;
  if (!(standing === TRUSTED || oneOf(UNCOUNTED, standing)) || (standing === 'revoked') !== (revokedSince !== null)) return undefined;
  return { signer, keyId, receivedAt, standing, since, revokedSince, revokedWhy };
}

function readRecord(one: unknown): QualificationRecord | null | undefined {
  if (one === null) return null;
  if (!isRecord(one)) return undefined;
  const { recordId, name, digest, artifact, policyId, policyVersion, submittedAt, byYou, revisionScanned } = one;
  if (!isText(recordId) || !isText(name) || !isText(digest) || !textOrNull(artifact) || !isText(policyId) || !isCount(policyVersion) || !isText(submittedAt)) return undefined;
  const signature = readSignature(one.signature);
  if (!isBool(byYou) || !isBool(revisionScanned) || signature === undefined) return undefined;
  return { recordId, name, digest, artifact, policyId, policyVersion, submittedAt, byYou, revisionScanned, signature };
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
  /* What does not stand has a reason, or the answer is not whole. And no pass stands by a signature that does not count. */
  if (state !== null && state !== 'current' && state !== 'replaced' && because.length === 0) return undefined;
  if (holds({ state, outcome }) && record?.signature && record.signature.standing !== TRUSTED) return undefined;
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

/* What a signature beside one that counts is worth nothing for, by the plane's code of it (envelope.rs). */
const WORTHLESS: Readonly<Record<string, string>> = Object.freeze({
  PROVENANCE_SIGNER_UNKNOWN: 'its key is not trusted for this repository', PROVENANCE_SIGNATURE_WRONG: 'the key that it names did not make it',
  PROVENANCE_SIGNER_REVOKED: 'its key was taken back', PROVENANCE_SIGNER_OUT_OF_TIME: 'its key is not trusted at this time', PROVENANCE_SIGNED_TWICE: 'the same key signed it already',
  PROVENANCE_RECORD_OUT_OF_TIME: 'its key was not trusted at the time that the record is of'
});
/* What became of a record handed in: whether it had been before, and by whose signatures it was taken. */
export interface Taken { readonly again: boolean; readonly signers: readonly string[]; readonly others: readonly string[] }
export function readTaken(body: unknown): Taken | null {
  if (!isRecord(body) || !isText(body.recordId) || !isBool(body.again)) return null;
  if (body.signed === undefined) return { again: body.again, signers: [], others: [] };
  const signers = isRecord(body.signed) ? every(body.signed.by, one => (isRecord(one) && isText(one.signer) ? one.signer : undefined)) : undefined;
  const others = isRecord(body.signed) ? every(body.signed.others, one => (isText(one) ? one : undefined)) : undefined;
  return signers?.length && others ? { again: body.again, signers, others } : null;
}
/* The same in a sentence or two. */
export function takenText({ again, signers, others }: Taken): string {
  const left = others.map(code => ` A signature on it counts for nothing: ${WORTHLESS[code] ?? 'why is not known here'}.`).join('');
  if (again) return `this record had been added before, and changes nothing.${left}`;
  return `the record was added${signers.length ? `, signed by ${signers.join(' and by ')}` : ''}. What it says is asked about now.${left}`;
}

/* ---- What may be said of a claim now ------------------------------------------- */

interface Verdict { readonly label: string; readonly look: Look }
const look = (tone: Look['tone'], glyph: Look['glyph']): Look => Object.freeze({ tone, glyph });
/* What is not known is in ink: it is no warning, and the tone of one would say how grave it is. */
const NOT_KNOWN = look('neutral', 'dash');
const STANDS: Readonly<Record<Outcome, Verdict>> = Object.freeze({
  pass: { label: 'Current', look: look('good', 'check') },
  fail: { label: 'Failed', look: look('critical', 'cross') },
  unknown: { label: 'Could not say', look: NOT_KNOWN }
});
/* The same where a record says so: nothing it rests on is known to have changed, and nobody here checked it. */
const STATED: Readonly<Record<Outcome, Verdict>> = Object.freeze({
  pass: { label: 'Current, author-stated', look: look('neutral', 'dot') },
  fail: { label: 'Failed, author-stated', look: look('critical', 'cross') },
  unknown: STANDS.unknown
});
/* And where somebody signed that whose signature counts. The mark is no severity's, and not the one of what was checked here. */
export const SIGNED: Look = look('info', 'key');
const signed = (outcome: Outcome, signer: string): Verdict => {
  if (outcome === 'unknown') return STANDS.unknown;
  return outcome === 'pass' ? { label: `Current, signed by ${signer}`, look: SIGNED } : { label: `Failed, signed by ${signer}`, look: STATED.fail.look };
};
const OTHERWISE: Readonly<Record<Exclude<State, 'current'>, Verdict>> = Object.freeze({
  stale: { label: 'Requalification required', look: look('serious', 'alert') },
  requalifying: { label: 'Requalification under way', look: look('pending', 'ring') },
  unknown: { label: 'Unknown', look: NOT_KNOWN },
  replaced: { label: 'Another check took its place', look: look('neutral', 'dash') }
});
export const UNASKED: Verdict = Object.freeze({ label: 'Pending reassessment', look: look('pending', 'ring') });

/* What a record says of whose word it is; null of a check that this service made. */
export type Word = { readonly signature: Pick<RecordSignature, 'signer' | 'standing'> | null } | null;
/*
 * Who signed what a record says, where that is told as signed. A pass stands by a signature that counts and by no other, so
 * one that stands, or stood, was signed. What failed does not rest on one: where its signature counts no more, it is stated.
 */
const signerOf = (outcome: Outcome, word: Word): string | null => (word?.signature && (outcome === 'pass' || word.signature.standing === TRUSTED) ? word.signature.signer : null);

export function verdictAs(state: State | null, outcome: Outcome, word: Word): Verdict {
  if (state === null) return UNASKED;
  if (state !== 'current') return OTHERWISE[state];
  if (!word) return STANDS[outcome];
  const signer = signerOf(outcome, word);
  return signer === null ? STATED[outcome] : signed(outcome, signer);
}
export const verdictOf = ({ state, outcome, record }: Pick<Claim, 'state' | 'outcome' | 'record'>): Verdict => verdictAs(state, outcome, record);
/* A label within a sentence: its first letter alone is another, since a signer's name may stand in it. */
export const withinText = (label: string): string => label.charAt(0).toLowerCase() + label.slice(1);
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

/* Whose word a record is: its author's, whom a signature that counts names; and where one does not count any more, why. */
export function whoseText({ signature }: Pick<QualificationRecord, 'signature'>, when: (at: string) => string): string {
  if (!signature) return 'It is its author\'s word: nobody signed it, and this service did not check it.';
  const { signer, keyId, receivedAt, standing, since, revokedSince, revokedWhy } = signature;
  const received = `and it was received on ${when(receivedAt)}`;
  if (standing === TRUSTED) return `${signer} signed it with the key ${shortSha(keyId)}, ${received}. This service did not check what it says.`;
  const why = {
    revoked: `that key was taken back as of ${when(revokedSince ?? '')} (${revokedWhy ?? 'nobody said why'})`,
    unlisted: 'that key is not named here for this repository, or not for the time that the record is of',
    unsaid: `nobody has read which builders are trusted since ${when(since)}`
  }[standing];
  return `It was signed with the key ${shortSha(keyId)} of ${signer}, ${received}. That signature does not count now: ${why}.`;
}
/* Whether an investigation follows a result: it goes by nobody's word that a key signed which is taken back, so none is offered there. */
export const isFollowed = ({ record }: Pick<Claim, 'record'>): boolean => record?.signature?.standing !== 'revoked';
/* What a signature is worth, said once where there is one. */
export const WHAT_SIGNED_SAYS = 'A signature says who wrote a record, and that nobody changed it since. It does not say that it is so, nor how the build was made, nor what is deployed.';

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

/* Why a pass does not stand by the signature that it was taken by. It is told by the key and whose that was, since somebody else may have had it. */
const UNCOUNTED_WORDS: Readonly<Record<string, (signer: string) => string>> = Object.freeze({
  revoked: signer => `It was signed with a key of ${signer} that was taken back as of before it was received here, so whose word it is is not known.`,
  unlisted: signer => `It was signed with a key of ${signer} that whoever runs this deployment does not name for this repository, or not for the time that it is of.`,
  unsaid: signer => `For minutes nobody could read which builders are trusted, so whether the signature of ${signer} counts is not known.`
});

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
  policy_revoked: ({ then }) => `The policy it was made under was revoked: ${then}.`,
  signature_uncounted: ({ then, now }) => UNCOUNTED_WORDS[now ?? '']?.(then ?? '') ?? '',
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

/* The first of its reasons in a few words, and how many more there are, for a row; the sentences stand under it. */
const atVersion = ({ name, then, ranged }: Reason): string => `${name}${ranged ? ' from' : ''} ${then}`;
const SHORT_WORDS: Readonly<Record<Why, (reason: Reason) => string>> = Object.freeze({
  access_ended: () => 'Repository access ended or not proven', advisory_affects: reason => `${reason.advisory} names ${atVersion(reason)}`,
  advisory_may_affect: reason => `${reason.advisory} may name ${atVersion(reason)}`, component_changed: ({ name, now }) => `${name} is at ${now} now`,
  revision_moved: ({ now }) => `Branch moved on to ${shortSha(now ?? '')}`, engine_changed: () => 'Other rules are in force now', policy_revoked: ({ then }) => `Policy ${then} was revoked`,
  signature_uncounted: ({ now }) => (now === 'unsaid' ? 'Trusted builders could not be read' : 'Its signature does not count now'), advisory_gone: () => 'No advisory names its versions any more',
  aged: () => 'Older than it may be relied on', push_told: ({ now }) => `Push to ${shortSha(now ?? '')} not looked at yet`, branch_changed: ({ now }) => `Default branch is ${now} now`,
  not_observed: reason => `Not observed: ${partOf(reason)}`, rules_unsaid: () => 'Rules in force are not known', source_missing: () => 'No feed of advisories', source_unread: () => 'Not compared with the feed for minutes',
  source_old: () => 'Feed data over a week old',
  not_covered: ({ name, covered, of }) => {
    if (name !== null) return `Feed does not say that it covers ${name}`;
    return covered === null ? 'Feed does not say what it covers' : `Feed covers ${covered || 'none'} of ${of} packages`;
  }
});
const PLAIN: Readonly<Record<Outcome, string>> = Object.freeze({ pass: 'Nothing under it is known to have changed', fail: 'The check failed at this commit', unknown: 'The check could not say' });
export function whyText({ state, outcome, because }: Pick<Claim, 'state' | 'outcome' | 'because'>): string {
  const [first, ...rest] = because;
  if (first) return `${SHORT_WORDS[first.why](first)}${rest.length ? `, and ${rest.length} more` : ''}`;
  return state === null ? 'Not asked about since something changed' : PLAIN[outcome];
}

/* `short` is the same step in a few words, for a row. */
export interface NextStep { readonly text: string; readonly short: string; readonly link: { readonly to: string; readonly text: string } | null }
const BY_OPERATOR = 'For the operator';
const FEED_STEP = 'Whoever runs this deployment gives it a current feed of advisories.';
/* The feed itself may be there and be current: what is late is the reading of it, or the comparing. */
const FEED_LATE_STEP = 'Whoever runs this deployment finds out why the feed is not read, or not compared.';
const FEED_WIDER_STEP = 'Whoever runs this deployment has the feed cover these packages too. Nothing has to be scanned or checked again for that.';
/* The runtime goes by the name of a package of npm, and no source that this service can be given has all that is known of it (ADR-125, second addendum). */
const RUNTIME_STEP = 'No source that this service can be given has every advisory of Node.js, so no feed covers the runtime. Whoever runs it compares its version with the security releases that the Node.js project announces.';
const isOfRuntime = ({ why, kind, name }: Reason): boolean => why === 'not_covered' && kind === 'npm' && name === 'node';
const RULES_STEP = 'Whoever runs this deployment finds out why the service does not say by which rules it checks.';
const TRUST_STEP = 'Whoever runs this deployment finds out why the file of trusted builders is not read.';
const scans = (assetId: string): NextStep['link'] => ({ to: `/workspace/security/code/scans?repo=${encodeURIComponent(assetId)}`, text: 'Open its scans' });
const packages = (assetId: string): NextStep['link'] => ({ to: `/workspace/security/code/dependencies?repo=${encodeURIComponent(assetId)}`, text: 'Open its dependencies' });

/* What the owner does next, by the gravest reason; nothing where nothing is asked of them. */
export function nextStep(claim: Claim, assetId: string): NextStep | null {
  const [first] = claim.because;
  if (claim.state === 'requalifying') return { text: 'A scan is under way. Nothing is asked of you until it ends.', short: 'Scan under way', link: scans(assetId) };
  if (!first || claim.state === 'current' || claim.state === 'replaced') return null;
  if (first.why === 'access_ended') return { text: 'Verify the connection again, and select the repository if it is not.', short: 'Verify the connection', link: { to: INTEGRATIONS_PAGE, text: 'Open Integrations' } };
  if (first.why === 'rules_unsaid') return { text: RULES_STEP, short: BY_OPERATOR, link: null };
  if (first.why === 'signature_uncounted' && first.now === 'unsaid') return { text: TRUST_STEP, short: BY_OPERATOR, link: null };
  if (first.why.startsWith('source_')) return { text: first.why === 'source_unread' ? FEED_LATE_STEP : FEED_STEP, short: BY_OPERATOR, link: null };
  if (first.why === 'not_covered') return { text: claim.because.some(isOfRuntime) ? RUNTIME_STEP : FEED_WIDER_STEP, short: claim.scanId ? 'See its packages' : BY_OPERATOR, link: claim.scanId ? packages(assetId) : null };
  return claim.scanId ? scanStep(first, claim.because, assetId) : recordStep(first);
}

/* For what the service scans by itself, where the owner has it follow the branch: the branch or the rules are others (ADR-123). */
const SCANNED_ANEW: ReadonlySet<Why> = new Set<Why>(['revision_moved', 'engine_changed', 'push_told', 'branch_changed']);
function scanStep(reason: Reason, because: readonly Reason[], assetId: string): NextStep {
  if (reason.why === 'advisory_affects') {
    return { text: `Move to ${reason.fixed ? `${reason.name} ${reason.fixed}` : `a version of ${reason.name} that is not named`}, then scan again.`, short: reason.fixed ? `Move to ${reason.fixed}` : 'Change the version', link: packages(assetId) };
  }
  /* A lockfile says more only of a range. Of a version that was read, what is not known is whether the advisory means it. */
  if (reason.why === 'advisory_may_affect') {
    const text = reason.ranged ? 'Commit its lockfile, which says what that is resolved to, then scan again.'
      : `Find out whether ${reason.name} ${reason.then} is affected. If it is, or you cannot tell, move to another version, then scan again.`;
    return { text, short: reason.ranged ? 'Commit its lockfile' : 'Check the version', link: packages(assetId) };
  }
  /* What one more scan lists would wait for the same comparison. */
  if (because.some(({ why }) => why === 'source_unread')) return { text: FEED_LATE_STEP, short: BY_OPERATOR, link: null };
  return { text: `Scan the repository again.${SCANNED_ANEW.has(reason.why) ? ' With automatic scans on, the service does so itself.' : ''}`, short: 'Scan again', link: scans(assetId) };
}

const AGAIN = 'check again, and add the new record here.';
const RECORD_STEPS: Readonly<Partial<Record<Why, (reason: Reason) => string>>> = Object.freeze({
  advisory_affects: ({ name, fixed }) => `Build with ${fixed ? `${name} ${fixed} or later` : `a version of ${name} that is not named`}, ${AGAIN}`,
  advisory_may_affect: ({ name, then }) => `Find out whether ${name} ${then} is affected. If it is, or you cannot tell, build with another, ${AGAIN}`,
  component_changed: () => `Look at which of the two it should be, ${AGAIN}`,
  policy_revoked: () => 'Make the check again under the policy that is in force, and add the new record here.',
  signature_uncounted: () => 'Make the check again, have it signed by a key that is trusted for this repository, and add that here.',
  not_observed: reason => `Look at ${partOf(reason)}, ${AGAIN}`
});
const recordStep = (reason: Reason): NextStep => ({ text: RECORD_STEPS[reason.why]?.(reason) ?? 'Make the check again, and add the new record here.', short: 'Add a new record', link: null });

/* What is known of an advisory that a reason names. */
export function advisoryText(reason: Reason, advisories: Assurance['advisories']): string | null {
  const known = reason.advisory ? advisories.get(reason.advisory) : undefined;
  if (!known) return null;
  const said = [known.severity ? `rated ${known.severity}` : null, known.aliases.length ? `also ${known.aliases.join(', ')}` : null].filter(Boolean).join('; ');
  return `${known.id}${said ? ` (${said})` : ''}${known.summary ? `: ${known.summary}` : ''}`;
}
export const NAMED_NOT_REACHED = 'An advisory names a version. Whether the fault can be reached in this repository is not said here.';

/* ---- A repository at a glance ----------------------------------------------------- */

/* `stated` of those that hold do so by a record's word alone, and `signed` by one that somebody signed whose signature counts; and so do `failedStated` and `failedSigned` of those that failed. */
export interface Tally {
  readonly holds: number; readonly stated: number; readonly signed: number; readonly failed: number; readonly failedStated: number; readonly failedSigned: number;
  readonly again: number; readonly unasked: number; readonly unknown: number; readonly all: number;
}
export function tally(claims: readonly Claim[]): Tally {
  const newest = claims.filter(one => one.state !== 'replaced');
  const count = (is: (one: Claim) => boolean): number => newest.filter(is).length;
  const fails = (one: Claim): boolean => one.state === 'current' && one.outcome === 'fail';
  const isSigned = ({ outcome, record }: Claim): boolean => signerOf(outcome, record) !== null;
  const isStated = (one: Claim): boolean => one.record !== null && !isSigned(one);
  const counted = {
    holds: count(holds),
    stated: count(one => holds(one) && isStated(one)),
    signed: count(one => holds(one) && isSigned(one)),
    failed: count(fails),
    failedStated: count(one => fails(one) && isStated(one)),
    failedSigned: count(one => fails(one) && isSigned(one)),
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

/* How many of so many are so by a record's word, signed or only stated: a check that nobody here made is never counted as one that this service did. */
function whoseWord(signedBy: number, stated: number, all: number): string {
  const words: readonly (readonly [number, string])[] = [[signedBy, 'signed'], [stated, 'author-stated']];
  return words.filter(([count]) => count > 0).map(([count, word]) => (count === all ? `, ${word}` : `, ${count} ${word}`)).join('');
}

/* The gravest of it first, and that all is well only where all of it is here, was asked about, was compared with the feed, and was checked by this service. */
export function tallyVerdict({ claims, asked, uncompared, truncated }: Pick<AssuredRepository, 'claims' | 'asked' | 'uncompared' | 'truncated'>): Verdict {
  const { holds: held, stated, signed: signedBy, failed, failedStated, failedSigned, again, unasked, unknown, all } = tally(claims);
  if (again) return { label: `${again} ${again === 1 ? 'requires' : 'require'} requalification`, look: look('serious', 'alert') };
  if (failed) return { label: `${failed} failed${whoseWord(failedSigned, failedStated, failed)}`, look: look('critical', 'cross') };
  if (unasked || !asked) return UNASKED;
  if (!all) return { label: 'Nothing checked', look: look('neutral', 'dash') };
  if (unknown) return { label: `${unknown} unknown`, look: NOT_KNOWN };
  const whose = whoseWord(signedBy, stated, held);
  const cut = isCut({ claims, truncated });
  if (cut || uncompared) return { label: `${held} current${whose}, ${cut ? 'not all are listed' : 'packages not compared yet'}`, look: NOT_KNOWN };
  /* As sure as the least sure of them. */
  const marks: readonly (readonly [number, Look])[] = [[stated, STATED.pass.look], [signedBy, SIGNED]];
  return { label: `${held === 1 ? 'Current' : `All ${held} current`}${whose}`, look: marks.find(([count]) => count > 0)?.[1] ?? STANDS.pass.look };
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

/* What may be said of a result now, as the page is narrowed by it; one that another check took the place of is of none of them. */
export const STANDINGS = Object.freeze(['again', 'failed', 'unknown', 'stated', 'signed', 'holds'] as const);
export type Standing = (typeof STANDINGS)[number];
export function standingAs(state: State | null, outcome: Outcome, word: Word): Standing | null {
  if (state === 'replaced') return null;
  if (state === 'stale' || state === 'requalifying') return 'again';
  if (state === 'current' && outcome === 'fail') return 'failed';
  if (!holds({ state, outcome })) return 'unknown';
  if (!word) return 'holds';
  return signerOf(outcome, word) === null ? 'stated' : 'signed';
}
export const standingOf = ({ state, outcome, record }: Pick<Claim, 'state' | 'outcome' | 'record'>): Standing | null => standingAs(state, outcome, record);
/* What a record says to hold, signed or only stated, is apart from what this service checked, and never with its mark. */
const STANDING_VIEW: Readonly<Record<Standing, Verdict>> = Object.freeze({
  again: OTHERWISE.stale, failed: STANDS.fail, unknown: OTHERWISE.unknown, stated: { label: 'Author-stated', look: STATED.pass.look }, signed: { label: 'Signed', look: SIGNED }, holds: { label: 'Current', look: STANDS.pass.look }
});
const claimsOf = (repositories: readonly Pick<AssuredRepository, 'claims'>[]): readonly Claim[] => repositories.flatMap(one => one.claims);
export const standings = (repositories: readonly Pick<AssuredRepository, 'claims'>[]): readonly (Verdict & { readonly key: Standing; readonly count: number; readonly isUnsure: boolean })[] =>
  STANDINGS.map(key => ({ key, ...STANDING_VIEW[key], isUnsure: key === 'unknown', count: claimsOf(repositories).filter(one => standingOf(one) === key).length }));

/* All of them in a sentence, with whose word it is where that is a record's. One that is being asked about is not said to stand, nor that it does not. */
export function standingText(repositories: readonly Pick<AssuredRepository, 'claims'>[]): string {
  const { holds: held, stated, signed: signedBy, unasked, all } = tally(claimsOf(repositories));
  if (!all) return 'No check has a result yet.';
  if (unasked === all) return `${all === 1 ? 'The only result is' : `All ${all} results are`} pending reassessment.`;
  const words: readonly (readonly [number, string])[] = [[signedBy, 'signed by a trusted builder'], [stated, 'author-stated']];
  const said = words.filter(([count]) => count > 0).map(([count, word]) => (count === held ? word : `${count} of them ${word}`));
  const whose = said.length ? `, ${said.join(' and ')}` : '';
  if (all === 1) return `The only result is ${held ? 'current' : 'not current'}${whose}.`;
  return `${held || 'None'} of ${all} results ${held > 1 ? 'are' : 'is'} current${whose}${unasked ? `; ${unasked} pending reassessment` : ''}.`;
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

/* Whether it is meant as an envelope around a record, by the fields of one; the plane asks the same of it. */
const isEnvelope = (document: Fields): boolean => ['payloadType', 'payload', 'signatures'].some(name => Object.hasOwn(document, name));
/* A file handed in: the document it holds, or why it is not sent. */
export function readFile(text: string): { readonly document: unknown } | { readonly problem: string } {
  const length = new TextEncoder().encode(text).byteLength;
  if (length > ENVELOPE_LIMIT) return { problem: 'The file is longer than 64 KiB, the most that a record in the envelope of its signature may be.' };
  try {
    const document: unknown = JSON.parse(text);
    if (!isRecord(document)) return { problem: 'The file holds no qualification record.' };
    return length > RECORD_LIMIT && !isEnvelope(document) ? { problem: 'The file is longer than 32 KiB, the most a record may be.' } : { document };
  } catch {
    return { problem: 'The file is not JSON.' };
  }
}

export const EMPTY_STEP = Object.freeze({ to: ASSETS_PAGE, text: 'Open Assets' });
