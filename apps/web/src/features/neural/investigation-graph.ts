/*
 * An investigation as it is told (investigation-model.ts reads it): its records in lanes and in words, as they were at a
 * moment and beside another moment, what that comes to in a sentence, and the row each keeps on the map. No DOM here, and
 * nothing of how a map is drawn.
 *
 * Nothing is joined or dated here that the answer does not join or date. What a record was at a moment is worked out from
 * when it and what became of it began and ended; where the answer does not tell it, that is said.
 */
import { NO_FACETS, decisionLook, reasonLabel, stageLabel, viewAddress } from '../activity/activity-model.ts';
import type { Decision } from '../activity/activity-model.ts';
import type { Look } from '../assets/assets-model.ts';
import { SIGNED, isNoneNamed, standingAs, standings, verdictAs, withinText } from '../code-security/assurance-model.ts';
import type { Outcome, State, Word } from '../code-security/assurance-model.ts';
import { dependenciesOf, kindLabel as dependencyLabel } from '../code-security/dependencies-model.ts';
import { ENDED, SEVERITIES as ADVISORY_SEVERITIES, advisorySeverity } from '../code-security/known-model.ts';
import { SEVERITIES, oneOf, severityLabel, shortCommit, verdictLabel } from '../code-security/scan-model.ts';
import type { Severity } from '../code-security/scan-model.ts';
import { resolvedSentence } from '../code-security/standing-model.ts';
import { FACTS, KINDS, NARROWED_BY, STATES, factsOf, kindLabel, reasonsText, relationWords, stateLabel } from './investigation-model.ts';
import type { Gap, Investigation, InvestigationRecord, Kind, Question } from './investigation-model.ts';
import type { Bound } from './relationships-model.ts';
import { MAP_ROWS, edgesByEnd, findingPage } from './workspace-graph.ts';
import type { Columns, Grid, Layout, NodeFact, WorkspaceEdge } from './workspace-graph.ts';

/* ---- The lanes, left to right ---- */

export type Lane = 'advisory' | 'version' | 'repository' | 'scan' | 'finding' | 'touched' | 'standing' | 'recorded' | 'untouched' | 'place' | 'decision' | 'cited' | 'result';
type LaneWords = readonly [lane: Lane, one: string, many: string, about: string];
const LANES: Readonly<Record<Question['of'], readonly LaneWords[]>> = Object.freeze({
  advisory: [
    ['advisory', 'Advisory', 'Advisories', 'Where the question starts, what it said before, and any other that goes by the id that was asked for.'],
    ['version', 'Version it names', 'Versions it names', 'A version that a scan listed, or a part of a build that a record states, which the advisory names, may name or named. None of them was seen deployed.'],
    ['repository', 'Repository', 'Repositories', 'Each has or had such a version, or a record, a finding or an earlier result that has to do with the advisory.'],
    ['scan', 'Commit and scan', 'Commits and scans', 'The latest scan of each repository followed, those that a version or a result here is from, and the commits they read.'],
    ['finding', 'Finding about it', 'Findings about it', 'What the latest scan found that names the advisory, or is about a version it names.'],
    ['touched', 'Result it put in doubt', 'Results it put in doubt', 'Earlier results that have it among their reasons now, or had it before.'],
    ['standing', 'What became of it', 'What became of them', 'Every answer to whether such a result stands, the first one first.'],
    ['recorded', 'What was recorded', 'What was recorded', 'The records that those results come from, and what the activity says of each change.'],
    ['untouched', 'Not named in any of its reasons', 'Not named in any of its reasons', 'Earlier results that no reason of theirs ever joined to the advisory. One that is about all packages at once says so.']
  ],
  finding: [
    ['repository', 'Repository', 'Repositories', 'Where the finding is.'],
    ['scan', 'Commit and scan', 'Commits and scans', 'The latest scans of the repository, each with whether it has the finding, and the commits they read.'],
    ['finding', 'The finding', 'The finding', 'Where the question starts.'],
    ['place', 'Place in the code', 'Places in the code', 'Where it was seen, in the order of the way that was followed, by the latest scan that has it.'],
    ['decision', 'Decision', 'Decisions', 'What was decided of it, the latest first.'],
    ['cited', 'Advisory it names', 'Advisories it names', 'The advisories that its scan kept for it.'],
    ['result', 'Result from those scans', 'Results from those scans', 'Earlier results that come from the scans listed here. They may be about more than this finding.'],
    ['recorded', 'What was recorded', 'What was recorded', 'What the activity says of each decision.']
  ]
});
/* Whether an advisory was ever a reason why a result was in doubt. */
const isTouched = ({ facts }: InvestigationRecord): boolean => facts.touched === 'now' || facts.touched === 'before';
const advisoryLane = (_: InvestigationRecord, of: Question['of']): Lane => (of === 'advisory' ? 'advisory' : 'cited');
const LANE_OF: Readonly<Record<Kind, (one: InvestigationRecord, of: Question['of']) => Lane>> = Object.freeze({
  advisory: advisoryLane, text: advisoryLane, dependency: () => 'version', part: () => 'version', repository: () => 'repository',
  revision: () => 'scan', scan: () => 'scan', finding: () => 'finding', place: () => 'place', decision: () => 'decision', record: () => 'recorded',
  claim: (one: InvestigationRecord, of: Question['of']) => { if (of === 'finding') return 'result'; return isTouched(one) ? 'touched' : 'untouched'; },
  standing: () => 'standing', event: () => 'recorded'
} as const);

/* ---- The answers as one story ---- */

export interface Step { readonly at: string; readonly said: string }
export interface Story {
  readonly of: Question['of'];
  readonly root: InvestigationRecord;
  /* The moment of the oldest answer in it. */
  readonly asOf: string;
  /* In the order they are told: a repository's together, and what became of a result right after it. */
  readonly records: readonly InvestigationRecord[];
  readonly edges: readonly WorkspaceEdge[];
  readonly limits: readonly Bound[];
  readonly unknown: readonly Gap[];
  /* The instants at which something in it began or ended, in order. */
  readonly steps: readonly Step[];
  /* The repositories by their ids, and the answers about each result, the first first. */
  readonly names: ReadonlyMap<string, string>;
  readonly answers: ReadonlyMap<string, readonly InvestigationRecord[]>;
  /* Whose word each result is, by its id: null of one that was checked here. */
  readonly words: ReadonlyMap<string, Word>;
  /* When the first scan that read each commit was finished: a commit gives no time of its own. */
  readonly readAt: ReadonlyMap<string, string>;
}

/* The result that an answer is about: "standing:5a1b/2" is about "claim:5a1b". */
const claimOf = (answerId: string): string => `claim:${answerId.slice(answerId.indexOf(':') + 1, answerId.lastIndexOf('/'))}`;
/* A record's own key, after its kind. */
const keyOf = (id: string): string => id.slice(id.indexOf(':') + 1);
/* Whose word a result is: this service's own, a record's, or of one that somebody signed, whose signature counts or does not. */
function wordOf({ stated, signer, signature }: InvestigationRecord['facts']): Word {
  if (stated !== true) return null;
  return { signature: typeof signer === 'string' ? { signer, standing: signature === 'trusted' ? 'trusted' : 'unlisted' } : null };
}

function grouped<T>(list: readonly T[], by: (one: T) => string): ReadonlyMap<string, readonly T[]> {
  const groups = new Map<string, T[]>();
  list.forEach(one => { const key = by(one), held = groups.get(key); if (held) held.push(one); else groups.set(key, [one]); });
  return groups;
}

/*
 * The answer to the question, with the answers about repositories that were followed further: each record once, and of a
 * repository what its own answer says of it. The moment is that of the oldest.
 */
export function storyOf(main: Investigation, further: readonly Investigation[] = []): Story {
  const nodes = new Map(main.nodes.map(one => [one.id, one])), edges = new Map(main.edges.map(one => [one.id, one]));
  further.forEach(answer => {
    answer.nodes.forEach(one => { if (one.id !== main.root) nodes.set(one.id, one); });
    answer.edges.forEach(one => edges.set(one.id, one));
  });
  const all = [main, ...further];
  const root = nodes.get(main.root) as InvestigationRecord;
  const answers = grouped([...nodes.values()].filter(one => one.kind === 'standing'), one => claimOf(one.id));
  const records = [...nodes.values()].flatMap(one => {
    if (one.kind === 'standing') return nodes.has(claimOf(one.id)) ? [] : [one];
    return one.kind === 'claim' ? [one, ...(answers.get(one.id) ?? [])] : [one];
  });
  const readAt = new Map<string, string>();
  edges.forEach(({ relation, target, at }) => { if (relation === 'read' && at && at < (readAt.get(target) ?? '~')) readAt.set(target, at); });
  const kindOf = (id: string): Kind => (nodes.get(id) as InvestigationRecord).kind;
  const limits = [...grouped(all.flatMap(answer => answer.limits), one => one.part).values()].flatMap(([first, ...rest]) => (first
    ? [{ ...first, read: rest.reduce((sum, one) => sum + one.read, first.read), truncated: first.truncated || rest.some(one => one.truncated) }] : []));
  return {
    of: root.kind === 'finding' ? 'finding' : 'advisory', root, asOf: all.map(answer => answer.asOf).sort()[0] ?? main.asOf, records,
    edges: [...edges.values()].map(one => ({ ...one, words: relationWords(one.relation, kindOf(one.source)) })), limits,
    /* The advisory is told by the first answer, and what is not known of it by that alone: whose word it is depends on which repositories were looked at. */
    unknown: [...new Map([...main.unknown, ...further.flatMap(answer => answer.unknown.filter(one => one.part !== 'advisory'))].map(one => [`${one.part}:${one.reason}:${one.assetId ?? ''}`, one])).values()],
    steps: stepsOf(records, [...edges.values()]), answers, readAt, words: new Map(records.filter(one => one.kind === 'claim').map(one => [one.id, wordOf(one.facts)])),
    names: new Map(records.flatMap(one => (one.kind === 'repository' && one.assetId ? [[one.assetId, one.label] as const] : [])))
  };
}
export const isCut = ({ limits }: Pick<Story, 'limits'>, part: string): boolean => limits.some(one => one.part === part && one.truncated);
/* The repositories that are named and not followed to their scans, findings and results. */
export const unfollowed = ({ records }: Pick<Story, 'records'>): readonly InvestigationRecord[] => records.filter(one => one.kind === 'repository' && one.facts.followed === false);
/* What the service is still to settle. Where it comes to nothing new that is recorded nowhere, so whoever shows it has to ask again. */
const NOT_COMPARED = 'repositories:not_compared';
const AWAITED: ReadonlySet<string> = new Set([NOT_COMPARED, 'claims:not_asked', 'claims:not_compared']);
const gapsOf = ({ unknown }: Pick<Story, 'unknown'>): readonly string[] => unknown.map(({ part, reason }) => `${part}:${reason}`);
export const isAwaited = (story: Pick<Story, 'unknown' | 'records'>): boolean => gapsOf(story).some(gap => AWAITED.has(gap)) || story.records.some(one => one.kind === 'claim' && one.state === 'unasked');

/* ---- Moments ---- */

type Counted = readonly [one: string, many: string];
/* What began, and what ended, counted by its kind; what is only said beside something else is not counted for itself. */
const BEGAN: Readonly<Partial<Record<Kind, Counted>>> = Object.freeze({
  scan: ['scan finished', 'scans finished'], finding: ['finding first seen', 'findings first seen'], dependency: ['version named', 'versions named'],
  record: ['record added', 'records added'], claim: ['result written down', 'results written down'], decision: ['decision made', 'decisions made']
});
const OVER: Readonly<Partial<Record<Kind, Counted>>> = Object.freeze({
  text: ['advisory told otherwise', 'advisories told otherwise'], dependency: ['version no longer so', 'versions no longer so'], finding: ['finding no longer found', 'findings no longer found'],
  decision: ['decision over', 'decisions over']
});
const ANSWERED: Readonly<Record<string, Counted>> = Object.freeze({
  current: ['result stands', 'results stand'], stale: ['result to check again', 'results to check again'], requalifying: ['result being checked again', 'results being checked again'],
  unknown: ['result not known', 'results not known'], replaced: ['result replaced', 'results replaced']
});
const counted = (words: readonly (Counted | undefined)[]): string => {
  const groups = grouped(words.filter(one => one !== undefined), ([one]) => one);
  return [...groups.values()].map(held => `${held.length} ${held[0]?.[held.length === 1 ? 0 : 1] ?? ''}`).join(', ');
};
function stepsOf(records: readonly InvestigationRecord[], edges: Investigation['edges']): readonly Step[] {
  const began = grouped(records.filter(one => one.at !== null), one => one.at ?? ''), ended = grouped(records.filter(one => one.until !== null), one => one.until ?? '');
  const instants = new Set([...records, ...edges].flatMap(({ at, until }) => [at, until]).filter(one => one !== null));
  return [...instants].sort().map(at => ({
    at, said: counted([...(began.get(at) ?? []).map(one => (one.kind === 'standing' ? ANSWERED[one.state ?? ''] : BEGAN[one.kind])), ...(ended.get(at) ?? []).map(one => OVER[one.kind])])
  }));
}

/* Whether the end of a record is told as such: that of an answer is the next one's beginning. */
const isEndTold = (kind: Kind): boolean => kind === 'claim' || Object.hasOwn(OVER, kind);

/* Whether something is there at a moment: from when it began on, and no more at the moment it ended. */
const holdsAt = (at: string | null, until: string | null, moment: string): boolean => (at === null || at <= moment) && (until === null || until > moment);
const isThere = (one: InvestigationRecord, story: Pick<Story, 'readAt'>, moment: string): boolean => holdsAt(one.at ?? story.readAt.get(one.id) ?? null, one.until, moment);

/* What a record was at a moment where the answer does not say it with a state of its own. */
const NOT_YET = 'not_yet', UNTOLD = 'untold', ABSENT = 'absent', UNHEARD = 'unheard';
const RING: Look = Object.freeze({ tone: 'pending', glyph: 'ring' }), DASH: Look = Object.freeze({ tone: 'neutral', glyph: 'dash' }), DOT: Look = Object.freeze({ tone: 'neutral', glyph: 'dot' });
const CHECK: Look = Object.freeze({ tone: 'neutral', glyph: 'check' }), ALERT: Look = Object.freeze({ tone: 'serious', glyph: 'alert' });
interface Verdict { readonly label: string; readonly look: Look }
const THEN: Readonly<Record<string, Verdict>> = Object.freeze({
  [NOT_YET]: { label: 'Not asked about yet', look: RING }, [UNTOLD]: { label: 'Not told here', look: DASH }, [ABSENT]: { label: 'Not in the scan of then', look: RING },
  [UNHEARD]: { label: 'Not told yet', look: RING }
});

/* What was answered about a result that was in force at a moment, where that is told. */
const answerAt = (one: InvestigationRecord, story: Story, moment: string): InvestigationRecord | undefined => story.answers.get(one.id)?.find(answer => isThere(answer, story, moment));
/*
 * A result is what the answer about it says at that moment, and now what may be said of it now: once something under it
 * has changed, that is not its last answer any more. Where only the latest change is told, it is that from then on; before
 * then, and where since when is withheld, it is not told here.
 */
function resultAt(one: InvestigationRecord, story: Story, moment: string): string {
  if (moment === story.asOf) return one.state ?? UNTOLD;
  const then = answerAt(one, story, moment);
  if (then) return then.state ?? UNTOLD;
  const first = story.answers.get(one.id)?.[0], { since } = one.facts;
  if (first) return first.facts.seq === 1 ? NOT_YET : UNTOLD;
  return typeof since === 'string' && since <= moment && one.state !== 'unasked' ? one.state ?? UNTOLD : UNTOLD;
}
/* The finding asked about is what the decision in force then makes it, while the scan before then has it. Of one beside an advisory only the decision of now is known. */
function findingAt(story: Story, moment: string): string | null {
  if (story.of !== 'finding') return null;
  const of = (kind: Kind): readonly InvestigationRecord[] => story.records.filter(one => one.kind === kind);
  const scan = of('scan').filter(one => one.at !== null && one.at <= moment).sort((a, b) => (b.at ?? '').localeCompare(a.at ?? ''))[0];
  if (!scan) return UNTOLD;
  if (scan.facts.hasIt !== true) return ABSENT;
  const decisions = of('decision');
  const held = decisions.find(one => isThere(one, story, moment));
  if (held) return held.state;
  return isCut(story, 'decisions') && !decisions.some(one => (one.at ?? '') <= moment) ? UNTOLD : 'open';
}
/*
 * The record that has the words which this workspace was told of an advisory at a moment: the advisory itself since it was
 * told so, and an earlier text of the one that is followed. None where that was before the first that is kept, or where the
 * advisory is only told beside another: a question of its own has its earlier texts.
 */
function wordsAt(one: InvestigationRecord, story: Story, moment: string): InvestigationRecord | undefined {
  const { toldSince } = one.facts;
  if (typeof toldSince !== 'string' || toldSince <= moment) return one;
  return one.id === story.root.id ? story.records.find(other => other.kind === 'text' && isThere(other, story, moment)) : undefined;
}
/* Whether all that this workspace was ever told of an advisory is here. Then a moment before the first of it is one at which nobody had told it anything. */
const isKeptWhole = (one: InvestigationRecord, story: Story): boolean => story.of === 'advisory' && one.id === story.root.id && !gapsOf(story).includes('advisory:texts_not_kept') && !isCut(story, 'texts');
/* An advisory as this workspace was told of it at a moment. Which feed has it so is known of now alone. */
function toldAt(one: InvestigationRecord, story: Story, moment: string): InvestigationRecord {
  if (one.kind !== 'advisory' || moment === story.asOf) return one;
  const words = wordsAt(one, story, moment);
  if (!words) return { ...one, state: isKeptWhole(one, story) ? UNHEARD : UNTOLD, severity: null, facts: {} };
  const facts = Object.fromEntries(Object.entries(words.facts).filter(([name]) => name !== 'feedName' && name !== 'feedAsOf'));
  return { ...one, state: words.facts.withdrawnAt === undefined ? 'stated' : 'withdrawn', severity: words.severity, facts };
}
/* The last answer about a result that something under it has changed since: what it said is no more to be said now, though nobody has answered anew. */
const isOvertaken = (one: InvestigationRecord, story: Story): boolean =>
  one.kind === 'standing' && one.until === null && story.records.some(claim => claim.id === claimOf(one.id) && claim.state === 'unasked');
function stateAt(one: InvestigationRecord, story: Story, moment: string | null): string | null {
  if ((moment === null || moment === story.asOf) && isOvertaken(one, story)) return 'unasked';
  if (moment === null) return one.state;
  if (one.kind === 'dependency') return String(one.facts.match);
  if (one.kind === 'claim') return resultAt(one, story, moment);
  return one.kind === 'finding' ? findingAt(story, moment) : one.state;
}

/* ---- What a record says, in words ---- */

/* A record as every view tells it. */
export interface InvestigationNode {
  readonly id: string;
  /* The lane it stands in. */
  readonly kind: Lane;
  readonly what: Kind;
  /* What it is: "Version", "Scan". */
  readonly word: string;
  readonly label: string;
  /* What may be said of it, in a word or two; nothing where there is nothing to say. */
  readonly status: string;
  readonly detail: string;
  readonly look: Look;
  /* A finding's own, drawn as its shape. */
  readonly severity: Severity | null;
  /* What the records are narrowed by, `kind:state` (NARROWED_BY); null for a kind that nothing narrows. */
  readonly state: string | null;
  /* Whether it says what can be relied on, which is another thing than a record. */
  readonly isConclusion: boolean;
  readonly assetId: string | null;
  readonly at: string | null;
  readonly until: string | null;
  readonly facts: readonly NodeFact[];
  readonly ids: readonly (readonly [string, string])[];
  /* The page of its own, narrowed to it. */
  readonly to: string | null;
}

type Part = string | null | undefined | false;
interface Said extends Verdict { readonly status: string; readonly detail: readonly Part[]; readonly to?: string | null; readonly ids?: InvestigationNode['ids'] }
const enc = encodeURIComponent;
const textOf = ({ facts }: InvestigationRecord, name: string): string | null => (typeof facts[name] === 'string' ? facts[name] as string : null);
const numberOf = ({ facts }: InvestigationRecord, name: string): number => (typeof facts[name] === 'number' ? facts[name] as number : 0);
const many = (count: number, one: string, more: string): string => `${count} ${count === 1 ? one : more}`;
const assurancePage = (assetId: string | null, state: string | null = null): string =>
  `/workspace/security/code/assurance?${new URLSearchParams({ ...(assetId && { repo: assetId }), ...(state && { state }) }).toString()}`;

/* Why a match is over, in two or three words; its detail has the sentence. */
type Ending = keyof typeof ENDED;
const isEnding = (why: string | null): why is Ending => why !== null && Object.hasOwn(ENDED, why);
const ENDINGS: Readonly<Record<Ending, string>> = Object.freeze({
  withdrawn: 'Advisory withdrawn', corrected: 'Advisory corrected', silent: 'Its source is silent now', restated: 'Stated otherwise now', not_declared: 'No longer found', not_kept: 'Not kept'
});
const CAME: Readonly<Record<Outcome, string>> = Object.freeze({ pass: 'Passed', fail: 'Failed', unknown: 'Could not say' });
/* What an earlier result came to when it was made. That no advisory named a package then is no pass by itself, and one may have since. */
function cameText(one: InvestigationRecord): string {
  if (isNoneNamed(one.facts)) return 'None was named when it was made';
  const came = CAME[one.facts.outcome as Outcome], engine = [textOf(one, 'engine'), textOf(one, 'engineVersion')].filter(Boolean).join(' ');
  const signer = textOf(one, 'signer');
  if (signer) return `${came}, as a record says that ${one.facts.signature === 'trusted' ? `${signer} signed` : `was signed with a key of ${signer}`}`;
  return one.facts.stated === true ? `${came}, as a record states` : `${came} when checked by ${engine}`;
}
/* What may be said of a result in a state, by what it came to and whose word that is. */
function verdictOf(facts: InvestigationRecord['facts'], state: string | null, word: Word): Verdict {
  const then = state === null ? undefined : THEN[state];
  return then ?? verdictAs(state === 'unasked' || state === null ? null : state as State, facts.outcome as Outcome, word);
}
/* How Assurance narrows to a result that stands so; null where it does not. */
const narrowedTo = (one: InvestigationRecord, state: string | null): string | null =>
  (state === null || Object.hasOwn(THEN, state) ? null : standingAs(state === 'unasked' ? null : state as State, one.facts.outcome as Outcome, wordOf(one.facts)));
/* Whose word a record is. */
function saidBy({ signer, signature }: InvestigationRecord['facts']): Pick<Said, 'status' | 'look'> {
  if (typeof signer !== 'string') return { status: 'Its author\'s word', look: DOT };
  return signature === 'trusted' ? { status: `Signed by ${signer}`, look: SIGNED } : { status: 'Its signature does not count now', look: DASH };
}

const EVENT_COUNTS: readonly (readonly [string, Counted])[] = Object.freeze([
  ['begun', ['version named', 'versions named']], ['ended', ['version no longer so', 'versions no longer so']], ['recalled', ['result to check again', 'results to check again']],
  ['restored', ['result holds again', 'results hold again']]
]);
const MATCH_LOOKS: Readonly<Record<string, Look>> = Object.freeze({ affected: ALERT, possible: RING });
/* The last part of an id: a finding's own id after its repository's, a place's number after its finding's. */
const tailOf = (id: string): string => id.slice(id.lastIndexOf('/') + 1);

/* How an advisory is rated, where it stands: one that was withdrawn, or is not of the feed, says that instead. */
function ratedAs(one: InvestigationRecord, state: string | null): Pick<Said, 'status' | 'look'> {
  const rated = advisorySeverity({ severity: oneOf(ADVISORY_SEVERITIES, one.severity) ? one.severity : null }), then = THEN[state ?? ''];
  if (then) return { status: then.label, look: then.look };
  return state === 'in_feed' || state === 'stated' ? { status: rated.label, look: rated.look } : { status: stateLabel('advisory', state ?? ''), look: DASH };
}
type Say = (one: InvestigationRecord, state: string | null, story: Story) => Said;
const SAY = Object.freeze<Record<Kind, Say>>({
  advisory: (one, state) => ({ label: one.label, ...ratedAs(one, state), detail: [textOf(one, 'summary')], ids: [['Advisory', one.label]] }),
  text: (one, state) => ({ label: textOf(one, 'summary') || one.label, ...ratedAs(one, state), detail: [one.label], ids: [['Advisory', one.label]] }),
  dependency: (one, state) => {
    const ended = textOf(one, 'endedReason'), fixed = textOf(one, 'fixed');
    return {
      label: one.label, status: state === 'ended' && isEnding(ended) ? ENDINGS[ended] : stateLabel('dependency', state ?? ''), look: MATCH_LOOKS[state ?? ''] ?? DASH,
      detail: [textOf(one, 'ecosystem'), dependencyLabel({ direct: one.facts.direct === true, dev: one.facts.dev === true }).toLowerCase(), fixed ? `fixed in ${fixed}` : 'no fixed version is known here'],
      to: dependenciesOf(one.assetId ?? '', textOf(one, 'name')), ids: [['Match', keyOf(one.id)]]
    };
  },
  part: one => ({ label: one.label, status: 'As a record states', look: DOT, detail: [`${textOf(one, 'layer') ?? ''} in the build`, textOf(one, 'foundIn')], to: assurancePage(one.assetId) }),
  repository: one => {
    const said = { ids: [['Repository', one.assetId ?? '']] as const, to: `/workspace/security/code?asset=${enc(one.assetId ?? '')}`, label: one.label };
    if (one.facts.access === false) return { ...said, status: 'No access now', look: ALERT, detail: ['What is told of it was recorded before'] };
    if (one.facts.followed === false) return { ...said, status: 'Not followed here', look: RING, detail: ['Only what is named in it is told'] };
    return { ...said, status: one.state === 'removed' ? stateLabel('repository', 'removed') : '', look: CHECK, detail: ['Followed to its scans, findings and results'] };
  },
  revision: one => ({ label: `Commit ${shortCommit(one.label)}`, status: '', look: DOT, detail: ['Read by a scan'], ids: [['Commit', one.label]] }),
  scan: one => {
    const read = one.facts.coverage === 'complete' ? { status: 'Read in full', look: CHECK } : { status: 'Read in part', look: RING };
    const has = one.facts.hasIt === true ? { status: 'Has the finding', look: CHECK } : { status: 'Does not have it', look: RING };
    const isAsked = one.facts.hasIt !== undefined;
    return {
      label: `Scan of ${shortCommit(one.label)}`, ...(isAsked ? has : read), detail: [many(numberOf(one, 'findingCount'), 'finding', 'findings'), isAsked && read.status.toLowerCase()],
      to: `/workspace/security/code?asset=${enc(one.assetId ?? '')}&scan=${enc(keyOf(one.id))}`, ids: [['Scan', keyOf(one.id)], ['Commit', one.label]]
    };
  },
  finding: (one, state) => {
    const path = textOf(one, 'path'), verdict = textOf(one, 'verdict'), line = numberOf(one, 'line');
    const then = THEN[state ?? ''];
    const grave = oneOf(SEVERITIES, one.severity) ? severityLabel(one.severity) : 'No severity';
    return {
      label: one.label, status: then?.label ?? (state === null ? '' : stateLabel('finding', state)), look: then?.look ?? DOT,
      detail: [verdict ? `${grave}, ${verdictLabel(verdict).toLowerCase()}` : grave, path ? `${path}${line ? `:${line}` : ''}` : 'no file named'],
      to: findingPage(one.assetId ?? '', tailOf(one.id)), ids: [['Finding', tailOf(one.id)]]
    };
  },
  place: one => ({
    label: one.label, status: factsOf(one).find(([label]) => label === FACTS.role?.label)?.[1] ?? '', look: DOT, detail: [`Step ${Number(tailOf(one.id)) + 1}`, textOf(one, 'note')], ids: [['Commit', textOf(one, 'commit') ?? '']]
  }),
  decision: (one, _, story) => ({
    label: stateLabel('decision', one.state ?? ''), ...(one.until ? { status: 'No longer in force', look: DASH } : { status: 'In force', look: CHECK }), detail: [textOf(one, 'reason')],
    to: findingPage(one.assetId ?? '', tailOf(story.root.id)), ids: [['Decision', keyOf(one.id)]]
  }),
  record: one => ({
    label: one.label, ...saidBy(one.facts), detail: [`Policy ${textOf(one, 'policy') ?? ''}`, one.facts.byYou === true ? 'added by you' : 'added by a member'], to: assurancePage(one.assetId),
    ids: [['Record', keyOf(one.id)], ['Digest', textOf(one, 'digest') ?? '']]
  }),
  claim: (one, state) => {
    const { label, look } = verdictOf(one.facts, state, wordOf(one.facts));
    return {
      label: one.label, status: label, look, detail: [cameText(one), one.facts.touched === 'unsaid' && 'about all packages at once'],
      to: assurancePage(one.assetId, narrowedTo(one, one.state)), ids: [['Result', keyOf(one.id)]]
    };
  },
  standing: (one, state, story) => {
    const because = textOf(one, 'because'), { label, look } = verdictOf(one.facts, state, story.words.get(claimOf(one.id)) ?? null);
    const why = because ? `Because ${reasonsText(because)}` : 'Nothing it rests on was known to have changed';
    return { label: textOf(one, 'claim') ?? '', status: label, look, detail: [state === 'unasked' ? 'Something it rests on has changed since' : why], to: assurancePage(one.assetId) };
  },
  event: one => {
    const stage = textOf(one, 'stage') ?? '';
    return {
      label: `${stageLabel(stage)}: ${reasonLabel(textOf(one, 'reason') ?? '')}`, status: '', look: oneOf<Decision>(['allow', 'deny', 'record'], one.state) ? decisionLook(one.state) : DASH,
      detail: EVENT_COUNTS.filter(([name]) => numberOf(one, name) > 0).map(([name, [single, more]]) => many(numberOf(one, name), single, more)),
      to: `/workspace/activity${viewAddress({ facets: { ...NO_FACETS, assetId: one.assetId, stage }, scanId: null, everything: false })}`, ids: [['Record', keyOf(one.id)]]
    };
  }
});

const CONCLUSIONS: ReadonlySet<Kind> = new Set(['claim', 'standing']);
/* The key a record is narrowed by at a state, where it can be. */
function narrowKey(one: InvestigationRecord, state: string | null): string | null {
  const key = one.kind === 'claim' ? `claim:${narrowedTo(one, state) ?? ''}` : `${one.kind}:${state ?? ''}`;
  return NARROWED_BY.includes(key) ? key : null;
}
/* A record in words, as it was at a moment at which it was there, so before it ended; or with all that is kept of it where none is named. */
function tell(one: InvestigationRecord, story: Story, moment: string | null): InvestigationNode {
  const then = moment === null ? one : toldAt(one, story, moment), state = stateAt(then, story, moment);
  const { label, status, detail, look, to = null, ids = [] } = SAY[one.kind](moment === null ? one : { ...then, until: null }, state, story);
  const repository = story.names.size > 1 && one.kind !== 'repository' && one.assetId ? story.names.get(one.assetId) : null;
  return {
    id: one.id, kind: LANE_OF[one.kind](one, story.of), what: one.kind, word: kindLabel(one.kind), label, status, detail: [...detail, repository].filter(Boolean).join(' · '), look,
    severity: one.kind === 'finding' && oneOf(SEVERITIES, one.severity) ? one.severity : null, state: narrowKey(one, state), isConclusion: CONCLUSIONS.has(one.kind), assetId: one.assetId,
    at: one.at, until: one.until, facts: factsOf(then), ids, to
  };
}

/* ---- At a moment, and between two ---- */

export interface Shown<N extends InvestigationNode = InvestigationNode> { readonly nodes: readonly N[]; readonly edges: readonly WorkspaceEdge[] }
/* The story as it was at a moment, with the advisory in its words of then; all that is kept, with what may be said of it now, where none is named. */
export function shownAt(story: Story, moment: string | null): Shown {
  if (moment === null) return { nodes: story.records.map(one => tell(one, story, null)), edges: story.edges };
  const there = story.records.filter(one => one.kind !== 'text' && isThere(one, story, moment)), ids = new Set(there.map(one => one.id));
  return {
    nodes: there.map(one => tell(one, story, moment)),
    edges: story.edges.filter(edge => ids.has(edge.source) && ids.has(edge.target) && holdsAt(edge.at, edge.until ?? null, moment))
  };
}

const CHANGES = Object.freeze(['changed', 'began', 'ended'] as const);
/* What a record is beside another moment: one of these, as it was, or one of which it is not told how it stood. */
export type Change = (typeof CHANGES)[number] | 'same' | 'untold';
export interface ComparedNode extends InvestigationNode { readonly change: Change; readonly mark?: string }
export const isChange = (change: Change): boolean => oneOf(CHANGES, change);
/* `passed` counts what came and went between the two moments, which neither of them shows. */
export interface Comparison extends Shown<ComparedNode> { readonly count: Readonly<Record<Change | 'passed', number>> }
const CHANGE_WORDS: Readonly<Record<Change, readonly [string, string]>> = Object.freeze({
  changed: ['Changed', 'Here at both moments, with something else to be said of it at the second.'], began: ['Began since', 'Not here at the first moment, and here at the second.'],
  ended: ['Ended since', 'Here at the first moment, and no longer at the second.'], same: ['As it was', 'Here at both moments, with the same to be said of it.'],
  untold: ['Not told here', 'Records of which this answer does not say how they stood at either moment.']
});
/* The groups of a comparison in the list: what changed, and then the rest, so that the list holds what the map does. */
export const CHANGE_COLUMNS: Columns<Change> = Object.freeze({
  kinds: [...CHANGES, 'same', 'untold'] as const, label: (change: Change) => CHANGE_WORDS[change][0], about: (change: Change) => CHANGE_WORDS[change][1], hub: 'changed' as const, severities: SEVERITIES
});
/*
 * A record of which the same may be said at both moments. An advisory may say it in other words by then, and a result may
 * have other reasons for it, which is a change; that a result was answered anew alone is none.
 */
function asItWas(after: InvestigationNode, one: InvestigationRecord, story: Story, moments: readonly [string, string]): ComparedNode {
  if (one.kind === 'advisory') {
    const [then, now] = moments.map(moment => wordsAt(one, story, moment)?.id);
    if (then !== now) return { ...after, change: 'changed', status: `${after.status}, in other words`, mark: 'Changed: other words' };
    return { ...after, change: now === undefined && !isKeptWhole(one, story) ? 'untold' : 'same' };
  }
  if (one.kind !== 'claim') return { ...after, change: 'same' };
  const [then, now] = moments.map(moment => { const { because, namesIt } = answerAt(one, story, moment)?.facts ?? {}; return [resultAt(one, story, moment), because, namesIt].join(' '); });
  if (then !== now) return { ...after, change: 'changed', status: `${after.status}, for other reasons`, mark: 'Changed: other reasons' };
  return { ...after, change: resultAt(one, story, moments[1]) === UNTOLD ? 'untold' : 'same' };
}
/*
 * What began, what ended and what became something else between two moments, the earlier first. An answer about a result,
 * and an earlier text of the advisory, is not compared for itself: the result and the advisory say from what to what they went.
 */
export function compared(story: Story, first: string, second: string): Comparison {
  const nodes = story.records.filter(one => one.kind !== 'standing' && one.kind !== 'text').flatMap((one): ComparedNode[] => {
    const [before, after] = [first, second].map(moment => (isThere(one, story, moment) ? tell(one, story, moment) : null));
    if (before && after) {
      if (before.status === after.status) return [asItWas(after, one, story, [first, second])];
      return [{ ...after, change: 'changed', status: `${before.status} → ${after.status}`, mark: `Changed: ${withinText(after.status)}` }];
    }
    /* What it was is said with it only of a kind that has states. */
    const then = (said: string, status: string): string => (STATES[one.kind].length && status ? `${said}: ${withinText(status)}` : said);
    if (after) return [{ ...after, change: 'began', status: then('Began', after.status) }];
    return before ? [{ ...before, change: 'ended', status: then('Ended, was', before.status) }] : [];
  });
  const ids = new Set(nodes.map(one => one.id));
  const count = (change: Change): number => nodes.filter(one => one.change === change).length;
  const isPassed = ({ at, until }: InvestigationRecord): boolean => at !== null && at > first && until !== null && until <= second;
  return {
    nodes, count: { changed: count('changed'), began: count('began'), ended: count('ended'), same: count('same'), untold: count('untold'), passed: story.records.filter(isPassed).length },
    edges: story.edges.filter(edge => ids.has(edge.source) && ids.has(edge.target) && [first, second].some(moment => holdsAt(edge.at, edge.until ?? null, moment)))
  };
}
/* A comparison in a sentence or two: only what there was of it is counted, and what was not is said once. */
export function comparedText({ count }: Comparison): string {
  const parts = CHANGES.map(change => [change, count[change]] as const), none = parts.filter(([, held]) => !held).map(([change]) => change);
  const some = parts.filter(([, held]) => held).map(([change, held]) => `${held} ${change}`).join(', ');
  return [
    some && `${some}.`, none.length === CHANGES.length ? 'Nothing changed, began or ended.' : none.length > 0 && `Nothing ${none.join(' or ')}.`,
    count.same > 0 && `${many(count.same, 'record is as it was', 'records are as they were')}.`,
    count.untold > 0 && `How ${many(count.untold, 'record', 'records')} stood at these moments is not told here.`,
    count.passed > 0 && `${many(count.passed, 'thing', 'things')} came and went in between: the timeline has ${count.passed === 1 ? 'it' : 'them'}.`
  ].filter(Boolean).join(' ');
}

/* ---- What happened, in order ---- */

export interface Entry { readonly at: string; readonly node: InvestigationNode; readonly isEnd: boolean }
/*
 * What began and what ended after one moment and up to another, from the first on: each record as it was when it began,
 * and again, as it is kept, where its end is told as such. One that gives no time is not dated by another's.
 */
export function entriesOf(story: Story, ids: ReadonlySet<string>, after: string | null, upTo: string | null): readonly Entry[] {
  return story.records.filter(one => ids.has(one.id)).flatMap((one): Entry[] => [
    ...(one.at ? [{ at: one.at, node: tell(one, story, one.at), isEnd: false }] : []),
    ...(one.until && isEndTold(one.kind) ? [{ at: one.until, node: tell(one, story, null), isEnd: true }] : [])
  ]).filter(({ at }) => (after === null || at > after) && (upTo === null || at <= upTo)).sort((a, b) => a.at.localeCompare(b.at));
}

/* ---- Narrowing ---- */

/* What a state that the records are narrowed by is called: "Versions: affected", "Earlier results: to check again". */
export function narrowLabel(key: string): string {
  const [kind = '', state = ''] = key.split(':');
  const of = KINDS.find(one => one === kind) ?? 'finding';
  const said = of === 'claim' ? standings([]).find(one => one.key === state)?.label ?? state : stateLabel(of, state);
  return `${kindLabel(of, MANY)}: ${said.toLowerCase()}`;
}
/* Asks a kind for its plural. */
const MANY = 2;

export interface StoryFilters { readonly hidden: ReadonlySet<Kind>; readonly severity: Severity | 'all'; readonly state: string | 'all'; readonly inferred: boolean }
export const NO_STORY_FILTERS: StoryFilters = Object.freeze({ hidden: new Set<Kind>(), severity: 'all', state: 'all', inferred: true });
export const storyFiltersSet = (filters: StoryFilters): number => [filters.hidden.size > 0, filters.severity !== 'all', filters.state !== 'all', !filters.inferred].filter(Boolean).length;
/* The records that the filters let through: a severity narrows findings and a state the kind it is of, and what became of a result goes with it. */
export function narrowed<N extends InvestigationNode>(nodes: readonly N[], filters: StoryFilters): readonly N[] {
  const kind = filters.state.split(':')[0];
  const passes = (one: N): boolean => (filters.state === 'all' || one.what !== kind || one.state === filters.state) && (filters.severity === 'all' || one.what !== 'finding' || one.severity === filters.severity);
  const passed = new Set(nodes.filter(passes).map(one => one.id)), all = new Set(nodes.map(one => one.id));
  return nodes.filter(one => !filters.hidden.has(one.what) && passed.has(one.id) && !(one.what === 'standing' && all.has(claimOf(one.id)) && !passed.has(claimOf(one.id))));
}
/* The columns of what the story holds at any moment, less the kinds that are hidden: the same whichever moment is looked at. */
export function columnsOf(story: Story, hidden: ReadonlySet<Kind> = NO_STORY_FILTERS.hidden): Columns<Lane> {
  const held = new Set(story.records.filter(one => !hidden.has(one.kind)).map(one => LANE_OF[one.kind](one, story.of)));
  const words = new Map(LANES[story.of].map(([lane, ...said]) => [lane, said]));
  return {
    kinds: LANES[story.of].map(([lane]) => lane).filter(lane => held.has(lane)), label: (lane, count = 1) => words.get(lane)?.[count === 1 ? 0 : 1] ?? lane, about: lane => words.get(lane)?.[2] ?? '',
    hub: 'repository', severities: SEVERITIES
  };
}

/* A record and what is joined to it within so many relations. */
export function around(edges: readonly WorkspaceEdge[], id: string, steps: number): ReadonlySet<string> {
  const touching = edgesByEnd(edges);
  const further = (kept: ReadonlySet<string>): ReadonlySet<string> => new Set([...kept, ...[...kept].flatMap(one => (touching.get(one) ?? []).flatMap(edge => [edge.source, edge.target]))]);
  return Array.from({ length: steps }).reduce<ReadonlySet<string>>(further, new Set([id]));
}

/* ---- The row each record keeps ---- */

/* Which row a record has, which places are given out, and which rows each repository owns. */
export interface Places {
  readonly rows: ReadonlyMap<string, number>; readonly taken: ReadonlySet<string>; readonly bands: ReadonlyMap<string, readonly number[]>; readonly height: number;
}
export const NO_PLACES: Places = Object.freeze({ rows: new Map(), taken: new Set<string>(), bands: new Map(), height: 0 });
/*
 * The rows of a story, those given out before kept as they are. A repository owns a run of rows, and a record of it takes
 * the first free one in its lane; an answer from the row of its result on, and a result where there is room beside it for
 * its answers. Where none is free there is a new row at the foot. A row once taken is not given to another, so what ended
 * leaves its place empty. A lane has at most MAP_ROWS of them: what is past those is in the list.
 */
export function placesOf(story: Story, before: Places = NO_PLACES): Places {
  const rows = new Map(before.rows), taken = new Set(before.taken), bands = new Map([...before.bands].map(([band, own]) => [band, [...own]]));
  let { height } = before;
  const drawn = new Map<string, number>();
  taken.forEach(place => { const [lane = ''] = place.split(' '); drawn.set(lane, (drawn.get(lane) ?? 0) + 1); });
  const first = story.records.find(one => one.assetId)?.assetId ?? '';
  story.records.forEach(one => {
    const lane = LANE_OF[one.kind](one, story.of), claim = one.kind === 'standing' ? claimOf(one.id) : null;
    if (rows.has(one.id) || (drawn.get(lane) ?? 0) >= MAP_ROWS || (claim && !rows.has(claim))) return;
    const own = bands.get(one.assetId ?? first) ?? [];
    bands.set(one.assetId ?? first, own);
    const from = claim ? rows.get(claim) ?? 0 : 0, answers = one.kind === 'claim' ? story.answers.get(one.id)?.length ?? 0 : 0;
    const isFree = (row: number, at: number): boolean => row >= from && !taken.has(`${lane} ${row}`) && own.slice(at, at + answers).every(next => !taken.has(`standing ${next}`));
    let row = own.find(isFree);
    if (row === undefined) {
      row = height;
      own.push(row);
      height += 1;
    }
    rows.set(one.id, row);
    taken.add(`${lane} ${row}`);
    drawn.set(lane, (drawn.get(lane) ?? 0) + 1);
  });
  return { rows, taken, bands, height };
}

/* A card of an investigation is narrower than one of the hub and has room for two lines of its name: there are more lanes. */
const CARD_W = 168;
const CARD_H = 60;
const LANE_GAP = 36;
const ROW_GAP = 14;
const HALF = 0.5;
export const STORY_GRID: Grid = Object.freeze({ width: CARD_W, height: CARD_H, columnGap: LANE_GAP, rowGap: ROW_GAP });
/* Where the records shown are drawn: a lane for each column whether it has any of them or not, each on its own row, and a rule between the rows of two repositories. */
export function layoutPlaces<N extends InvestigationNode>(nodes: readonly N[], columns: Pick<Columns<Lane>, 'kinds'>, places: Places, grid: Grid = STORY_GRID): Layout<N> {
  const [across, down] = [grid.width + grid.columnGap, grid.height + grid.rowGap];
  const placed = nodes.flatMap(node => {
    const row = places.rows.get(node.id), column = columns.kinds.indexOf(node.kind);
    return row === undefined || column < 0 ? [] : [{ node, x: column * across, y: row * down }];
  });
  const hidden: Partial<Record<string, number>> = {};
  nodes.forEach(node => { if (!places.rows.has(node.id)) hidden[node.kind] = (hidden[node.kind] ?? 0) + 1; });
  const owners = new Map([...places.bands].flatMap(([band, own]) => own.map(row => [row, band] as const)));
  const rules = [...owners.keys()].filter(row => row > 0 && owners.get(row) !== owners.get(row - 1)).map(row => row * down - grid.rowGap * HALF);
  return { placed, hidden, rules, box: { minX: 0, minY: 0, maxX: Math.max(columns.kinds.length * across - grid.columnGap, 0), maxY: Math.max(places.height * down - grid.rowGap, 0) } };
}

/* ---- What it comes to ---- */

type When = (at: string) => string;
const distinct = (list: readonly (string | null)[]): number => new Set(list).size;
/* A version is counted once, in however many repositories it is. */
function namesText(list: readonly InvestigationRecord[]): string {
  const count = distinct(list.map(one => one.label));
  return count === 1 ? list[0]?.label ?? '' : `${count} versions`;
}
function placesText(list: readonly InvestigationRecord[], story: Story, isMore = false): string {
  const count = distinct(list.map(one => one.assetId)), least = isMore ? 'at least ' : '';
  return count === 1 ? `${least}in ${story.names.get(list[0]?.assetId ?? '') ?? 'one repository'}` : `in ${least}${count} repositories`;
}

/* What it names, or named, in the repositories that may be read; and apart from those, what was last known of the others. */
function namedText(story: Story, when: When): readonly Part[] {
  const versions = story.records.filter(one => one.kind === 'dependency'), once = versions.filter(one => one.until !== null), open = versions.filter(one => one.until === null);
  const closed = new Set(story.records.filter(one => one.facts.access === false).map(one => one.assetId));
  const now = open.filter(one => !closed.has(one.assetId)), known = open.filter(one => closed.has(one.assetId));
  const isDue = gapsOf(story).includes(NOT_COMPARED), isMore = isDue || isCut(story, 'matches') || isCut(story, 'repositories');
  const says = (list: readonly InvestigationRecord[], more = false): string => ([['affected', 'names'], ['possible', 'may name']] as const).flatMap(([match, word]) => {
    const those = list.filter(one => one.facts.match === match);
    return those.length ? [`${word} ${namesText(those)} ${placesText(those, story, more)}`] : [];
  }).join(', and ');
  const last = known.length > 0 && `As last known, it ${says(known)}, which may not be read now.`;
  if (now.length) return [`It ${says(now, isMore)}.`, now.every(one => one.facts.match === 'possible') && 'Whether it does is not known.', last];
  const listed = known.length ? 'of a repository that may be read now' : `that ${once.length ? 'is listed here now' : 'a scan listed here'}`;
  const [only] = once, ended = only ? textOf(only, 'endedReason') : null;
  return [
    isDue ? `Whether it names a version ${listed} is not known yet.` : `It names no version ${listed}.`,
    only && once.length === 1 && `It named ${only.label} ${placesText(once, story)} until ${when(only.until ?? '')}${isEnding(ended) ? `: ${ENDED[ended]}` : ''}.`,
    once.length > 1 && `It named ${namesText(once)} before.`, last
  ];
}
/* What is said of results that had it among their reasons before, by how they stand now: of one, and of more. */
const FORMER: Readonly<Record<string, Counted>> = Object.freeze({
  current: ['earlier result was in doubt because of it, and is no longer', 'earlier results were in doubt because of it, and are no longer'],
  replaced: ['earlier result was in doubt because of it, and another check has taken its place', 'earlier results were in doubt because of it, and other checks have taken their place'],
  unasked: ['earlier result was in doubt because of it, and is being asked about', 'earlier results were in doubt because of it, and are being asked about'],
  other: ['earlier result had it among its reasons, and does not stand now for other reasons', 'earlier results had it among their reasons, and do not stand now for other reasons']
});
/* How a check stands now whose coming to nothing is no pass: of one, and of more. */
const STANDS_NOW: Readonly<Record<string, Counted>> = Object.freeze({
  current: ['holds', 'hold'], stale: ['is to be checked again', 'are to be checked again'], requalifying: ['is being checked again', 'are being checked again'],
  unknown: ['is not known to hold', 'are not known to hold'], replaced: ['was replaced as well', 'were replaced as well'], unasked: ['is being asked about', 'are being asked about']
});
/* What the checks that took these results' place came to, where all of them are told here. */
function cameTo(results: readonly InvestigationRecord[], story: Story): string {
  const newer = new Map(story.edges.filter(edge => edge.relation === 'replaced_by').map(edge => [edge.source, edge.target]));
  const those = story.records.filter(one => results.some(({ id }) => newer.get(id) === one.id));
  if (those.length < results.length) return '';
  const came = [...grouped(those, one => (isNoneNamed(one.facts) ? `now ${one.state ?? ''}` : String(one.facts.outcome))).values()].flatMap(([one, ...others]) => {
    if (!one) return [];
    const word = CAME[one.facts.outcome as Outcome].toLowerCase();
    return [{ count: others.length + 1, words: (isNoneNamed(one.facts) ? STANDS_NOW[one.state ?? ''] : undefined) ?? [word, word] as Counted }];
  });
  return those.length === 1 ? `: it ${came.map(({ words: [word] }) => word).join('')}` : `: ${came.map(({ count, words }) => many(count, ...words)).join(', ')}`;
}
function doubtText(story: Story): readonly Part[] {
  const claims = story.records.filter(one => one.kind === 'claim'), touched = (how: string): number => claims.filter(one => one.facts.touched === how).length;
  const [now, never, unsaid] = [touched('now'), touched('never'), touched('unsaid')];
  const least = isCut(story, 'claims') || unfollowed(story).length ? 'At least ' : '';
  const before = grouped(claims.filter(one => one.facts.touched === 'before'), ({ state }) => (state !== null && Object.hasOwn(FORMER, state) ? state : 'other'));
  return [
    now > 0 && `${least}${many(now, 'earlier result is', 'earlier results are')} in doubt because of it.`,
    ...Object.entries(FORMER).map(([state, words]) => {
      const those = before.get(state) ?? [];
      return those.length > 0 && `${least}${many(those.length, ...words)}${state === 'replaced' ? cameTo(those, story) : ''}.`;
    }),
    never > 0 && `${many(never, 'other result', 'other results')} never had it as a reason.`,
    unsaid > 0 && `${many(unsaid, 'result is', 'results are')} about all packages at once and ${unsaid === 1 ? 'does' : 'do'} not tell them apart.`
  ];
}
function foundText(story: Story, when: When): readonly Part[] {
  const { root } = story, of = (kind: Kind): readonly InvestigationRecord[] => story.records.filter(one => one.kind === kind);
  const scans = of('scan'), decisions = of('decision'), held = decisions.find(one => one.until === null), results = of('claim').length;
  const until = held ? textOf(held, 'expiresAt') : null;
  const isGone = root.state === 'no_longer_found' || root.state === 'rules_changed' || root.state === 'not_seen';
  return [
    root.at && `First found ${when(root.at)}${root.until ? `, and no longer found since ${when(root.until)}` : ''}.`,
    isGone && resolvedSentence(root.state as Parameters<typeof resolvedSentence>[0]),
    scans.length > 0 && `${scans.filter(one => one.facts.hasIt === true).length} of the latest ${many(scans.length, 'scan has', 'scans have')} it.`,
    !decisions.length && 'Nothing was decided about it.', held?.state === 'open' && `It was reopened ${when(held.at ?? '')}.`,
    held && held.state !== 'open' && `It was decided ${when(held.at ?? '')}: ${stateLabel('decision', held.state ?? '').toLowerCase()}${until ? `, until ${when(until)}` : ''}.`,
    results > 0 && `${many(results, 'earlier result comes', 'earlier results come')} from these scans.`
  ];
}
/* What the question comes to now, in sentences: what a reader asks first, before any of it is opened. */
export const answerText = (story: Story, when: When): string => (story.of === 'advisory' ? [...namedText(story, when), ...doubtText(story)] : foundText(story, when)).filter(Boolean).join(' ');
