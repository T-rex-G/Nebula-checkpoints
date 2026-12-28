/*
 * An investigation as it is told (investigation-model.ts reads it): its records in lanes, in groups and in words, as they
 * were at a moment and beside another moment, and what that comes to in a sentence. No DOM here, and nothing of how a map
 * is drawn (map-layout.ts).
 *
 * Nothing is joined or dated here that the answer does not join or date. What a record was at a moment is worked out from
 * when it and what became of it began and ended; where the answer does not tell it, that is said. A group is of what the
 * records themselves name, and never of what a rule joins.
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
import { CHANGE_WORDS, GROUPINGS, heaped, passedOn } from './bench-model.ts';
import type { BenchNode, Change, Column, GroupBy, GroupWords, Happening, Icon, Keyed, Lanes, Step, Telling } from './bench-model.ts';
import { FACTS, KINDS, NARROWED_BY, STATES, factsOf, gapText, kindLabel, reasonsText, relationWords, stateLabel } from './investigation-model.ts';
import type { Gap, Investigation, InvestigationRecord, Kind, Question } from './investigation-model.ts';
import type { Bound } from './relationships-model.ts';
import { edgesByEnd, findingPage } from './workspace-graph.ts';
import type { NodeFact, WorkspaceEdge } from './workspace-graph.ts';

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
  ],
  claim: [
    ['repository', 'Repository', 'Repositories', 'Where the result is of.'],
    ['scan', 'What it comes from', 'What it comes from', 'The scan that made it with the commit that was read, or the record that states it.'],
    ['result', 'The result', 'Results of this check', 'Where the question starts, and those of the same check that it replaced or that replaced it.'],
    ['standing', 'What became of it', 'What became of it', 'Every answer to whether it stands, the first one first.'],
    ['cited', 'Advisory behind it', 'Advisories behind it', 'The advisories that an answer about it gives as a reason.'],
    ['version', 'Part it rests on', 'Parts it rests on', 'The parts of a build, or the versions a scan listed, that a reason is about. None of them was seen deployed.'],
    ['recorded', 'What was recorded', 'What was recorded', 'What the activity says of each answer.']
  ]
});
/* The columns of the map: lanes that belong together stand in one, so that a whole answer fits a screen. */
const COLUMNS: Readonly<Record<Question['of'], readonly (Column & { readonly kinds: readonly Lane[] })[]>> = Object.freeze({
  advisory: [
    { label: 'Advisory', kinds: ['advisory'] }, { label: 'Repositories and versions', kinds: ['repository', 'version'] }, { label: 'Scans and findings', kinds: ['scan', 'finding'] },
    { label: 'Earlier results', kinds: ['touched', 'untouched'] }, { label: 'What became of them', kinds: ['standing', 'recorded'] }
  ],
  finding: [
    { label: 'Repository and scans', kinds: ['repository', 'scan'] }, { label: 'Finding', kinds: ['finding'] }, { label: 'Places and decisions', kinds: ['place', 'decision', 'cited', 'recorded'] },
    { label: 'Earlier results', kinds: ['result'] }
  ],
  claim: [
    { label: 'Where it comes from', kinds: ['repository', 'scan'] }, { label: 'Result', kinds: ['result'] }, { label: 'What became of it', kinds: ['standing'] }, { label: 'Reasons', kinds: ['cited', 'version', 'recorded'] }
  ]
});
/* Whether an advisory was ever a reason why a result was in doubt. */
const isTouched = ({ facts }: InvestigationRecord): boolean => facts.touched === 'now' || facts.touched === 'before';
const advisoryLane = (_: InvestigationRecord, of: Question['of']): Lane => (of === 'advisory' ? 'advisory' : 'cited');
const LANE_OF: Readonly<Record<Kind, (one: InvestigationRecord, of: Question['of']) => Lane>> = Object.freeze({
  advisory: advisoryLane, text: advisoryLane, dependency: () => 'version', part: () => 'version', repository: () => 'repository',
  revision: () => 'scan', scan: () => 'scan', finding: () => 'finding', place: () => 'place', decision: () => 'decision',
  record: (_: InvestigationRecord, of: Question['of']) => (of === 'claim' ? 'scan' : 'recorded'),
  claim: (one: InvestigationRecord, of: Question['of']) => { if (of !== 'advisory') return 'result'; return isTouched(one) ? 'touched' : 'untouched'; },
  standing: () => 'standing', event: () => 'recorded'
} as const);
const ICON_OF: Readonly<Record<Kind, Icon>> = Object.freeze({
  advisory: 'advisory', text: 'text', dependency: 'version', part: 'part', repository: 'repository', revision: 'commit', scan: 'scan', finding: 'finding', place: 'place', decision: 'decision',
  record: 'record', claim: 'result', standing: 'answer', event: 'event'
});
/* What the two times of a record are the times of. The hub dates a scan by when it was asked for, and a finding by the scan that saw it last: each says so (workspace-graph.ts). */
const DATED: Readonly<Record<Kind, readonly [from: string, until: string]>> = Object.freeze({
  advisory: ['', ''], text: ['Told from', 'Told until'], dependency: ['Named since', 'Named until'], part: ['Stated', ''], repository: ['', ''], revision: ['', ''], scan: ['Finished', ''],
  finding: ['First found', 'No longer found since'], place: ['Seen by the scan of', ''], decision: ['Decided', 'In force until'], record: ['Added', ''], claim: ['Written down', 'Replaced'], standing: ['Answered', 'In force until'],
  event: ['Recorded', '']
});

/* ---- The answers as one story ---- */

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
    of: root.kind === 'finding' || root.kind === 'claim' ? root.kind : 'advisory', root, asOf: all.map(answer => answer.asOf).sort()[0] ?? main.asOf, records,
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
  current: ['result current', 'results current'], stale: ['result requires requalification', 'results require requalification'],
  requalifying: ['result under requalification', 'results under requalification'], unknown: ['result unknown', 'results unknown'], replaced: ['result replaced', 'results replaced']
});
const counted = (words: readonly (Counted | undefined)[]): string => {
  const groups = grouped(words.filter(one => one !== undefined), ([one]) => one);
  return [...groups.values()].map(held => `${held.length} ${held[0]?.[held.length === 1 ? 0 : 1] ?? ''}`).join(', ');
};
function stepsOf(records: readonly InvestigationRecord[], edges: Investigation['edges']): readonly Step[] {
  const began = grouped(records.filter(one => one.at !== null), one => one.at ?? ''), ended = grouped(records.filter(one => one.until !== null), one => one.until ?? '');
  const instants = new Set([...records, ...edges].flatMap(({ at, until }) => [at, until]).filter(one => one !== null));
  return [...instants].sort().map(at => ({
    at, said: counted([...(began.get(at) ?? []).map(one => (one.kind === 'standing' ? ANSWERED[one.state ?? ''] : BEGAN[one.kind])), ...(ended.get(at) ?? []).map(one => OVER[one.kind])]),
    came: began.get(at)?.length ?? 0, went: (ended.get(at) ?? []).filter(one => isEndTold(one.kind)).length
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
export interface InvestigationNode extends BenchNode {
  readonly kind: Lane;
  readonly what: Kind;
  /* A finding's own, drawn as its shape. */
  readonly severity: Severity | null;
  /* What the records are narrowed by, `kind:state` (NARROWED_BY); null for a kind that nothing narrows. */
  readonly state: string | null;
  readonly facts: readonly NodeFact[];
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
  ['begun', ['version named', 'versions named']], ['ended', ['version no longer so', 'versions no longer so']], ['recalled', ['result requires requalification', 'results require requalification']],
  ['restored', ['result current again', 'results current again']]
]);
const MATCH_LOOKS: Readonly<Record<string, Look>> = Object.freeze({ affected: ALERT, possible: RING });
/* The last part of an id: a finding's own id after its repository's, a place's number after its finding's. */
const tailOf = (id: string): string => id.slice(id.lastIndexOf('/') + 1);

/* What is not known of the advisory asked for, and changes what its card may say. */
const UNSETTLED: readonly { readonly of: string; readonly gap: string; readonly said: Pick<Said, 'status' | 'look'> }[] = Object.freeze([
  { of: 'not_in_feed', gap: 'advisory:id_only', said: { status: 'Only its id was kept', look: DASH } },
  { of: 'told_before', gap: 'advisory:to_compare', said: { status: 'Told before, still to be compared', look: RING } }
]);
/* How an advisory is rated, where it stands:one that was withdrawn, or is not of the feed, says that instead. */
function ratedAs(one: InvestigationRecord, state: string | null): Pick<Said, 'status' | 'look'> {
  const rated = advisorySeverity({ severity: oneOf(ADVISORY_SEVERITIES, one.severity) ? one.severity : null }), then = THEN[state ?? ''];
  if (then) return { status: then.label, look: then.look };
  return state === 'in_feed' || state === 'stated' ? { status: rated.label, look: rated.look } : { status: stateLabel('advisory', state ?? ''), look: DASH };
}
type Say = (one: InvestigationRecord, state: string | null, story: Story) => Said;
const SAY = Object.freeze<Record<Kind, Say>>({
  advisory: (one, state, story) => ({ label: one.label, ...((one.id === story.root.id && UNSETTLED.find(gap => gap.of === state && gapsOf(story).includes(gap.gap))?.said) || ratedAs(one, state)), detail: [textOf(one, 'summary')], ids: [['Advisory', one.label]] }),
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
    id: one.id, kind: LANE_OF[one.kind](one, story.of), what: one.kind, word: kindLabel(one.kind), icon: ICON_OF[one.kind], label, status, detail: [...detail, repository].filter(Boolean).join(' · '), look,
    severity: one.kind === 'finding' && oneOf(SEVERITIES, one.severity) ? one.severity : null, state: narrowKey(one, state), isConclusion: CONCLUSIONS.has(one.kind), isOver: moment === null && one.until !== null,
    assetId: one.assetId, at: one.at, until: one.until, dated: DATED[one.kind], facts: factsOf(then), ids, to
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

/* What a record is beside another moment: one of these, as it was, or one of which it is not told how it stood. */
const CHANGES = Object.freeze(['changed', 'began', 'ended'] as const);
export interface ComparedNode extends InvestigationNode { readonly change: Change }
export const isChange = (change: Change): boolean => oneOf(CHANGES, change);
/* `passed` counts what came and went between the two moments, which neither of them shows. */
export interface Comparison extends Shown<ComparedNode> { readonly count: Readonly<Record<Change | 'passed', number>> }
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
    if (after) return [{ ...after, change: 'began', status: then('Appeared', after.status) }];
    return before ? [{ ...before, change: 'ended', isOver: true, status: then('Ended, was', before.status) }] : [];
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
export function comparedText({ count }: Pick<Comparison, 'count'>): string {
  const parts = CHANGES.map(change => [CHANGE_WORDS[change][0].toLowerCase(), count[change]] as const), none = parts.filter(([, held]) => !held).map(([word]) => word);
  const some = parts.filter(([, held]) => held).map(([word, held]) => `${held} ${word}`).join(', ');
  return [
    some && `${some}.`, none.length === CHANGES.length ? 'Nothing changed, appeared or ended.' : none.length > 0 && `Nothing ${none.join(' or ')}.`,
    count.same > 0 && `${many(count.same, 'record is unchanged', 'records are unchanged')}.`,
    count.untold > 0 && `How ${many(count.untold, 'record', 'records')} stood at these moments is not told here.`,
    count.passed > 0 && `${many(count.passed, 'thing', 'things')} came and went in between: the timeline has ${count.passed === 1 ? 'it' : 'them'}.`
  ].filter(Boolean).join(' ');
}

/* ---- What happened, in order ---- */

/*
 * What began and what ended after one moment and up to another, from the first on: each record as it was when it began,
 * and again, as it is kept, where its end is told as such. An answer about a result is a change of that result. A record
 * that gives no time is not dated by another's.
 */
export function entriesOf(story: Story, ids: ReadonlySet<string>, after: string | null, upTo: string | null): readonly Happening<InvestigationNode>[] {
  return story.records.filter(one => ids.has(one.id)).flatMap((one): Happening<InvestigationNode>[] => [
    ...(one.at ? [{ at: one.at, node: tell(one, story, one.at), change: one.kind === 'standing' ? 'changed' as const : 'began' as const }] : []),
    ...(one.until && isEndTold(one.kind) ? [{ at: one.until, node: tell(one, story, null), change: 'ended' as const }] : [])
  ]).filter(({ at }) => (after === null || at > after) && (upTo === null || at <= upTo)).sort((a, b) => a.at.localeCompare(b.at));
}

/* ---- Narrowing ---- */

/* What a state that the records are narrowed by is called: "Versions: affected", "Earlier results: requalification required". */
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
/* The lanes of what the story holds at any moment, less the kinds that are hidden: the same whichever moment is looked at. */
export function lanesOf(story: Story, hidden: ReadonlySet<Kind> = NO_STORY_FILTERS.hidden): Lanes {
  const held = new Set(story.records.filter(one => !hidden.has(one.kind)).map(one => LANE_OF[one.kind](one, story.of)));
  const words = new Map<string, readonly [string, string, string]>(LANES[story.of].map(([lane, one, more, about]) => [lane, [one, more, about]]));
  return { kinds: LANES[story.of].map(([lane]) => lane).filter(lane => held.has(lane)), label: (lane, count = 1) => words.get(lane)?.[count === 1 ? 0 : 1] ?? lane, about: lane => words.get(lane)?.[2] ?? '' };
}
export const columnsOf = ({ of }: Pick<Story, 'of'>): readonly Column[] => COLUMNS[of];

/* A record and what is joined to it within so many relations. */
export function around(edges: readonly WorkspaceEdge[], id: string, steps: number): ReadonlySet<string> {
  const touching = edgesByEnd(edges);
  const further = (kept: ReadonlySet<string>): ReadonlySet<string> => new Set([...kept, ...[...kept].flatMap(one => (touching.get(one) ?? []).flatMap(edge => [edge.source, edge.target]))]);
  return Array.from({ length: steps }).reduce<ReadonlySet<string>>(further, new Set([id]));
}

/* ---- In groups ---- */

/* An answer stands beside the result that it is about. */
export const besideOf = (id: string): string | null => (id.startsWith('standing:') ? claimOf(id) : null);

/* An answer is of what its result is of. */
const withAnswers = (story: Story, pairs: Keyed): Keyed => {
  const known = new Map(pairs);
  return [...pairs, ...story.records.flatMap(one => { const key = one.kind === 'standing' ? known.get(claimOf(one.id)) : undefined; return key === undefined ? [] : [[one.id, key] as const]; })];
};
function byCommit(story: Story): Keyed {
  const own = story.records.flatMap(one => {
    const sha = one.kind === 'revision' || one.kind === 'scan' ? one.label : textOf(one, 'commit');
    return sha ? [[one.id, `commit:${one.assetId ?? ''}/${sha}`] as const] : [];
  });
  const scans = new Map(own);
  return withAnswers(story, [...own, ...passedOn(story.edges, 'made_from', scans, true), ...passedOn(story.edges, 'found', scans), ...passedOn(story.edges, 'listed', scans)]);
}
function byComponent(story: Story): Keyed {
  const own = story.records.flatMap(one => (one.kind === 'dependency' || one.kind === 'part' ? [[one.id, `component:${textOf(one, 'ecosystem') ?? ''}/${textOf(one, 'name') ?? one.label}`] as const] : []));
  return [...own, ...passedOn(story.edges, 'about', new Map(own), true)];
}
const KEYED_BY: Readonly<Record<GroupBy, (story: Story) => Keyed>> = Object.freeze({
  asset: (story: Story) => story.records.flatMap(one => (one.assetId ? [[one.id, `asset:${one.assetId}`] as const] : [])), commit: byCommit, component: byComponent,
  claim: (story: Story) => withAnswers(story, story.records.flatMap(one => (one.kind === 'claim' ? [[one.id, one.id] as const] : [])))
});

/* What is there to be asked for, and stands in the way of what a reader came for until then. */
const HEAPS: Telling['heaps'] = Object.freeze({
  texts: heaped('text', 'earlier text', 'earlier texts'), commits: heaped('commit', 'commit read', 'commits read'), between: heaped('scan', 'scan in between that says the same', 'scans in between that say the same'),
  untouched: heaped('result', 'result that does not name it', 'results that do not name it'), replaced: heaped('result', 'result that another took the place of', 'results that another took the place of'),
  answers: heaped('answer', 'earlier answer', 'earlier answers'), past: heaped('answer', 'answer about a replaced result', 'answers about replaced results'), events: heaped('event', 'recorded event', 'recorded events')
});
/* The scans of a finding that say what the scan before and the scan after them say. */
function between(story: Story): ReadonlySet<string> {
  const scans = story.records.filter(one => one.kind === 'scan').sort((a, b) => (a.at ?? '').localeCompare(b.at ?? ''));
  return new Set(scans.filter((one, at) => { const [before, after] = [scans[at - 1], scans[at + 1]]; return before && after && [before, after].every(({ facts }) => facts.hasIt === one.facts.hasIt); }).map(one => one.id));
}
function heapsOf(story: Story): ReadonlyMap<string, string> {
  if (story.of === 'claim') return new Map(story.records.filter(one => one.kind === 'event').map(one => [one.id, 'events']));
  const same = story.of === 'finding' ? between(story) : new Set<string>(), over = new Set(story.records.filter(one => one.kind === 'claim' && one.state === 'replaced').map(one => one.id));
  const heapOf = (one: InvestigationRecord): string | null => {
    if (one.kind === 'claim') { if (over.has(one.id)) return 'replaced'; return story.of === 'advisory' && !isTouched(one) ? 'untouched' : null; }
    if (one.kind === 'standing') { const claim = claimOf(one.id); if (over.has(claim)) return 'past'; return story.answers.get(claim)?.at(-1)?.id === one.id ? null : `answers.${keyOf(claim)}`; }
    if (one.kind === 'scan') return same.has(one.id) ? 'between' : null;
    return ({ text: 'texts', revision: 'commits', event: 'events' } as Partial<Record<Kind, string>>)[one.kind] ?? null;
  };
  return new Map(story.records.flatMap(one => { const heap = heapOf(one); return heap === null ? [] : [[one.id, heap] as const]; }));
}

/*
 * How a story is told in groups: by repository unless another way is asked for. Of repositories the first is open, the
 * one whose results the advisory put in doubt if there is one; groups of another kind were asked for to be looked over.
 */
export function tellingOf(story: Story, by: GroupBy = 'asset'): Telling {
  const groupOf = new Map(KEYED_BY[by](story)), records = new Map(story.records.map(one => [one.id, one]));
  const wordsOf = (key: string, first: InvestigationRecord): GroupWords => {
    const rest = keyOf(key);
    if (by === 'asset') return { label: story.names.get(rest) ?? 'A repository', icon: 'repository', kind: 'repository' };
    if (by === 'commit') return { label: `Commit ${shortCommit(rest.slice(rest.indexOf('/') + 1))}`, icon: 'commit', kind: 'scan' };
    return by === 'component' ? { label: rest.slice(rest.indexOf('/') + 1), icon: 'version', kind: 'version' } : { label: first.label, icon: 'result', kind: LANE_OF[first.kind](first, story.of) };
  };
  const groups = new Map<string, GroupWords>();
  const firsts = [...(by === 'asset' ? story.records.filter(one => one.kind === 'repository') : []), ...[...groupOf.keys()].flatMap(id => records.get(id) ?? [])];
  firsts.forEach(one => { const key = groupOf.get(one.id); if (key !== undefined && !groups.has(key)) groups.set(key, wordsOf(key, one)); });
  const unknown = new Map<string, number>();
  if (by === 'asset') story.unknown.forEach(({ assetId }) => { if (assetId) unknown.set(`asset:${assetId}`, (unknown.get(`asset:${assetId}`) ?? 0) + 1); });
  return { groups, groupOf, heaps: HEAPS, heapOf: heapsOf(story), isOpen: (_key, nth) => by === 'asset' && nth === 0, unknown };
}

const GROUP_WORDS: Readonly<Record<GroupBy, string>> = Object.freeze({ asset: 'Repository', commit: 'Commit', component: 'Package', claim: 'Result' });
/* The ways that this story can be told in groups: each that parts it in two at least. Of one repository the first way is none. */
export const groupingsOf = (story: Story): readonly { readonly value: GroupBy; readonly label: string }[] =>
  GROUPINGS.filter(by => by === 'asset' || distinct(KEYED_BY[by](story).map(([, key]) => key)) > 1).map(value => ({ value, label: value === 'asset' && story.names.size < MANY ? 'Nothing' : GROUP_WORDS[value] }));

/* ---- What a record is worth ---- */

/* How each kind is known: whose word it is, and what nobody has seen or checked. */
const ADVISED: Readonly<Record<string, string>> = Object.freeze({
  in_feed: 'The advisory feed says so now. It says which versions have the fault, and not whether the fault can be reached in what is built here.',
  not_in_feed: 'Records of this workspace name it. What it says, and whose word that is, is not known here.'
});
/* Who signed it, and whether that signature counts, is known here; that what it states is so is not. */
const COUNTS: Readonly<Record<string, string>> = Object.freeze({ trusted: 'and that signature counts', unsaid: 'and whether that signature counts is not known' });
const signedText = ({ signer, signature }: InvestigationRecord['facts']): string | null =>
  (typeof signer === 'string' ? `${signer} signed it, ${COUNTS[String(signature)] ?? 'and that signature does not count now'}. What it states was not checked here.` : null);
const KNOWN_BY: Readonly<Record<Kind, (one: InvestigationRecord) => string>> = Object.freeze({
  advisory: (one: InvestigationRecord) => ADVISED[one.state ?? ''] ?? 'This workspace was told so before. Whether the feed as it is now says the same is not told here.',
  text: () => 'This workspace was told so then, and the text was kept.',
  dependency: ({ facts }: InvestigationRecord) => (facts.match === 'possible' ? 'A scan listed this version. Whether the advisory\'s range names it could not be told. Nobody has seen it deployed.' : 'A scan listed this version, and the advisory\'s range names it. Nobody has seen it deployed.'),
  part: () => 'A record states that the build has it. That is its author\'s word, and nothing of it was checked here.',
  repository: ({ facts }: InvestigationRecord) => (facts.access === false ? 'It was recorded while this workspace could read it. It cannot now.' : 'GitHub lists it for this workspace.'),
  revision: () => 'A scan read this commit. The code itself is not kept.',
  scan: ({ facts }: InvestigationRecord) => (facts.coverage === 'complete' ? 'The scan finished, and read all that it set out to read.' : 'The scan finished, and read a part of the code. It says nothing of the rest.'),
  finding: ({ facts }: InvestigationRecord) => `The engine found it in the code${typeof facts.verdict === 'string' ? ` and calls it ${verdictLabel(facts.verdict).toLowerCase()}` : ''}. Whether it was ever used against you is not known here.`,
  place: () => 'The engine followed the data through this line. The code itself is not kept.',
  decision: () => 'A member decided this. It says what is to be done about the finding, and not whether the finding is right.',
  record: ({ facts }: InvestigationRecord) => signedText(facts) ?? 'Somebody added it by hand. It is its author\'s word, and nothing of it was checked here.',
  claim: ({ facts }: InvestigationRecord) => (facts.stated === true ? `A record states it. ${signedText(facts) ?? 'Nobody checked it here.'}` : 'The service checked it, against the scan that it is made from.'),
  standing: () => 'The service works this out from what has changed under the result, and answers anew each time something does.',
  event: () => 'The activity of this workspace has it, written when it happened.'
});
const recordOf = (story: Story, id: string): InvestigationRecord | undefined => story.records.find(one => one.id === id);
export const knownBy = (story: Story, id: string): string => { const one = recordOf(story, id); return one ? KNOWN_BY[one.kind](one) : ''; };
/* Which part of what is not known is about which kind of record, where it is about no repository by name. */
const GAP_ABOUT: Readonly<Partial<Record<Kind, string>>> = Object.freeze({ advisory: 'advisory', dependency: 'deployed', part: 'deployed', claim: 'claims', standing: 'claims', finding: 'findings', place: 'places' });
/* What is not known that has to do with one record: with its kind, or with the whole of its repository. */
export function unknownOf(story: Story, id: string): readonly string[] {
  const one = recordOf(story, id);
  if (!one) return [];
  const isIts = ({ part, assetId }: Gap): boolean => (assetId === null || assetId === one.assetId) && (part === GAP_ABOUT[one.kind] || (one.kind === 'repository' && assetId !== null));
  return story.unknown.filter(isIts).map(gapText);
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
/* What a result came to, how it stands and since when, why that is, and what took whose place. */
function resultText(story: Story, when: When): readonly Part[] {
  const { root } = story, answers = story.answers.get(root.id) ?? [], because = answers.at(-1)?.facts.because, since = textOf(root, 'since');
  const placed = story.edges.filter(edge => edge.relation === 'replaced_by'), older = placed.filter(edge => edge.target === root.id).length;
  const stands = withinText(verdictOf(root.facts, root.state, wordOf(root.facts)).label);
  return [
    `${cameText(root)}.`, `Now: ${stands}${since ? `, since ${when(since)}` : ''}${typeof because === 'string' && because ? `. The reason: ${reasonsText(because)}` : ''}.`,
    answers.length > 1 && `${isCut(story, 'standings') ? 'At least ' : ''}${answers.length} answers were given about it.`,
    placed.some(edge => edge.source === root.id) && 'A newer check has taken its place.', older > 0 && `It took the place of ${many(older, 'earlier result', 'earlier results')} of the same check.`
  ];
}
/* What the question comes to now, in sentences: what a reader asks first, before any of it is opened. */
const COMES_TO: Readonly<Record<Question['of'], (story: Story, when: When) => readonly Part[]>> = Object.freeze({
  advisory: (story: Story, when: When) => [...namedText(story, when), ...doubtText(story)], finding: foundText, claim: resultText
});
export const answerText = (story: Story, when: When): string => COMES_TO[story.of](story, when).filter(Boolean).join(' ');
