/*
 * One question about the workspace's records, followed from an advisory, a finding or an earlier result, as the plane
 * answers it (GET /api/code-security/v1/investigation, nv_authority_pg::investigation): an `nv.investigation/1` document
 * of records, how they are joined, the bound each part was read to, and what is not known. No DOM here.
 *
 * Read strictly: a kind, a relation, a state or a fact that the plane does not write makes the whole answer unreadable,
 * so nothing is concluded from half an answer. The words for all of it stand below the reader. A relation says how two
 * records are joined, and an advisory names a version: neither says that a fault can be reached.
 */
import { actorLabel, decisionLabel, reasonLabel, stageLabel } from '../activity/activity-model.ts';
import type { Actor, Decision } from '../activity/activity-model.ts';
import { LAYER_LABELS, OUTCOMES, STANDINGS, STATES as CLAIM_STATES, isNoneNamed } from '../code-security/assurance-model.ts';
import type { Layer } from '../code-security/assurance-model.ts';
import { ENDED, SEVERITIES as ADVISORY_SEVERITIES, UNSURE } from '../code-security/known-model.ts';
import { SEVERITIES, categoryLabel, isRecord, isText, oneOf, verdictLabel } from '../code-security/scan-model.ts';
import { DISPOSITIONS, EVIDENCE_KINDS, RESOLVED_STATES, STEP_ROLES, TRENDS, blockerText, instantOrNull, isInstant, kindSentence, resolvedLabel, roleLabel, statusLabel, trendLabel } from '../code-security/standing-model.ts';
import { nameFor, readable } from './record-text.ts';
import { BASES, VIEW, all, readBound } from './relationships-model.ts';
import type { Basis, Bound, Evidence, Fact, RelationWords } from './relationships-model.ts';

export const SCHEMA = 'nv.investigation/1';
/* A `text` is what the workspace was told that the advisory says before it was told what it says now. */
export const KINDS = Object.freeze(['advisory', 'text', 'dependency', 'part', 'repository', 'revision', 'scan', 'finding', 'place', 'decision', 'record', 'claim', 'standing', 'event'] as const);
export type Kind = (typeof KINDS)[number];

/* ---- Where a question starts ---- */

export type Question =
  | { readonly of: 'advisory'; readonly id: string }
  | { readonly of: 'finding'; readonly assetId: string; readonly findingId: string }
  | { readonly of: 'claim'; readonly assetId: string; readonly claimId: string };
/* An advisory's id as its feed writes one, and as the route takes it: "GHSA-synt-hetc-node" and "CVE-2026-0000001" match; "GH", "1-a" and "a b" do not.
   https://regex101.com/?flavor=javascript&regex=%5E%5BA-Za-z%5D%5BA-Za-z0-9._-%5D%7B2%2C63%7D%24&testString=GHSA-synt-hetc-node%0ACVE-2026-0000001%0AGH%0Aa%20b */
const ADVISORY = /^[A-Za-z][A-Za-z0-9._-]{2,63}$/;
export const isAdvisoryId = (value: string): boolean => ADVISORY.test(value);
/* The letters before an id's first dash, which every feed writes in capitals: of "cve-2026-1" and "ghsa-ab12-cd34-ef56" they are "cve" and "ghsa".
   https://regex101.com/?flavor=javascript&flags=i&regex=%5E%5Ba-z%5D%2B(%3F%3D-)&testString=cve-2026-1%0Aghsa-ab12-cd34-ef56%0Anodash */
const PREFIX = /^[a-z]+(?=-)/i;
/* An id as a person types it, or null when it is none. */
export function advisoryTyped(typed: string): string | null {
  const id = typed.trim().replace(PREFIX, letters => letters.toUpperCase());
  return isAdvisoryId(id) ? id : null;
}
const PATH = '/api/code-security/v1/investigation';
/* The question's address; `repo` asks it of one repository alone. */
export function investigationPath(question: Question, repo: string | null): string {
  if (question.of === 'advisory') return `${PATH}?${new URLSearchParams({ advisory: question.id, ...(repo && { assetId: repo }) }).toString()}`;
  return `${PATH}?${new URLSearchParams({ assetId: question.assetId, ...(question.of === 'finding' ? { findingId: question.findingId } : { claimId: question.claimId }) }).toString()}`;
}

/* ---- What the plane writes ---- */

export const RELATION_NAMES = Object.freeze([
  'names', 'may_name', 'goes_by', 'said_before', 'states', 'scanned_by', 'read', 'listed', 'found', 'cites', 'about', 'decided', 'shown_by', 'then', 'claimed', 'made_from', 'part_of', 'rests_on', 'became',
  'because', 'followed_by', 'replaced_by', 'recorded_with'
] as const);
export type Relation = (typeof RELATION_NAMES)[number];
/* The states of each kind; a kind with none has no state. */
export const STATES: Readonly<Record<Kind, readonly string[]>> = Object.freeze({
  advisory: ['in_feed', 'told_before', 'not_in_feed', 'withdrawn'], text: ['stated', 'withdrawn'], dependency: ['affected', 'possible', 'ended'], part: [], repository: ['listed', 'removed'], revision: [], scan: ['succeeded'],
  finding: [...DISPOSITIONS, ...RESOLVED_STATES], place: [], decision: DISPOSITIONS, record: [], claim: [...CLAIM_STATES, 'unasked'], standing: CLAIM_STATES, event: ['allow', 'deny', 'record']
});
/* What the records are narrowed by, `kind:state`: a version by the match, a finding by where it stands, an earlier result by whether it can be relied on, as Assurance counts it. */
export const NARROWED_BY: readonly string[] = Object.freeze([
  ...STATES.dependency.map(state => `dependency:${state}`), ...STATES.finding.map(state => `finding:${state}`), ...STANDINGS.map(standing => `claim:${standing}`)
]);
/* An advisory's severity is its database's; a finding's is the engine's. */
const SEVERITIES_OF: Readonly<Partial<Record<Kind, readonly string[]>>> = Object.freeze({ advisory: ADVISORY_SEVERITIES, text: ADVISORY_SEVERITIES, finding: SEVERITIES });
/* What is of no repository. */
const OF_NONE: ReadonlySet<Kind> = new Set(['advisory', 'text']);

export interface InvestigationRecord {
  readonly id: string; readonly kind: Kind; readonly label: string; readonly state: string | null; readonly severity: string | null;
  /* When it came to be, and when it ended or another took its place; null where its record does not say, or it stands. */
  readonly at: string | null; readonly until: string | null;
  /* The repository it is of; null for an advisory and what it said, which are of none. */
  readonly assetId: string | null;
  readonly facts: Readonly<Record<string, Fact>>;
}
export interface InvestigationEdge {
  readonly id: string; readonly source: string; readonly target: string; readonly relation: Relation; readonly basis: Basis; readonly evidence: Evidence;
  readonly rule: string | null; readonly at: string | null; readonly until: string | null;
}
export interface Gap { readonly part: string; readonly reason: string; readonly assetId: string | null }
export interface Investigation {
  /* The record it starts at. */
  readonly root: string;
  readonly asOf: string;
  readonly nodes: readonly InvestigationRecord[]; readonly edges: readonly InvestigationEdge[]; readonly limits: readonly Bound[]; readonly unknown: readonly Gap[];
}

/* ---- Reading ---- */

/* The facts whose value something is concluded from: any other value than these is not read. */
const CONCLUSIVE: Readonly<Record<string, readonly string[]>> = Object.freeze({ outcome: OUTCOMES, touched: ['now', 'before', 'unsaid', 'never'], match: ['affected', 'possible'] });
const TYPES: Readonly<Record<FactType, (value: unknown) => boolean>> = Object.freeze({
  text: (value: unknown) => typeof value === 'string', time: isInstant, count: (value: unknown) => Number.isSafeInteger(value), flag: (value: unknown) => typeof value === 'boolean'
});
const isFact = ([name, value]: readonly [string, unknown]): boolean => {
  const words = Object.hasOwn(FACTS, name) ? FACTS[name] : undefined;
  return words !== undefined && TYPES[words.type](value) && (!Object.hasOwn(CONCLUSIVE, name) || oneOf(CONCLUSIVE[name] ?? [], value));
};

function readNode(one: unknown): InvestigationRecord | null {
  if (!isRecord(one) || !isRecord(one.facts) || !oneOf(KINDS, one.kind)) return null;
  const { id, kind, label, state, severity, at, until, assetId } = one;
  if (!isText(id) || !id.startsWith(`${kind}:`) || typeof label !== 'string' || !instantOrNull(at) || !instantOrNull(until)) return null;
  if (STATES[kind].length ? !oneOf(STATES[kind], state) : state !== null) return null;
  if (severity !== null && !oneOf(SEVERITIES_OF[kind] ?? [], severity)) return null;
  if (OF_NONE.has(kind) ? assetId !== null : !isText(assetId)) return null;
  const facts = Object.entries(one.facts);
  if (!facts.every(isFact)) return null;
  /* What it came to and whose word that is are what is said of a result. */
  if (kind === 'claim' && !(isText(one.facts.outcome) && typeof one.facts.stated === 'boolean')) return null;
  const said = facts.map(([name, value]) => [name, typeof value === 'string' ? readable(value) : value]);
  return { id, kind, label: nameFor(label), state: state as string | null, severity, at, until, assetId: assetId as string | null, facts: Object.fromEntries(said) as Record<string, Fact> };
}

/* An inferred relation states its rule; one that a record holds has none. */
function readEdge(one: unknown): InvestigationEdge | null {
  if (!isRecord(one) || !isRecord(one.evidence)) return null;
  const { id, source, target, relation, basis, rule, at, until } = one;
  const { record, key, path } = one.evidence;
  if (!isText(id) || !isText(source) || !isText(target) || !oneOf(RELATION_NAMES, relation) || !oneOf(BASES, basis) || !instantOrNull(at) || !instantOrNull(until)) return null;
  if (!isText(record) || !isText(key) || !isText(path) || !path.startsWith('/api/')) return null;
  if (basis === 'inferred' ? !isText(rule) : rule !== null) return null;
  return { id, source, target, relation, basis, evidence: { record, key, path }, rule: isText(rule) ? rule : null, at, until };
}

const readGap = (one: unknown): Gap | null => (isRecord(one) && isText(one.part) && isText(one.reason) && (one.assetId === null || isText(one.assetId))
  ? { part: one.part, reason: one.reason, assetId: one.assetId } : null);

/* What a question may start at. */
const STARTS: readonly Kind[] = Object.freeze(['advisory', 'finding', 'claim']);
/* The document, or null when any part of it is not what the plane writes: another schema or view, a record or a relation twice, one end that is not here, or a start that no question has. */
export function readInvestigation(body: unknown): Investigation | null {
  if (!isRecord(body) || body.schema !== SCHEMA || body.view !== VIEW || !isText(body.root) || !isInstant(body.asOf)) return null;
  const { root, asOf } = body;
  const [nodes, edges, limits, unknown] = [all(body.nodes, readNode), all(body.edges, readEdge), all(body.limits, readBound), all(body.unknown, readGap)];
  if (!nodes || !edges || !limits || !unknown) return null;
  const ids = new Set(nodes.map(one => one.id));
  if (ids.size !== nodes.length || new Set(edges.map(one => one.id)).size !== edges.length || !edges.every(one => ids.has(one.source) && ids.has(one.target))) return null;
  return oneOf(STARTS, nodes.find(one => one.id === root)?.kind) ? { root, asOf, nodes, edges, limits, unknown } : null;
}

/* ---- What a record says, in words ---- */

const spaced = (code: string): string => code.replaceAll('_', ' ');
const own = <T,>(table: Readonly<Record<string, T>>, key: string): T | undefined => (Object.hasOwn(table, key) ? table[key] : undefined);
const from = (table: Readonly<Record<string, string>>) => (code: string): string => own(table, code) ?? spaced(code);
/* A code that another page has words for, where it is one of those it knows. */
const known = <T extends string>(values: readonly T[], say: (value: T) => string) => (code: string): string => (oneOf(values, code) ? say(code) : spaced(code));

const KIND_WORDS: Readonly<Record<Kind, readonly [string, string]>> = Object.freeze({
  advisory: ['Advisory', 'Advisories'], text: ['Earlier text', 'Earlier texts'], dependency: ['Version', 'Versions'], part: ['Part of a build', 'Parts of a build'], repository: ['Repository', 'Repositories'],
  revision: ['Commit', 'Commits'], scan: ['Scan', 'Scans'], finding: ['Finding', 'Findings'], place: ['Place in the code', 'Places in the code'], decision: ['Decision', 'Decisions'],
  record: ['Qualification record', 'Qualification records'], claim: ['Earlier result', 'Earlier results'], standing: ['Answer', 'Answers'], event: ['Recorded event', 'Recorded events']
});
export const kindLabel = (kind: Kind, count = 1): string => KIND_WORDS[kind][count === 1 ? 0 : 1];

/* A state in a word or two. That of an earlier result, and of an answer about one, also goes by what it came to: assurance-model.ts says those. */
const STATE_WORDS: Readonly<Partial<Record<Kind, (state: string) => string>>> = Object.freeze({
  advisory: from({ in_feed: 'In the feed', told_before: 'As told before', not_in_feed: 'Not known from the feed', withdrawn: 'Withdrawn' }),
  text: from({ stated: 'Stated', withdrawn: 'Withdrawn' }),
  dependency: from({ affected: 'Affected', possible: 'May be affected', ended: 'No longer so' }),
  repository: from({ listed: 'Listed by GitHub', removed: 'No longer listed by GitHub' }),
  scan: from({ succeeded: 'Finished' }),
  finding: (state: string) => known(DISPOSITIONS, statusLabel)(oneOf(RESOLVED_STATES, state) ? resolvedLabel(state) : state),
  decision: (state: string) => (state === 'open' ? 'Reopened' : known(DISPOSITIONS, statusLabel)(state)),
  event: known<Decision>(['allow', 'deny', 'record'], decisionLabel)
});
export const stateLabel = (kind: Kind, state: string): string => STATE_WORDS[kind]?.(state) ?? spaced(state);

/* Why an earlier result came to stand as it did, by the codes of its reasons; Assurance says each with what it is about. */
export const REASONS: Readonly<Record<string, string>> = Object.freeze({
  access_ended: 'the workspace may not read the repository', advisory_affects: 'an advisory names a version it rests on', component_changed: 'a part it rests on is at another version in another record',
  revision_moved: 'the branch has moved on', engine_changed: 'other rules are in force than it was checked by', policy_revoked: 'the policy it was made under was taken back',
  signature_uncounted: 'the signature it was taken by does not count now', advisory_gone: 'no advisory names these versions any more', aged: 'it was to be relied on only until then', push_told: 'a push says that the branch has moved on',
  branch_changed: 'the default branch is another', advisory_may_affect: 'an advisory may name a version it rests on', not_observed: 'a part it rests on was not observed',
  rules_unsaid: 'nobody said by which rules the service checks', source_missing: 'there was no feed of advisories', source_unread: 'nobody had compared it with the feed of advisories',
  source_old: 'what the feed of advisories had of what it rests on was more than a week old', not_covered: 'the feed of advisories does not cover what it rests on'
});
export const reasonsText = (because: string): string => because.split(' ').map(from(REASONS)).join('; ');
const asSentence = (said: string): string => `${said.slice(0, 1).toUpperCase()}${said.slice(1)}`;

export type FactType = 'text' | 'time' | 'count' | 'flag';
export interface FactWords {
  readonly label: string; readonly type: FactType;
  /* A path, a version or a key is drawn as code. */
  readonly as?: 'code';
  readonly say?: (value: string) => string;
  /* Said among a record's identifiers instead. */
  readonly names?: true;
}
const text = (label: string, say?: (value: string) => string): FactWords => ({ label, type: 'text', ...(say && { say }) });
const code = (label: string): FactWords => ({ label, type: 'text', as: 'code' });
const count = (label: string, say?: (value: string) => string): FactWords => ({ label, type: 'count', ...(say && { say }) });
const time = (label: string): FactWords => ({ label, type: 'time' });
const flag = (label: string): FactWords => ({ label, type: 'flag' });
const identifier = (label: string): FactWords => ({ label, type: 'text', names: true });
/* Every fact the plane writes, in the order they are read: what it is, then how it is known, then when. */
export const FACTS: Readonly<Record<string, FactWords>> = Object.freeze({
  summary: text('Summary'), aliases: text('Also known as'),
  claim: text('About the result'), outcome: text('It came to', from({ pass: 'Passed', fail: 'Failed', unknown: 'Could not say' })), because: text('Why', codes => asSentence(reasonsText(codes))),
  why: text('Why it matters'), fix: text('What to do'), scope: text('What it covers'),
  touched: text('This advisory', from({
    now: 'One of its reasons now names it', before: 'One of its reasons before named it', never: 'Not named in any of its reasons',
    unsaid: 'No reason names it. It is about all packages at once, so it does not tell them apart.'
  })),
  namesIt: flag('Names the advisory'), restsOn: text('Rests on'),
  name: code('Package'), version: code('Version'), layer: text('Where it was seen', known<Layer>(['declared', 'resolved', 'installed', 'deployed'], layer => LAYER_LABELS[layer])), ecosystem: text('Ecosystem'),
  match: text('The advisory', from({ affected: 'Names this version', possible: 'May name this version' })), uncertain: text('Why that is not certain', from(UNSURE)), fixed: code('Fixed in'),
  source: text('Known from', from({ lock: 'A lockfile', pin: 'An exact version in a manifest', range: 'A version range in a manifest' })), manifest: code('Found in the file'), foundIn: text('Found in'),
  direct: flag('Direct dependency'), dev: flag('Development only'), brought: text('What brought it', from({ inventory: 'A scan listed the package', advisory: 'The advisories changed, and the code did not' })),
  endedReason: text('Why it ended', from(ENDED)),
  category: text('Category', categoryLabel), verdict: text('Confidence', verdictLabel), evidenceKind: text('How it was found', known(EVIDENCE_KINDS, kindSentence)), entry: text('Where input enters'),
  blocker: text('Why it is not confirmed', blockerText), check: text('How to validate it'), cwe: text('Standard'), ruleId: code('Rule'),
  role: text('Step', known(STEP_ROLES, roleLabel)), note: text('What happens there'), path: code('File'), line: count('Line'),
  trend: text('Since the scan before', known(TRENDS, trendLabel)), occurrences: count('Found in', value => `${value} ${value === '1' ? 'scan' : 'scans'}`), lastSeen: time('Last seen'),
  hasIt: flag('Has the finding'), findingCount: count('Findings'), coverage: text('Coverage', from({ complete: 'The whole commit was read', incomplete: 'Part of the commit was read' })),
  alike: flag('Can be compared with the scan before'), trigger: text('Why it was made', from({ person: 'A person asked', push: 'A push', schedule: 'Its schedule', catch_up: 'The branch had moved' })),
  reason: text('Reason'), expiresAt: time('Until'), stage: text('Stage', stageLabel), actor: text('By', known<Actor>(['you', 'member', 'service'], actorLabel)),
  begun: count('Versions named since'), ended: count('Versions no longer so'), recalled: count('Results that require requalification'), restored: count('Results current again'), changed: count('Results answered otherwise'),
  policy: code('Policy'), artifact: code('Build'), byYou: flag('By you'),
  signer: text('Signed by'), signature: text('That signature', from({
    trusted: 'It counts', revoked: 'It does not count: its key was taken back', unlisted: 'It does not count: its key is not named for this repository, or not for its time',
    unsaid: 'Whether it counts is not known: nobody has read which builders are trusted'
  })),
  key: code('Check'), engine: text('Checked by'), engineVersion: text('Its version'), stated: flag('A record\'s word, not checked here'), observedAt: time('Checked'), since: time('As it is now since'),
  freshUntil: time('To be relied on until'), seq: count('Which answer', value => `Number ${value}`),
  modified: time('Last changed'), withdrawnAt: time('Withdrawn'), toldSince: time('Told so here since'), feedName: text('Feed'), feedAsOf: time('Its source read as of'),
  access: flag('May be read by this workspace'), followed: flag('Followed to its scans, findings and results'),
  commit: identifier('Commit'), digest: identifier('Digest')
});
const FLAGS = Object.freeze({ true: 'Yes', false: 'No' } as const);
const NONE_NAMED = 'None was named then, which is no pass by itself: the feed may have left some out';
/* A record's facts in words, in the order above; a flag is said as yes or no. */
export const factsOf = (one: Pick<InvestigationRecord, 'kind' | 'facts'>): readonly (readonly [label: string, value: string, as?: 'time' | 'code'])[] =>
  Object.entries(FACTS).flatMap(([name, words]): (readonly [string, string, ('time' | 'code')?])[] => {
    const value = own(one.facts, name);
    /* An answer says how a result stands; what its check came to is that one's own fact, and beside an answer would read as the answer's. */
    if (value === undefined || words.names || (name === 'outcome' && one.kind === 'standing')) return [];
    if (name === 'outcome' && isNoneNamed(one.facts)) return [[words.label, NONE_NAMED]];
    if (typeof value === 'boolean') return [[words.label, FLAGS[`${value}`]]];
    /* The reason of a recorded event is a code; that of a decision is its author's own words. */
    const say = name === 'reason' && one.kind === 'event' ? reasonLabel : words.say;
    const said = say ? say(String(value)) : String(value);
    if (words.type === 'time') return [[words.label, said, 'time']];
    return [words.as ? [words.label, said, words.as] : [words.label, said]];
  });

/*
 * A relation in words, three ways: from the record it leaves, from the one it reaches, and between their two kinds as a
 * step of a way ("Scan listed the version"). None names the other end, which is always said beside it.
 */
export const RELATIONS: Readonly<Record<Relation, RelationWords>> = Object.freeze({
  names: { out: 'Names', back: 'Named by', step: 'names' },
  may_name: { out: 'May name', back: 'May be named by', step: 'may name' },
  goes_by: { out: 'Goes by the same id as', back: 'Goes by the same id as', step: 'goes by the same id as' },
  said_before: { out: 'Told before as', back: 'Told otherwise since', step: 'was told before as' },
  states: { out: 'States in its files', back: 'Stated in the files of', step: 'states in its files' },
  scanned_by: { out: 'Scanned by', back: 'Scan of', step: 'was scanned by' },
  read: { out: 'Read', back: 'Read by', step: 'read' },
  listed: { out: 'Listed', back: 'Listed by', step: 'listed' },
  found: { out: 'Found', back: 'Found by', step: 'found' },
  cites: { out: 'Cites', back: 'Cited by', step: 'cites' },
  about: { out: 'About', back: 'Subject of', step: 'is about' },
  decided: { out: 'Decided as', back: 'Decision on', step: 'has' },
  shown_by: { out: 'Shown at', back: 'Shows', step: 'is shown at' },
  then: { out: 'Goes on to', back: 'Comes from', step: 'goes on to' },
  claimed: { out: 'Has the check', back: 'A check of', step: 'has' },
  made_from: { out: 'Comes from', back: 'Source of', step: 'comes from' },
  part_of: { out: 'Stated in', back: 'States', step: 'is stated in' },
  rests_on: { out: 'Rests on', back: 'Relied on by', step: 'rests on' },
  became: { out: 'First answer', back: 'First answer about', step: 'was first given' },
  because: { out: 'Because of', back: 'A reason for', step: 'was given because of' },
  followed_by: { out: 'Followed by', back: 'Came after', step: 'was followed by' },
  replaced_by: { out: 'Replaced by', back: 'Took the place of', step: 'was replaced by' },
  recorded_with: { out: 'Recorded with', back: 'Recorded in', step: 'was recorded with' }
});
/* A record of the activity is about its repository otherwise than a finding is about a version. */
const RECORDED_ABOUT: RelationWords = Object.freeze({ out: 'About', back: 'Recorded in', step: 'is about' });
export const relationWords = (relation: Relation, source: Kind): RelationWords => (relation === 'about' && source === 'event' ? RECORDED_ABOUT : RELATIONS[relation]);

/* What is not known, by the part and the reason the plane gives. */
export const GAPS: Readonly<Record<string, string>> = Object.freeze({
  'advisory:as_told_last': 'What an advisory says and how it is rated are told as this workspace was told last. What it was told before is there where that advisory is followed.',
  'advisory:not_in_feed': 'The feed of advisories has told this workspace nothing of it: it does not hold it, or has named nothing here by it. What is told is from records of this workspace that name it.',
  'advisory:of_unnamed_source': 'The feed that stated this did not say where it was from, so it is not told as the word of the feed as it is now. How old it is, and whether it was changed since, is not known here.',
  'advisory:texts_not_kept': 'What this workspace was told of the advisory was not kept from the start, so it may have been told otherwise before the first text that is shown.',
  'advisory:id_only': 'Only the id of it was kept: what it said when it named something here, and whose word that was, is not known any more. What is told is from records of this workspace that name it.',
  'advisory:to_compare': 'This is what this workspace was told last. Something here is still to be compared with the feed as it is now, so whether that one says the same, something else or nothing is not known yet.',
  'advisory:told_before': 'This is what this workspace was told last, and not the word of the feed as it is now. That one says nothing of it here: its source leaves it out, or is not known to have been read whole, or it is about packages that this workspace does not name. Whether it was changed since is not known here.',
  'advisory:others_go_by_it': 'More than one advisory goes by the id that was asked for, and each may name other versions. This is about the one named above. The others are listed beside it, and each leads to a question of its own.',
  'deployed:no_collector': 'What is deployed is seen by nobody here, now or at any other moment.',
  'repositories:not_compared': 'The packages of at least one repository have not been compared with the feed as it is now, or more of them were named than are kept. Whether the advisory names one of those is not known yet: Dependencies says of which repository.',
  'repositories:once_not_looked_for': 'A repository of which only a finding that is gone named it is not looked for, so there may be one that is not told of here.',
  'findings:no_result': 'No scan of it has succeeded, so its findings are not known.',
  'findings:none_names_it': 'No finding of its latest scan names the advisory or is about a version that it names. A new advisory makes no finding by itself, since the code is not read again for it.',
  'claims:none': 'No earlier result of it is known here.',
  'claims:not_asked': 'Something under its earlier results has changed, and they have not been asked about again yet. Until they are, none of them is said to hold.',
  'claims:not_compared': 'The packages of its latest scan have not been compared with the feed as it is now, so whether the advisory names one of them is not known yet.',
  'places:none_named': 'The finding names no file, so there is no place to show.',
  'places:cut_when_kept': 'The way through the code is longer than the steps that were kept.',
  'access:ended': 'The workspace may not read this repository now. What is told of it was recorded before.'
});
export const gapText = (gap: Pick<Gap, 'part' | 'reason'>): string => own(GAPS, `${gap.part}:${gap.reason}`) ?? `The service does not know ${spaced(gap.part)} (${spaced(gap.reason)}).`;

/* What a part that was cut holds, in words. */
export const BOUNDS: Readonly<Record<string, (bound: Bound) => string>> = Object.freeze({
  matches: ({ cap }: Bound) => `the first ${cap} versions that it names, those named now before those named once`,
  texts: ({ cap }: Bound) => `the latest ${cap} texts that it was told in before`,
  repositories: ({ cap }: Bound) => `the first ${cap} repositories`,
  followed: ({ read }: Bound) => `the scans, findings and results of ${read} of its repositories`,
  findings: ({ cap }: Bound) => `at most ${cap} findings of each repository, the gravest first`,
  claims: ({ cap }: Bound) => `at most ${cap} earlier results of each repository, those in doubt first`,
  cited: ({ cap }: Bound) => `at most ${cap} of the advisories that its answers name, those of the latest first`,
  standings: ({ cap }: Bound) => `the latest ${cap} answers about each result`,
  results: ({ cap }: Bound) => `the latest ${cap} scans`,
  decisions: ({ cap }: Bound) => `the latest ${cap} decisions`
});
export const boundText = (bound: Bound): string => own(BOUNDS, bound.part)?.(bound) ?? `${bound.read} ${spaced(bound.part)}`;
