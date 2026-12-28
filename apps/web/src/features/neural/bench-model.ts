/*
 * What Neural's workbench draws, whichever source it is from: a record in words, the groups that records are told in,
 * and which of those are folded. A map, a list and a timeline are drawn from the same of it, so what is folded in one is
 * folded in all. No DOM here, and nothing of where a card stands (map-layout.ts).
 *
 * A group is what the records themselves name: their repository, commit, package, result or site. A heap is of one
 * group, and holds what is there to be asked for and is not what a reader came for: results that a newer check replaced,
 * packages that no advisory names. Either is one card until it is opened, and that card says how many it holds, the
 * gravest that may be said of one of them, and how much is not known.
 */
import type { Gravity, Look, Tone } from '../assets/assets-model.ts';
import type { Basis } from './relationships-model.ts';
import type { NodeFact, WorkspaceEdge } from './workspace-graph.ts';

export type Icon = 'advisory' | 'text' | 'version' | 'part' | 'repository' | 'commit' | 'scan' | 'finding' | 'place' | 'decision' | 'record' | 'result' | 'answer' | 'event' | 'connection' | 'file'
  | 'site' | 'proof' | 'policy' | 'check';

/* A record as every view tells it. */
export interface BenchNode {
  readonly id: string;
  /* The lane it is told in, by which the list has its sections and the map its columns. */
  readonly kind: string;
  /* What it is, in a word and as a drawing. */
  readonly word: string;
  readonly icon: Icon;
  readonly label: string;
  /* What may be said of it now, in a word or two; nothing where there is nothing to say. */
  readonly status: string;
  readonly detail: string;
  readonly look: Look;
  readonly severity: Gravity | null;
  /* Whether it says what can be relied on, which is another thing than a record. */
  readonly isConclusion: boolean;
  /* Whether it is there no more, at the moment that is looked at. */
  readonly isOver: boolean;
  readonly assetId: string | null;
  readonly at: string | null;
  readonly until: string | null;
  /* What its two times are the times of: "First found", "No longer found since". */
  readonly dated: readonly [from: string, until: string];
  readonly facts: readonly NodeFact[];
  readonly ids: readonly (readonly [string, string])[];
  readonly to: string | null;
  /* What became of it between two moments, where two are compared. */
  readonly change?: Change;
  readonly mark?: string;
}

/* ---- What became of a record between two moments ---- */

export type Change = 'changed' | 'began' | 'ended' | 'same' | 'untold';
/* In the order the list tells them: what changed, and then the rest, so that the list holds what the map does. */
const CHANGES: readonly Change[] = Object.freeze(['changed', 'began', 'ended', 'same', 'untold']);
export const CHANGE_WORDS: Readonly<Record<Change, readonly [word: string, about: string]>> = Object.freeze({
  changed: ['Changed', 'There at both moments, with something else to be said of it at the second.'], began: ['Appeared', 'Not there at the first moment, and there at the second.'],
  ended: ['Ended', 'There at the first moment, and no longer at the second.'], same: ['Unchanged', 'There at both moments, with the same to be said of it.'],
  untold: ['Not known', 'How it stood at one of the two moments, or at both, is not told here.']
});
export const CHANGE_LANES: Lanes = Object.freeze({ kinds: CHANGES, label: (change: string) => CHANGE_WORDS[change as Change][0], about: (change: string) => CHANGE_WORDS[change as Change][1] });

/* How grave it would be, by whoever says so: its own severity, or the one that an advisory is rated by. */
export const graveOf = ({ severity, look }: Pick<BenchNode, 'severity' | 'look'>): Gravity | null => severity ?? look.severity ?? null;

/* The severity that stands beside a record's kind: where what is said of it is its severity already, that has the shape for its sign. */
export const besideKind = ({ severity, look }: Pick<BenchNode, 'severity' | 'look'>): Gravity | null => (look.severity ? null : severity);

/* ---- Lanes, and the columns that they stand in on a map ---- */

/* A source's lanes, left to right, and their words. */
export interface Lanes {
  readonly kinds: readonly string[];
  readonly label: (kind: string, count?: number) => string;
  readonly about?: (kind: string) => string;
}
/* A column of the map holds one lane or a few that belong together, so that a whole answer fits a screen. */
export interface Column { readonly label: string; readonly kinds: readonly string[] }

/* ---- Groups ---- */

export const GROUPINGS = Object.freeze(['asset', 'commit', 'component', 'claim'] as const);
export type GroupBy = (typeof GROUPINGS)[number];

export interface GroupWords { readonly label: string; readonly icon: Icon; readonly kind: string }
interface HeapWords { readonly icon: Icon; readonly label: (count: number) => string }
/* At a moment a heap may hold one record alone. */
export const heaped = (icon: Icon, one: string, many: string): HeapWords => ({ icon, label: count => `${count} ${count === 1 ? one : many}` });
/*
 * How a source tells its records in groups: the group each is of, the heap that it is in, and which groups are open
 * before anybody turned one. A heap goes by its name, and by what it is of where a group has several of one name:
 * "answers.5a1b" are those about the result 5a1b.
 */
export interface Telling {
  readonly groups: ReadonlyMap<string, GroupWords>;
  readonly groupOf: ReadonlyMap<string, string>;
  readonly heaps: Readonly<Record<string, HeapWords>>;
  readonly heapOf: ReadonlyMap<string, string>;
  readonly isOpen: (key: string, nth: number, of: number) => boolean;
  /* How much is not known of a group. */
  readonly unknown: ReadonlyMap<string, number>;
}
export type Keyed = readonly (readonly [id: string, key: string])[];
/*
 * What records at one end of a relation are of, given to those at its other end: a finding is of the commit of the scan
 * that found it. One that would be of two is of neither, and a rule gives nothing on: a group says no more than the
 * records do.
 */
export function passedOn(edges: readonly WorkspaceEdge[], relation: string, known: ReadonlyMap<string, string>, isBack = false): Keyed {
  const held = new Map<string, string | null>();
  edges.filter(edge => edge.relation === relation && edge.basis !== 'inferred').forEach(edge => {
    const [from, to] = isBack ? [edge.target, edge.source] : [edge.source, edge.target], key = known.get(from);
    if (key !== undefined) held.set(to, held.has(to) && held.get(to) !== key ? null : key);
  });
  return [...held].flatMap(([id, key]) => (key === null ? [] : [[id, key] as const]));
}
export interface Group {
  readonly key: string;
  readonly isHeap: boolean;
  readonly icon: Icon;
  /* The lane that its card stands in while it is folded. */
  readonly kind: string;
  readonly label: (count: number) => string;
  readonly unknown: number;
  readonly isOpen: boolean;
}
export interface Groups {
  /* Those that can be folded, the groups in the order they stand and then the heaps. */
  readonly all: ReadonlyMap<string, Group>;
  /* Every group that has a record, one of a single record too, in the order they stand. */
  readonly order: readonly string[];
  /* The group of each record, and the heap of each that is in one. */
  readonly groupOf: ReadonlyMap<string, string>;
  readonly heapOf: ReadonlyMap<string, string>;
}
export const NO_GROUPS: Groups = Object.freeze({ all: new Map(), order: Object.freeze([]), groupOf: new Map(), heapOf: new Map() });

const tally = <T,>(list: readonly T[], keyOf: (one: T) => string | undefined): ReadonlyMap<string, readonly T[]> => {
  const held = new Map<string, T[]>();
  list.forEach(one => { const key = keyOf(one), own = key === undefined ? undefined : held.get(key); if (own) own.push(one); else if (key !== undefined) held.set(key, [one]); });
  return held;
};
/* A heap is of one group: "replaced@asset:5a1b". */
export const heapKey = (name: string, group: string | undefined): string => `${name}@${group ?? ''}`;
/* Where the name of a heap ends in its key: at the dot of "answers.5a1b@asset:9", and at the sign of "replaced@asset:9".
   https://regex101.com/?flavor=javascript&regex=%5B.%40%5D&testString=answers.5a1b%40asset%3A9%0Areplaced%40asset%3A9 */
const NAME_END = /[.@]/;

/*
 * The groups of these records. One group alone parts nothing, and neither does a group or a heap of one record: those
 * are told as the records they are.
 */
export function groupsOf(nodes: readonly Pick<BenchNode, 'id' | 'kind'>[], telling: Telling): Groups {
  const members = tally(nodes, one => telling.groupOf.get(one.id));
  const heaps = tally(nodes, one => { const name = telling.heapOf.get(one.id); return name === undefined ? undefined : heapKey(name, telling.groupOf.get(one.id)); });
  const held = [...telling.groups].filter(([key]) => members.has(key)), all = new Map<string, Group>();
  held.forEach(([key, { label, icon, kind }], nth) => {
    if (held.length > 1 && (members.get(key)?.length ?? 0) > 1) all.set(key, { key, isHeap: false, icon, kind, label: () => label, unknown: telling.unknown.get(key) ?? 0, isOpen: telling.isOpen(key, nth, held.length) });
  });
  const heapOf = new Map<string, string>();
  heaps.forEach((those, key) => {
    const words = telling.heaps[key.slice(0, key.search(NAME_END))];
    if (!words || those.length <= 1) return;
    all.set(key, { key, isHeap: true, icon: words.icon, kind: those[0]?.kind ?? '', label: words.label, unknown: 0, isOpen: false });
    those.forEach(one => heapOf.set(one.id, key));
  });
  return { all, order: held.map(([key]) => key), heapOf, groupOf: new Map(nodes.flatMap(one => { const key = telling.groupOf.get(one.id); return key === undefined ? [] : [[one.id, key] as const]; })) };
}

/* ---- What is folded ---- */

/* From how a source folds by itself, or from all or none of them folded, those that were turned the other way since. */
export interface Folds { readonly from: 'usual' | 'all' | 'none'; readonly turned: readonly string[] }
export const USUAL_FOLDS: Folds = Object.freeze({ from: 'usual', turned: Object.freeze([]) });
/* The most that are kept as turned: an address holds them. The first turned is given up for the last. */
export const TURNED_MAX = 24;

export function isFolded(group: Group, { from, turned }: Folds): boolean {
  const usual = from === 'usual' ? !group.isOpen : from === 'all';
  return turned.includes(group.key) ? !usual : usual;
}
export const turned = (folds: Folds, key: string): Folds => ({
  ...folds, turned: folds.turned.includes(key) ? folds.turned.filter(one => one !== key) : [...folds.turned, key].slice(-TURNED_MAX)
});
const holdersOf = (id: string, { all, groupOf, heapOf }: Groups): readonly Group[] => [groupOf.get(id), heapOf.get(id)].flatMap(key => all.get(key ?? '') ?? []);
/* With what holds these records open, so that each of them is in sight. */
export const opened = (folds: Folds, groups: Groups, ids: readonly string[]): Folds =>
  [...new Set(ids.flatMap(id => holdersOf(id, groups)))].filter(one => isFolded(one, folds)).reduce((now, one) => turned(now, one.key), folds);
/* What stands for a record: itself, or the group or the heap that it is folded into. */
export const standsFor = (id: string, groups: Groups, folds: Folds): string => holdersOf(id, groups).find(one => isFolded(one, folds))?.key ?? id;

/* ---- What a folded group says of what it holds ---- */

/* The gravest first; how grave a thing would be stands beside the state that asks as much of a reader. */
const BY_RANK: readonly Tone[] = Object.freeze(['critical', 'serious', 'warning', 'pending', 'info', 'neutral', 'good']);
const GRAVE_AS: Readonly<Record<Gravity, Tone>> = Object.freeze({ critical: 'critical', serious: 'serious', high: 'serious', warning: 'warning', moderate: 'warning', medium: 'warning', low: 'info', none: 'neutral' });
const rankOf = (one: BenchNode): number => { const grave = graveOf(one); return BY_RANK.indexOf(grave === null ? one.look.tone : GRAVE_AS[grave]); };
export interface Gist { readonly look: Look; readonly severity: Gravity | null; readonly said: string }
/*
 * The gravest that may be said of some records, and of how many of them. What is over is not grave any more, and is said
 * only where there is nothing else; what has a word of its own is told by it, and never by a number that sums up.
 */
export function gistOf(nodes: readonly BenchNode[]): Gist | null {
  const said = nodes.filter(one => one.status), now = said.filter(one => !one.isOver), those = now.length ? now : said;
  const [worst] = [...those].sort((a, b) => rankOf(a) - rankOf(b));
  if (!worst) return null;
  const alike = those.filter(one => one.status === worst.status && graveOf(one) === graveOf(worst) && one.look.tone === worst.look.tone).length;
  return { look: worst.look, severity: graveOf(worst), said: `${worst.status}${alike > 1 ? ` ×${alike}` : ''}` };
}
/* ---- Moments ---- */

/* An instant at which something changed: in words, and how many records began and how many ended then. */
export interface Step { readonly at: string; readonly said: string; readonly came: number; readonly went: number }
/* The instants at which something changed, with the one that is looked at where it is none of them. */
export function momentsWith(steps: readonly Step[], at: string | null): readonly Step[] {
  if (at === null || steps.some(one => one.at === at)) return steps;
  const [before, after] = [steps.some(one => one.at < at), steps.some(one => one.at > at)], beside = before ? 'after the last change' : 'before the first change';
  return [...steps, { at, said: before && after ? 'between two changes' : beside, came: 0, went: 0 }].sort((a, b) => a.at.localeCompare(b.at));
}
/* The two moments of a comparison, the earlier first: where only one is named the other is now. */
export const bothMoments = (now: string, at: string | null, against: string): readonly [string, string] => {
  const other = at ?? now;
  return against < other ? [against, other] : [other, against];
};
/* A record as it began, ended or came to be told otherwise, at an instant. */
export interface Happening<N extends BenchNode = BenchNode> { readonly at: string; readonly node: N; readonly change: Change }

/* How many of these records came, went and are other than they were, in that order; a kind of change that there is none of is left out. */
export const changesOf = (nodes: readonly BenchNode[]): readonly (readonly [Change, number])[] =>
  (['began', 'changed', 'ended', 'untold'] as const).map(change => [change, nodes.filter(one => one.change === change).length] as const).filter(([, count]) => count > 0);

/* ---- Lines between what stands on the map ---- */

/* The relations between two that stand on the map, drawn as one line: of a folded group those of all that it holds. */
export interface Joined { readonly key: string; readonly source: string; readonly target: string; readonly basis: Basis; readonly edges: readonly WorkspaceEdge[] }
const basisOf = (edges: readonly WorkspaceEdge[]): Basis => {
  const recorded = edges.filter(one => one.basis !== 'inferred');
  if (!recorded.length) return 'inferred';
  return recorded.every(one => one.basis === 'verified') ? 'verified' : 'observed';
};
/* What joins two records of one folded group is inside of it, and no line. One line is as sure as what holds it: observed where any of its relations is. */
export function joinedOf(edges: readonly WorkspaceEdge[], stands: (id: string) => string | null): readonly Joined[] {
  const lines = new Map<string, { readonly source: string; readonly target: string; readonly edges: WorkspaceEdge[] }>();
  edges.forEach(edge => {
    const source = stands(edge.source), target = stands(edge.target);
    if (source === null || target === null || source === target) return;
    const key = `${source}>${target}`, held = lines.get(key);
    if (held) held.edges.push(edge); else lines.set(key, { source, target, edges: [edge] });
  });
  return [...lines].map(([key, one]) => ({ key, ...one, basis: basisOf(one.edges) }));
}
/* What a line is called where it is lit: its one relation, or two of them, or how many it is of. */
const NAMED_MOST = 2;
export function lineWords({ edges }: Pick<Joined, 'edges'>, say: (edge: WorkspaceEdge) => string): string {
  const said = [...new Set(edges.map(say))];
  return said.length > NAMED_MOST ? `${edges.length} relations` : said.join(', ');
}
