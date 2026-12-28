/*
 * The records of Neural's workbench as a list and as a timeline: all that the map holds, in the same groups and the same
 * words, each a button that chooses it. What is folded on the map is folded here. Of a long list the first rows are
 * drawn, and the rest come when they are asked for.
 */
import { useMemo, useState } from 'react';
import type { ReactElement, ReactNode } from 'react';

import { byDay, dayHeading, localDay } from '../activity/activity-model.ts';
import { StatusChip, StatusMark, When } from '../assets/AssetPages.tsx';
import { CHANGE_LANES, CHANGE_WORDS, besideKind, gistOf, isFolded } from './bench-model.ts';
import type { BenchNode, Change, Folds, Group, Groups, Happening, Lanes } from './bench-model.ts';
import { ChangeSign, GraveIcon, RecordIcon, ToolIcon } from './bench-parts.tsx';

/* How many rows a section draws at first, and how many more each time they are asked for. */
export const LIST_ROWS = 200;
const plural = (count: number, one: string, many = `${one}s`): string => `${count} ${count === 1 ? one : many}`;

/* When a record came to be, and until when it was so, where it ended. */
const Lasted = ({ at, until }: Pick<BenchNode, 'at' | 'until'>): ReactElement | null => (at || until ? <>{at ? <When at={at} /> : null}{until ? <> until <When at={until} /></> : null}</> : null);

/* What may be said of a record: in a chip where that is what can be relied on, and as a mark where it is what a record says. How an advisory is rated has the shape of its severity for a sign. */
export function Status({ node: { status, look, isConclusion } }: { readonly node: Pick<BenchNode, 'status' | 'look' | 'isConclusion'> }): ReactElement | null {
  if (!status) return null;
  if (look.severity) return <span className="ws-sev"><GraveIcon grave={look.severity} />{status}</span>;
  return isConclusion ? <StatusChip look={look}>{status}</StatusChip> : <StatusMark look={look}>{status}</StatusMark>;
}

interface RowProps {
  readonly node: BenchNode;
  /* What it is, where the section it stands in does not say. */
  readonly word?: string | null;
  readonly change?: Change | undefined;
  readonly when?: ReactNode;
  readonly isChosen: boolean;
  readonly onPress: (id: string) => void;
}
function RecordRow({ node, word = null, change = node.change, when = <Lasted at={node.at} until={node.until} />, isChosen, onPress }: RowProps): ReactElement {
  const grave = besideKind(node);
  return (
    <li>
      <button type="button" className="ws-row-button ws-neural-row" data-record={node.id} data-tone={node.look.tone} data-severity={grave ?? undefined} data-over={node.isOver || undefined} aria-pressed={isChosen} onClick={() => onPress(node.id)}>
        <span className="ws-map-kind"><RecordIcon icon={node.icon} />{grave ? <GraveIcon grave={grave} /> : null}</span>
        <span className="ws-neural-name">{word ? <span className="ws-neural-word">{word} </span> : null}{node.label}</span>
        <span className="ws-neural-state">
          {change ? <span className="ws-neural-change" data-change={change}><ChangeSign change={change} /><span className={when === null ? undefined : 'ws-sr'}>{CHANGE_WORDS[change][0]}: </span></span> : null}
          <Status node={node} />
        </span>
        <span className="ws-neural-about">{node.detail}</span>
        {when === null ? null : <span className="ws-neural-when">{when}</span>}
      </button>
    </li>
  );
}

/* The rows of a section, the first so many of them, and the way to the others. */
function Rows<T>({ of, isOrdered = false, children }: { readonly of: readonly T[]; readonly isOrdered?: boolean; readonly children: (one: T) => ReactNode }): ReactElement {
  const [most, setMost] = useState(LIST_ROWS), rows = of.slice(0, most).map(children), rest = of.length - most;
  return (
    <>
      {isOrdered ? <ol className="ws-rows">{rows}</ol> : <ul className="ws-rows">{rows}</ul>}
      {rest > 0 ? <button type="button" className="ws-neural-button" onClick={() => setMost(now => now + LIST_ROWS)}>Show {Math.min(rest, LIST_ROWS)} more of {rest}</button> : null}
    </>
  );
}

interface ListProps<N extends BenchNode> {
  readonly nodes: readonly N[]; readonly lanes: Lanes; readonly groups: Groups; readonly folds: Folds;
  /* Whether the rows are those that a search matched: then what holds them is open. */
  readonly isSearched: boolean; readonly isCompared: boolean; readonly chosen: string | null;
  readonly onPress: (id: string) => void; readonly onTurn: (key: string) => void;
}
type Shared<N extends BenchNode> = Omit<ListProps<N>, 'nodes' | 'isCompared'>;

/* What is folded says how many it holds, the gravest of them, and how much is not known; its name opens it here. */
function Fold({ group, held, isOpen, onTurn }: { readonly group: Group; readonly held: readonly BenchNode[]; readonly isOpen: boolean; readonly onTurn: (key: string) => void }): ReactElement {
  const gist = gistOf(held), grave = gist?.severity;
  return (
    <button type="button" className="ws-neural-fold" data-fold={group.key} data-heap={group.isHeap || undefined} aria-expanded={isOpen} onClick={() => onTurn(group.key)}>
      <ToolIcon tool={isOpen ? 'fold' : 'open'} /><RecordIcon icon={group.icon} /><b>{group.label(held.length)}</b>{group.isHeap ? null : <span className="ws-neural-count">{plural(held.length, 'record')}</span>}
      {!isOpen && gist ? <span className="ws-neural-gist">{grave && !gist.look.severity ? <GraveIcon grave={grave} /> : null}<Status node={{ status: gist.said, look: gist.look, isConclusion: false }} /></span> : null}
      {group.unknown ? <span className="ws-neural-count">{group.unknown} not known</span> : null}
    </button>
  );
}

/* One lane of a group: its records, and then what is heaped of them. */
function Lane<N extends BenchNode>({ kind, nodes, isInGroup, lanes, groups, folds, isSearched, chosen, onPress, onTurn }: Shared<N> & { readonly kind: string; readonly nodes: readonly N[]; readonly isInGroup: boolean }): ReactElement {
  const name = lanes.label(kind, nodes.length), about = isInGroup ? null : lanes.about?.(kind), Heading = isInGroup ? 'h4' : 'h3';
  /* What each is, where a lane holds more than one kind of record and its name does not say it: "Commit 3f9a1c2" does. */
  const isMixed = new Set(nodes.map(one => one.word)).size > 1;
  const row = (one: N): ReactElement => <RecordRow key={one.id} node={one} word={isMixed && !one.label.startsWith(one.word) ? one.word : null} isChosen={one.id === chosen} onPress={onPress} />;
  const heapOf = (one: N): Group | undefined => groups.all.get(groups.heapOf.get(one.id) ?? ''), heaps = [...new Set(nodes.flatMap(one => heapOf(one) ?? []))], loose = nodes.filter(one => !heapOf(one));
  return (
    <section className="ws-neural-group" aria-label={`${name}, ${nodes.length}`}>
      <Heading className="ws-neural-lane">{name} <span className="ws-neural-count">{nodes.length}</span></Heading>
      {about ? <p className="ws-row-meta">{about}</p> : null}
      {loose.length ? <Rows of={loose}>{row}</Rows> : null}
      {heaps.map(heap => {
        const held = nodes.filter(one => heapOf(one) === heap), isOpen = isSearched || !isFolded(heap, folds);
        return <div key={heap.key} className="ws-neural-heap"><Fold group={heap} held={held} isOpen={isOpen} onTurn={onTurn} />{isOpen ? <Rows of={held}>{row}</Rows> : null}</div>;
      })}
    </section>
  );
}
const lanesIn = <N extends BenchNode>(nodes: readonly N[], shared: Shared<N>, isInGroup: boolean): readonly ReactElement[] => shared.lanes.kinds.flatMap(kind => {
  const own = nodes.filter(one => one.kind === kind);
  return own.length ? [<Lane key={kind} {...shared} kind={kind} nodes={own} isInGroup={isInGroup} />] : [];
});

/* The records by their groups and in those by their lanes; between two moments, by what became of them. */
export function RecordList<N extends BenchNode>({ nodes, isCompared, ...shared }: ListProps<N>): ReactElement {
  const { groups, folds, isSearched, chosen, onPress, onTurn } = shared;
  if (isCompared) {
    return (
      <div className="ws-neural-list">
        {CHANGE_LANES.kinds.map(kind => { const own = nodes.filter(one => one.change === kind), [name, about] = CHANGE_WORDS[kind as Change]; return own.length ? (
          <section key={kind} className="ws-neural-group" aria-label={`${name}, ${own.length}`}>
            <h3 className="ws-neural-lane"><ChangeSign change={kind as Change} />{name} <span className="ws-neural-count">{own.length}</span></h3>
            <p className="ws-row-meta">{about}</p>
            <Rows of={own}>{one => <RecordRow key={one.id} node={one} word={one.word} isChosen={one.id === chosen} onPress={onPress} />}</Rows>
          </section>
        ) : null; })}
      </div>
    );
  }
  const named = groups.order.flatMap(key => groups.all.get(key) ?? []), of = (one: N): Group | undefined => groups.all.get(groups.groupOf.get(one.id) ?? '');
  return (
    <div className="ws-neural-list">
      {lanesIn(nodes.filter(one => !of(one)), shared, false)}
      {named.map(group => {
        const held = nodes.filter(one => of(one) === group), isOpen = isSearched || !isFolded(group, folds);
        return held.length ? (
          <section key={group.key} className="ws-neural-of" aria-label={`${group.label(held.length)}, ${plural(held.length, 'record')}`}>
            <h3><Fold group={group} held={held} isOpen={isOpen} onTurn={onTurn} /></h3>
            {isOpen ? lanesIn(held, shared, true) : null}
          </section>
        ) : null;
      })}
    </div>
  );
}

const clock = (at: string): string => new Date(at).toLocaleTimeString(undefined, { timeStyle: 'medium' });
const DAY_MS = 86_400_000;
/*
 * What happened, by the day and the instant, in the order it is given: a plus is what appeared, a minus what ended, a
 * pencil what came to be told otherwise. Where the past is kept, an instant leads to all of it as it was then. A record
 * that gives no time stands apart: it is not dated by another's.
 */
export function RecordTimeline<N extends BenchNode>({ entries, undated, chosen, onPress, onMoment }: {
  readonly entries: readonly Happening<N>[]; readonly undated: readonly N[]; readonly chosen: string | null; readonly onPress: (id: string) => void; readonly onMoment: ((at: string) => void) | null;
}): ReactElement {
  const [most, setMost] = useState(LIST_ROWS), rest = entries.length - most;
  const days = useMemo(() => byDay(entries.slice(0, most)), [entries, most]);
  const now = Date.now(), [today, yesterday] = [localDay(new Date(now).toISOString()), localDay(new Date(now - DAY_MS).toISOString())];
  return (
    <div className="ws-neural-list">
      {days.map(({ day, events }) => (
        <section key={day} className="ws-neural-group ws-story-day" aria-label={dayHeading(day, today, yesterday)}>
          <h3 className="ws-neural-lane">{dayHeading(day, today, yesterday)}</h3>
          {byDay(events, at => at).map(({ day: at, events: held }) => (
            <div key={at} className="ws-story-instant">
              <h4 className="ws-story-when">{onMoment ? <button type="button" className="ws-link-button" aria-label={`${clock(at)}: see all as it was then`} onClick={() => onMoment(at)}>{clock(at)}</button> : <time dateTime={at}>{clock(at)}</time>}</h4>
              <ol className="ws-rows">{held.map(({ node, change }) => <RecordRow key={`${node.id} ${change}`} node={node} word={node.word} change={change} when={null} isChosen={node.id === chosen} onPress={onPress} />)}</ol>
            </div>
          ))}
        </section>
      ))}
      {rest > 0 ? <button type="button" className="ws-neural-button" onClick={() => setMost(count => count + LIST_ROWS)}>Show {Math.min(rest, LIST_ROWS)} more of {rest}</button> : null}
      {undated.length ? (
        <section className="ws-neural-group" aria-label={`No time recorded, ${plural(undated.length, 'record')}`}>
          <h3 className="ws-neural-lane">No time recorded <span className="ws-neural-count">{undated.length}</span></h3>
          <Rows of={undated} isOrdered>{one => <RecordRow key={one.id} node={one} word={one.word} isChosen={one.id === chosen} onPress={onPress} />}</Rows>
        </section>
      ) : null}
    </div>
  );
}
