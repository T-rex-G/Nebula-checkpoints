/*
 * What stands beside Neural's map: the record chosen, told in one order whatever it is; and what the signs mean.
 *
 * Of a record: what it is, its name and how it stands; how that is known; what it is of; its times, each with its own
 * word; its identifiers; its relations by what they say, each with what holds it; how it is joined to where the question
 * starts; what is not known of it; and where the evidence is. No text of a source and no secret is here: none is in what
 * is read.
 */
import { memo, useEffect, useId, useMemo, useRef, useState } from 'react';
import type { ReactElement, ReactNode } from 'react';

import type { Gravity, Look } from '../assets/assets-model.ts';
import { Fact, StatusMark, When } from '../assets/AssetPages.tsx';
import { CopyText } from '../code-security/FindingsPage.tsx';
import { CHANGE_LANES, CHANGE_WORDS, besideKind } from './bench-model.ts';
import type { BenchNode, Change, Lanes } from './bench-model.ts';
import { ChangeSign, GraveIcon, RecordIcon, Segments } from './bench-parts.tsx';
import type { GraphPath } from './map-geometry.ts';
import type { Near } from './neural-address.ts';
import { LIST_ROWS, Status } from './RecordViews.tsx';
import { recordWords, relationWords } from './relationships-model.ts';
import type { Basis, RelationWords } from './relationships-model.ts';
import type { NodeFact, WorkspaceEdge } from './workspace-graph.ts';

const plural = (count: number, one: string): string => `${count} ${count === 1 ? one : `${one}s`}`;
export const wordsOf = (edge: WorkspaceEdge): RelationWords => edge.words ?? relationWords(edge.relation);

/* ---- How a relation is known ---- */

const BASIS_WORDS: Readonly<Record<Basis, readonly [word: string, means: string]>> = Object.freeze({
  observed: ['Observed', 'A field of one record names the other.'], verified: ['Verified', 'A verification proves the link.'], inferred: ['Inferred', 'Joined by the rule that is shown with it, and by no record.']
});
const LineSign = ({ basis, isLit = false }: { readonly basis: Basis; readonly isLit?: boolean }): ReactElement =>
  <svg className="ws-neural-key-line" data-basis={basis} data-lit={isLit ? 'way' : undefined} viewBox="0 0 34 10" aria-hidden="true" focusable="false"><path className="ws-neural-line" d="M1 5h30" /><path d="M26 1.5 31 5 26 8.5" /></svg>;

/* From when until when a relation was so, where its reader is told both; to the second, for a minute can hold several. */
function Held({ at, until }: Pick<WorkspaceEdge, 'at' | 'until'>): ReactElement | null {
  if (until === undefined) return at ? <>, <When at={at} /></> : null;
  if (!at && !until) return <>; from when is not said</>;
  return <>, {at ? <>from <When at={at} isExact /></> : null}{until ? <>{at ? ' ' : ''}until <When at={until} isExact /></> : null}</>;
}
/* What proves a relation, or for an inferred one the rule that made it: never one in the other's place. */
const Provenance = ({ edge }: { readonly edge: WorkspaceEdge }): ReactElement => (
  <span className="ws-row-meta ws-neural-known"><LineSign basis={edge.basis} />{BASIS_WORDS[edge.basis][0]}{edge.rule ? <>, by a rule and not a record: {edge.rule}</> : <>, held by {recordWords(edge.evidence.record)}<Held at={edge.at} until={edge.until} /></>}</span>
);

/* ---- A record ---- */

export interface Relation<N> { readonly edge: WorkspaceEdge; readonly other: N; readonly outward: boolean }
/* What a source says of a record beside what every view tells of it. */
export interface Said {
  /* How it is known, in a sentence; what it is of; and what is not known of it. */
  readonly sure: string;
  readonly scope: string;
  readonly unknown: readonly string[];
  /* Said where nothing joins it to another. */
  readonly unlinked: string;
  /* Why it is not there at the moment looked at; null where it is. */
  readonly absent?: ReactNode;
  /* The page that has the evidence, and what can be done with it here. */
  readonly open: ReactNode;
  readonly actions?: ReactNode;
}
export interface DetailsProps<N extends BenchNode> {
  readonly node: N;
  readonly said: Said;
  /* Whether it is among the records that are looked at: a moment or a filter may leave it out. */
  readonly isHere: boolean;
  readonly relations: readonly Relation<N>[];
  readonly nameOf: (node: N) => string;
  readonly near: Near;
  readonly onNear: (near: Near) => void;
  /* Whether what was pressed to choose it is out of the way, so that the focus goes to its name. */
  readonly takesFocus: boolean;
  readonly onChoose: (id: string) => void;
  readonly onLeave: () => void;
  readonly join: ReactNode;
}

function FactValue({ fact: [, value, as] }: { readonly fact: NodeFact }): ReactElement {
  if (as === 'time') return <When at={value} />;
  return as === 'code' ? <span className="ws-mono">{value}</span> : <>{value}</>;
}
const Facts = ({ facts }: { readonly facts: readonly NodeFact[] }): ReactElement => <dl className="ws-facts">{facts.map(fact => <Fact key={`${fact[0]}: ${fact[1]}`} label={fact[0]}><FactValue fact={fact} /></Fact>)}</dl>;
const isTime = ([, , as]: NodeFact): boolean => as === 'time';

/* How many of one kind of relation are shown before the rest is asked for. */
const RELATIONS_SHOWN = 6;
/* The relations of one kind: what they say, and each with the record at its other end and what holds it. */
function Kind<N extends BenchNode>({ word, relations, nameOf, onChoose }: { readonly word: string; readonly relations: readonly Relation<N>[]; readonly nameOf: (node: N) => string; readonly onChoose: (id: string) => void }): ReactElement {
  const [isWhole, setWhole] = useState(false), shown = isWhole ? relations : relations.slice(0, RELATIONS_SHOWN);
  return (
    <li>
      <p className="ws-neural-relation">{word} <span className="ws-neural-count">{relations.length}</span></p>
      <ul>
        {shown.map(({ edge, other }) => (
          <li key={edge.id}>
            <span className="ws-neural-other" data-tone={other.look.tone}><RecordIcon icon={other.icon} /><button type="button" className="ws-link-button" onClick={() => onChoose(other.id)}>{nameOf(other)}</button></span>
            <Provenance edge={edge} />
          </li>
        ))}
      </ul>
      {shown.length < relations.length ? <button type="button" className="ws-neural-button" onClick={() => setWhole(true)}>Show all {relations.length}</button> : null}
    </li>
  );
}

const NEAR_CHOICES = Object.freeze([{ value: 'all', label: 'Everything' }, { value: '2', label: 'Two steps' }, { value: '1', label: 'One step' }] as const);
const EVIDENCE_SHOWN = 30;
export function Details<N extends BenchNode>({ node, said, isHere, relations, nameOf, near, onNear, takesFocus, onChoose, onLeave, join }: DetailsProps<N>): ReactElement {
  const heading = useRef<HTMLHeadingElement>(null);
  /* A record chosen from in here takes the place of the button that was pressed: the focus goes to the name of what came. */
  const isMoved = useRef(false), takes = useRef(takesFocus);
  useEffect(() => { takes.current = takesFocus; });
  useEffect(() => {
    if (isMoved.current || takes.current) heading.current?.focus({ preventScroll: true });
    if (isMoved.current) heading.current?.scrollIntoView({ block: 'nearest' });
    isMoved.current = false;
  }, [node.id]);
  const choose = (id: string): void => {
    if (id === node.id) heading.current?.focus(); else isMoved.current = true;
    onChoose(id);
  };
  const kinds = useMemo(() => {
    const held = new Map<string, Relation<N>[]>();
    relations.forEach(one => { const word = one.outward ? wordsOf(one.edge).out : wordsOf(one.edge).back, own = held.get(word); if (own) own.push(one); else held.set(word, [one]); });
    return [...held];
  }, [relations]);
  const times: readonly NodeFact[] = [...(node.at ? [[node.dated[0] || 'Since', node.at, 'time'] as const] : []), ...(node.until ? [[node.dated[1] || 'Until', node.until, 'time'] as const] : []), ...node.facts.filter(isTime)];
  const facts = node.facts.filter(fact => !isTime(fact)), grave = besideKind(node);
  const keys = [...new Map(relations.filter(({ edge }) => !edge.rule).map(({ edge }) => [`${edge.evidence.record}/${edge.evidence.key}`, edge.evidence])).values()];
  return (
    <div className="ws-neural-detail">
      <p className="ws-neural-what" data-tone={node.look.tone}><RecordIcon icon={node.icon} />{node.word}</p>
      <h3 className="ws-neural-title" ref={heading} tabIndex={-1}>{node.label}</h3>
      {node.status || grave ? <p className="ws-neural-marks">{node.change ? <span className="ws-neural-change" data-change={node.change}><ChangeSign change={node.change} />{CHANGE_WORDS[node.change][0]}</span> : null}{grave ? <GraveIcon grave={grave} /> : null}<Status node={node} /></p> : null}
      {node.detail ? <p className="ws-row-meta">{node.detail}</p> : null}
      {isHere ? null : <p className="ws-neural-aside">{said.absent ?? 'The filters leave it out of what is shown.'}</p>}
      <div className="ws-neural-near">
        <Segments name="Show around it" value={near} options={NEAR_CHOICES} onChange={onNear} />
        <button type="button" className="ws-neural-button" onClick={onLeave}>Let go of it</button>
      </div>
      {said.actions}
      <section><h4>How it is known</h4><p className="ws-text">{said.sure}</p></section>
      <section><h4>What it is of</h4><p className="ws-text">{said.scope}</p></section>
      {times.length ? <section><h4>When</h4><Facts facts={times} /></section> : null}
      {facts.length ? <section><h4>What it says</h4><Facts facts={facts} /></section> : null}
      {node.ids.length ? (
        <section>
          <h4>Identifiers</h4>
          <dl className="ws-facts">{node.ids.filter(([, value]) => value).map(([label, value]) => <Fact key={`${label} ${value}`} label={label}><span className="ws-mono ws-id-full">{value}</span> <CopyText text={value} label={`Copy the ${label.toLowerCase()}`} /></Fact>)}</dl>
        </section>
      ) : null}
      <section>
        <h4>Relations <span className="ws-neural-count">{relations.length}</span></h4>
        {kinds.length ? <ul className="ws-neural-relations">{kinds.map(([word, own]) => <Kind key={`${node.id} ${word}`} word={word} relations={own} nameOf={nameOf} onChoose={choose} />)}</ul> : <p className="ws-text ws-muted">{said.unlinked}</p>}
        {keys.length ? (
          <details className="ws-ids">
            <summary>Keys of the records that hold them</summary>
            <dl className="ws-facts">{keys.slice(0, EVIDENCE_SHOWN).map(one => <Fact key={`${one.record} ${one.key}`} label={recordWords(one.record)}><span className="ws-mono ws-id-full">{one.key}</span> <CopyText text={one.key} label={`Copy the key of ${recordWords(one.record)}`} /></Fact>)}</dl>
            {keys.length > EVIDENCE_SHOWN ? <p className="ws-row-meta">The first {EVIDENCE_SHOWN} of {keys.length}.</p> : null}
          </details>
        ) : null}
      </section>
      {join}
      <section><h4>What is not known</h4>{said.unknown.length ? <ul className="ws-list">{said.unknown.map(one => <li key={one}>{one}</li>)}</ul> : <p className="ws-text ws-muted">Nothing is said to be missing about it.</p>}</section>
      {said.open ? <section className="ws-neural-open"><h4>Where the evidence is</h4><div className="ws-actions">{said.open}</div></section> : null}
    </div>
  );
}

/* ---- How two records are joined ---- */

/* The records that the way can lead from, by their lanes: drawn once, for there may be many hundreds. */
const Choices = memo(({ nodes, lanes, nameOf }: { readonly nodes: readonly BenchNode[]; readonly lanes: Lanes; readonly nameOf: (node: BenchNode) => string }): ReactElement => (
  <>
    {lanes.kinds.map(kind => {
      const members = nodes.filter(one => one.kind === kind);
      return members.length ? (
        <optgroup key={kind} label={lanes.label(kind, members.length)}>
          {members.slice(0, LIST_ROWS).map(one => <option key={one.id} value={one.id}>{nameOf(one)}</option>)}
          {members.length > LIST_ROWS ? <option disabled>{members.length - LIST_ROWS} more, not listed here</option> : null}
        </optgroup>
      ) : null;
    })}
  </>
));
Choices.displayName = 'Choices';

export interface JoinProps<N extends BenchNode> {
  readonly nodes: readonly N[]; readonly lanes: Lanes; readonly nameOf: (node: N) => string;
  readonly node: N; readonly from: string | null; readonly onFrom: (id: string | null) => void;
  readonly path: GraphPath<WorkspaceEdge> | null;
  /* Whether inferred relations are walked too, and whether more is still being read, so that a record not here may yet come. */
  readonly byRule: boolean; readonly onByRule: () => void; readonly isReading: boolean;
  readonly onChoose: (id: string) => void;
}
/*
 * The shortest way between the record chosen and another, step by step and each with what holds it. It is looked for
 * among recorded relations; inferred ones are asked for apart, and each says its rule. A way says how records are joined
 * and nothing else.
 */
export function Join<N extends BenchNode>({ nodes, lanes, nameOf, node, from, onFrom, path, byRule, onByRule, isReading, onChoose }: JoinProps<N>): ReactElement {
  const id = useId(), byId = useMemo(() => new Map(nodes.map(one => [one.id, one])), [nodes]);
  /* Looking among inferred relations too takes away the button pressed: the focus goes to what it found, or to the words that it found nothing. */
  const found = useRef<HTMLElement | null>(null), wasByRule = useRef(byRule);
  useEffect(() => { if (byRule && !wasByRule.current) found.current?.focus(); wasByRule.current = byRule; }, [byRule]);
  const hold = (element: HTMLElement | null): void => { found.current = element; };
  const isKnown = from !== null && byId.has(from);
  const absent = isReading ? 'The other record is still being read.' : 'The other record is not in what was read, so how the two are joined is not known.';
  const none = byRule ? 'Nothing read joins them, by a record or by a rule.' : 'No recorded relation joins them.';
  /* A step the way its relation reads, whichever way the path walks it: "Recorded event is about the decision". */
  const stepText = (edge: WorkspaceEdge, source: N, target: N): string => `${source.word} ${wordsOf(edge).step} ${source.word === target.word ? 'another' : 'the'} ${target.word.toLowerCase()}`;
  return (
    <section className="ws-neural-join">
      <h4><label htmlFor={id}>How it is joined to</label></h4>
      <select id={id} className="ws-select" value={from ?? ''} onChange={event => onFrom(event.target.value || null)}>
        {from === null || !isKnown ? <option value="">Choose a record</option> : null}
        <Choices nodes={nodes} lanes={lanes} nameOf={nameOf as (node: BenchNode) => string} />
      </select>
      {from !== null && from !== node.id && !path ? (
        <>
          <p className="ws-text ws-muted" role="status" ref={hold} tabIndex={-1}>{isKnown ? none : absent}</p>
          {byRule || !isKnown ? null : <button type="button" className="ws-neural-button" onClick={onByRule}>Look among inferred relations too</button>}
        </>
      ) : null}
      {path ? (
        <ol className="ws-neural-path" ref={hold} tabIndex={-1} aria-label={`Path in ${plural(path.edges.length, 'step')}`}>
          {path.nodeIds.map((one, at) => {
            const step = path.edges[at - 1], own = byId.get(one), source = step ? byId.get(step.source) : undefined, target = step ? byId.get(step.target) : undefined;
            return (
              <li key={one}>
                {step && source && target ? <><span className="ws-row-meta">{stepText(step, source, target)}</span><Provenance edge={step} /></> : null}
                {own ? <span className="ws-neural-other" data-tone={own.look.tone}><RecordIcon icon={own.icon} /><button type="button" className="ws-link-button" onClick={() => onChoose(one)}>{own.word}: {own.label}</button></span> : one}
              </li>
            );
          })}
        </ol>
      ) : null}
    </section>
  );
}

/* ---- What the signs mean ---- */

const GRAVES: readonly (readonly [Gravity, string])[] = Object.freeze([['critical', 'Critical'], ['high', 'High'], ['medium', 'Medium'], ['low', 'Low'], ['none', 'Not rated']]);
const LOOKS: readonly (readonly [Look, string])[] = Object.freeze([
  [{ tone: 'good', glyph: 'check' }, 'Current, or as it should be'], [{ tone: 'info', glyph: 'key' }, 'Signed by a trusted builder'], [{ tone: 'serious', glyph: 'alert' }, 'Asks for somebody'], [{ tone: 'critical', glyph: 'cross' }, 'Failed'],
  [{ tone: 'pending', glyph: 'ring' }, 'Not known, or still to come'], [{ tone: 'neutral', glyph: 'dash' }, 'Over, or not told here'], [{ tone: 'neutral', glyph: 'dot' }, 'Said, and no verdict']
]);
/* The keys are for a keyboard, and the fingers for a screen that has them. */
const KEYS: readonly (readonly [string, string])[] = Object.freeze([['Arrow keys', 'from record to record'], ['Enter', 'choose it, open or fold a group'], ['Shift and an arrow', 'move the map'], ['+ and −', 'zoom'], ['0', 'fit all of it'], ['Escape', 'leave the enlarged view']]);
/* `more` are the lines of the source's own, such as what an advisory does not say. */
export function Legend({ bases, isPast, more }: { readonly bases: readonly Basis[]; readonly isPast: boolean; readonly more: ReactNode }): ReactElement {
  return (
    <div className="ws-neural-detail ws-neural-legend">
      <section>
        <h4>Lines: how a relation is known</h4>
        <ul>
          {bases.map(one => <li key={one}><LineSign basis={one} /><span><b>{BASIS_WORDS[one][0]}.</b> {BASIS_WORDS[one][1]}</span></li>)}
          <li><LineSign basis="observed" isLit /><span><b>The way.</b> From the record chosen to where the question starts, or to the one that you choose.</span></li>
        </ul>
        <p className="ws-row-meta">An arrow points at the record that the relation is said of.</p>
      </section>
      <section><h4>Shapes: how grave it would be</h4><ul>{GRAVES.map(([grave, word]) => <li key={grave}><GraveIcon grave={grave} /><span>{word}</span></li>)}</ul></section>
      <section><h4>Signs: how it stands</h4><ul>{LOOKS.map(([look, word]) => <li key={word}><StatusMark look={look}>{word}</StatusMark></li>)}</ul></section>
      {isPast ? <section><h4>Between two moments</h4><ul>{CHANGE_LANES.kinds.map(kind => <li key={kind} data-change={kind}><ChangeSign change={kind as Change} /><span><b>{CHANGE_WORDS[kind as Change][0]}.</b> {CHANGE_WORDS[kind as Change][1]}</span></li>)}</ul></section> : null}
      <section><h4>A card with others behind it</h4><p className="ws-text">Several records folded into one: how many, the gravest that may be said of one of them, and how much is not known. A press opens it where it stands.</p></section>
      <section><h4>With the keyboard, on the map</h4><dl className="ws-facts">{KEYS.map(([key, does]) => <Fact key={key} label={key}>{does}</Fact>)}</dl><p className="ws-row-meta">With a pointer: drag to move, Ctrl or Command with the wheel to zoom. With fingers: drag, and pinch.</p></section>
      {more}
    </div>
  );
}
