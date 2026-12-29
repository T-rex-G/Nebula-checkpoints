/*
 * What the deployment's own feed of advisories says of the workspace's packages (ADR-125, NX-9): one row for each advisory
 * that names a version in use, the gravest first, which opens to each place it names with its evidence. It can be narrowed
 * by severity, by repository and by whether the match is certain. Under it folds what no longer matches and why, which
 * versions are compared at all, and whose words these are. Every sentence is known-model.ts's.
 *
 * A match is one of versions: nobody here says that a fault can be reached.
 */
import { useMemo, useRef, useState } from 'react';
import type { ReactElement, ReactNode } from 'react';

import { About, Segmented } from '../../components/controls.tsx';
import { Callout, LeavesFocus, Stat, StatusMark, When, WhenShort } from '../assets/AssetPages.tsx';
import type { PageLinkOf } from '../assets/AssetPages.tsx';
import type { Look } from '../assets/assets-model.ts';
import { investigateAdvisory } from '../neural/neural-address.ts';
import { MetricText } from '../overview/Panel.tsx';
import { Cell, DenseTable, RepoName } from './AssetCoverage.tsx';
import type { Head } from './AssetCoverage.tsx';
import { dependenciesOf, kindLabel } from './dependencies-model.ts';
import type { Dependencies, DependencyFigures } from './dependencies-model.ts';
import {
  JUDGED_WHAT, UNSURE, advisorySeverity, earlierText, endedCount, endedText, feedProblem, idOnlyText, matchesOf, otherSourceText, ratingOf, ratings, sinceText, sourceText, sourcesOf, statedText, unnamedText, wholeText
} from './known-model.ts';
import type { Match, Origin, Place, Rating } from './known-model.ts';
import { ShareBar } from './ShareBar.tsx';

/* As many as are read at a glance; the rest are asked for. */
const SHOWN = 20;
export const MATCHES_ID = 'wsMatchesTitle';
export const SOURCES_ID = 'wsSourcesFold';

/* What the list is narrowed to: one repository, what is certain or what is not, one severity. */
export interface Narrowing { readonly assetId: string | null; readonly state: 'certain' | 'possible' | null; readonly rating: Rating | null }
export const NOT_NARROWED: Narrowing = Object.freeze({ assetId: null, state: null, rating: null });

const CERTAIN: Look = Object.freeze({ tone: 'neutral', glyph: 'dot' });
const POSSIBLE: Look = Object.freeze({ tone: 'pending', glyph: 'ring' });
const StateMark = ({ isCertain }: { readonly isCertain: boolean }): ReactElement => <StatusMark look={isCertain ? CERTAIN : POSSIBLE}>{isCertain ? 'Affected' : 'May be affected'}</StatusMark>;
const HEADS: readonly Head[] = Object.freeze([{ label: 'Severity' }, { label: 'Advisory' }, { label: 'Package' }, { label: 'Repository' }, { label: 'First seen' }, { label: 'State' }]);
const once = (values: readonly string[]): readonly string[] => [...new Set(values)];
const andMore = (left: number): ReactNode => (left > 0 ? <span className="ws-row-meta"> +{left}<span className="ws-sr"> more</span></span> : null);

/* One version that it names in one repository: how that version is known, since when, whose word it is, and where to go on. */
function Evidence({ place: { assetId, fullName, match }, link }: { readonly place: Place; readonly link: PageLinkOf }): ReactElement {
  return (
    <>
      <p className="ws-cell-row"><RepoName name={fullName} /><StateMark isCertain={match.uncertain === null} /></p>
      <dl className="ws-stats">
        <Stat label="Package" detail={`${match.ecosystem}, ${kindLabel(match).toLowerCase()}`}><span className="ws-mono">{match.name} {match.version}</span></Stat>
        <Stat label="Found in" detail={statedText(match)}><span className="ws-mono">{match.path}</span></Stat>
        <Stat label="Fixed in">{match.fixed ? <span className="ws-mono">{match.fixed}</span> : 'No fixed version known here'}</Stat>
        <Stat label="First seen" detail={sinceText(match)}><When at={match.since} /></Stat>
      </dl>
      {match.uncertain ? <p className="ws-row-meta">{UNSURE[match.uncertain]}</p> : null}
      {match.stated && match.ofFeed ? null : <p className="ws-row-meta">{match.stated ? '' : 'Known from an earlier inventory; the latest does not say that it is gone.'}{earlierText(match)}</p>}
      <div className="ws-actions">
        {link(investigateAdvisory(match.advisoryId, assetId), 'Investigate', `Investigate ${match.advisoryId} in ${fullName}`)}
        {link(dependenciesOf(assetId, match.name), 'See the package', `See the package ${match.name} of ${fullName}`)}
      </div>
    </>
  );
}

/* One advisory. It goes when it names nothing any more, and `goOn` then says where the focus goes that was in it. */
function MatchRow({ match: { advisoryId, first, places, matches, isCertain }, isOpen, onToggle, link, goOn }: {
  readonly match: Match; readonly isOpen: boolean; readonly onToggle: () => void; readonly link: PageLinkOf; readonly goOn: () => void;
}): ReactElement {
  const severity = advisorySeverity(first);
  const [packages, repositories, kinds] = [once(matches.map(one => `${one.name} ${one.version}`)), once(places.map(one => one.fullName)), once(matches.map(kindLabel))];
  const since = matches.map(one => one.since).sort()[0] ?? first.since;
  const mended = matches.find(one => one.fixed)?.fixed;
  const lead = matches.find(one => one.fixed) ?? first;
  return (
    <tbody role="rowgroup">
      <tr role="row" data-open={isOpen ? '' : undefined}>
        <Cell><span className="ws-line-label"><span className="ws-rating" data-severity={first.severity ?? 'none'} aria-hidden="true" />{severity.label}</span></Cell>
        <th scope="row" role="rowheader">
          <LeavesFocus to={goOn}><button type="button" className="ws-fold ws-row-fold" aria-expanded={isOpen} onClick={onToggle}>{first.summary || advisoryId}</button></LeavesFocus>
          <span className="ws-row-meta ws-under"><span className="ws-mono">{advisoryId}</span>{first.aliases.length ? ` · ${first.aliases.join(', ')}` : ''}</span>
        </th>
        <Cell>
          <span className="ws-mono">{lead.name} {lead.version}</span>{andMore(packages.length - 1)}
          <span className="ws-row-meta ws-under">{mended ? <><span aria-hidden="true">→ </span><span className="ws-sr">fixed in </span><span className="ws-mono">{mended}</span></> : 'No fix known here'} · {kinds.join(' and ').toLowerCase()}</span>
        </Cell>
        <Cell><RepoName name={repositories[0] ?? ''} />{andMore(repositories.length - 1)}</Cell>
        <Cell name="First seen"><WhenShort at={since} isDay /></Cell>
        <Cell><StateMark isCertain={isCertain} />{matches.some(one => one.stated && one.ofFeed) ? null : <span className="ws-row-meta ws-under">Not confirmed since</span>}</Cell>
      </tr>
      {isOpen ? (
        <tr role="row" className="ws-row-more">
          <td role="cell" colSpan={HEADS.length}>
            <ul className="ws-proofs" aria-label={`Evidence: ${advisoryId}`}>
              {places.map(place => <li key={place.match.judgementId}><LeavesFocus to={goOn}><Evidence place={place} link={link} /></LeavesFocus></li>)}
            </ul>
          </td>
        </tr>
      ) : null}
    </tbody>
  );
}

/* Where there is no match to list: why, and never that this is clean. */
function noMatchText({ feed, affected, packages, inventories, limits }: DependencyFigures): readonly [string, string] {
  if (!inventories) return ['No package inventory yet', 'A scan that finishes with a result lists the packages it finds. Until then nothing was compared.'];
  if (!feed) return ['No advisory feed', 'This deployment has none, so no package was compared. That is not a clean result.'];
  if (affected === null) return ['No package known to be compared', `${feed.takenAt ? 'None of these packages is known to have been compared with the feed.' : 'No feed has been taken yet.'} That is not a clean result.`];
  if (!packages && !limits.length) return ['No package is listed', 'Each inventory is whole and lists none, so there is none that an advisory could name.'];
  return ['No advisory of the feed names a version in use', limits.length ? 'Not everything was compared, so this is not a clean result.' : 'The feed says nothing of what its source did not know by then.'];
}
function NoMatch({ figures, link }: { readonly figures: DependencyFigures; readonly link: PageLinkOf }): ReactElement {
  const [title, why] = noMatchText(figures);
  return <div className="ws-nothing ws-nothing-low"><p className="ws-text">{title}</p><p className="ws-row-meta">{why}</p>{figures.inventories ? null : link('/workspace/security/code', 'Go to Code review')}</div>;
}

const STATES = [{ value: 'all', label: 'All' }, { value: 'certain', label: 'Affected' }, { value: 'possible', label: 'May be affected' }] as const;

/* `chosen` is the repository that the list is narrowed to, which may have no match, or no answer yet, and is named all the same. */
export function AdvisoryMatches({ read, chosen, figures, narrowing, onNarrow, link }: {
  readonly read: readonly Dependencies[]; readonly chosen: { readonly assetId: string; readonly fullName: string } | null; readonly figures: DependencyFigures; readonly narrowing: Narrowing; readonly onNarrow: (next: Narrowing) => void; readonly link: PageLinkOf;
}): ReactElement {
  const heading = useRef<HTMLHeadingElement>(null);
  const goOn = (): void => heading.current?.focus();
  const [isAll, setIsAll] = useState(false);
  const [open, setOpen] = useState<ReadonlySet<string>>(new Set());
  const { state, rating } = narrowing;
  const assetId = chosen?.assetId ?? null;
  const every = useMemo(() => matchesOf(read), [read]);
  const ofRepository = useMemo(() => (assetId ? matchesOf(read.filter(one => one.assetId === assetId)) : every), [read, assetId, every]);
  const kept = ofRepository.filter(one => state === null || one.isCertain === (state === 'certain'));
  const found = rating ? kept.filter(one => ratingOf(one) === rating) : kept;
  const shown = isAll ? found : found.slice(0, SHOWN);
  const toggle = (id: string): void => setOpen(now => (now.has(id) ? new Set([...now].filter(one => one !== id)) : new Set([...now, id])));
  const problem = figures.feed ? feedProblem(figures.feed) : null;
  const named = [...(chosen ? [chosen] : []), ...read.filter(one => one.assetId !== assetId && one.known?.found.length)];
  return (
    <section className="ws-card" aria-labelledby={MATCHES_ID}>
      <div className="ws-card-head">
        <span className="ws-card-name">
          <h2 className="ws-card-title" id={MATCHES_ID} ref={heading} tabIndex={-1}>Advisory matches</h2>
          <About of="Advisory matches"><MetricText names={['Advisory matches']} /></About>
        </span>
        {every.length ? (
          <span className="ws-head-end">
            <Segmented name="Matches by state" options={STATES} chosen={state ?? 'all'} onChoose={value => onNarrow({ ...narrowing, state: value === 'all' ? null : value })} />
            <select className="ws-select ws-select-quiet" aria-label="Repository of the matches" value={assetId ?? ''} onChange={event => onNarrow({ ...narrowing, assetId: event.target.value || null })}>
              <option value="">All repositories</option>
              {named.map(one => <option key={one.assetId} value={one.assetId}>{one.fullName}</option>)}
            </select>
          </span>
        ) : null}
      </div>
      {problem ? <Callout tone="warning"><p className="ws-text">{problem}</p></Callout> : null}
      {every.length ? <ShareBar name="Advisories by the severity they were given" shares={ratings(kept)} chosen={rating} onChoose={next => onNarrow({ ...narrowing, rating: next })} /> : null}
      <ul className="ws-notes ws-notes-parted ws-row-meta" aria-label="What these matches say">
        {every.length ? <li>By version, not by whether it can be reached</li> : null}
        {figures.limits.map(one => <li key={one}>{one}</li>)}
      </ul>
      {every.length ? null : <NoMatch figures={figures} link={link} />}
      {shown.length ? (
        <DenseTable caption="Each advisory that names a version in use: its severity, the package and what mends it, the repositories, since when, and whether the match is certain" heads={HEADS} className="ws-matches">
          {shown.map(one => <MatchRow key={one.advisoryId} match={one} isOpen={open.has(one.advisoryId)} onToggle={() => toggle(one.advisoryId)} link={link} goOn={goOn} />)}
        </DenseTable>
      ) : null}
      {every.length && !found.length ? <p className="ws-text ws-muted">No match fits these filters. <button type="button" className="ws-link-button" onClick={() => { onNarrow(NOT_NARROWED); goOn(); }}>Show all</button></p> : null}
      {found.length > SHOWN ? <LeavesFocus to={goOn}><button type="button" className="ws-reset ws-more" aria-expanded={isAll} onClick={() => setIsAll(now => !now)}>{isAll ? `Show the first ${SHOWN}` : `Show all ${found.length}`}</button></LeavesFocus> : null}
      <Folds read={read} figures={figures} />
    </section>
  );
}

/* What stands behind the list, each part folded under its name. */
function Folds({ read, figures: { feed } }: { readonly read: readonly Dependencies[]; readonly figures: DependencyFigures }): ReactElement | null {
  if (!feed) return null;
  const knowns = read.flatMap(({ known }) => (known ? [known] : []));
  const ended = read.flatMap(({ known, fullName }) => (known?.ended ?? []).map(one => ({ one, fullName }))).sort((a, b) => (b.one.ended?.at ?? '').localeCompare(a.one.ended?.at ?? ''));
  const isCut = knowns.some(one => endedCount(one) !== String(one.ended.length));
  /* What one feed was made from is the same for each repository, and is told once. */
  const origins = [...new Map(knowns.flatMap(one => one.judged?.sources ?? []).map((one): [string, Origin] => [`${one.source} ${one.ecosystem} ${one.sha256}`, one])).values()];
  const { feed: sources, others, unnamed, idOnly } = sourcesOf({ judged: { sources: origins }, found: knowns.flatMap(one => one.found), ended: knowns.flatMap(one => one.ended) });
  return (
    <div className="ws-folds">
      {ended.length ? (
        <details className="ws-ids">
          <summary>Ended matches: {isCut ? 'at least ' : ''}{ended.length}</summary>
          <ul className="ws-list">
            {ended.map(({ one, fullName }) => (
              <li key={one.judgementId}>
                <span className="ws-mono">{one.advisoryId}</span>, <span className="ws-mono">{one.name} {one.version}</span> in {fullName}: {endedText(one)}
                {one.ended ? <>, <When at={one.ended.at} /></> : null}.
              </li>
            ))}
          </ul>
        </details>
      ) : null}
      <details className="ws-ids"><summary>Version coverage</summary><p className="ws-text ws-muted">{JUDGED_WHAT}</p></details>
      <details className="ws-ids" id={SOURCES_ID}>
        <summary>Sources and dates</summary>
        <div className="ws-opened">
          <dl className="ws-stats">
            <Stat label="Feed">{feed.name ?? 'Not named'}</Stat>
            <Stat label="Data as of">{feed.asOf ? <When at={feed.asOf} /> : 'Unknown'}</Stat>
            <Stat label="Taken here">{feed.takenAt ? <When at={feed.takenAt} /> : 'Never'}</Stat>
            <Stat label="File last checked"><When at={feed.checkedAt} /></Stat>
          </dl>
          {origins.length ? (
            <ul className="ws-list">
              {origins.map(one => (
                <li key={`${one.source} ${one.ecosystem} ${one.sha256}`}>
                  {one.ecosystem}, from {one.source}: as of <When at={one.asOf} />, {wholeText(one)}. SHA-256 <span className="ws-mono">{one.sha256}</span>
                </li>
              ))}
            </ul>
          ) : null}
          {[...sources.map(sourceText), ...others.map(otherSourceText), ...(unnamed ? [unnamedText(unnamed)] : []), ...(idOnly ? [idOnlyText(idOnly)] : [])].map(one => <p key={one} className="ws-text ws-muted">{one}</p>)}
        </div>
      </details>
    </div>
  );
}
