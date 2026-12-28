/*
 * What the deployment's own feed of advisories says of one repository's packages (ADR-125), beside what its scan asked:
 * the feed and its date, what stands, and what no longer does and why. Every sentence is known-model.ts's.
 */
import { useRef, useState } from 'react';
import type { ReactElement } from 'react';

import { Callout, LeavesFocus, StatusChip, When } from '../assets/AssetPages.tsx';
import type { PageLinkOf } from '../assets/AssetPages.tsx';
import { investigateAdvisory } from '../neural/neural-address.ts';
import { kindLabel } from './dependencies-model.ts';
import {
  JUDGED_WHAT, advisorySeverity, byAdvisory, earlierText, endedCount, endedText, feedProblem, idOnlyText, knownLimits, knownVerdict, otherSourceText, ratingOf, ratings, sinceText, sourceText, sourcesOf,
  stateText, unnamedText, versionText, wholeText
} from './known-model.ts';
import type { AdvisoryGroup, Known, Origin, Rating } from './known-model.ts';
import { ShareBar } from './ShareBar.tsx';

/* As many as are read at a glance; the rest are asked for. */
const SHOWN = 20;

/* Where an advisory is followed from this repository on: to the results it put in doubt, and what became of them. */
type Follow = (advisoryId: string) => ReactElement;

/* One advisory with each version of this repository that it names: what may be said of it, then where it is and since when. It goes when it names none any more, and `goOn` then says where the focus goes. */
function Advisory({ group: { first, matches }, follow, goOn }: { readonly group: AdvisoryGroup; readonly follow: Follow; readonly goOn: () => void }): ReactElement {
  const severity = advisorySeverity(first);
  return (
    <li className="ws-mini">
      <p className="ws-row-title">
        <StatusChip look={severity.look}>{severity.label}</StatusChip>{' '}
        <span className="ws-mono">{first.advisoryId}</span>{first.aliases.length ? ` (${first.aliases.join(', ')})` : ''}{first.summary ? `: ${first.summary}` : ''}
      </p>
      <ul className="ws-list">
        {matches.map(one => (
          <li key={one.judgementId}>
            <span className="ws-mono">{one.name} {versionText(one)}</span>. {stateText(one)}{' '}
            <span className="ws-row-meta">
              {one.ecosystem} · {kindLabel(one)} · found in <span className="ws-mono">{one.path}</span>. Known since <When at={one.since} />, {sinceText(one)}.{one.stated ? '' : ' Not read again.'}{earlierText(one)}
            </span>
          </li>
        ))}
      </ul>
      <LeavesFocus to={goOn}><div className="ws-actions">{follow(first.advisoryId)}</div></LeavesFocus>
    </li>
  );
}

/* The gravest first, as the service lists them, or those of one severity. The button may go while it is held, since the page reads again by itself: `goOn` then says where focus goes. */
function Standing({ groups, label, follow, goOn }: { readonly groups: readonly AdvisoryGroup[]; readonly label: string; readonly follow: Follow; readonly goOn: () => void }): ReactElement {
  const [all, setAll] = useState(false);
  const [rating, setRating] = useState<Rating | null>(null);
  const found = rating ? groups.filter(one => ratingOf(one) === rating) : groups;
  return (
    <>
      <ShareBar name="Advisories by the severity they were given" shares={ratings(groups)} chosen={rating} onChoose={setRating} />
      {found.length ? (
        <ul className="ws-cards" aria-label={label}>
          {(all ? found : found.slice(0, SHOWN)).map(one => <Advisory key={one.advisoryId} group={one} follow={follow} goOn={goOn} />)}
        </ul>
      ) : <p className="ws-text ws-muted">None of those listed was given that severity.</p>}
      {found.length > SHOWN ? (
        <LeavesFocus to={goOn}>
          <div className="ws-actions">
            <button type="button" className="ws-btn ws-btn-secondary ws-btn-small" aria-expanded={all} onClick={() => setAll(now => !now)}>
              {all ? `Show the first ${SHOWN} only` : `Show all ${found.length}`}
            </button>
          </div>
        </LeavesFocus>
      ) : null}
    </>
  );
}

function Ended({ known }: { readonly known: Known }): ReactElement {
  return (
    <details className="ws-ids">
      <summary>No longer said of this repository: {endedCount(known)}</summary>
      <ul className="ws-list">
        {known.ended.map(one => (
          <li key={one.judgementId}>
            <span className="ws-mono">{one.advisoryId}</span>, <span className="ws-mono">{one.name} {one.version}</span>: {endedText(one)}
            {one.ended ? <>, <When at={one.ended.at} /></> : null}.
          </li>
        ))}
      </ul>
    </details>
  );
}

/* Whose words these are, and what they were read from: how old that is, whether it was known to be all there was, and the digest by which a judgement can be made again. */
function Source({ known, origins }: { readonly known: Known; readonly origins: readonly Origin[] }): ReactElement | null {
  const { feed, others, unnamed, idOnly } = sourcesOf(known);
  if (!feed.length && !others.length && !unnamed && !idOnly) return null;
  return (
    <details className="ws-ids">
      <summary>Where these advisories are from</summary>
      {feed.map(one => <p key={one} className="ws-text ws-muted">{sourceText(one)}</p>)}
      {origins.length ? (
        <ul className="ws-list">
          {origins.map(one => (
            <li key={`${one.source} ${one.ecosystem}`}>
              {one.ecosystem}, from {one.source}: as of <When at={one.asOf} />, {wholeText(one)}. SHA-256 <span className="ws-mono">{one.sha256}</span>
            </li>
          ))}
        </ul>
      ) : null}
      {others.map(one => <p key={one} className="ws-text ws-muted">{otherSourceText(one)}</p>)}
      {unnamed ? <p className="ws-text ws-muted">{unnamedText(unnamed)}</p> : null}
      {idOnly ? <p className="ws-text ws-muted">{idOnlyText(idOnly)}</p> : null}
    </details>
  );
}

/* Nothing where the deployment was never given a feed: then there is nobody who says anything. */
export function KnownAdvisories({ known, assetId, fullName, link }: { readonly known: Known | null; readonly assetId: string; readonly fullName: string; readonly link: PageLinkOf }): ReactElement | null {
  const heading = useRef<HTMLHeadingElement>(null);
  const follow: Follow = id => link(investigateAdvisory(id, assetId), 'Investigate', `Investigate ${id} in ${fullName}`);
  if (!known?.feed) return null;
  const { feed, judged, found, ended } = known;
  const problem = feedProblem(feed);
  const limits = knownLimits(known);
  return (
    <>
      <h4 className="ws-subtitle" ref={heading} tabIndex={-1}>Known advisories</h4>
      {problem ? <Callout tone="warning"><p className="ws-text">{problem}</p></Callout> : null}
      <p className="ws-summary">{knownVerdict(known)}</p>
      {feed.takenAt ? (
        <p className="ws-row-meta">
          By {feed.name}{feed.asOf ? <>, as of <When at={feed.asOf} /></> : null}; taken here <When at={feed.takenAt} />{judged ? <>; judged <When at={judged.judgedAt} /></> : null}.
        </p>
      ) : null}
      {limits.length ? <ul className="ws-list">{limits.map(line => <li key={line}>{line}</li>)}</ul> : null}
      {found.length ? <Standing groups={byAdvisory(found)} label={`Known advisories in ${fullName}`} follow={follow} goOn={() => heading.current?.focus()} /> : null}
      {ended.length ? <Ended known={known} /> : null}
      {judged ? <details className="ws-ids"><summary>Which versions are judged, and which are not</summary><p className="ws-text ws-muted">{JUDGED_WHAT}</p></details> : null}
      <Source known={known} origins={judged?.sources ?? []} />
    </>
  );
}
