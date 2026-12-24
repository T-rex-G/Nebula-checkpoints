/*
 * What the deployment's own feed of advisories says of one repository's packages (ADR-125), beside what its scan asked:
 * the feed and its date, what stands, and what no longer does and why. Every sentence is known-model.ts's.
 */
import { useRef, useState } from 'react';
import type { ReactElement } from 'react';

import { Callout, LeavesFocus, Stat, StatusChip, When } from '../assets/AssetPages.tsx';
import { kindLabel } from './dependencies-model.ts';
import {
  JUDGED_WHAT, advisorySeverity, endedCount, endedText, feedProblem, knownLimits, knownVerdict, sinceText, stateText, versionText
} from './known-model.ts';
import type { Known, KnownAdvisory } from './known-model.ts';

/* As many as are read at a glance; the rest are asked for. */
const SHOWN = 20;

function Advisory({ one }: { readonly one: KnownAdvisory }): ReactElement {
  const severity = advisorySeverity(one);
  return (
    <li className="ws-mini">
      <p className="ws-row-title">
        <span className="ws-mono">{one.name} {versionText(one)}</span>{' '}
        <StatusChip look={severity.look}>{severity.label}</StatusChip>
      </p>
      <p className="ws-text"><span className="ws-mono">{one.advisoryId}</span>{one.aliases.length ? ` (${one.aliases.join(', ')})` : ''}{one.summary ? `: ${one.summary}` : ''}</p>
      <p className="ws-text">{stateText(one)}</p>
      <p className="ws-row-meta">
        {one.ecosystem} · {kindLabel(one)} · declared in <span className="ws-mono">{one.path}</span>
      </p>
      <p className="ws-row-meta">Known since <When at={one.since} />, {sinceText(one)}.{one.stated ? '' : ' Not read again.'}</p>
    </li>
  );
}

/* The gravest first, as the service lists them. The button may go while it is held, since the page reads again by itself: `goOn` then says where focus goes. */
function Standing({ found, label, goOn }: { readonly found: readonly KnownAdvisory[]; readonly label: string; readonly goOn: () => void }): ReactElement {
  const [all, setAll] = useState(false);
  return (
    <>
      <ul className="ws-cards" aria-label={label}>
        {(all ? found : found.slice(0, SHOWN)).map(one => <Advisory key={one.judgementId} one={one} />)}
      </ul>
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

/* Nothing where the deployment was never given a feed: then there is nobody who says anything. */
export function KnownAdvisories({ known, fullName }: { readonly known: Known | null; readonly fullName: string }): ReactElement | null {
  const heading = useRef<HTMLHeadingElement>(null);
  if (!known?.feed) return null;
  const { feed, judged, found, ended } = known;
  const problem = feedProblem(feed);
  return (
    <>
      <h4 className="ws-subtitle" ref={heading} tabIndex={-1}>Known advisories</h4>
      {feed.asOf ? (
        <dl className="ws-stats">
          <Stat label="Feed">{feed.name}</Stat>
          <Stat label="As of"><When at={feed.asOf} /></Stat>
          {judged ? <Stat label="Judged"><When at={judged.judgedAt} /></Stat> : null}
        </dl>
      ) : null}
      {problem ? <Callout tone="warning"><p className="ws-text">{problem}</p></Callout> : null}
      <p className="ws-summary">{knownVerdict(known)}</p>
      <ul className="ws-list">{knownLimits(known).map(line => <li key={line}>{line}</li>)}</ul>
      {judged ? <p className="ws-text ws-muted">{JUDGED_WHAT}</p> : null}
      {found.length ? <Standing found={found} label={`Known advisories in ${fullName}`} goOn={() => heading.current?.focus()} /> : null}
      {ended.length ? <Ended known={known} /> : null}
    </>
  );
}
