/*
 * What the panels of the first page are made of (NX-9), once each: the frame with its title and what it can do at the
 * end of that line, what a figure means, a line of a breakdown with its bar, and what stands where there is no history.
 */
import { useLayoutEffect, useRef } from 'react';
import type { ReactElement, ReactNode } from 'react';

import type { PageLinkOf } from '../assets/AssetPages.tsx';
import { About } from '../../components/controls.tsx';
import { Parts } from '../../components/charts/marks.tsx';
import type { Part as BarPart } from '../../components/charts/marks.tsx';
import type { History } from './overview-figures.ts';
import type { OverviewView } from './overview-view.ts';
import { METRICS } from './posture-model.ts';
import type { MetricName, Posture, PostureRow } from './posture-model.ts';

/* What every part of the page is given: the answer as the view narrows it, its repositories, its history where there is one, what advisories name now where that is known, and how a link is made. */
export interface PanelProps {
  readonly posture: Posture; readonly view: OverviewView; readonly rows: readonly PostureRow[]; readonly history: History | null; readonly named: Posture['advisories']['open'] | null; readonly link: PageLinkOf;
}

/* What a figure is counted from, out of what, when, and what it does not say. */
export function MetricText({ names, children }: { readonly names: readonly MetricName[]; readonly children?: ReactNode }): ReactElement {
  return (
    <>
      {METRICS.filter(one => names.includes(one.name)).map(one => (
        <div key={one.name} className="ws-metric">
          <p className="ws-metric-name">{one.name}</p>
          <p>{one.counts}</p>
          <dl>
            <div><dt>Out of</dt><dd>{one.outOf}</dd></div>
            <div><dt>When</dt><dd>{one.when}</dd></div>
            <div><dt>Does not say</dt><dd>{one.not}</dd></div>
          </dl>
        </div>
      ))}
      {children}
    </>
  );
}

/*
 * What has the focus can go with a later answer, as a count that is none by then or a line that was dealt with. The focus
 * then goes on at the panel's heading, before it falls to the document. While React changes the page it tells of no blur,
 * so what had the focus is still known afterwards.
 */
export function Panel({ id, title, metrics, about, end, className = '', isBusy = false, children }: {
  readonly id: string; readonly title: string; readonly metrics?: readonly MetricName[]; readonly about?: ReactNode; readonly end?: ReactNode;
  readonly className?: string; readonly isBusy?: boolean; readonly children: ReactNode;
}): ReactElement {
  const heading = useRef<HTMLHeadingElement>(null);
  const focused = useRef<Element | null>(null);
  useLayoutEffect(() => {
    if (!focused.current || focused.current.isConnected) return;
    focused.current = null;
    /* Whoever left it behind and reads elsewhere is not moved there. */
    if (document.activeElement === document.body) heading.current?.focus({ preventScroll: true });
  });
  /* A window that is left tells of a blur too, and what had the focus has it still. */
  return (
    <section className={`ws-card ws-part-card ${className}`.trim()} aria-labelledby={id} data-old={isBusy ? '' : undefined} onFocus={event => { focused.current = event.target; }}
      onBlur={event => { if (document.activeElement !== event.target) focused.current = null; }}>
      <div className="ws-card-head">
        <span className="ws-card-name">
          <h2 className="ws-card-title" id={id} ref={heading} tabIndex={-1}>{title}</h2>
          {metrics || about ? <About of={title}><MetricText names={metrics ?? []}>{about}</MetricText></About> : null}
        </span>
        {end}
      </div>
      {children}
    </section>
  );
}

/* One line of a breakdown: what it is, how it compares with the others where that is drawn, and how many, which `link` leads to. */
export function Line({ mark, label, parts, of, isNone = false, children }: {
  readonly mark: ReactNode; readonly label: ReactNode; readonly parts?: readonly BarPart[]; readonly of?: number; readonly isNone?: boolean; readonly children: ReactNode;
}): ReactElement {
  return (
    <li className="ws-line" data-none={isNone ? '' : undefined}>
      <span className="ws-line-label">{mark}{label}</span>
      {parts ? <Parts parts={parts} of={of ?? 0} /> : null}
      <span className="ws-line-figure">{children}</span>
    </li>
  );
}

/* What a filter of the page cannot narrow: said beside the figure, since one that ignores it in silence would mislead. */
export const NotNarrowed = ({ by, what }: { readonly by: string | null; readonly what?: string }): ReactElement | null =>
  (by ? <p className="ws-row-meta">{what ? `${what} are not` : 'Not'} narrowed by {by}.</p> : null);

/* In place of a chart whose history could not be read. The figures of now stand without it. */
export function NoHistory({ said, retry }: { readonly said: string | null; readonly retry: (() => void) | null }): ReactElement {
  return (
    <div className="ws-nothing" role="status">
      <p className="ws-text">History unavailable</p>
      {said ? <p className="ws-row-meta">{said}</p> : null}
      {retry ? <button type="button" className="ws-btn ws-btn-secondary ws-btn-small" onClick={retry}>Retry<span className="ws-sr">: read the history</span></button> : null}
    </div>
  );
}
