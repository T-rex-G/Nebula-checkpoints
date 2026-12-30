/*
 * How findings came, went and stood over the period (NX-9): what was new, reappeared or was verified resolved, by day or
 * week; what was open at the end of each; and how long those took that a later result no longer had. Days of which
 * nothing can be told are gaps and rings, and the three say of how many results they are.
 */
import { useState } from 'react';
import type { ReactElement } from 'react';

import { ColumnTable, Columns, Legend } from '../../components/charts/Columns.tsx';
import type { ColumnBucket, Series, Totals } from '../../components/charts/Columns.tsx';
import { Range } from '../../components/charts/marks.tsx';
import { Segmented } from '../../components/controls.tsx';
import type { Option } from '../../components/controls.tsx';
import { SeverityMark } from '../code-security/FindingsPage.tsx';
import { SEVERITIES, severityLabel } from '../code-security/scan-model.ts';
import type { Severity } from '../code-security/scan-model.ts';
import { NoHistory, NotNarrowed, Panel } from './Panel.tsx';
import type { PanelProps } from './Panel.tsx';
import { backlogOf, backlogTotal, hoursText, isOfDays, lifeKnown, lifeOf, lifeTotal } from './overview-figures.ts';
import type { Backlog, BucketName, History, Life } from './overview-figures.ts';
import type { Dates, OverviewView } from './overview-view.ts';
import { changeFigures, changeSentence } from './posture-model.ts';
import type { How } from './posture-model.ts';

const VIEWS: readonly Option<'life' | 'open' | 'lasting'>[] = [{ value: 'life', label: 'Lifecycle' }, { value: 'open', label: 'Open backlog' }, { value: 'lasting', label: 'Time to resolution' }];
type Shown = (typeof VIEWS)[number]['value'];

const LIFE: readonly Series<How>[] = [
  { key: 'new', label: 'New', side: 'up', fill: 'appeared' }, { key: 'back', label: 'Reappeared', side: 'up', fill: 'appeared', texture: 'striped' },
  { key: 'gone', label: 'Verified resolved', side: 'down', fill: 'resolved' }
];
/* The gravest stands on the line, where its height can be compared from one day to the next. */
const OPEN: readonly Series<Severity>[] = SEVERITIES.map(key => ({ key, label: severityLabel(key), side: 'up', fill: key }));

const results = (count: number): string => `${count} ${count === 1 ? 'result' : 'results'}`;
/* `isCut` where not every result that changed something was looked at: which day those were of nobody says, so each is told as at least that, one kind of which nothing was seen as not known, and none is said to have no result. */
function lifeBucket(name: BucketName, life: Life | null, isCut: boolean): ColumnBucket<How> {
  if (!life) return { ...name, values: null, note: 'Not known' };
  const apart = life.results - life.compared;
  if (!life.results && !isCut) return { ...name, values: null, note: 'No scan finished with a result' };
  const known = lifeKnown(life, isCut);
  const note = [apart ? `${apart} of ${results(life.results)} not comparable` : '', isCut ? 'Not all were looked at' : ''].filter(Boolean).join('. ');
  return { ...name, values: LIFE.some(one => known[one.key] !== null) ? known : null, isRinged: apart > 0, note: note || null };
}
const openBucket = (name: BucketName, open: Backlog | null): ColumnBucket<Severity> => ({ ...name, values: open, note: open ? null : 'No result by then' });

/* One of the two charts: its legend, which puts a part out of sight, the chart, and the same in numbers. */
function Chart<K extends string>({ name, series, buckets, totals, extra, first, onOpen }: {
  readonly name: string; readonly series: readonly Series<K>[]; readonly buckets: readonly ColumnBucket<K>[]; readonly totals: Totals<K>;
  readonly extra?: ReactElement | null; readonly first: string; readonly onOpen?: ((at: number) => void) | undefined;
}): ReactElement {
  const [off, setOff] = useState<ReadonlySet<K>>(new Set());
  const toggle = (key: K): void => setOff(now => new Set(now.has(key) ? [...now].filter(one => one !== key) : [...now, key]));
  const hidden = series.filter(one => off.has(one.key)).map(one => one.label.toLowerCase());
  return (
    <>
      <div className="ws-legend"><Legend series={series} totals={totals} off={off} onToggle={toggle} />{extra}</div>
      <Columns name={name} series={series} off={off} buckets={buckets} onOpen={onOpen} />
      <div className="ws-chart-foot">
        <ColumnTable caption={name} first={first} series={series} buckets={buckets} noteHead={buckets.some(one => one.note) ? 'Note' : null} />
        <p className="ws-row-meta" role="status">{hidden.length ? `Not shown: ${hidden.join(', ')}. The scale stays.` : ''}</p>
      </div>
    </>
  );
}

/* How long findings were there, from the first result that had one to the first comparable one that did not. Both counts are of those whose beginning is known, which is said above them, and where there is none there is no count. What is still found is not said to be open: somebody may have decided about it. */
function LastingRows({ history, view }: { readonly history: History; readonly view: OverviewView }): ReactElement {
  const all = history.trends.lasting.filter(one => !view.severities.length || view.severities.includes(one.severity));
  const most = Math.max(1, ...all.map(one => one.p90Hours ?? 0));
  /* Where not every history was looked through, that there is none in what was says nothing of the rest. */
  const noneText = (isBegun: boolean): string => (isBegun ? 'None with both ends known' : 'None with a known beginning');
  return (
    <>
      <p className="ws-row-meta">How long findings were there that were verified resolved {history.within}. The dot is the median, the bar ends at p90. Only findings with a known beginning are counted: when those of a first result began, nobody knows.</p>
      <ul className="ws-lines ws-lasting">
        {SEVERITIES.filter(severity => !view.severities.length || view.severities.includes(severity)).map(severity => {
          const one = all.find(each => each.severity === severity);
          const isKnown = one && one.p50Hours !== null && one.p90Hours !== null;
          const isBegun = Boolean(one && one.count + one.open > 0);
          return (
            <li key={severity} className="ws-line">
              <span className="ws-line-label"><SeverityMark severity={severity}>{severityLabel(severity)}</SeverityMark></span>
              {isKnown ? <Range half={one.p50Hours ?? 0} most={one.p90Hours ?? 0} of={most} /> : <span className="ws-muted">{history.trends.lastingCut ? 'Unknown' : noneText(isBegun)}</span>}
              <span className="ws-lasting-said">
                <span>{isKnown ? <>Median <b>{hoursText(one.p50Hours ?? 0)}</b></> : null}</span><span>{isKnown ? <>p90 <b>{hoursText(one.p90Hours ?? 0)}</b></> : null}</span>
                <span>{one && isBegun ? `${one.count} resolved, ${one.open} still found` : null}</span>
              </span>
            </li>
          );
        })}
      </ul>
      {history.trends.lastingCut ? <p className="ws-row-meta">At least: not every repository&apos;s history was looked through.</p> : null}
      <NotNarrowed by={view.verdict ? 'validation' : null} />
    </>
  );
}

export function LifecyclePanel({ posture, view, history, isBusy, said, retry, onDates }: Omit<PanelProps, 'rows' | 'named' | 'link'> & {
  readonly isBusy: boolean; readonly said: string | null; readonly retry: () => void; readonly onDates: (dates: Dates) => void;
}): ReactElement {
  const [shown, setShown] = useState<Shown>('life');
  const life = history ? lifeOf(history.trends, view) : [];
  const sum = lifeTotal(life);
  const isCut = history?.trends.changesCut ?? false;
  /* Without a history the answer of now tells of its own days, where the view is of those. */
  const ofNow = isOfDays(posture, view) ? changeFigures(posture) : null;
  const told = history ? {
    ...sum, first: history.trends.changes.reduce((all, one) => all + (one?.first ?? 0), 0), leftOut: history.trends.scope.leftOut,
    notCompared: sum.results - sum.compared - history.trends.changes.reduce((all, one) => all + (one?.first ?? 0), 0)
  } : ofNow;
  /* A period of one bucket is as narrow as it gets. */
  const open = history && history.names.length > 1 ? (at: number): void => { const name = history.names[at]; if (name) onDates(name.dates); } : undefined;
  const first = history?.trends.bucket === 'week' ? 'Week' : 'Day';
  const apart = sum.results - sum.compared;
  return (
    <Panel id="wsLifecycleTitle" title="Finding lifecycle" className="ws-lifecycle" metrics={['Finding lifecycle']} about={told ? <p>{changeSentence(told, isCut)}</p> : null} isBusy={isBusy}
      end={<Segmented name="Show" options={VIEWS} chosen={shown} onChoose={setShown} />}>
      {history ? null : <NoHistory said={said} retry={retry} />}
      {history && shown === 'life' ? (
        <Chart key="life" name={`New, reappeared and verified resolved findings ${history.within}, by ${first.toLowerCase()}`} series={LIFE} first={first} totals={lifeKnown(sum, isCut)} onOpen={open}
          buckets={history.names.map((name, at) => lifeBucket(name, life[at] ?? null, isCut))}
          extra={apart ? <span className="ws-legend-ring"><span className="ws-ring-mark" aria-hidden="true" />Not comparable <b>{apart}</b></span> : null} />
      ) : null}
      {history && shown === 'open' ? <Backlogs history={history} view={view} first={first} onOpen={open} /> : null}
      {history && shown === 'lasting' ? <LastingRows history={history} view={view} /> : null}
      {isCut && shown === 'life' ? <p className="ws-row-meta">At least: not all results, or not all that they changed, were looked at.</p> : null}
    </Panel>
  );
}

function Backlogs({ history, view, first, onOpen }: { readonly history: History; readonly view: OverviewView; readonly first: string; readonly onOpen: ((at: number) => void) | undefined }): ReactElement {
  if (history.trends.openCut) return <NoHistory said="There is more history than one answer looks through. A shorter period or one repository can be shown." retry={null} />;
  const backlog = backlogOf(history.trends, view);
  const series = OPEN.filter(one => !view.severities.length || view.severities.includes(one.key));
  const latest = backlog.at(-1) ?? null;
  return (
    <Chart key="open" name={`Open findings by severity ${history.within}, at the end of each ${first.toLowerCase()}`} series={series} first={first} totals={latest} onOpen={onOpen}
      buckets={history.names.map((name, at) => openBucket(name, backlog[at] ?? null))}
      extra={latest ? <span className="ws-legend-ring">Open at the end <b>{backlogTotal(latest)}</b></span> : null} />
  );
}
