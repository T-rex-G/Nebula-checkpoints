/*
 * How many records there were in each day or week (NX-9), of what the page is narrowed to: what was allowed and
 * recorded over the line, what was refused under it. The service counts them all, also those that the list below has
 * not read. Where it cannot, the list stands without the chart.
 */
import { useCallback } from 'react';
import type { ReactElement } from 'react';

import { ColumnTable, Columns, Swatch } from '../../components/charts/Columns.tsx';
import type { ColumnBucket, Series } from '../../components/charts/Columns.tsx';
import type { Answer } from '../assets/assets-model.ts';
import { loaded, useHeld } from '../assets/AssetPages.tsx';
import type { Loaded, Send } from '../assets/AssetPages.tsx';
import { bucketNames } from '../overview/overview-figures.ts';
import { PLAIN_VIEW, datesOf, datesText, dayOf, zoneOf } from '../overview/overview-view.ts';
import type { Dates } from '../overview/overview-view.ts';
import { activityDaysPath, decisionLabel, readActivityDays } from './activity-model.ts';
import type { ActivityDays, ActivityView, Decision } from './activity-model.ts';

const SERIES: readonly Series<Decision>[] = [
  { key: 'allow', label: decisionLabel('allow'), side: 'up', fill: 'appeared' }, { key: 'record', label: decisionLabel('record'), side: 'up', fill: 'ended' },
  { key: 'deny', label: decisionLabel('deny'), side: 'down', fill: 'appeared', texture: 'striped' }
];
const ALL: ReadonlySet<never> = new Set();
const take = (answer: Answer | null): Loaded<ActivityDays> => loaded(answer, readActivityDays, 'The days could not be read.');

export function ActivityChart({ send, view, told, onDates }: {
  readonly send: Send; readonly view: ActivityView;
  /* Another value whenever the list was read again. */
  readonly told: string | null; readonly onDates: (dates: Dates) => void;
}): ReactElement | null {
  const today = dayOf(new Date());
  const dates = view.dates ?? datesOf(PLAIN_VIEW, today);
  const path = activityDaysPath(view, dates, zoneOf(Intl.DateTimeFormat().resolvedOptions().timeZone));
  const { read } = useHeld(send, told === null ? null : path, take);
  const value = read.kind === 'ready' ? read.value : null;
  const names = value && bucketNames(value);
  const open = useCallback((at: number): void => { const name = names?.[at]; if (name) onDates(name.dates); }, [names, onDates]);
  if (!value || !names) return null;
  if (!value.counts) return <p className="ws-row-meta">More records than one answer counts by day. Choose fewer days to see them.</p>;
  const { counts } = value;
  const buckets = names.map((name, at): ColumnBucket<Decision> => ({ ...name, values: counts[at] ?? null }));
  const name = `Records by ${value.bucket}, ${datesText(dates)}`;
  return (
    <div className="ws-small-chart ws-activity-chart">
      <p className="ws-keys"><b>{name}</b>{SERIES.map(one => <span key={one.key}><Swatch fill={one.fill} texture={one.texture} />{one.label}</span>)}</p>
      <Columns name={name} series={SERIES} off={ALL} buckets={buckets} onOpen={names.length > 1 ? open : undefined} />
      <ColumnTable caption={name} first={value.bucket === 'week' ? 'Week' : 'Day'} series={SERIES} buckets={buckets} noteHead={null} />
    </div>
  );
}
