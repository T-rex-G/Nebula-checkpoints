/*
 * What became of the findings, day by day (NX-8, ADR-128). Above the line stands how many findings a day's results had
 * that the ones before them had not, below it how many they had no more. A day without a result is empty, and one with a
 * result that could not be compared, and no change of another, has a ring on the line: neither is a day without a change,
 * which has a dot there.
 *
 * The drawing says nothing that is only in it: the figures above it add it up, its caption names the most there was of
 * each in a day, and the same days are a table under it. So it is not read to who cannot see it.
 */
import type { CSSProperties, ReactElement } from 'react';

import type { Bar } from './posture-model.ts';

/* A day of UTC, in the reader's own words: "20 Dec". */
const dayText = (day: string): string => new Date(`${day}T00:00:00Z`).toLocaleDateString(undefined, { timeZone: 'UTC', day: 'numeric', month: 'short' });
const resultsText = (count: number): string => `${count} ${count === 1 ? 'result' : 'results'}`;
function dayTitle(one: Bar): string {
  if (one.state === 'none') return `${dayText(one.day)}: no result`;
  if (one.state === 'uncompared') return `${dayText(one.day)}: ${resultsText(one.results)}, not compared`;
  return `${dayText(one.day)}: ${one.added} new or back, ${one.gone} no longer found, by ${one.state === 'part' ? `${one.compared} of ${resultsText(one.results)}; the rest not compared` : resultsText(one.results)}`;
}

type Way = 'added' | 'gone';
/* The most there was of one in a day, and the first day that had as many. */
function mostOf(bars: readonly Bar[], way: Way): { readonly count: number; readonly day: string } | null {
  const count = Math.max(0, ...bars.map(one => one[way]));
  const first = bars.find(one => one[way] === count);
  return count && first ? { count, day: dayText(first.day) } : null;
}
const mostText = (bars: readonly Bar[]): string => {
  const [added, gone] = [mostOf(bars, 'added'), mostOf(bars, 'gone')];
  const said = [added ? `${added.count} new or back, on ${added.day}` : '', gone ? `${gone.count} no longer found, on ${gone.day}` : ''].filter(Boolean);
  return said.length ? `Most in one day: ${said.join('; ')}.` : 'No result that was compared changed anything.';
};

const FULL = 100;
const partOf = (count: number, most: number): CSSProperties => ({ height: `${(FULL * count) / most}%` });

function DayTable({ bars }: { readonly bars: readonly Bar[] }): ReactElement {
  const told = bars.filter(one => one.state !== 'none').reverse();
  return (
    <details className="ws-commit">
      <summary>These days as a table</summary>
      <table className="ws-table ws-days-table">
        <caption className="ws-sr">Each day with a result, the latest first: how many results there were, how many of them were compared with the one before, and what those changed</caption>
        <thead>
          <tr><th scope="col">Day (UTC)</th><th scope="col" className="ws-num">Results compared</th><th scope="col" className="ws-num">New or back</th><th scope="col" className="ws-num">No longer found</th></tr>
        </thead>
        <tbody>
          {told.map(one => (
            <tr key={one.day}>
              <th scope="row">{dayText(one.day)}</th><td className="ws-num">{one.compared} of {one.results}</td>
              {one.compared ? <><td className="ws-num">{one.added}</td><td className="ws-num">{one.gone}</td></> : <td className="ws-num ws-muted" colSpan={2}>Not known</td>}
            </tr>
          ))}
        </tbody>
      </table>
    </details>
  );
}

export function ChangeChart({ bars }: { readonly bars: readonly Bar[] }): ReactElement {
  const [up, down] = [mostOf(bars, 'added')?.count ?? 0, mostOf(bars, 'gone')?.count ?? 0];
  /* One scale for both ways, so a finding is as tall below the line as above it. */
  const rows = { gridTemplateRows: `minmax(0,${Math.max(up, 1)}fr) minmax(0,${Math.max(down, 1)}fr)` };
  const [first, last] = [bars[0], bars.at(-1)];
  return (
    <figure className="ws-days">
      <div className="ws-days-plot" aria-hidden="true">
        <span className="ws-days-scale" style={rows}><span>{up || ''}</span><span>{down || ''}</span></span>
        <span className="ws-days-bars">
          {bars.map(one => (
            <span key={one.day} className="ws-day" data-state={one.state} data-mark={one.mark ?? undefined} title={dayTitle(one)} style={rows}>
              <span className="ws-day-added">{one.added ? <span style={partOf(one.added, up)} /> : null}</span>
              <span className="ws-day-gone">{one.gone ? <span style={partOf(one.gone, down)} /> : null}</span>
            </span>
          ))}
        </span>
        <span className="ws-days-ends"><span>{first ? dayText(first.day) : ''}</span><span>{last ? `${dayText(last.day)}, today` : ''}</span></span>
      </div>
      <figcaption className="ws-days-key">
        <span><span className="ws-key-mark" data-key="added" aria-hidden="true" />New or back</span>
        <span><span className="ws-key-mark" data-key="gone" aria-hidden="true" />No longer found</span>
        <span><span className="ws-key-mark" data-key="still" aria-hidden="true" />No change</span>
        <span><span className="ws-key-mark" data-key="uncompared" aria-hidden="true" />Not compared</span>
        <span className="ws-days-most">By day, in UTC. {mostText(bars)}</span>
      </figcaption>
      <DayTable bars={bars} />
    </figure>
  );
}
