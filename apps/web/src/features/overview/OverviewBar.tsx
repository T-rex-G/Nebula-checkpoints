/*
 * What the first page is of (NX-9): its period, a repository or an account, how grave and how sure. Each choice is at
 * once in the address and in every link down from the page. A narrow screen has the period in view and the rest in a
 * sheet.
 */
import { useState } from 'react';
import type { ReactElement, RefObject } from 'react';

import { Choices, Popover, Segmented, Sheet, useMedia } from '../../components/controls.tsx';
import type { Option } from '../../components/controls.tsx';
import { SEVERITIES, severityLabel, verdictLabel } from '../code-security/scan-model.ts';
import { VERDICTS } from '../code-security/standing-model.ts';
import type { Verdict } from '../code-security/standing-model.ts';
import { PLAIN_VIEW, datesOf, datesProblem, datesText, daysIn, isBySeverity, isNarrowed, severitiesText } from './overview-view.ts';
import type { Dates, OverviewView } from './overview-view.ts';
import { NO_VIEW, WINDOWS } from './posture-model.ts';

export interface Choice { readonly assetId: string; readonly fullName: string }
interface BarProps {
  readonly view: OverviewView; readonly today: string; readonly repositories: readonly Choice[]; readonly onChange: (view: OverviewView) => void;
  /* The way back from a period that was opened in the chart, and its button; null where none was. */
  readonly onBack: (() => void) | null; readonly backButton: RefObject<HTMLButtonElement | null>;
}

const EVERY = '';
const ownerOf = (fullName: string): string => fullName.slice(0, fullName.indexOf('/'));
const PERIODS: readonly Option<string>[] = WINDOWS.map(days => ({ value: String(days), label: `${days} days` }));
const VALIDATIONS: readonly Option<Verdict | typeof EVERY>[] = [{ value: EVERY, label: 'Any' }, ...VERDICTS.map(value => ({ value, label: verdictLabel(value) }))];

const Chevron = (): ReactElement => <svg className="ws-filter-mark" viewBox="0 0 16 16" aria-hidden="true" focusable="false"><path d="M4.5 6.5 8 10l3.5-3.5" /></svg>;
const Sliders = (): ReactElement => <svg className="ws-filter-mark" viewBox="0 0 16 16" aria-hidden="true" focusable="false"><path d="M2.5 5h7M12.5 5h1M2.5 11h1M6.5 11h7M11 3.5v3M5 9.5v3" /></svg>;

/* Days by their dates, both included. They are taken once they can be, and until then it is said why not. */
function DateRange({ view, today, onChoose }: Pick<BarProps, 'view' | 'today'> & { readonly onChoose: (dates: Dates) => void }): ReactElement {
  const [dates, setDates] = useState(() => datesOf(view, today));
  const problem = datesProblem(dates, today);
  const field = (name: 'from' | 'to', label: string): ReactElement => (
    <label className="ws-field"><span className="ws-field-label">{label}</span>
      <input type="date" className="ws-input" data-first={name === 'from' ? '' : undefined} max={today} value={dates[name]} onChange={event => setDates({ ...dates, [name]: event.target.value })} />
    </label>
  );
  return (
    <form className="ws-dates" onSubmit={event => { event.preventDefault(); if (!problem) onChoose(dates); }}>
      {field('from', 'From')}{field('to', 'To')}
      <p className="ws-row-meta" role="status">{problem ?? (dates.from === dates.to ? '1 day' : `${daysIn(dates)} days, both included`)}</p>
      <button type="submit" className="ws-btn ws-btn-secondary ws-btn-small" aria-disabled={problem ? true : undefined}>Apply</button>
    </form>
  );
}

/* One filter as the bar and the sheet have it: what it is, what is chosen, and the list to choose from. */
interface Filter { readonly name: string; readonly value: string | null; readonly choices: (onDone?: () => void) => ReactElement }
function filtersOf({ view, repositories, onChange }: BarProps): readonly Filter[] {
  const named = repositories.find(one => one.assetId === view.assetId)?.fullName;
  const accounts = [...new Set([...repositories.map(one => ownerOf(one.fullName)), ...(view.account ? [view.account] : [])])].sort((a, b) => a.localeCompare(b));
  const listed = [{ value: EVERY, label: 'All repositories' }, ...repositories.map(one => ({ value: one.assetId, label: one.fullName }))];
  const account: Filter = {
    name: 'Account', value: view.account, choices: onDone => (
      <Choices name="Account" options={[{ value: EVERY, label: 'All accounts' }, ...accounts.map(value => ({ value, label: value }))]} chosen={[view.account ?? EVERY]}
        onChoose={([value]) => onChange({ ...view, account: value || null, assetId: null })} {...(onDone ? { onDone } : {})} />
    )
  };
  return [
    {
      /* A repository that the address names and the list does not, or not yet: the page is of it all the same. */
      name: 'Repository', value: view.assetId && (named?.slice(named.indexOf('/') + 1) ?? 'From the address'), choices: onDone => (
        <Choices name="Repository" options={listed} chosen={[view.assetId ?? EVERY]} onChoose={([value]) => onChange({ ...view, assetId: value || null, account: null })} {...(onDone ? { onDone } : {})} />
      )
    },
    /* With one account there is nothing to choose between. */
    ...(accounts.length > 1 ? [account] : []),
    {
      name: 'Severity', value: isBySeverity(view) ? severitiesText(view.severities) : null, choices: () => (
        <Choices name="Severity" isMany options={SEVERITIES.map(value => ({ value, label: severityLabel(value) }))} chosen={view.severities} onChoose={severities => onChange({ ...view, severities })} />
      )
    },
    {
      name: 'Validation', value: view.verdict && verdictLabel(view.verdict), choices: onDone => (
        <Choices name="Validation" options={VALIDATIONS} chosen={[view.verdict ?? EVERY]} onChoose={([value]) => onChange({ ...view, verdict: VERDICTS.find(one => one === value) ?? null })} {...(onDone ? { onDone } : {})} />
      )
    }
  ];
}

/* It is there while something is chosen, and for as long as it has the focus: pressing it moves neither the page nor the reader. */
function Reset({ view, onChange }: Pick<BarProps, 'view' | 'onChange'>): ReactElement | null {
  const [isHeld, setIsHeld] = useState(false);
  const isSet = isNarrowed(view);
  if (!isSet && !isHeld) return null;
  return (
    <button type="button" className="ws-reset" aria-disabled={isSet ? undefined : true} onFocus={() => setIsHeld(true)} onBlur={() => setIsHeld(false)} onClick={() => { if (isSet) onChange(PLAIN_VIEW); }}>Reset</button>
  );
}

const NARROW = '(max-width: 719.98px)';
export function OverviewBar(props: BarProps): ReactElement {
  const { view, today, onChange, onBack, backButton } = props;
  const isNarrow = useMedia(NARROW);
  const [isOpen, setIsOpen] = useState(false);
  const filters = filtersOf(props);
  const count = filters.filter(one => one.value).length + (view.dates ? 1 : 0);
  const custom = <DateRange key={`${view.days} ${view.dates?.from ?? ''} ${view.dates?.to ?? ''}`} view={view} today={today} onChoose={dates => onChange({ ...view, dates })} />;
  const back = onBack ? (
    <button ref={backButton} type="button" className="ws-btn ws-btn-secondary ws-btn-small" onClick={onBack}><span aria-hidden="true">←</span>Back to {view.days} days</button>
  ) : null;
  return (
    <div className="ws-bar" role="group" aria-label="Filters">
      <Segmented name="Period" options={PERIODS} chosen={view.dates ? null : String(view.days)} onChoose={value => onChange({ ...view, dates: null, days: WINDOWS.find(one => String(one) === value) ?? NO_VIEW.days })}>
        {isNarrow ? null : (
          <Popover name="Custom dates" className="ws-segmented-one" isChosen={view.dates !== null} button={view.dates ? datesText(view.dates) : 'Custom'}>
            {close => <DateRange view={view} today={today} onChoose={dates => { close(); onChange({ ...view, dates }); }} />}
          </Popover>
        )}
      </Segmented>
      {isNarrow ? (
        <>
          <button type="button" className="ws-filter" data-on={count ? '' : undefined} aria-haspopup="dialog" onClick={() => setIsOpen(true)}><Sliders />Filters{count ? <b>{count}</b> : null}</button>
          <Sheet isOpen={isOpen} title="Filters" onClose={() => setIsOpen(false)}
            foot={<><Reset view={view} onChange={onChange} /><button type="button" className="ws-btn ws-btn-primary" onClick={() => setIsOpen(false)}>Done</button></>}>
            <section className="ws-sheet-part"><h3 className="ws-sheet-name">Dates</h3>{custom}</section>
            {/* The long list of repositories stands last, so that the short ones are not under it. */}
            {filters.toReversed().map(one => <section key={one.name} className="ws-sheet-part"><h3 className="ws-sheet-name">{one.name}</h3>{one.choices()}</section>)}
          </Sheet>
        </>
      ) : (
        <>
          {filters.map(one => (
            <Popover key={one.name} name={one.name} className="ws-filter" isChosen={one.value !== null} button={<>{one.name}{one.value ? <b>{one.value}</b> : null}<Chevron /></>}>{close => one.choices(close)}</Popover>
          ))}
          <Reset view={view} onChange={onChange} />
        </>
      )}
      {back}
    </div>
  );
}
