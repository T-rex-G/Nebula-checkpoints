/*
 * Findings across the workspace's assets (NX-6): what each asset's latest
 * scan found, how it was reached, since when, and what its owner decided;
 * the Reports page's exports of the same; and the posture the Overview leads
 * with, each number with the count it is out of. What the standing means is
 * standing-model.ts's; this draws it. The same page draws a part of Code
 * Security (secrets, dependencies) when given its scope. The filters and the
 * finding opened are kept in the address (findings-address.ts).
 *
 * Colour is never the only signal: a severity is a word and a shape beside
 * its tint, a status is a word. A decision is sent once, with a key that
 * makes a retry the same decision, and its outcome is said in the page's
 * live region.
 */
import { useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';
import type { ReactElement, ReactNode } from 'react';

import { top25Words } from '../../../../../packages/contracts/src/cwe-top25.ts';
import { NO_ANSWER, failureText } from '../assets/assets-model.ts';
import type { Look } from '../assets/assets-model.ts';
import { Callout, Failed, Outcome, Reading, Stat, StatusChip, StatusMark, When, goTo, loaded, motionAllowed, succeeded, useRecordAddress, useSend } from '../assets/AssetPages.tsx';
import type { Loaded, PageDeps, PageLinkOf, Send } from '../assets/AssetPages.tsx';
import { Parts } from '../../components/charts/marks.tsx';
import { About } from '../../components/controls.tsx';
import { MetricText } from '../overview/Panel.tsx';
import { Tile, Tiles, count } from '../overview/Tile.tsx';
import type { Opens } from '../overview/Tile.tsx';
import { SEVERITIES, categoryLabel, locationOf, severityLabel, shortCommit, verdictLabel } from './scan-model.ts';
import type { Severity } from './scan-model.ts';
import {
  ACCEPT_MAX_DAYS, DISPOSITIONS, NO_FILTERS, TRENDS, narrows, advisoryBindingView, advisoryText, repositoryChoices, authLabel, categoryChoices, cweUrl, dayAfter, decisionBody, decisionProblem, decisionsPath,
  comparableOpen, filterFindings, findingsPath, kindSentence, readDecided, readDecisions, readCurrentStanding, roleLabel, severitySplit, statusLabel, statusOf, summarise, toCsv,
  toEvidenceJson, trendLabel, assess, coverageCaveat, emptyCsvText, noResultText, nothingOpenText, VERDICTS, blockerText, clockOf, clockText, clocksText, dueOf, overdueOf, unlistedText, UNNAMED_DAYS,
  DUE_STATES, RESOLVED_STATES, SECRET_GONE, SEVERITY_CHOICES, dueLabel, isSecret, resolvedLabel, resolvedSentence, secretPlaces, severityChoiceLabel, shortAssets, stoodDays,
  waivedSentence, withAnswers
} from './standing-model.ts';
import { assessmentCounts, assessmentScope, exportName, scopeParts, toAssessmentCsv, toAssessmentJson, toAssessmentSarif } from './assessment-export.ts';
import type { AssessmentScope } from './assessment-export.ts';
import { AssetCoverage } from './AssetCoverage.tsx';
import { SeverityMark } from './Severity.tsx';
import type { Clock, Decision, DecisionRequest, DispositionState, Due, Filters, FindingsExportScope, ResolvedState, Standing, Summary, Tracked, Trend } from './standing-model.ts';
import { addressFilters, filtersSearch } from './findings-address.ts';
import { findingInNeural, investigateFinding } from '../neural/neural-address.ts';

const UNREADABLE = 'The findings could not be read: the service answered in a form this page does not know.';

/*
 * The standing, read when the page opens and again after a decision; what is shown stays until the next answer replaces
 * it. Counted as it stands now: a repository no longer selected or listed is left out of the numbers and the list.
 */
function useStanding(send: Send): { readonly standing: Loaded<Standing>; readonly reload: () => void } {
  const [standing, setStanding] = useState<Loaded<Standing>>({ kind: 'loading' });
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    let live = true;
    void (async () => {
      const answer = await send('GET', findingsPath());
      if (live) setStanding(loaded(answer, readCurrentStanding, UNREADABLE));
    })();
    return () => { live = false; };
  }, [send, attempt]);
  return { standing, reload: useCallback(() => setAttempt(n => n + 1), []) };
}

export { SeverityIcon, SeverityMark } from './Severity.tsx';

export function download(name: string, type: string, text: string): void {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = name;
  document.body.append(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 0);
}

const stamp = (): string => dayAfter(new Date(), 0);
/* Exports are written to be read by a person as well as a tool. */
const JSON_INDENT = 2;
const asJson = (value: unknown): string => `${JSON.stringify(value, null, JSON_INDENT)}\n`;

/* One download offered: its button's words, and what it holds when pressed (built then, from the standing given it). */
interface Offer { readonly label: string; readonly name: string; readonly type: string; readonly text: (standing: Standing) => string }

/* The most repositories an export asks for alone; past them it says that it is cut short. */
const REST_MOST = 25;
/* One repository's findings, asked for alone; null where that is not answered. */
async function ofAlone(send: Send, assetId: string): Promise<Standing | null> {
  const answer = await send('GET', findingsPath(assetId));
  return answer && succeeded(answer) ? readCurrentStanding(answer.body) : null;
}
/*
 * The standing an export is made from. When the service's answer was cut short, the repositories it cut are asked for
 * one at a time, up to REST_MOST; one that does not answer stays as it was, and the export says what is missing.
 */
async function whole(send: Send, standing: Standing): Promise<Standing> {
  const none: Promise<ReadonlyMap<string, Standing>> = Promise.resolve(new Map());
  const answers = await shortAssets(standing).slice(0, REST_MOST).reduce(async (before, assetId) => {
    const held = await before;
    const read = await ofAlone(send, assetId);
    return read ? new Map([...held, [assetId, read]]) : held;
  }, none);
  return withAnswers(standing, answers);
}
/*
 * The standing with all findings of the repository that the list is narrowed to. Where the answer had no room for them,
 * that repository is asked for alone, or a figure elsewhere that counts all of them would lead to a shorter list here.
 */
type Rest = 'reading' | 'failed' | null;
interface Alone { readonly of: Standing; readonly assetId: string; readonly answer: Standing | null }
function useNarrowed(send: Send, standing: Standing | null, assetId: string): { readonly standing: Standing | null; readonly rest: Rest } {
  const isShort = standing !== null && shortAssets(standing).includes(assetId);
  const [own, setOwn] = useState<Alone | null>(null);
  useEffect(() => {
    if (!standing || !isShort) return undefined;
    let live = true;
    void (async () => {
      const answer = await ofAlone(send, assetId);
      if (live) setOwn({ of: standing, assetId, answer });
    })();
    return () => { live = false; };
  }, [send, standing, assetId, isShort]);
  const isAnswered = isShort && own?.of === standing && own.assetId === assetId;
  const answer = isAnswered ? own.answer : null;
  const all = useMemo(() => (standing && answer ? withAnswers(standing, new Map([[assetId, answer]])) : standing), [standing, answer, assetId]);
  if (!isShort || answer) return { standing: all, rest: null };
  return { standing: all, rest: isAnswered ? 'failed' : 'reading' };
}

/* Downloads, each named with the day it was taken; `send` is given when they hold everything, so that all of it is read first. */
function Exports({ offers, label, standing, send = null }: {
  readonly offers: readonly Offer[]; readonly label: string; readonly standing: Standing; readonly send?: Send | null;
}): ReactElement {
  const [preparing, setPreparing] = useState<string | null>(null);
  const take = async (offer: Offer): Promise<void> => {
    if (!send || !standing.trackedTruncated) { download(offer.name, offer.type, offer.text(standing)); return; }
    setPreparing(offer.name);
    const all = await whole(send, standing);
    setPreparing(null);
    download(offer.name, offer.type, offer.text(all));
  };
  return (
    <div className="ws-actions" role="group" aria-label={label}>
      {offers.map(offer => (
        <button key={offer.name} type="button" className="ws-btn ws-btn-secondary ws-btn-small" disabled={preparing !== null} onClick={() => { void take(offer); }}>
          {preparing === offer.name ? 'Reading the rest…' : offer.label}
        </button>
      ))}
    </div>
  );
}

/* The findings alone, CSV and JSON: of the findings shown (`shown`) when the filters or the page narrow them, and saying so; else all of them. */
function findingsOffers(shown: readonly Tracked[] | null): readonly Offer[] {
  const scope: FindingsExportScope = shown ? 'shown' : 'all';
  return [
    { label: 'Findings CSV', name: exportName(`findings-${scope}`, stamp(), 'csv'), type: 'text/csv', text: standing => toCsv(standing, shown ?? standing.tracked, scope, new Date()) },
    { label: 'Findings JSON', name: exportName(`findings-${scope}`, stamp(), 'json'), type: 'application/json', text: standing => asJson(toEvidenceJson(standing, new Date(), shown)) }
  ];
}

/* What the CSV of these findings cannot say itself, beside its button. */
function EmptyCsv({ standing, findings }: { readonly standing: Standing; readonly findings: readonly Tracked[] }): ReactElement | null {
  const said = emptyCsvText(standing, findings);
  return said ? <p className="ws-row-meta">{said}</p> : null;
}

/*
 * How a page shows the findings that a figure counts: the Findings page narrows its own list to them, another links to it.
 * What is no longer in a latest result is in a list of its own.
 */
type See = (narrowed: Partial<Filters> | 'gone') => Opens;
const seeThrough = (link: PageLinkOf): See => narrowed => (content, name, className) =>
  link(`/workspace/findings${narrowed === 'gone' ? '' : filtersSearch({ ...NO_FILTERS, ...narrowed }, null)}`, content, name, className);

/*
 * What is open, by severity: a bar to see the shares at a glance, and the legend that says them, the bar's whole
 * text equivalent and the way to each. Every severity is in the legend, a count of none receding; the bar has a part only
 * for a severity that has some, each as wide as its share and no wider. Beside it how sure the engine is of them, apart
 * from how severe: a severity says what a finding would be if real, a verdict whether the engine proved it.
 */
function SeveritySplit({ standing, summary, see }: { readonly standing: Standing; readonly summary: Summary; readonly see: See }): ReactElement {
  const caption = useId();
  const parts = severitySplit(summary);
  if (!parts) return <p className="ws-text ws-muted">{nothingOpenText(assess(standing, new Date()))}</p>;
  const leads = standing.tracked.filter(one => statusOf(one) === 'open' && one.verdict === 'needs-validation').length;
  const [sure, unsure] = [`${count(summary.open - leads)} confirmed`, `${count(leads)} ${leads === 1 ? 'needs' : 'need'} validation`];
  return (
    <div className="ws-split-block">
      <p className="ws-caption" id={caption}>Open findings by severity</p>
      <Parts parts={parts.map(({ severity, count: some }) => ({ key: severity, count: some, fill: severity }))} />
      <div className="ws-notes">
        <ul className="ws-split-legend" aria-labelledby={caption}>
          {SEVERITIES.map(severity => {
            const some = summary.openBySeverity[severity];
            const word = severityLabel(severity).toLowerCase();
            const mark = <SeverityMark severity={severity} zero={some === 0}><b>{count(some)}</b> {word}</SeverityMark>;
            return <li key={severity}>{some ? see({ severity })(mark, `${count(some)} ${word} of ${count(summary.open)} open: see them`, 'ws-cell-link') : mark}</li>;
          })}
        </ul>
        <p className="ws-row-meta ws-confidence">
          {leads === summary.open ? sure : see({ verdict: 'confirmed' })(sure, `${sure} of ${count(summary.open)} open: see them`, 'ws-cell-link')}
          <span aria-hidden="true">·</span>
          {leads ? see({ verdict: 'needs-validation' })(unsure, `${unsure} of ${count(summary.open)} open: see them`, 'ws-cell-link') : unsure}
          <About of="validation"><p>A severity says how serious a finding would be, not that it was proved. Confirmed: the engine proved it from what the scan read. Needs validation: a lead that it could not settle.</p></About>
        </p>
      </div>
    </div>
  );
}

const NOTHING_OPEN = 'No open finding listed';
/*
 * New since the scan before, out of the open findings a scan before could have seen. When no scan before could have
 * seen any, nothing was compared, so no figure is given: a 0 there would read as a comparison that found nothing.
 */
function NewSince({ standing, summary, see }: { readonly standing: Standing; readonly summary: Summary; readonly see: See }): ReactElement {
  const comparable = comparableOpen(standing);
  const isCompared = !summary.open || comparable > 0;
  return (
    <Tile label="New since last scan" value={isCompared ? summary.newOpen : null} isAtLeast={standing.trackedTruncated} opens={isCompared && summary.newOpen ? see({ trend: 'new' }) : null} see="See these findings"
      change={isCompared ? `of ${count(comparable)} comparable` : 'No earlier scan to compare'}
      about={<><p>Open findings that the result before did not have, out of those that a scan before could have seen.</p><p>A finding of a first scan, or one first reported by other rules or after a partial scan, is not compared: nobody knows whether it is new.</p></>} />
  );
}

/* Open findings past their day and near it, out of those whose day is known and on whose days; never a 0 for days not known. */
function PastDue({ standing, open, see }: { readonly standing: Standing; readonly open: number; readonly see: See }): ReactElement {
  const due = overdueOf(standing, new Date());
  const isKnown = !open || due.unknown < open;
  const soon = `${count(due.soon)} due soon`;
  return (
    <Tile label="Overdue" value={isKnown ? due.overdue : null} isAtLeast={standing.trackedTruncated} opens={due.overdue ? see({ due: 'overdue' }) : null} see="See these findings"
      change={open ? <>{due.soon ? see({ due: 'due_soon' })(soon, `${soon}: see them`, 'ws-cell-link') : null}{due.soon && due.unknown ? ', ' : null}{due.unknown ? `${count(due.unknown)} with no day known` : null}{due.soon || due.unknown ? null : `of ${count(open)} open`}</> : NOTHING_OPEN}
      about={<><MetricText names={['Overdue']} />{isKnown && open ? <p>Counted {clocksText(due.sources)}.</p> : null}</>} />
  );
}

const decidedText = (what: string): ReactElement => <p>{what} It is kept with its reason and its history, and says nothing of whether the code was changed.</p>;
/* What was decided of them: each figure is of the findings that the service returned. */
function Decided({ standing, summary, see, of }: { readonly standing: Standing; readonly summary: Summary; readonly see: See; readonly of: string }): ReactElement {
  const cut = standing.trackedTruncated;
  return (
    <>
      <Tile label="Accepted risk" value={summary.accepted} isAtLeast={cut} opens={summary.accepted ? see({ status: 'accepted_risk' }) : null} see="See these findings"
        change={summary.lapsed ? `${count(summary.lapsed)} lapsed, counted open` : of} about={decidedText('Findings whose risk somebody of this workspace accepted until a day that has not passed. After that day the finding counts as open again.')} />
      <Tile label="False positive" value={summary.falsePositive} isAtLeast={cut} opens={summary.falsePositive ? see({ status: 'false_positive' }) : null} see="See these findings"
        change={of} about={decidedText('Findings that somebody of this workspace marked as wrong.')} />
    </>
  );
}
const inRepositories = (scanned: number): string => `in ${count(scanned)} ${scanned === 1 ? 'repository' : 'repositories'}`;

/*
 * The numbers a reader starts from, each a tile with what it is out of, and what is open split by severity; with no
 * repository scanned, no numbers at all, since a row of noughts would read as a clean result.
 */
export function Posture({ standing, link, see = seeThrough(link) }: { readonly standing: Standing; readonly link: PageLinkOf; readonly see?: See }): ReactElement {
  const assessment = assess(standing, new Date());
  if (standing.assetsScanned === 0) return <p className="ws-text">{noResultText(assessment)}</p>;
  const summary = summarise(standing);
  const caveat = coverageCaveat(assessment);
  const cut = standing.trackedTruncated;
  const others = [summary.notSeen ? `${count(summary.notSeen)} not seen by the latest scan` : null, summary.rulesChanged ? `${count(summary.rulesChanged)} not reported by the rules now` : null].filter(Boolean);
  return (
    <>
      <Tiles name="Key figures">
        <Tile label="Open findings" value={summary.open} isAtLeast={cut} opens={summary.open ? see({}) : null} see="See these findings" change={inRepositories(summary.assetsScanned)} about={<MetricText names={['Open findings']} />} />
        <NewSince standing={standing} summary={summary} see={see} />
        <PastDue standing={standing} open={summary.open} see={see} />
        <Decided standing={standing} summary={summary} see={see} of={`of ${count(standing.tracked.length)} tracked`} />
        <Tile label={resolvedLabel('no_longer_found')} value={summary.resolved} isAtLeast={standing.resolvedTruncated} opens={standing.resolved.length ? see('gone') : null} see="See what is no longer in the latest results"
          change={others.length ? `${others.join(', ')}` : 'in the last 20 results'} about={<>
            {RESOLVED_STATES.map(state => <p key={state}><b>{resolvedLabel(state)}.</b> {resolvedSentence(state)}</p>)}
            <p>For no longer found, any later scan of that kind is enough, whatever scans came between. Verified resolved, on the Overview, is stricter: it compares each result with the next one alone.</p>
          </>} />
      </Tiles>
      <SeveritySplit standing={standing} summary={summary} see={see} />
      {caveat && summary.open > 0 ? <p className="ws-row-meta">{caveat} {link('/workspace/security/code', 'Code review')}</p> : null}
      {assessment.notCounted > 0 ? (
        <p className="ws-row-meta">
          {assessment.notCounted} {assessment.notCounted === 1 ? 'repository is' : 'repositories are'} not counted: no longer selected or listed. Their earlier findings are kept.
        </p>
      ) : null}
      {standing.trackedTruncated || standing.resolvedTruncated ? (
        <Callout tone="serious">
          More findings stand than the service returns at once. The counts here are of {[
            standing.trackedTruncated ? `the first ${standing.tracked.length.toLocaleString('en')} findings, most severe first` : null,
            standing.resolvedTruncated ? `the first ${standing.resolved.length.toLocaleString('en')} findings no longer seen` : null
          ].filter(Boolean).join(' and ')}. An export of everything reads the rest of the findings, repository by repository, and says so if any is still missing.
        </Callout>
      ) : null}
    </>
  );
}

/* A verdict beside a severity, never in its tone: confirmed is a fact in ink, a lead to validate is pending. */
const CONFIRMED_LOOK: Look = Object.freeze({ tone: 'neutral', glyph: 'check' });
const LEAD_LOOK: Look = Object.freeze({ tone: 'pending', glyph: 'ring' });
/* Anything but confirmed is a lead: a verdict the page does not know is never shown as proved. */
const verdictLook = (verdict: string): Look => (verdict === 'confirmed' ? CONFIRMED_LOOK : LEAD_LOOK);
export function VerdictChip({ verdict }: { readonly verdict: string }): ReactElement {
  return <StatusChip look={verdictLook(verdict)}>{verdictLabel(verdict)}</StatusChip>;
}

function Select<T extends string>({ label, value, options, onChange }: {
  readonly label: string; readonly value: T; readonly options: readonly { readonly value: T; readonly label: string }[]; readonly onChange: (value: T) => void;
}): ReactElement {
  const id = useId();
  return (
    <div className="ws-field">
      <label className="ws-field-label" htmlFor={id}>{label}</label>
      <select id={id} className="ws-select" value={value} onChange={event => onChange(event.target.value as T)}>
        {options.map(option => <option key={option.value} value={option.value}>{option.label}</option>)}
      </select>
    </div>
  );
}

function FilterBar({ filters, setFilters, standing }: {
  readonly filters: Filters; readonly setFilters: (next: Filters) => void; readonly standing: Standing;
}): ReactElement {
  const search = useId();
  const more = useId();
  const [open, setOpen] = useState(false);
  const set = <K extends keyof Filters>(key: K) => (value: Filters[K]): void => setFilters({ ...filters, [key]: value });
  /* How many filters differ from the default view, said on the narrow screen's button that shows them. */
  const changed = (['status', 'severity', 'verdict', 'trend', 'due', 'assetId', 'category'] as const).filter(key => filters[key] !== NO_FILTERS[key]).length;
  return (
    <div className="ws-filters" role="search" aria-label="Filter findings">
      <div className="ws-field ws-field-grow">
        <label className="ws-field-label" htmlFor={search}>Search</label>
        <input id={search} className="ws-input" type="search" value={filters.query} placeholder="Title, rule, file, CWE or OWASP"
          onChange={event => setFilters({ ...filters, query: event.target.value })} />
      </div>
      <button type="button" className="ws-btn ws-btn-secondary ws-filters-toggle" aria-expanded={open} aria-controls={more} onClick={() => setOpen(now => !now)}>
        Filters{changed ? ` (${changed})` : ''}
      </button>
      <div className="ws-filters-more" id={more} data-open={open ? 'true' : 'false'}>
      <Select label="Status" value={filters.status} onChange={set('status')}
        options={[{ value: 'all', label: 'Any status' }, ...DISPOSITIONS.map(state => ({ value: state, label: statusLabel(state) }))]} />
      <Select label="Severity" value={filters.severity} onChange={set('severity')}
        options={[{ value: 'all', label: 'Any severity' }, ...SEVERITY_CHOICES.map(choice => ({ value: choice, label: severityChoiceLabel(choice) }))]} />
      <Select label="Validation" value={filters.verdict} onChange={set('verdict')}
        options={[{ value: 'all', label: 'Any' }, ...VERDICTS.map(verdict => ({ value: verdict, label: verdictLabel(verdict) }))]} />
      <Select label="Since" value={filters.trend} onChange={set('trend')}
        options={[{ value: 'all', label: 'Any' }, ...TRENDS.map(trend => ({ value: trend, label: trendLabel(trend) }))]} />
      <Select label="Due" value={filters.due} onChange={set('due')}
        options={[{ value: 'all', label: 'Any' }, ...DUE_STATES.map(state => ({ value: state, label: dueLabel(state) }))]} />
      <Select label="Repository" value={filters.assetId} onChange={set('assetId')}
        options={[{ value: 'all', label: 'All repositories' }, ...repositoryChoices(standing, filters.assetId).map(one => ({ value: one.assetId, label: one.fullName }))]} />
      <Select label="Category" value={filters.category} onChange={set('category')}
        options={[{ value: 'all', label: 'All categories' }, ...categoryChoices(standing.tracked).map(one => ({ value: one.category, label: one.label }))]} />
      </div>
    </div>
  );
}

/* Words set apart under a caption: the fix, or what would settle a lead. A pending panel is dashed: not yet settled. */
function Panel({ caption, pending = false, children }: { readonly caption: string; readonly pending?: boolean; readonly children: ReactNode }): ReactElement {
  return (
    <div className={pending ? 'ws-panel ws-panel-pending' : 'ws-panel'}>
      <p className="ws-caption">{caption}</p>
      <p className="ws-text">{children}</p>
    </div>
  );
}

/* What a dependency, licence or credential finding is about, by the subject's own keys; a credential's value is never one of them. */
const SUBJECT_LABELS: Readonly<Record<string, string>> = Object.freeze({
  credential: 'Credential kind', resembles: 'Resembles', package: 'Package', version: 'Version', ecosystem: 'Ecosystem', licence: 'Licence',
  fixed: 'Fixed in', direct: 'Direct dependency', dev: 'Development only'
});
const subjectValue = (value: string | boolean): string => {
  if (value === true) return 'Yes';
  return value === false ? 'No' : value;
};

/* A place in the code, with a control that copies it: a reader takes it to their editor, not a link into source the service does not keep. */
export function CopyText({ text, label }: { readonly text: string; readonly label: string }): ReactElement {
  const [copied, setCopied] = useState(false);
  /* The outcome, said once to a screen reader: the button's own name stays what it copies. */
  const [said, setSaid] = useState('');
  const copy = async (): Promise<void> => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setSaid(`${label} copied.`);
      window.setTimeout(() => setCopied(false), COPIED_MS);
    } catch {
      setCopied(false);
      setSaid(`${label} could not be copied: select it and copy it instead.`);
    }
  };
  return (
    <>
      <button type="button" className="ws-copy-chip" onClick={() => { void copy(); }} aria-label={`${label}: ${text}`}>
        {copied ? 'Copied' : 'Copy'}
      </button>
      <span className="ws-sr" role="status">{said}</span>
    </>
  );
}
const COPIED_MS = 1600;

/*
 * How the finding was reached: the kind of reading, the flow step by step (the step where input is used filled in
 * the finding's severity tone), the endpoint, what it is about, and what would settle a lead.
 */
function EvidenceView({ finding }: { readonly finding: Tracked }): ReactElement {
  const { evidence } = finding;
  if (!evidence) return <p className="ws-text ws-muted">This finding was published before evidence was kept: only its rule, place and words are known.</p>;
  const cwe = evidence.standards ? cweUrl(evidence.standards.cwe) : null;
  const top25 = evidence.standards ? top25Words(evidence.standards.cwe) : null;
  return (
    <div className="ws-evidence">
      <p className="ws-text">{kindSentence(evidence.kind)}{evidence.origin ? ` Input: ${evidence.origin}.` : ''}</p>
      {evidence.waived ? <p className="ws-text">{waivedSentence(evidence.waived)}</p> : null}
      {evidence.trace.length ? (
        <ol className="ws-trace" data-severity={finding.severity} aria-label={`Flow in ${evidence.trace.length} steps, from where input enters to where it is used`}>
          {evidence.trace.map((step, at) => (
            <li key={`${step.path}:${step.line}:${at}`} className={`ws-trace-step ws-trace-${step.role}`}>
              <span className="ws-trace-role">{roleLabel(step.role)}<span className="ws-sr">{`, step ${at + 1} of ${evidence.trace.length}`}</span></span>
              <span className="ws-mono ws-trace-place">{step.path}:{step.line}</span>
              <CopyText text={`${step.path}:${step.line}`} label="Copy the place" />
              {step.note ? <span className="ws-trace-note">{step.note}</span> : null}
            </li>
          ))}
        </ol>
      ) : null}
      {evidence.traceTruncated ? <p className="ws-text ws-muted">The flow is longer than the steps kept here.</p> : null}
      {evidence.reach || evidence.standards || evidence.subject || finding.category === 'secrets' ? (
        <dl className="ws-facts">
          {evidence.reach ? (
            <div className="ws-fact"><dt className="ws-fact-label">Reached from</dt>
              <dd className="ws-fact-value"><span className="ws-mono">{evidence.reach.method} {evidence.reach.route ?? '(route not named)'}</span>
                {' · '}{authLabel(evidence.reach.auth)}{evidence.reach.framework ? ` · ${evidence.reach.framework}` : ''}</dd></div>
          ) : null}
          {evidence.standards ? (
            <div className="ws-fact"><dt className="ws-fact-label">Standards</dt>
              <dd className="ws-fact-value">
                {cwe ? <a className="ws-link" href={cwe} target="_blank" rel="noopener noreferrer">{evidence.standards.cwe}</a> : evidence.standards.cwe}
                {evidence.standards.cweName ? ` ${evidence.standards.cweName}` : ''}
                {evidence.standards.owasp ? ` · OWASP ${evidence.standards.owasp}${evidence.standards.owaspName ? ` ${evidence.standards.owaspName}` : ''}` : ''}
                {top25 ? ` · ${top25}` : ''}
              </dd></div>
          ) : null}
          {evidence.subject ? Object.entries(evidence.subject).map(([key, value]) => (
            <div className="ws-fact" key={key}><dt className="ws-fact-label">{SUBJECT_LABELS[key] ?? key}</dt><dd className="ws-fact-value">{subjectValue(value)}</dd></div>
          )) : null}
          {evidence.secret ? (
            <>
              <div className="ws-fact"><dt className="ws-fact-label">Found in</dt><dd className="ws-fact-value">{secretPlaces(evidence.secret)}</dd></div>
              <div className="ws-fact"><dt className="ws-fact-label">Detector</dt>
                <dd className="ws-fact-value"><span className="ws-mono">{evidence.secret.rule}</span>{evidence.secret.encoding ? `, inside ${evidence.secret.encoding} text` : ''}</dd></div>
            </>
          ) : null}
          {finding.category === 'secrets' ? (
            <div className="ws-fact"><dt className="ws-fact-label">Value</dt>
              <dd className="ws-fact-value">{evidence.secret
                ? 'Redacted. The service never keeps or shows a credential\'s value. This finding is named by a fingerprint made under a key only the service holds, so a different credential in the same place is a new finding, with no decision yet.'
                : 'Redacted. The service never keeps or shows a credential\'s value, and this finding\'s id is made from its rule, file and kind, not from the value.'}</dd></div>
          ) : null}
        </dl>
      ) : null}
      {evidence.blocker || evidence.check ? (
        <div className="ws-panels">
          {evidence.blocker ? <Panel caption="Why it is not confirmed" pending>{blockerText(evidence.blocker)}</Panel> : null}
          {evidence.check ? <Panel caption="How to validate it" pending>{evidence.check}</Panel> : null}
        </div>
      ) : null}
    </div>
  );
}

/*
 * How the advisories the engine named were bound to this scan's own lookups (ADR-114 §5), and those the lookups named.
 * Nothing for a finding published before bindings were kept: it says nothing about its advisories.
 */
function AdvisoryBindingFacts({ finding }: { readonly finding: Tracked }): ReactElement | null {
  const view = advisoryBindingView(finding);
  if (!view) return null;
  return (
    <dl className="ws-facts">
      <div className="ws-fact"><dt className="ws-fact-label">Advisories</dt>
        <dd className="ws-fact-value"><StatusMark look={view.look}>{view.label}</StatusMark> {view.sentence}</dd></div>
      {view.advisories.length ? (
        <div className="ws-fact"><dt className="ws-fact-label">Named by this scan&apos;s lookups</dt>
          <dd className="ws-fact-value"><span className="ws-mono">{view.advisories.map(advisoryText).join(', ')}</span></dd></div>
      ) : null}
    </dl>
  );
}

const DECISION_WORDS: Readonly<Record<DispositionState, string>> = Object.freeze({
  accepted_risk: 'Accept the risk', false_positive: 'Mark as false positive', open: 'Reopen'
});
/* The day an acceptance is first offered to last until: a month, which the owner changes. */
const FIRST_OFFER_DAYS = 30;
const mintKey = (): string => `decision-${crypto.randomUUID()}`;

/* The owner's decision about a finding, and every one before it. */
function Decide({ finding, send, onDecided }: { readonly finding: Tracked; readonly send: Send; readonly onDecided: () => void }): ReactElement {
  const today = useMemo(() => new Date(), []);
  const [request, setRequest] = useState<DecisionRequest>({ disposition: statusOf(finding) === 'open' ? 'accepted_risk' : 'open', reason: '', expiresOn: dayAfter(today, FIRST_OFFER_DAYS) });
  const [key, setKey] = useState(mintKey);
  const change = (next: DecisionRequest): void => { setRequest(next); setKey(mintKey()); };
  const [busy, setBusy] = useState(false);
  const [said, setSaid] = useState<string | null>(null);
  const [history, setHistory] = useState<readonly Decision[] | null>(null);
  const [decided, setDecided] = useState(0);
  const ids = { kind: useId(), reason: useId(), until: useId() };
  const path = decisionsPath(finding.assetId, finding.findingId);
  useEffect(() => {
    let live = true;
    void (async () => {
      const answer = await send('GET', path);
      if (live && answer && succeeded(answer)) setHistory(readDecisions(answer.body));
    })();
    return () => { live = false; };
  }, [send, path, decided]);
  const problem = decisionProblem(request, today);
  const submit = async (): Promise<void> => {
    if (problem || busy) return;
    setBusy(true);
    const answer = await send('POST', path, decisionBody(request, key));
    setBusy(false);
    if (!answer) { setSaid(NO_ANSWER); return; }
    if (!succeeded(answer)) { setSaid(failureText(answer)); return; }
    const decided = readDecided(answer.body);
    setSaid(decided ? `Recorded: ${statusLabel(decided.disposition)}.` : 'Recorded.');
    setKey(mintKey());
    setDecided(n => n + 1);
    setRequest(now => ({ ...now, reason: '' }));
    onDecided();
  };
  return (
    <div className="ws-decide">
      <form className="ws-form" onSubmit={event => { event.preventDefault(); void submit(); }}>
        <div className="ws-field">
          <label className="ws-field-label" htmlFor={ids.kind}>Decision</label>
          <select id={ids.kind} className="ws-select" value={request.disposition}
            onChange={event => change({ ...request, disposition: event.target.value as DispositionState })}>
            {DISPOSITIONS.map(state => <option key={state} value={state}>{DECISION_WORDS[state]}</option>)}
          </select>
        </div>
        {request.disposition === 'accepted_risk' ? (
          <div className="ws-field">
            <label className="ws-field-label" htmlFor={ids.until} title="The risk lapses when this day ends, at midnight UTC.">Accepted until (last day, UTC)</label>
            <input id={ids.until} className="ws-input" type="date" value={request.expiresOn} min={dayAfter(today, 1)} max={dayAfter(today, ACCEPT_MAX_DAYS)}
              onChange={event => change({ ...request, expiresOn: event.target.value })} />
          </div>
        ) : null}
        <div className="ws-field ws-field-grow">
          <label className="ws-field-label" htmlFor={ids.reason}>Reason</label>
          <textarea id={ids.reason} className="ws-input ws-textarea" value={request.reason} maxLength={1000} rows={3}
            onChange={event => change({ ...request, reason: event.target.value })} />
        </div>
        {request.reason && problem ? <p className="ws-text ws-muted">{problem}</p> : null}
        <div className="ws-actions">
          <button type="submit" className="ws-btn ws-btn-primary ws-btn-small" disabled={Boolean(problem) || busy}>{busy ? 'Recording…' : 'Record decision'}</button>
        </div>
      </form>
      <Outcome said={said ?? ''} />
      {history && history.length ? (
        <div className="ws-history">
          <p className="ws-field-label">Decisions, newest first</p>
          <ul className="ws-rows">
            {history.map(one => (
              <li key={one.decisionId} className="ws-history-row">
                <span className="ws-row-title">{statusLabel(one.disposition)}{one.expiresAt ? <>, until <When at={one.expiresAt} /></> : null}</span>
                <span className="ws-row-meta"><When at={one.decidedAt} />{one.byYou ? ' · by you' : ''}</span>
                <span className="ws-text">{one.reason}</span>
              </li>
            ))}
          </ul>
        </div>
      ) : null}
    </div>
  );
}

/* An acceptance past its last day: the finding is counted open again, and needs a decision. */
const LAPSED_LOOK: Look = Object.freeze({ tone: 'serious', glyph: 'alert' });

/* Whose days a finding's due date is on, or why it has none. */
function dueDetail(clock: Clock | null, due: Due | null): string {
  if (!clock) return 'Its repository has no result here';
  if (!clock.sla) return UNNAMED_DAYS;
  return `${due ? `${due.days} days from first seen, on ` : 'On '}${clockText(clock.sla)}`;
}

/* A finding opened. Its heading takes focus when it opens, so it is said; the fix and the identifiers are set apart. */
function Detail({ finding, standing, send, link, onDecided, onBack }: {
  readonly finding: Tracked; readonly standing: Standing; readonly send: Send; readonly link: PageLinkOf; readonly onDecided: () => void; readonly onBack: () => void;
}): ReactElement {
  const status = statusOf(finding);
  const due = dueOf(standing, finding, new Date());
  const clock = clockOf(standing, finding.assetId);
  return (
    <section className="ws-detail" id="wsFindingDetail" aria-labelledby="wsFindingTitle">
      <button type="button" className="ws-btn ws-btn-secondary ws-btn-small ws-detail-back" onClick={onBack}>
        <svg className="ws-tone-icon" viewBox="0 0 16 16" aria-hidden="true" focusable="false"><path d="M10 3 5 8l5 5" /></svg>Back to the list
      </button>
      <div className="ws-block-head">
        <span className="ws-detail-marks"><SeverityMark severity={finding.severity} /><VerdictChip verdict={finding.verdict} /></span>
        <h2 className="ws-section-title" id="wsFindingTitle" tabIndex={-1}>{finding.title}</h2>
        <p className="ws-row-meta">
          <span className="ws-mono">{finding.fullName}</span><span aria-hidden="true"> · </span>
          <span className="ws-mono">{locationOf(finding) ?? 'No file named'}</span><span aria-hidden="true"> · </span>
          {statusLabel(status)}
          {finding.disposition?.lapsed ? <>{' '}<StatusChip look={LAPSED_LOOK}>Acceptance lapsed</StatusChip></> : null}
        </p>
      </div>
      {finding.verdict === 'needs-validation' ? (
        <p className="ws-text ws-muted">A lead the engine could not settle from what it read. Its severity says how serious it would be if real; validate it before acting on it, or record why it is not.</p>
      ) : null}
      {finding.why ? <p className="ws-text">{finding.why}</p> : null}
      {finding.fix ? <Panel caption="Fix">{finding.fix}</Panel> : null}
      <dl className="ws-stats">
        <Stat label="Category">{categoryLabel(finding.category)}</Stat>
        <Stat label="First seen"><When at={finding.firstSeen} /></Stat>
        {status === 'open' ? (
          <Stat label={due?.overdue ? 'Overdue since' : 'Due'} detail={dueDetail(clock, due)}>
            {due ? <When at={due.dueAt} /> : 'Unknown'}
          </Stat>
        ) : null}
        <Stat label="Found in">{finding.occurrences} {finding.occurrences === 1 ? 'scan' : 'scans'}</Stat>
        <Stat label="Commit"><span className="ws-mono ws-id">{shortCommit(finding.commit)}</span></Stat>
        <Stat label="Rule"><span className="ws-mono ws-id">{finding.ruleId}</span></Stat>
        <Stat label="Engine">Uranus {finding.engineVersion}</Stat>
      </dl>
      <div className="ws-actions">
        {link(investigateFinding(finding.assetId, finding.findingId), 'Investigate', `Investigate: ${finding.title}`)}
        {link(findingInNeural(finding.assetId, finding.findingId), 'See how it relates', `See how it relates: ${finding.title}`)}
      </div>
      <h3 className="ws-subtitle">How it was found</h3>
      <EvidenceView finding={finding} />
      <AdvisoryBindingFacts finding={finding} />
      <h3 className="ws-subtitle">Decision</h3>
      <Decide key={finding.findingId + finding.assetId} finding={finding} send={send} onDecided={onDecided} />
      <details className="ws-ids">
        <summary>Identifiers</summary>
        <dl className="ws-facts">
          {([['Finding', finding.findingId], ['Repository', finding.assetId], ['Scan', finding.scanId], ['Commit', finding.commit], ['Ruleset', finding.ruleset]] as const).map(([label, value]) => (
            <div className="ws-fact" key={label}><dt className="ws-fact-label">{label}</dt>
              <dd className="ws-fact-value"><span className="ws-mono ws-id-full">{value}</span> <CopyText text={value} label={`Copy the ${label.toLowerCase()} id`} /></dd></div>
          ))}
        </dl>
      </details>
    </section>
  );
}

/* New since the scan before, or back after one without it: a fact about when it was seen, not a verdict, so in ink. */
const NEW_LOOK: Look = Object.freeze({ tone: 'neutral', glyph: 'dot' });
const MARKED: ReadonlySet<Trend> = new Set(['new', 'returned']);

/* A finding in the list: its severity edge, mark and title, a chip when it is new, then where it is and since when. */
const OVERDUE_LOOK: Look = Object.freeze({ tone: 'critical', glyph: 'alert' });
function FindingRow({ finding, due, selected, onSelect }: {
  readonly finding: Tracked; readonly due: Due | null; readonly selected: boolean; readonly onSelect: () => void;
}): ReactElement {
  const status = statusOf(finding);
  return (
    <li>
      <button type="button" className="ws-row-button ws-finding-row" data-severity={finding.severity} aria-pressed={selected} onClick={onSelect}
        data-finding={`${finding.assetId}/${finding.findingId}`}>
        <span className="ws-finding-line">
          <SeverityMark severity={finding.severity} />
          <span className="ws-row-title">{finding.title}</span>
          {MARKED.has(finding.trend) ? <StatusChip look={NEW_LOOK}>{trendLabel(finding.trend)}</StatusChip> : null}
        </span>
        <span className="ws-row-meta">
          <span className="ws-mono">{finding.fullName}</span><span aria-hidden="true"> · </span>
          <span className="ws-mono">{locationOf(finding) ?? 'No file named'}</span>
          {MARKED.has(finding.trend) ? null : <><span aria-hidden="true"> · </span>{trendLabel(finding.trend)}</>}
          {status !== 'open' ? <><span aria-hidden="true"> · </span>{statusLabel(status)}</> : null}
          {status === 'open' && finding.evidence?.waived ? <><span aria-hidden="true"> · </span>Waived in the repository, not here</> : null}
          {due ? <><span aria-hidden="true"> · </span>{due.overdue ? <StatusMark look={OVERDUE_LOOK}>Overdue since <When at={due.dueAt} /></StatusMark> : <>Due <When at={due.dueAt} /></>}</> : null}
          <span aria-hidden="true"> · </span><StatusMark look={verdictLook(finding.verdict)}>{verdictLabel(finding.verdict)}</StatusMark>
          {typeof finding.evidence?.subject?.credential === 'string' ? <><span aria-hidden="true"> · </span>{finding.evidence.subject.credential}</> : null}
          {finding.evidence?.standards ? <><span aria-hidden="true"> · </span><span className="ws-mono">{finding.evidence.standards.cwe}</span></> : null}
        </span>
      </button>
    </li>
  );
}

/*
 * A part of Code Security drawn as findings: the categories it holds, what the page says first, and what it says when
 * none of the findings is in it (which, with every repository scanned in full, is still only what the scans read).
 */
export interface FindingsScope {
  readonly categories: readonly string[];
  /* What its summary is called, where a page has more than one. */
  readonly title?: string;
  readonly lead: ReactNode;
  readonly none: string;
}

/* What a part of Code Security holds: its open findings by severity, and what was decided, each out of what it holds. */
function ScopeSummary({ standing, scope, see }: { readonly standing: Standing; readonly scope: FindingsScope; readonly see: See }): ReactElement {
  const summary = summarise(standing);
  return (
    <>
      <div className="ws-scope-lead">{scope.lead}</div>
      <Tiles name="Key figures of these findings">
        <Tile label="Open" value={summary.open} isAtLeast={standing.trackedTruncated} opens={summary.open ? see({}) : null} see="See these findings" change={inRepositories(summary.assetsScanned)} about={<MetricText names={['Open findings']} />} />
        <PastDue standing={standing} open={summary.open} see={see} />
        <Decided standing={standing} summary={summary} see={see} of={`of ${count(standing.tracked.length)} in this area`} />
      </Tiles>
      <SeveritySplit standing={standing} summary={summary} see={see} />
    </>
  );
}

/* How each way of being gone looks: only the first is said to be good. */
const GONE_LOOKS: Readonly<Record<ResolvedState, Look>> = Object.freeze({
  no_longer_found: { tone: 'good', glyph: 'check' }, rules_changed: { tone: 'neutral', glyph: 'dash' }, not_seen: { tone: 'pending', glyph: 'ring' }
});
const GONE_FIRST = 25;
function daysWords(days: number): string {
  if (days < 1) return 'less than a day';
  return days === 1 ? '1 day' : `${days} days`;
}
/*
 * What an earlier scan found and the latest result does not hold, in its three meanings, each said in a sentence: only
 * a scan that read everything under the same rules is a reason to call one gone, and none is called fixed.
 */
function NoLongerListed({ standing }: { readonly standing: Standing }): ReactElement | null {
  const [all, setAll] = useState(false);
  const { resolved } = standing;
  if (!resolved.length) return null;
  const groups = RESOLVED_STATES.map(state => ({ state, rows: resolved.filter(one => one.state === state) })).filter(group => group.rows.length);
  return (
    <section className="ws-card" aria-labelledby="wsGoneTitle">
      <div className="ws-card-head">
        <h2 className="ws-card-title" id="wsGoneTitle" tabIndex={-1}>No longer in the latest results</h2>
        <p className="ws-row-meta">Among each repository&apos;s last 20 results before its latest{standing.resolvedTruncated ? `; the first ${resolved.length.toLocaleString('en')} are listed` : ''}</p>
      </div>
      {groups.map(({ state, rows }) => (
        <div className="ws-gone" key={state}>
          <h3 className="ws-subtitle">{resolvedLabel(state)} <span className="ws-muted">({rows.length.toLocaleString('en')})</span></h3>
          <p className="ws-text ws-muted">{resolvedSentence(state)}</p>
          {state === 'no_longer_found' && rows.some(isSecret) ? <p className="ws-text">For a credential: {SECRET_GONE.charAt(0).toLowerCase() + SECRET_GONE.slice(1)}</p> : null}
          <ul className="ws-rows">
            {(all ? rows : rows.slice(0, GONE_FIRST)).map(one => {
              const stood = stoodDays(one);
              return (
                <li key={`${one.assetId}/${one.findingId}`} className="ws-gone-row">
                  <span className="ws-finding-line"><SeverityMark severity={one.severity} /><span className="ws-row-title">{one.title}</span></span>
                  <span className="ws-row-meta">
                    <StatusMark look={GONE_LOOKS[state]}>{resolvedLabel(state)}</StatusMark><span aria-hidden="true"> · </span>
                    <span className="ws-mono">{one.fullName}</span><span aria-hidden="true"> · </span>
                    <span className="ws-mono">{one.path ?? 'No file named'}</span><span aria-hidden="true"> · </span>
                    First seen <When at={one.firstSeen} />, last seen <When at={one.lastSeen} />
                    {one.notFoundAt ? <>, not found since <When at={one.notFoundAt} /></> : null}
                    {stood === null ? null : ` (stood ${daysWords(stood)})`}
                  </span>
                </li>
              );
            })}
          </ul>
        </div>
      ))}
      {!all && groups.some(group => group.rows.length > GONE_FIRST) ? (
        <div className="ws-actions"><button type="button" className="ws-btn ws-btn-secondary ws-btn-small" onClick={() => setAll(true)}>Show all {resolved.length.toLocaleString('en')}</button></div>
      ) : null}
    </section>
  );
}

/* Why nothing is listed. Of an answer that was cut only what it holds is known. */
function noneText({ tracked, trackedTruncated }: Standing, scope: FindingsScope | undefined): string {
  if (trackedTruncated) return `None of the first ${tracked.length.toLocaleString('en')} findings that the service returned matches these filters. There are more, which are not listed here.`;
  return tracked.length || !scope ? 'No finding matches these filters.' : scope.none;
}

const keyOf = (finding: Tracked): string => `${finding.assetId}/${finding.findingId}`;
/* From this width a finding opened stands beside the list (workspace.css says the same); below it, it is the page. */
const sideBySide = (): boolean => window.matchMedia('(min-width: 1200px)').matches;
const LIST_ID = 'wsFindingsListTitle';
const findingIn = (search: string): string | null => addressFilters(search).finding;

export function FindingsPage({ deps, link, scope }: { readonly deps: PageDeps; readonly link: PageLinkOf; readonly scope?: FindingsScope }): ReactElement {
  const send = useSend(deps);
  const { standing, reload } = useStanding(send);
  /* The filters and the finding opened start from the address, and are kept in it as they change, without adding to history. */
  const [start] = useState(() => addressFilters(window.location.search));
  const [filters, setFilters] = useState<Filters>(start.filters);
  const [selected, setSelected] = useState<string | null>(start.finding);
  const opened = useRef(false);
  useRecordAddress(filtersSearch(scope ? { ...filters, category: NO_FILTERS.category } : filters, selected), selected, findingIn, sideBySide);
  /*
   * A finding opened: its detail brought into view under the top bar, gliding only for a reader who allows motion,
   * and its heading focused, so a screen reader says what opened. A decision reloads the list, not this. One opened by
   * the address is focused once it is there, which may be only with the rest of its repository's findings.
   */
  const { standing: read, rest } = useNarrowed(send, standing.kind === 'ready' ? standing.value : null, filters.assetId);
  const isThere = Boolean(selected && read?.tracked.some(one => keyOf(one) === selected && (!scope || scope.categories.includes(one.category))));
  useEffect(() => {
    if (!selected || !isThere) return;
    if (!sideBySide() || !opened.current) document.getElementById('wsFindingDetail')?.scrollIntoView({ block: 'start', behavior: motionAllowed() && opened.current ? 'smooth' : 'auto' });
    document.getElementById('wsFindingTitle')?.focus({ preventScroll: true });
    opened.current = true;
  }, [selected, isThere]);
  const back = (): void => {
    const was = selected;
    setSelected(null);
    window.requestAnimationFrame(() => {
      const row = was ? document.querySelector<HTMLElement>(`[data-finding="${CSS.escape(was)}"]`) : null;
      row?.scrollIntoView({ block: 'center' });
      row?.focus({ preventScroll: true });
    });
  };
  if (standing.kind === 'failed') return <Failed said={standing.said} retry={reload} />;
  if (!read) return <Reading what="Reading the workspace's findings…" />;
  const value = scope ? { ...read, tracked: read.tracked.filter(one => scope.categories.includes(one.category)) } : read;
  if (value.assetsScanned === 0) {
    return (
      <section className="ws-card ws-card-quiet" aria-labelledby="wsNoScanTitle">
        <h2 className="ws-card-title" id="wsNoScanTitle">No repository has a finished scan</h2>
        <p className="ws-text">{noResultText(assess(value, new Date()))} Findings appear here once a scan of a selected repository finishes with a result.</p>
        <div className="ws-actions">{link('/workspace/security/code', 'Go to Code review')}</div>
      </section>
    );
  }
  const now = new Date();
  const shown = filterFindings(value, filters, now);
  const narrowed = scope !== undefined || narrows(filters);
  const refilter = (next: Filters): void => { setFilters(next); setSelected(null); };
  /* A figure pressed narrows the list to what it counts, and reading goes on at the head of that list. */
  const see: See = narrowed => (content, name, className) => (
    <button type="button" className={className} aria-label={name} onClick={() => {
      if (narrowed !== 'gone') refilter({ ...NO_FILTERS, ...narrowed });
      goTo(narrowed === 'gone' ? 'wsGoneTitle' : LIST_ID);
    }}>{content}</button>
  );
  /* The finding opened stays open after a decision moves it out of the filters, so its outcome and focus are kept. */
  const current = value.tracked.find(one => keyOf(one) === selected) ?? null;
  return (
    <div className="ws-findings" data-open={current ? 'true' : 'false'}>
      <section className="ws-card" aria-labelledby="wsPostureTitle">
        <h2 className="ws-card-title" id="wsPostureTitle">{scope?.title ?? 'Findings summary'}</h2>
        {scope ? <ScopeSummary standing={value} scope={scope} see={see} /> : <Posture standing={value} link={link} see={see} />}
      </section>
      {scope ? null : <AssetCoverage standing={value} link={link} headingId="wsFindingsCoverageTitle" />}
      <div className="ws-investigate" data-open={current ? 'true' : 'false'}>
        <section className="ws-block ws-investigate-list" aria-labelledby={LIST_ID}>
          <div className="ws-block-head">
            <h2 className="ws-section-title" id={LIST_ID} tabIndex={-1}>Findings</h2>
            <Exports offers={findingsOffers(narrowed ? shown : null)} standing={value} send={narrowed ? null : send} label="Export the findings shown, findings only" />
            <EmptyCsv standing={value} findings={shown} />
            {scope ? null : <p className="ws-row-meta">Findings only. What was assessed, with SARIF, is on {link('/workspace/reports', 'Reports')}.</p>}
            <p className="ws-row-meta" role="status">Showing {shown.length} of {value.tracked.length}{value.trackedTruncated ? ', the first the service returned' : ''}</p>
          </div>
          {rest === 'reading' ? <Reading what="Reading the rest of this repository's findings…" /> : null}
          {rest === 'failed' ? <Callout tone="serious" alert><p className="ws-text">This repository has more findings than are listed here, and the rest could not be read.</p></Callout> : null}
          {selected && !current && rest !== 'reading' ? <Callout tone="info"><p className="ws-text">{unlistedText(value, selected)}</p></Callout> : null}
          <FilterBar filters={filters} setFilters={refilter} standing={value} />
          {shown.length ? (
            <ul className="ws-rows ws-finding-list">
              {shown.map(one => (
                <FindingRow key={keyOf(one)} finding={one} due={dueOf(value, one, now)} selected={current === one}
                  onSelect={() => setSelected(now => (now === keyOf(one) ? null : keyOf(one)))} />
              ))}
            </ul>
          ) : rest !== 'reading' && <p className="ws-text ws-muted">{noneText(value, scope)}</p>}
        </section>
        {/* Keyed by the finding, so opening another enters anew and a decision's reload does not. */}
        {current ? <Detail key={keyOf(current)} finding={current} standing={value} send={send} link={link} onDecided={reload} onBack={back} /> : null}
      </div>
      {scope ? null : <NoLongerListed standing={value} />}
    </div>
  );
}

/* What the assessment exports cover, said before they are offered: the repositories in scope, how each stands, and what is left out. */
function ReportScope({ scope }: { readonly scope: AssessmentScope }): ReactElement {
  const counts = assessmentCounts(scope);
  const repositories = (count: number): string => `${count} ${count === 1 ? 'repository' : 'repositories'}`;
  const parts = scopeParts(counts);
  const stale = counts.stale ?? 0;
  return (
    <div className="ws-report-scope">
      <p className="ws-text">
        In scope: {repositories(counts.assessed ?? 0)} selected and listed by GitHub{parts.length ? ` (${parts.join(', ')})` : ''}{stale ? `; ${stale} of them not current` : ''}.
        {' '}Each is in every export below, finding or not.
      </p>
      {scope.excluded.length ? (
        <p className="ws-text ws-muted">
          Left out: {scope.excluded.map(one => one.asset.fullName).join(', ')}, no longer selected or no longer listed. Their earlier results are kept by the service, not exported here.
        </p>
      ) : null}
      {scope.truncated.assets || scope.truncated.findings || scope.truncated.notSeen ? (
        <Callout tone="serious">The service returned only part of the workspace ({[
          scope.truncated.assets ? 'its first 1,000 repositories' : null, scope.truncated.findings ? `its first ${scope.findings.length.toLocaleString('en')} findings` : null,
          scope.truncated.notSeen ? `its first ${scope.resolved.length.toLocaleString('en')} findings no longer seen` : null
        ].filter(Boolean).join(', ')}). An export reads the rest of the findings, repository by repository, and says so if any is still missing.</Callout>
      ) : null}
    </div>
  );
}

/* The assessment, as JSON, the summary CSV and SARIF, built from one scope when pressed. */
function assessmentOffers(workspaceId: string | null): readonly Offer[] {
  const scope = (standing: Standing): AssessmentScope => assessmentScope(standing, new Date(), workspaceId);
  return [
    { label: 'Assessment JSON', name: exportName('assessment', stamp(), 'json'), type: 'application/json', text: standing => asJson(toAssessmentJson(scope(standing))) },
    { label: 'Summary CSV', name: exportName('assessment', stamp(), 'csv'), type: 'text/csv', text: standing => toAssessmentCsv(scope(standing)) },
    { label: 'SARIF 2.1.0', name: exportName('assessment', stamp(), 'sarif'), type: 'application/sarif+json', text: standing => asJson(toAssessmentSarif(scope(standing))) }
  ];
}

/* Reports: what was assessed and what was found, exported; what cannot be exported yet and why. */
export function ReportsPage({ deps, link, workspaceId = null }: { readonly deps: PageDeps; readonly link: PageLinkOf; readonly workspaceId?: string | null }): ReactElement {
  const send = useSend(deps);
  const { standing, reload } = useStanding(send);
  const scope = useMemo(() => (standing.kind === 'ready' ? assessmentScope(standing.value, new Date(), workspaceId) : null), [standing, workspaceId]);
  if (standing.kind === 'loading') return <Reading what="Reading the workspace's findings…" />;
  if (standing.kind === 'failed' || !scope) return <Failed said={standing.kind === 'failed' ? standing.said : UNREADABLE} retry={reload} />;
  const { value } = standing;
  return (
    <>
      <section className="ws-card" aria-labelledby="wsReportTitle">
        <h2 className="ws-card-title" id="wsReportTitle">Assessment report</h2>
        <Posture standing={value} link={link} />
        <ReportScope scope={scope} />
        <h3 className="ws-subtitle">The assessment</h3>
        <p className="ws-text">
          What was assessed, and how: each repository&apos;s latest scan whatever its end, its latest result with what it read and what limited it, why a scan did not finish,
          and the findings with their evidence. JSON is the whole record; the summary CSV is one row per repository; SARIF has one run per scan for code-scanning tools,
          saying whether the scan ran and, for one that did not, why.
        </p>
        <Exports offers={assessmentOffers(workspaceId)} standing={value} send={send} label="Export the assessment" />
        <h3 className="ws-subtitle">Findings only</h3>
        <p className="ws-text">
          The findings alone, with their evidence, history and decision: a repository with no finding, or none read, is not in these. Use the assessment for what was covered.
        </p>
        <Exports offers={findingsOffers(null)} standing={value} send={send} label="Export every finding, findings only" />
        <EmptyCsv standing={value} findings={value.tracked} />
        <p className="ws-text ws-muted">No source code is in any export: the service keeps none.</p>
      </section>
      <AssetCoverage standing={value} link={link} title="What the report covers" headingId="wsReportCoverageTitle" />
      <section className="ws-card ws-card-quiet" aria-labelledby="wsSbomTitle">
        <h2 className="ws-card-title" id="wsSbomTitle">Software bill of materials</h2>
        <p className="ws-text">
          Each repository&apos;s bill of materials is on Dependencies: a CycloneDX 1.7 document of the packages its latest successful scan kept. SPDX is not offered.
        </p>
        <div className="ws-actions">{link('/workspace/security/code/dependencies', 'Go to Dependencies')}</div>
      </section>
    </>
  );
}
