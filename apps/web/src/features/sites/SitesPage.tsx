/*
 * Workspace -> Domains & sites (mission section 6, ADR-119), drawn inside the workspace shell under the Assets
 * capability. What each state, check, finding and refusal means is sites-model.ts's; this draws it.
 *
 * A site goes register -> challenge -> verify -> policy -> observe, and each step is the plane's: the page sends what
 * the person chose and says what came back. A challenge's instructions are shown once, as the plane answers them, and
 * kept only by this view while that challenge is the open one; the site says whether one is. Outcomes are said once in
 * a live region; a refusal is said beside the control that met it, and the site is read again after it. A site opened
 * is kept in the address (?site=), so a reload opens the same one.
 */
import { useCallback, useEffect, useId, useRef, useState } from 'react';
import type { FormEvent, ReactElement, RefObject } from 'react';

import { NO_ANSWER } from '../assets/assets-model.ts';
import type { Answer } from '../assets/assets-model.ts';
import { Callout, ConfirmDialog, Fact, Failed, Outcome, Reading, StatusChip, StatusMark, When, formatInstant, succeeded, useSend } from '../assets/AssetPages.tsx';
import type { Loaded, PageDeps, Send } from '../assets/AssetPages.tsx';
import { CopyText } from '../code-security/FindingsPage.tsx';
import {
  CHECKS_OFF, CLASSES, KIND_HELP, NOT_READ_HERE, POLICY_LIMITS, SITES_PATH, SITE_KINDS, SITE_RULES, SITE_SEVERITIES, SUSPENDED, allowedClasses, attemptText,
  checkPolicy, classLabel, classReads, evidenceText, explainFinding, findingCounts, findingSummary, groupFindings, historyPath, isRead, kindLabel, latestObservations, mayRead, methodLabel,
  methodsFor, notCurrent, notCurrentText, policyForm, proofText, provable, readAnswer, readChallenge, readHistory, readObserved, readSite, readSiteList, refusalText, resultFacts, severityLabel, severityLook,
  siteActionPath, sitePath, stateLabel, stateLook, stateSentence, stillOpen, summaryEnds, termsText, unjudgedText, wasRead
} from './sites-model.ts';
import type { Challenge, CheckClass, HistoryPage, Method, PastAttempt, PolicyField, PolicyForm, Site, SiteKind, SiteList } from './sites-model.ts';

/* A site id as the plane mints it: "5a1b2c3d-0000-4000-8000-000000000001" matches; "../x" does not.
   https://regex101.com/?flavor=javascript&regex=%5E%5B0-9a-f%5D%7B8%7D-%5B0-9a-f%5D%7B4%7D-%5B0-9a-f%5D%7B4%7D-%5B0-9a-f%5D%7B4%7D-%5B0-9a-f%5D%7B12%7D%24&testString=5a1b2c3d-0000-4000-8000-000000000001%0A..%2Fx */
const MINTED = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const namedSite = (): string | null => {
  const value = new URLSearchParams(window.location.search).get('site');
  return value && MINTED.test(value) ? value : null;
};
/* A browser's timer holds a signed 32-bit count of milliseconds: a longer wait would end at once. */
const LONGEST_TIMER = 2_147_483_647;
const UNREAD_SITES ='This workspace\'s sites could not be read, so none of them is shown.';
const UNREAD_SITE = 'The site could not be read, so nothing about it is shown.';
const STALE_SITE = 'The site could not be read again, so what is shown here may be out of date.';

/* An answer that succeeded, or the refusal in words; null with the words when no answer came back. */
function outcomeOf(answer: Answer | null): { readonly answer: Answer | null; readonly said: string | null } {
  if (!answer) return { answer: null, said: NO_ANSWER };
  return succeeded(answer) ? { answer, said: null } : { answer: null, said: refusalText(answer) };
}

/* ---- Registering ------------------------------------------------------------------------------------------------ */

function RegisterForm({ send, onRegistered }: { readonly send: Send; readonly onRegistered: (site: Site) => void }): ReactElement {
  const ids = { kind: useId(), name: useId(), help: useId(), error: useId() };
  const [kind, setKind] = useState<SiteKind>('domain');
  const [target, setTarget] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const submit = async (event: FormEvent): Promise<void> => {
    event.preventDefault();
    if (busy) return;
    setBusy(true);
    setError(null);
    const { answer, said } = outcomeOf(await send('POST', SITES_PATH, { kind, target: target.trim() }));
    setBusy(false);
    const site = answer ? readSite(answer.body) : null;
    if (site) { setTarget(''); onRegistered(site); return; }
    setError(said ?? 'The site was registered, and the answer could not be read. The list below shows it.');
  };
  return (
    <>
      <p className="ws-text ws-muted" id={ids.help}>{KIND_HELP.domain} {KIND_HELP.host}</p>
      <form className="ws-form" noValidate onSubmit={event => { void submit(event); }}>
        <div className="ws-field">
          <label className="ws-field-label" htmlFor={ids.kind}>Kind</label>
          <select id={ids.kind} className="ws-select" value={kind} aria-describedby={ids.help} onChange={event => setKind(event.target.value as SiteKind)}>
            {SITE_KINDS.map(one => <option key={one} value={one}>{kindLabel(one)}</option>)}
          </select>
        </div>
        <div className="ws-field ws-field-grow">
          <label className="ws-field-label" htmlFor={ids.name}>Name</label>
          <input id={ids.name} className="ws-input ws-mono" type="text" inputMode="url" autoComplete="off" autoCapitalize="none" spellCheck={false} value={target}
            placeholder={kind === 'domain' ? 'example.com' : 'www.example.com'} aria-invalid={error ? true : undefined}
            aria-describedby={error ? `${ids.help} ${ids.error}` : ids.help} onChange={event => setTarget(event.target.value)} />
        </div>
        <div className="ws-actions">
          <button type="submit" className="ws-btn ws-btn-primary" aria-disabled={busy || undefined}>{busy ? 'Registering…' : 'Register'}</button>
        </div>
      </form>
      {error ? <div id={ids.error}><Callout tone="critical" alert><p className="ws-text">{error}</p></Callout></div> : null}
    </>
  );
}

/* ---- The list --------------------------------------------------------------------------------------------------- */

/* Findings by severity, each in its tone, as findingSummary says them; or what was read, never reading as clean when nothing was. */
function FindingCounts({ site }: { readonly site: Site }): ReactElement {
  const counts = findingCounts(site);
  if (!wasRead(site) || !site.findings.length) return <span>{findingSummary(site)}</span>;
  const { before, after } = summaryEnds(site);
  return (
    <>
      {before}
      {SITE_SEVERITIES.filter(severity => counts[severity] > 0).map((severity, at) => (
        <span key={severity}>{at ? ', ' : null}<StatusMark look={severityLook(severity)}>{counts[severity]} {severityLabel(severity).toLowerCase()}</StatusMark></span>
      ))}
      {after}
    </>
  );
}

/* Beside a site's state while its reads are suspended: it may still be proven, and is not read. */
const SuspendedChip = ({ site }: { readonly site: Site }): ReactElement | null =>
  (site.suspended && site.state !== 'removed' ? <StatusChip look={{ tone: 'serious', glyph: 'alert' }}>Suspended</StatusChip> : null);

function SiteRow({ site, open, onOpen }:{ readonly site: Site; readonly open: boolean; readonly onOpen: () => void }): ReactElement {
  const until = site.state === 'verified' ? 'verified until' : 'proof ended';
  const proof = site.verifiedUntil && site.state !== 'pending' ? <>{until} <When at={site.verifiedUntil} /></> : 'not verified';
  return (
    <li className="ws-row">
      <div className="ws-row-main">
        <div className="ws-block-head">
          <h3 className="ws-subtitle ws-mono">{site.target}</h3>
          <StatusChip look={stateLook(site.state)}>{stateLabel(site.state)}</StatusChip>
          <SuspendedChip site={site} />
        </div>
        <p className="ws-row-meta">{kindLabel(site.kind)}<span aria-hidden="true"> · </span>{proof}</p>
        <p className="ws-row-meta">Findings: <FindingCounts site={site} /></p>
      </div>
      <div className="ws-cell-action">
        <button type="button" className="ws-btn ws-btn-secondary ws-btn-small" aria-label={`Open ${site.target}`} aria-current={open ? 'true' : undefined} onClick={onOpen}>Open</button>
      </div>
    </li>
  );
}

/* ---- One site --------------------------------------------------------------------------------------------------- */

type Action = 'challenge' | 'verify' | 'approve' | 'revoke' | 'remove' | CheckClass;

/* What a challenge asks to be published, each value with its copy, and that it is shown this once. */
function Instructions({ issued, target, heading }: { readonly issued: Challenge; readonly target: string; readonly heading: RefObject<HTMLHeadingElement | null> }): ReactElement {
  const shown: readonly (readonly [string, string])[] = 'name' in issued.instructions
    ? [['DNS name', issued.instructions.name], ['Record type', 'TXT'], ['TXT value', issued.instructions.value]]
    : [['Address', issued.instructions.url], ['File contents', issued.instructions.body]];
  return (
    <Callout tone="warning">
      <h4 className="ws-subtitle" ref={heading} tabIndex={-1}>{'name' in issued.instructions ? 'Publish this DNS TXT record' : 'Serve this file over HTTPS'}</h4>
      <p className="ws-text">
        {'name' in issued.instructions
          ? `Add a TXT record at the DNS name below, holding the value below, in the DNS of ${target}.`
          : `Serve the contents below, exactly, at the address below on ${target}.`}{' '}
        Choose Verify once it can be seen there. The challenge stays open until it is proven, it has been read twenty times, or it expires <When at={issued.expiresAt} />.
      </p>
      <dl className="ws-facts">
        {shown.map(([label, value]) => (
          <Fact key={label} label={label}>
            <span className="ws-mono ws-id-full">{value}</span>{label === 'Record type' ? null : <> <CopyText text={value} label={label} /></>}
          </Fact>
        ))}
      </dl>
      <p className="ws-text"><b>This value is shown this once and is kept nowhere: not in this workspace and not by the service.</b> Copy it now. If it is lost, issue a new challenge, which replaces this one.</p>
    </Callout>
  );
}

/* Opened with the terms that stand, so changing one never drops the others. */
function PolicyFormView({ site, busy, error, onApprove }: {
  readonly site: Site; readonly busy: boolean; readonly error: string | null; readonly onApprove: (form: PolicyForm) => void;
}): ReactElement {
  const [form, setForm] = useState<PolicyForm>(() => policyForm(site));
  const [problems, setProblems] = useState<Readonly<Partial<Record<PolicyField, string>>>>({});
  const base = useId();
  const id = (field: string): string => `${base}-${field}`;
  /* Not sent while a field is wrong: focus goes to the first that is, in the order the form asks them. */
  const submit = (event: FormEvent): void => {
    event.preventDefault();
    const checked = checkPolicy(form);
    setProblems(checked.ok ? {} : checked.problems);
    if (checked.ok) { if (!busy) onApprove(form); return; }
    const wrong = (['classes', 'intervalHours', 'dailyBudget', 'lifetimeDays'] as const).find(field => checked.problems[field]);
    if (wrong) document.getElementById(id(wrong === 'classes' ? CLASSES[0] : wrong))?.focus();
  };
  const number = (field: 'intervalHours' | 'dailyBudget' | 'lifetimeDays', label: string): ReactElement => {
    const { min, max } = POLICY_LIMITS[field];
    const problem = problems[field];
    return (
      <div className="ws-field">
        <label className="ws-field-label" htmlFor={id(field)}>{label} ({min} to {max})</label>
        <input id={id(field)} className="ws-input" type="number" inputMode="numeric" min={min} max={max} step={1} required value={form[field]}
          aria-invalid={problem ? true : undefined} aria-describedby={problem ? id(`${field}-problem`) : undefined}
          onChange={event => setForm(now => ({ ...now, [field]: event.target.value }))} />
        {problem ? <p className="ws-row-meta" id={id(`${field}-problem`)}>{problem}</p> : null}
      </div>
    );
  };
  return (
    <form className="ws-form" noValidate onSubmit={submit}>
      <div className="ws-field ws-field-grow" role="group" aria-labelledby={id('classes')}>
        <p className="ws-field-label" id={id('classes')}>Checks it allows</p>
        {CLASSES.map(one => (
          <label key={one} className="ws-text">
            <input id={id(one)} type="checkbox" checked={form.classes.includes(one)} aria-describedby={problems.classes ? id('classes-problem') : undefined} onChange={event => {
              const on = event.currentTarget.checked;
              setForm(now => ({ ...now, classes: on ? [...now.classes, one] : now.classes.filter(other => other !== one) }));
            }} /> {classLabel(one)} <span className="ws-muted">{classReads(one)}{isRead(site) && !site.reads.includes(one) ? ' This deployment does not read it of this site.' : ''}</span>
          </label>
        ))}
        {problems.classes ? <p className="ws-row-meta" id={id('classes-problem')}>{problems.classes}</p> : null}
      </div>
      {number('intervalHours', 'Hours between reads of each check')}
      {number('dailyBudget', 'Observations in any 24 hours, in all')}
      {number('lifetimeDays', 'Days the policy lasts')}
      <div className="ws-field ws-field-grow">
        <label className="ws-text">
          <input type="checkbox" checked={form.scheduled} aria-describedby={id('scheduled-help')} onChange={event => {
            const scheduled = event.currentTarget.checked;
            setForm(now => ({ ...now, scheduled }));
          }} /> Read these checks on their own, as often as the terms above allow
        </label>
        <p className="ws-row-meta" id={id('scheduled-help')}>
          Without this, a check is read only when you choose Observe now. With it, each is read when its hours have passed, until the policy ends, you revoke it, you remove the
          site, or its proof ends.
        </p>
      </div>
      <div className="ws-actions">
        <button type="submit" className="ws-btn ws-btn-primary ws-btn-small" aria-disabled={busy || undefined}>{busy ? 'Approving…' : 'Approve policy'}</button>
      </div>
      {error ? <Callout tone="critical" alert><p className="ws-text">{error}</p></Callout> : null}
    </form>
  );
}

/* The checks no rule could judge in full, each with why; none, nothing. */
function UnjudgedView({ site }: { readonly site: Site }): ReactElement | null {
  if (!site.unjudged.length) return null;
  return (
    <Callout tone="warning">
      <p className="ws-text"><b>Not everything read could be judged, so finding nothing in it is not a clean result.</b></p>
      <ul>{site.unjudged.map(one => <li key={`${one.class}/${one.reason}`} className="ws-text">{classLabel(one.class)}: {unjudgedText(one)}</li>)}</ul>
    </Callout>
  );
}

/* The checks shown here whose reading is not what the site shows now, each with why; none, nothing. */
function NotCurrentView({ site }: { readonly site: Site }): ReactElement | null {
  const old = notCurrent(site).filter(one => site.observations.some(seen => seen.class === one.class));
  if (!old.length) return null;
  return (
    <Callout tone="warning">
      <p className="ws-text"><b>Not all of this is what the site shows now.</b></p>
      <ul>{old.map(one => <li key={one.class} className="ws-text">{classLabel(one.class)}: {notCurrentText(one)}</li>)}</ul>
    </Callout>
  );
}

const UNREAD_HISTORY = 'The earlier tries could not be read, so none more is shown.';

/* One try in a check's history: when, what came of it, and what it showed then. */
function PastRow({ past }: { readonly past: PastAttempt }): ReactElement {
  return (
    <li className="ws-row">
      <div className="ws-row-main">
        <p className="ws-row-title"><When at={past.admittedAt} />{past.scheduled ? <span className="ws-muted"> on its own</span> : null}</p>
        <p className="ws-text">{attemptText(past.state)}</p>
        {past.result ? (
          <>
            <p className="ws-text">{past.findings.length ? `Found: ${past.findings.map(one => explainFinding(one.rule).title).join('; ')}.` : 'Nothing was found in what was read.'}</p>
            {past.unjudged.map(one => <p key={one.reason} className="ws-text">{unjudgedText(one)}</p>)}
            <dl className="ws-facts">{resultFacts(past.result).map(([label, value]) => <Fact key={label} label={label}><span className="ws-id-full">{value}</span></Fact>)}</dl>
          </>
        ) : null}
      </div>
    </li>
  );
}

/* What was tried of one check, newest first: read when it is opened, a page at a time. What is shown stays when a page fails. */
function CheckHistory({ send, assetId, one }: { readonly send: Send; readonly assetId: string; readonly one: CheckClass }): ReactElement {
  const [page, setPage] = useState<HistoryPage | null>(null);
  const [failed, setFailed] = useState<{ readonly said: string; readonly before: string | null } | null>(null);
  const [reading, setReading] = useState(false);
  const read = async (before: string | null): Promise<void> => {
    if (reading) return;
    setReading(true);
    setFailed(null);
    const answer = readAnswer(await send('GET', historyPath(assetId, one, before)), readHistory, UNREAD_HISTORY);
    setReading(false);
    if (answer.kind === 'failed') { setFailed({ said: answer.said, before }); return; }
    setPage(now => ({ attempts: [...(before && now ? now.attempts : []), ...answer.value.attempts], nextCursor: answer.value.nextCursor }));
  };
  return (
    <details className="ws-ids" onToggle={event => { if (event.currentTarget.open) void read(null); }}>
      <summary aria-label={`History: ${classLabel(one)}`}>History</summary>
      {page && !page.attempts.length ? <p className="ws-text ws-muted">Nothing was tried yet.</p> : null}
      {page?.attempts.length ? <ul className="ws-rows">{page.attempts.map(past => <PastRow key={past.observationId} past={past} />)}</ul> : null}
      {reading ? <Reading what="Reading earlier tries…" /> : null}
      {failed ? <Failed said={failed.said} retry={() => { void read(failed.before); }} /> : null}
      {page?.nextCursor && !reading && !failed ? (
        <div className="ws-actions"><button type="button" className="ws-btn ws-btn-secondary ws-btn-small" onClick={() => { void read(page.nextCursor); }}>Show older</button></div>
      ) : null}
      {page && !page.nextCursor ? <p className="ws-row-meta">A try is kept for 90 days, and the last successful one for as long as the site is.</p> : null}
    </details>
  );
}

/* One check of a site: what it reads, when it was last read, why that is not current, its last try, and when it may be read next. */
function CheckRow({ site, one, send, now, offered, busy, working, error, onObserve }: {
  readonly site: Site; readonly one: CheckClass; readonly send: Send; readonly now: number; readonly offered: boolean; readonly busy: boolean; readonly working: boolean;
  readonly error: ReactElement | null; readonly onObserve: () => void;
}): ReactElement {
  const nextId = useId();
  const kept = latestObservations(site).find(seen => seen.class === one);
  const check = site.checks.find(seen => seen.class === one);
  const tried = check?.lastAttempt;
  const may = !check || mayRead(check, now);
  return (
    <li className="ws-row">
      <div className="ws-row-main">
        <p className="ws-row-title">{classLabel(one)}</p>
        <p className="ws-row-meta">{classReads(one)}</p>
        <p className="ws-row-meta">{kept ? <>Last read <When at={kept.observedAt} /></> : 'Not observed yet.'}</p>
        {kept && check && !check.current ? <p className="ws-text">{notCurrentText(check)}</p> : null}
        {tried && tried.state !== 'recorded' ? <p className="ws-text">Last tried <When at={tried.admittedAt} />. {attemptText(tried.state)}</p> : null}
        {offered && !may ? <p className="ws-row-meta" id={nextId}>{check?.nextDue ? <>It may be read again from <When at={check.nextDue} />.</> : 'It may not be read just now.'}</p> : null}
        {kept ? <dl className="ws-facts">{resultFacts(kept.result).map(([label, value]) => <Fact key={label} label={label}><span className="ws-id-full">{value}</span></Fact>)}</dl> : null}
        {error}
        {tried ? <CheckHistory send={send} assetId={site.assetId} one={one} /> : null}
      </div>
      {offered ? (
        <div className="ws-cell-action">
          <button type="button" className="ws-btn ws-btn-secondary ws-btn-small" aria-disabled={busy || !may || undefined} aria-describedby={may ? undefined : nextId}
            aria-label={`Observe now: ${classLabel(one)}`} onClick={() => { if (may) onObserve(); }}>{working ? 'Reading…' : 'Observe now'}</button>
        </div>
      ) : null}
    </li>
  );
}

function FindingsView({ site }: { readonly site: Site }): ReactElement {
  const groups = groupFindings(site.findings);
  if (!groups.length) {
    return (
      <>
        <NotCurrentView site={site} />
        <UnjudgedView site={site} />
        <p className="ws-text ws-muted">{site.observations.length
          ? 'Nothing was found in what was read.'
          : 'Nothing has been read, so there are no findings to show. That is not the same as a clean result.'}</p>
      </>
    );
  }
  return (
    <>
      <NotCurrentView site={site} />
      <UnjudgedView site={site} />
      {groups.map(({ severity, findings }) => (
        <section key={severity} className="ws-block" aria-label={`${severityLabel(severity)}, ${findings.length}`}>
          <h4 className="ws-subtitle"><StatusMark look={severityLook(severity)}>{severityLabel(severity)}</StatusMark> <span className="ws-muted">{findings.length}</span></h4>
          <ul className="ws-rows">
            {findings.map(finding => {
              const words = explainFinding(finding.rule);
              const evidence = evidenceText(finding.evidence);
              return (
                <li key={finding.findingId} className="ws-row">
                  <div className="ws-row-main">
                    <p className="ws-row-title">{words.title}</p>
                    <p className="ws-text">{words.why}</p>
                    <p className="ws-text"><b>What to do:</b> {words.fix}</p>
                    <p className="ws-row-meta">{classLabel(finding.class)}<span aria-hidden="true"> · </span>read <When at={finding.observedAt} /></p>
                    {evidence ? <p className="ws-row-meta">Evidence: <span className="ws-mono ws-id-full">{evidence}</span></p> : null}
                  </div>
                </li>
              );
            })}
          </ul>
        </section>
      ))}
    </>
  );
}

function SiteDetail({ send, assetId, checksOff, onChanged, onRemoved, onClose }: {
  readonly send: Send; readonly assetId: string; readonly checksOff: boolean; readonly onChanged: () => void; readonly onRemoved: (target: string) => void; readonly onClose: () => void;
}): ReactElement {
  const [standing, setStanding] = useState<Loaded<Site>>({ kind: 'loading' });
  const [attempt, setAttempt] = useState(0);
  const [said, setSaid] = useState('');
  const [working, setWorking] = useState<Action | null>(null);
  const [errors, setErrors] = useState<Readonly<Partial<Record<Action, string>>>>({});
  const [issued, setIssued] = useState<Challenge | null>(null);
  const [method, setMethod] = useState<Method>('dns_txt');
  /* The time the checks are judged by: moved when the next of them may be read. */
  const [now, setNow] = useState(() => Date.now());
  const [stale, setStale] = useState(false);
  const [asking, setAsking] = useState(false);
  const heading = useRef<HTMLHeadingElement>(null);
  const told = useRef<HTMLHeadingElement>(null);
  const focused = useRef(false);
  /* Moves with every action, so a read asked before one never draws over what it answered. */
  const turn = useRef(0);
  const methodId = useId();
  const titleId = useId();
  const reread = useCallback(() => setAttempt(n => n + 1), []);

  /* Read when opened and after each action; what is shown stays until the next answer replaces it, and says so when none came. */
  useEffect(() => {
    let live = true;
    const asked = turn.current;
    void (async () => {
      const read = readAnswer(await send('GET', sitePath(assetId)), readSite, UNREAD_SITE);
      if (!live || turn.current !== asked) return;
      setStale(read.kind === 'failed');
      setStanding(now => (read.kind === 'failed' && now.kind === 'ready' ? now : read));
    })();
    return () => { live = false; };
  }, [send, assetId, attempt]);
  /* Opened: focus goes to its name, once. */
  useEffect(() => {
    if (standing.kind !== 'ready' || focused.current) return;
    focused.current = true;
    heading.current?.focus();
  }, [standing]);
  useEffect(() => {
    if (standing.kind !== 'ready') return undefined;
    const from = Date.now();
    const next = Math.min(...standing.value.checks.map(one => (one.nextDue ? Date.parse(one.nextDue) : Number.NaN)).filter(at => at > from));
    if (!Number.isFinite(next)) return undefined;
    const timer = setTimeout(() => setNow(Date.now()), Math.min(next - from, LONGEST_TIMER));
    return () => clearTimeout(timer);
  }, [standing, now]);
  /* Issued: focus goes to what to publish. */
  useEffect(() => { if (issued) told.current?.focus(); }, [issued]);

  /*
   * One request for one action, which clears what an earlier one said. Its refusal is said beside it, and the site is
   * read again: what refused it may have changed what is shown. Nothing else is sent while it is out.
   */
  const act = useCallback(async (action: Action, verb: 'POST' | 'DELETE', path: string, body?: unknown): Promise<Answer | null> => {
    turn.current += 1;
    setWorking(action);
    setSaid('');
    setErrors(({ [action]: _gone, ...rest }) => rest);
    const { answer, said: refused } = outcomeOf(await send(verb, path, body));
    setWorking(null);
    if (refused) { setErrors(now => ({ ...now, [action]: refused })); reread(); onChanged(); }
    return answer;
  }, [send, reread, onChanged]);
  /* A site answered by an action: shown at once, and the list told; an answer not read is read again. */
  const changed = (answer: Answer, words: (site: Site) => string): Site | null => {
    const site = readSite(answer.body);
    if (site) { setStale(false); setStanding({ kind: 'ready', value: site }); setSaid(words(site)); } else reread();
    onChanged();
    return site;
  };

  if (standing.kind === 'loading') return <Reading what="Reading the site…" />;
  if (standing.kind === 'failed') return <Failed said={standing.said} retry={reread} />;
  const site = standing.value;
  const removed = site.state === 'removed';
  const methods = methodsFor(site.kind);
  const chosen = methods.includes(method) ? method : 'dns_txt';
  const allowed = checksOff ? [] : allowedClasses(site);
  /* Other sites are read here, and this one is not. */
  const unread = !checksOff && !removed && !site.suspended && !isRead(site);
  const busy = working !== null;
  /* What to publish is shown while its challenge is the one open; one open that this page does not hold the value of is said. */
  const publish = issued && stillOpen(site, issued) ? issued : null;
  const challengeWord = site.challenge ? 'Issue a new challenge' : 'Issue a challenge';
  const error = (action: Action): ReactElement | null => (errors[action] ? <Callout tone="critical" alert><p className="ws-text">{errors[action]}</p></Callout> : null);

  const challenge = async (): Promise<void> => {
    if (busy) return;
    const answer = await act('challenge', 'POST', siteActionPath(assetId, 'challenge'), { method: chosen });
    if (!answer) return;
    const read = readChallenge(answer.body);
    if (!read) { setErrors(now => ({ ...now, challenge: 'The challenge was issued, and its instructions could not be read. Issue a new one.' })); reread(); return; }
    setIssued(read);
    setStanding({ kind: 'ready', value: { ...site, challenge: { method: read.method, expiresAt: read.expiresAt } } });
    setSaid(`A challenge was issued for ${site.target}. Publish what it shows, then verify.`);
  };
  const verify = async (): Promise<void> => {
    if (busy) return;
    const answer = await act('verify', 'POST', siteActionPath(assetId, 'verify'));
    if (!answer) return;
    setIssued(null);
    changed(answer, now => `${now.target} is verified${now.verifiedUntil ? ` until ${formatInstant(now.verifiedUntil)}` : ''}. ${
      now.policy && !now.policy.expired ? 'Its monitoring policy stands as it was.' : 'Approve a monitoring policy to observe it.'}`);
    heading.current?.focus();
  };
  const approve = async (form: PolicyForm): Promise<void> => {
    const checked = checkPolicy(form);
    if (busy || !checked.ok) return;
    const answer = await act('approve', 'POST', siteActionPath(assetId, 'policy'), checked.body);
    if (answer) changed(answer, now => (now.policy ? `The monitoring policy is approved. ${termsText(now.policy)}` : 'The monitoring policy is approved.'));
  };
  const revoke = async (): Promise<void> => {
    if (busy) return;
    const answer = await act('revoke', 'DELETE', siteActionPath(assetId, 'policy'));
    if (!answer) return;
    changed(answer, now => `The monitoring policy of ${now.target} is revoked. Nothing about it is read until a new one is approved.`);
    heading.current?.focus();
  };
  const observe = async (one: CheckClass): Promise<void> => {
    if (busy) return;
    const answer = await act(one, 'POST', siteActionPath(assetId, 'observe'), { class: one });
    if (!answer) return;
    const recorded = readObserved(answer.body)?.state === 'recorded';
    setSaid(`${classLabel(one)} of ${site.target} ${recorded ? 'was read' : 'could not be read'}.`);
    reread();
    onChanged();
  };
  const remove = async (): Promise<void> => {
    const answer = await act('remove', 'DELETE', sitePath(assetId));
    setAsking(false);
    if (answer) onRemoved(site.target);
  };

  return (
    <section className="ws-card" aria-labelledby={titleId}>
      <Outcome said={said} />
      <div className="ws-card-head">
        <div className="ws-block-head">
          <h2 className="ws-card-title ws-mono" id={titleId} ref={heading} tabIndex={-1}>{site.target}</h2>
          <StatusChip look={stateLook(site.state)}>{stateLabel(site.state)}</StatusChip>
          <SuspendedChip site={site} />
        </div>
        <button type="button" className="ws-btn ws-btn-secondary ws-btn-small" onClick={onClose}>Close</button>
      </div>
      <p className="ws-text">{stateSentence(site.state)}</p>
      {site.suspended && !removed ? <Callout tone="serious"><p className="ws-text">{SUSPENDED}</p></Callout> : null}
      {unread ? <Callout tone="serious"><p className="ws-text">{NOT_READ_HERE}</p></Callout> : null}
      {stale ? <Failed said={STALE_SITE} retry={reread} /> : null}
      <dl className="ws-facts">
        <Fact label="Kind">{kindLabel(site.kind)}</Fact>
        <Fact label="Proven by">{site.verifiedMethod ? methodLabel(site.verifiedMethod) : 'Not yet proven'}</Fact>
        {site.provenAt ? <Fact label="Proven"><When at={site.provenAt} /></Fact> : null}
        {site.verifiedAt && site.verifiedAt !== site.provenAt ? <Fact label="Found still published"><When at={site.verifiedAt} /></Fact> : null}
        {site.verifiedUntil ? <Fact label={site.state === 'verified' ? 'Proof stands until' : 'Proof ended'}><When at={site.verifiedUntil} /></Fact> : null}
        <Fact label="Registered"><When at={site.registeredAt} /></Fact>
      </dl>

      {checksOff || !provable(site) ? null : (
        <div className="ws-block">
          <h3 className="ws-subtitle">Prove control</h3>
          <p className="ws-text ws-muted">{KIND_HELP[site.kind]} {proofText(site, formatInstant)}</p>
          <div className="ws-form">
            <div className="ws-field">
              <label className="ws-field-label" htmlFor={methodId}>Method</label>
              <select id={methodId} className="ws-select" value={chosen} onChange={event => setMethod(event.target.value as Method)}>
                {methods.map(one => <option key={one} value={one}>{methodLabel(one)}</option>)}
              </select>
            </div>
            <div className="ws-actions">
              <button type="button" className="ws-btn ws-btn-secondary ws-btn-small" aria-disabled={busy || undefined} onClick={() => { void challenge(); }}>
                {working === 'challenge' ? 'Issuing…' : challengeWord}
              </button>
              <button type="button" className="ws-btn ws-btn-primary ws-btn-small" aria-disabled={busy || undefined} onClick={() => { void verify(); }}>
                {working === 'verify' ? 'Verifying…' : 'Verify'}
              </button>
            </div>
          </div>
          {error('challenge')}
          {publish ? <Instructions issued={publish} target={site.target} heading={told} /> : null}
          {site.challenge && !publish ? (
            <p className="ws-text">
              A challenge to prove it by {methodLabel(site.challenge.method)} is open until <When at={site.challenge.expiresAt} />. Its value cannot be shown again: if you published
              it, choose Verify; if you no longer have it, issue a new one, which replaces it.
            </p>
          ) : null}
          {error('verify')}
        </div>
      )}

      {removed ? null : (
        <div className="ws-block">
          <h3 className="ws-subtitle">Monitoring policy</h3>
          {site.policy ? (
            <>
              <p className="ws-text">{termsText(site.policy)}</p>
              <dl className="ws-facts">
                <Fact label="Approved"><When at={site.policy.approvedAt} /></Fact>
                <Fact label={site.policy.expired ? 'Ended' : 'Ends'}><When at={site.policy.expiresAt} /></Fact>
              </dl>
              {site.policy.expired ? <Callout tone="serious"><p className="ws-text">This policy has ended, so nothing is read. Approve new terms to observe the site again.</p></Callout> : null}
              <div className="ws-actions">
                <button type="button" className="ws-btn ws-btn-secondary ws-btn-small" aria-disabled={busy || undefined} onClick={() => { void revoke(); }}>
                  {working === 'revoke' ? 'Revoking…' : 'Revoke policy'}
                </button>
              </div>
              {error('revoke')}
            </>
          ) : <p className="ws-text ws-muted">No policy is approved, so nothing about this site is read.</p>}
          {site.state === 'verified' && site.policy ? <p className="ws-text ws-muted">Approving the terms below replaces this policy.</p> : null}
          {site.state === 'verified'
            ? <PolicyFormView key={site.policy?.policyId ?? 'none'} site={site} busy={busy} error={errors.approve ?? null} onApprove={form => { void approve(form); }} />
            : <p className="ws-text ws-muted">A policy can be approved once control of the site is proven.</p>}
        </div>
      )}

      {removed ? null : (
        <div className="ws-block">
          <h3 className="ws-subtitle">Observations</h3>
          {checksOff ? <p className="ws-text ws-muted">{CHECKS_OFF}</p> : null}
          {allowed.length || checksOff || unread || site.suspended ? null : <p className="ws-text ws-muted">Observing needs a verified site and a monitoring policy that has not ended, and reads only the checks it allows.</p>}
          <ul className="ws-rows">
            {CLASSES.map(one => (
              <CheckRow key={one} site={site} one={one} send={send} now={now} offered={allowed.includes(one)} busy={busy} working={working === one} error={error(one)}
                onObserve={() => { void observe(one); }} />
            ))}
          </ul>
        </div>
      )}

      <div className="ws-block">
        <h3 className="ws-subtitle">Findings</h3>
        <FindingsView site={site} />
      </div>

      {removed ? null : (
        <div className="ws-block">
          <h3 className="ws-subtitle">Remove</h3>
          <p className="ws-text ws-muted">Removing the site ends its proof and its policy here. Nothing about it is read again.</p>
          <div className="ws-actions">
            <button type="button" className="ws-btn ws-btn-secondary ws-btn-small" aria-disabled={busy || undefined} onClick={() => { if (!busy) setAsking(true); }}>Remove site</button>
          </div>
          {error('remove')}
        </div>
      )}
      <ConfirmDialog open={asking} title={`Remove ${site.target}?`} confirm="Remove" busy={working === 'remove'}
        onConfirm={() => { void remove(); }} onCancel={() => setAsking(false)}>
        <p className="ws-text">Its proof of control and its monitoring policy end, and nothing about it is read again.</p>
        <p className="ws-text ws-muted">To observe it again, register it and prove control of it again.</p>
      </ConfirmDialog>
    </section>
  );
}

/* ---- The page --------------------------------------------------------------------------------------------------- */

export function SitesPage({ deps }: { readonly deps: PageDeps }): ReactElement {
  const send = useSend(deps);
  const [list, setList] = useState<Loaded<SiteList>>({ kind: 'loading' });
  const [attempt, setAttempt] = useState(0);
  const [open, setOpen] = useState<string | null>(namedSite);
  const [said, setSaid] = useState('');
  const listHeading = useRef<HTMLHeadingElement>(null);
  const reload = useCallback(() => setAttempt(n => n + 1), []);
  /*
   * The detail closed, or its site removed: focus goes back to the list it was opened from, once the detail is gone.
   * Until then a removal's dialog is still open, and nothing behind an open dialog can take focus.
   */
  const returning = useRef(false);
  const close = (words: string): void => { returning.current = true; setOpen(null); setSaid(words); };
  useEffect(() => {
    if (open || !returning.current) return;
    returning.current = false;
    listHeading.current?.focus();
  }, [open]);
  useEffect(() => {
    let live = true;
    void (async () => {
      const read = readAnswer(await send('GET', SITES_PATH), readSiteList, UNREAD_SITES);
      if (live) setList(read);
    })();
    return () => { live = false; };
  }, [send, attempt]);
  /* The site opened is kept in the address, without adding to history. */
  useEffect(() => {
    const search = open ? `?site=${open}` : '';
    if (search !== window.location.search) window.history.replaceState(window.history.state, '', `${window.location.pathname}${search}`);
  }, [open]);

  const sites = list.kind === 'ready' ? list.value.sites : [];
  const checksOff = list.kind === 'ready' && list.value.checks === 'off';
  return (
    <>
      <Outcome said={said} />
      {checksOff ? <Callout tone="serious"><p className="ws-text">{CHECKS_OFF}</p></Callout> : null}
      <Callout tone="info">
        {SITE_RULES.map(rule => <p key={rule} className="ws-text">{rule}</p>)}
      </Callout>
      <div className="ws-sections">
        <section className="ws-section" aria-labelledby="wsSitesRegister">
          <div className="ws-section-head">
            <h2 className="ws-section-title" id="wsSitesRegister">Register a site</h2>
            <p className="ws-section-text">Choose its kind, then give its name. It is observed only once you prove you control it and approve what may be read.</p>
          </div>
          <div className="ws-section-body">
            <RegisterForm send={send} onRegistered={site => {
              setSaid(provable(site) ? `${site.target} is registered. Prove you control it next.` : `${site.target} is registered.`);
              setOpen(site.assetId);
              reload();
            }} />
          </div>
        </section>
        <section className="ws-section" aria-labelledby="wsSitesList">
          <div className="ws-section-head">
            <h2 className="ws-section-title" id="wsSitesList" ref={listHeading} tabIndex={-1}>Your sites</h2>
            <p className="ws-section-text">Each name, its state, until when its proof stands, and what was found in what was read.</p>
          </div>
          <div className="ws-section-body">
            {list.kind === 'loading' ? <Reading what="Reading this workspace's sites…" /> : null}
            {list.kind === 'failed' ? <Failed said={list.said} retry={reload} /> : null}
            {list.kind === 'ready' && !sites.length ? <p className="ws-text ws-muted">This workspace has registered no site.</p> : null}
            {sites.length ? (
              <ul className="ws-rows">
                {sites.map(site => <SiteRow key={site.assetId} site={site} open={site.assetId === open} onOpen={() => setOpen(site.assetId)} />)}
              </ul>
            ) : null}
          </div>
        </section>
      </div>
      {open ? (
        <SiteDetail key={open} send={send} assetId={open} checksOff={checksOff} onChanged={() => { setSaid(''); reload(); }} onClose={() => close('')}
          onRemoved={target => { close(`${target} is removed. Nothing about it is read again.`); reload(); }} />
      ) : null}
    </>
  );
}
