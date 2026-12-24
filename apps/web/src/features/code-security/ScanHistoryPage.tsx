/*
 * Code Security -> Scan history (NX-6): every scan of each selected repository, newest first, as the plane keeps it --
 * its state and why it ended, the attempt it is on of the most it may have, its stages with the times the store
 * recorded, how long it queued and ran, where a scan that did not finish stopped and what to do about it. A scan still
 * going can be cancelled, and a repository can be scanned again, from here. What the states and stages mean is
 * scan-model.ts's; this draws them.
 *
 * Each repository's scans are one request, the 50 newest the plane lists, shown a few at a time. A scan still going is
 * asked about again every two seconds while the page is visible, one request at a time. A scan that did not finish has
 * no result and says so; its finding count is never shown as a nought.
 *
 * Each repository's card also says what changed in its files between its latest succeeded scan and an earlier one, and
 * what going back to it would mean, read when it is opened (changes-model.ts): the counts are the plane's, and where it
 * could not compare them it says why, never a nought. It is a preview in words: nothing is restored from here.
 */
import { useEffect, useRef, useState } from 'react';
import type { ReactElement } from 'react';

import { ASSETS_PAGE, NO_ANSWER, failureText, selectedRepositories } from '../assets/assets-model.ts';
import type { Repository } from '../assets/assets-model.ts';
import { Callout, Fact, Failed, Outcome, Reading, Stat, StatusChip, StatusMark, When, formatInstant, loaded, succeeded, useOverview, useSend } from '../assets/AssetPages.tsx';
import type { Loaded, PageDeps, PageLinkOf, Send } from '../assets/AssetPages.tsx';
import { RepoName } from './AssetCoverage.tsx';
import { CHANGE_KINDS, PREVIEW_NOTE, changesPath, kindLabel, kindMeaning, moreText, notableText, previewLines, readChanges, reasonText } from './changes-model.ts';
import type { Changes, Side } from './changes-model.ts';
import { useVisible } from './CodeSecurityPage.tsx';
import {
  SCANS_PATH, aheadText, attemptText, cancelPath, earlierAttemptText, isActive, lapseOf, nextPoll, queueText, queuedFor, ranFor, readScans, readStarted, recoveryText, requestKey, retryText,
  scanLook, scanReasonText, scansPath, settles, shortCommit, stageText, stageTimeline, stageTitle, stateLabel, scanSentence, stoppedText, timelineWord
} from './scan-model.ts';
import type { HeldRequest, Scan, TimelineState } from './scan-model.ts';
import { triggerText } from './watch-model.ts';
import { scanInNeural } from '../neural/neural-address.ts';

/* The plane lists a repository's 50 newest scans (scans.rs); they are shown this many at a time. */
export const SERVICE_SCANS = 50;
export const PAGE_SCANS = 5;
/* At most this many selected repositories are asked about: one request each. */
export const HISTORY_REPOSITORIES = 20;

const STATES_WITHOUT_RESULT = new Set(['failed', 'cancelled', 'fenced']);
const resultText = (scan: Scan): string => {
  if (scan.findingCount === null) return STATES_WITHOUT_RESULT.has(scan.state) ? 'No result' : 'No result yet';
  return `${scan.findingCount} ${scan.findingCount === 1 ? 'finding' : 'findings'}`;
};
export const scanAddress = (scan: Scan): string => `/workspace/security/code?asset=${encodeURIComponent(scan.assetId)}&scan=${encodeURIComponent(scan.scanId)}`;

/* A step's state said in words where no time stands for it; a step done shows its time, or nothing when none was kept. */
const SHOWN_WORDS: Readonly<Partial<Record<TimelineState, string>>> = Object.freeze({
  current: 'In progress', stopped: 'Stopped here', skipped: 'Not reached', unrecorded: 'Not recorded', unknown: 'In progress or stopped here'
});

/* A scan's stages in order, each with its time where the store kept one, and the stage it is at or stopped at marked. */
function StageTimeline({ scan }: { readonly scan: Scan }): ReactElement {
  const stages = stageTimeline(scan);
  /* The worker's own count for the stage it is at, when it gave one; the stage's name is already the step's. */
  const progress = scan.progress ? stageText(scan) : null;
  return (
    <ol className="ws-timeline" aria-label={`Stages of the scan requested ${new Date(scan.requestedAt).toLocaleString()}`}>
      {stages.map(one => {
        const end = one.stage === 'finished';
        const name = end && !isActive(scan.state) ? `Ended: ${stateLabel(scan.state).toLowerCase()}` : stageTitle(one.stage);
        const shown = SHOWN_WORDS[one.state];
        return (
          <li key={one.stage} className="ws-timeline-step" data-state={one.state} data-tone={one.state === 'stopped' ? scanLook(scan.state).tone : undefined}>
            <span className="ws-timeline-dot" aria-hidden="true" />
            <span className="ws-timeline-name">{name}<span className="ws-sr">{`, ${timelineWord(one.state)}`}</span></span>
            <span className="ws-timeline-when">
              {one.at ? <When at={one.at} /> : null}
              {shown ? <span className="ws-timeline-word" aria-hidden="true">{one.at ? ` · ${shown}` : shown}</span> : null}
              {one.state === 'current' && progress ? <span className="ws-timeline-word"> · {progress}</span> : null}
            </span>
          </li>
        );
      })}
    </ol>
  );
}

/* One scan: a line to scan the list by, opened for its stages, times, why it ended and what to do. */
function ScanEntry({ scan, link, cancelling, onCancel }: {
  readonly scan: Scan; readonly link: PageLinkOf; readonly cancelling: boolean; readonly onCancel: (scan: Scan) => void;
}): ReactElement {
  const brought = triggerText(scan.trigger);
  const attempt = attemptText(scan);
  const ahead = aheadText(scan);
  const waited = queuedFor(scan);
  const ran = ranFor(scan);
  const why = scanReasonText(scan.reason);
  const stopped = stoppedText(scan);
  const recovery = recoveryText(scan);
  const retry = retryText(scan);
  const earlier = earlierAttemptText(scan);
  const held = queueText(scan);
  const active = isActive(scan.state);
  /* Open while it runs, as it is first read; from then on the reader opens and closes it, and a poll that finds it ended leaves it be. */
  const [startsOpen] = useState(active);
  const when = new Date(scan.requestedAt).toLocaleString();
  return (
    <li className="ws-scan-entry" data-state={scan.state}>
      <details open={startsOpen}>
        <summary className="ws-scan-summary">
          <span className="ws-scan-state"><StatusMark look={scanLook(scan.state)}>{stateLabel(scan.state)}</StatusMark></span>
          <span className="ws-scan-when"><When at={scan.requestedAt} /></span>
          <span className="ws-scan-facts">
            <span className="ws-mono">{scan.commit ? shortCommit(scan.commit) : 'no commit yet'}</span>
            {brought ? <span>{brought}</span> : null}
            {attempt ? <span>{attempt}</span> : null}
            {ahead ? <span>{ahead}</span> : null}
            <span>{resultText(scan)}</span>
            {ran ? <span>ran {ran}</span> : null}
          </span>
          <span className="ws-sr">, show its stages and times</span>
        </summary>
        <div className="ws-scan-body">
          <p className="ws-text">{scanSentence(scan, formatInstant)}{why ? ` ${why}` : ''}{stopped ? ` ${stopped}` : ''}</p>
          {retry ? <Callout tone={lapseOf(scan) === 'ending' ? 'serious' : 'info'}><p className="ws-text">{retry}</p></Callout> : null}
          {earlier ? <p className="ws-text ws-muted">{earlier}</p> : null}
          {held ? <Callout tone="info"><p className="ws-text">{held}</p></Callout> : null}
          <StageTimeline scan={scan} />
          <dl className="ws-facts ws-scan-times">
            <div className="ws-fact"><dt className="ws-fact-label">Queued for</dt><dd className="ws-fact-value">{waited ?? (scan.startedAt || active ? 'Not recorded' : 'It never started')}</dd></div>
            {/* A scan still queued has not run yet, which its stages say; "never" is only for one that ended so. */}
            {scan.state === 'queued' ? null : (
              <div className="ws-fact"><dt className="ws-fact-label">{scan.finishedAt || scan.lapsedAt ? 'Ran for' : 'Running for'}</dt><dd className="ws-fact-value">{ran ?? (scan.startedAt ? 'Not recorded' : 'It never ran')}</dd></div>
            )}
            {scan.lastProgressAt && active ? <div className="ws-fact"><dt className="ws-fact-label">Last progress</dt><dd className="ws-fact-value"><When at={scan.lastProgressAt} /></dd></div> : null}
          </dl>
          {recovery ? <p className="ws-text ws-recovery"><b>What to do: </b>{recovery}</p> : null}
          <div className="ws-actions">
            {active ? (
              <button type="button" className="ws-btn ws-btn-secondary ws-btn-small" aria-disabled={cancelling || undefined} onClick={() => { if (!cancelling) onCancel(scan); }}
                aria-label={`Cancel the scan of ${scan.fullName} requested ${when}`}>{cancelling ? 'Cancelling…' : 'Cancel scan'}</button>
            ) : null}
            {link(scanAddress(scan), 'Open in Code review', `Open in Code review, the scan of ${scan.fullName} requested ${when}`)}
            {link(scanInNeural(scan.assetId, scan.scanId), 'See how it relates', `See how it relates, the scan of ${scan.fullName} requested ${when}`)}
          </div>
        </div>
      </details>
    </li>
  );
}

/* A scan compared: its commit and when it finished, or that there is none. */
function SideText({ side, none }: { readonly side: Side | null; readonly none: string }): ReactElement {
  return side ? <><span className="ws-mono">{shortCommit(side.commitSha)}</span>, finished <When at={side.finishedAt} /></> : <>{none}</>;
}

function ChangesBody({ changes: c }: { readonly changes: Changes }): ReactElement {
  return (
    <>
      <dl className="ws-facts">
        <Fact label="Earlier succeeded scan"><SideText side={c.from} none="None" /></Fact>
        <Fact label="Latest succeeded scan"><SideText side={c.to} none="None" /></Fact>
      </dl>
      {c.status === 'unknown' ? <Callout tone="info"><p className="ws-text">{reasonText(c.reason)}</p></Callout> : (
        <>
          <dl className="ws-stats">{CHANGE_KINDS.map(kind => <Stat key={kind} label={kindLabel(kind)} detail={kindMeaning(kind)}>{c.changes[kind].count}</Stat>)}</dl>
          <h3 className="ws-subtitle">If this repository went back to the earlier commit</h3>
          <ul className="ws-list">{previewLines(c.changes).map(line => <li key={line} className="ws-text">{line}</li>)}</ul>
          <p className="ws-row-meta">{PREVIEW_NOTE}</p>
          {CHANGE_KINDS.filter(kind => c.changes[kind].count).map(kind => {
            const more = moreText(c.changes[kind]);
            const notable = notableText(c.changes[kind]);
            return (
              <div key={kind}>
                <h3 className="ws-subtitle">{kindLabel(kind)}</h3>
                {notable ? <p className="ws-text">{notable}</p> : null}
                <ul className="ws-list" aria-label={`${kindLabel(kind)} paths`}>{c.changes[kind].paths.map(path => <li key={path} className="ws-mono ws-id-full">{path}</li>)}</ul>
                {more ? <p className="ws-row-meta">{more}</p> : null}
              </div>
            );
          })}
        </>
      )}
    </>
  );
}

/*
 * What changed between the latest succeeded scan and an earlier one, the one before it unless the reader picks another
 * of those listed: read once opened, and again when a newer scan has succeeded.
 */
function WhatChanged({ send, assetId, succeeded: done }: { readonly send: Send; readonly assetId: string; readonly succeeded: readonly Scan[] }): ReactElement {
  const [wanted, setWanted] = useState(false);
  const [count, setCount] = useState(0);
  const [picked, setPicked] = useState<string | null>(null);
  const [latest = null, ...earlier] = done.map(scan => scan.scanId);
  const from = picked !== null && earlier.includes(picked) ? picked : null;
  const [changes, setChanges] = useState<Loaded<Changes>>({ kind: 'loading' });
  useEffect(() => {
    if (!wanted) return undefined;
    let live = true;
    setChanges({ kind: 'loading' });
    void (async () => {
      const answer = await send('GET', changesPath(assetId, from));
      if (live) setChanges(loaded(answer, readChanges, 'What changed between the scans of this repository could not be read.'));
    })();
    return () => { live = false; };
  }, [send, assetId, latest, from, wanted, count]);
  return (
    <details className="ws-ids" onToggle={event => { if (event.currentTarget.open) setWanted(true); }}>
      <summary>What changed</summary>
      {earlier.length > 1 ? (
        <label className="ws-field">
          <span className="ws-field-label">Compare the latest succeeded scan with</span>
          <select className="ws-select" value={from ?? earlier[0]} onChange={event => setPicked(event.target.value)}>
            {done.slice(1).map((scan, at) => (
              <option key={scan.scanId} value={scan.scanId}>
                {`${scan.commit ? shortCommit(scan.commit) : 'no commit'}, requested ${formatInstant(scan.requestedAt)}${at === 0 ? ' (the one before it)' : ''}`}
              </option>
            ))}
          </select>
        </label>
      ) : null}
      {changes.kind === 'loading' ? <Reading what="Comparing the two scans…" /> : null}
      {changes.kind === 'failed' ? <Failed said={changes.said} retry={() => setCount(n => n + 1)} /> : null}
      {changes.kind === 'ready' ? <ChangesBody changes={changes.value} /> : null}
    </details>
  );
}

/* A repository's scans, read again on request and, while one is still going and the page is visible, every two seconds. */
function useScans(send: Send, assetId: string, visible: boolean): { readonly scans: Loaded<readonly Scan[]>; readonly again: () => void } {
  const [scans, setScans] = useState<Loaded<readonly Scan[]>>({ kind: 'loading' });
  const [count, setCount] = useState(0);
  const [asking, setAsking] = useState(false);
  useEffect(() => {
    let live = true;
    setAsking(true);
    void (async () => {
      const answer = await send('GET', scansPath(assetId));
      if (!live) return;
      /* What was shown stays when a read again fails: the failure is said, the scans are not taken away. */
      setScans(now => {
        const read = loaded(answer, readScans, 'The scans of this repository could not be read.');
        return read.kind === 'failed' && now.kind === 'ready' ? now : read;
      });
      setAsking(false);
    })();
    return () => { live = false; };
  }, [send, assetId, count]);
  const going = scans.kind === 'ready' && scans.value.some(one => isActive(one.state));
  useEffect(() => {
    const wait = going ? nextPoll({ state: 'running', visible, asking }) : null;
    if (wait === null) return undefined;
    const timer = window.setTimeout(() => setCount(n => n + 1), wait);
    return () => window.clearTimeout(timer);
  }, [going, visible, asking]);
  return { scans, again: () => setCount(n => n + 1) };
}

function RepositoryHistory({ repository, send, link, visible, say }: {
  readonly repository: Repository; readonly send: Send; readonly link: PageLinkOf; readonly visible: boolean; readonly say: (said: string) => void;
}): ReactElement {
  const { scans, again } = useScans(send, repository.assetId, visible);
  const [shown, setShown] = useState(PAGE_SCANS);
  const [starting, setStarting] = useState(false);
  const [cancelling, setCancelling] = useState<string | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const held = useRef<HeldRequest | null>(null);
  /*
   * A button pressed keeps focus while its request is out (aria-disabled, not disabled, which would drop focus). Once a
   * scan is asked for or cancelled, the button goes or is disabled, so focus goes to the repository's heading.
   */
  const heading = useRef<HTMLHeadingElement>(null);

  const start = async (): Promise<void> => {
    setStarting(true);
    setProblem(null);
    /* Asked again after no answer, or the service's own failure: the same key, so the same scan. */
    const request = requestKey(held.current, repository.assetId, () => crypto.randomUUID());
    held.current = request;
    const answer = await send('POST', SCANS_PATH, { assetId: repository.assetId, idempotencyKey: request.key });
    if (settles(answer ? answer.status : null)) held.current = null;
    setStarting(false);
    again();
    const started = answer && succeeded(answer) ? readStarted(answer.body) : null;
    if (started) { say(`A scan of ${repository.fullName} was requested: ${stateLabel(started.state).toLowerCase()}.`); heading.current?.focus(); return; }
    setProblem(answer ? failureText(answer) : NO_ANSWER);
  };
  const cancel = async (scan: Scan): Promise<void> => {
    setCancelling(scan.scanId);
    setProblem(null);
    const answer = await send('POST', cancelPath(scan.scanId));
    setCancelling(null);
    again();
    if (answer && succeeded(answer)) { say(`Cancelling the scan of ${scan.fullName} was asked for.`); heading.current?.focus(); return; }
    setProblem(answer ? failureText(answer) : NO_ANSWER);
  };

  const list = scans.kind === 'ready' ? scans.value : [];
  const latest = list[0] ?? null;
  const going = list.some(one => isActive(one.state));
  const startWords = latest ? 'Scan again' : 'Start a scan';
  return (
    <section className="ws-card ws-history-repo" aria-label={repository.fullName}>
      <div className="ws-card-head">
        <h2 className="ws-card-title" ref={heading} tabIndex={-1}><RepoName name={repository.fullName} /></h2>
        {latest ? <StatusChip look={scanLook(latest.state)} live={isActive(latest.state) && visible}>Latest: {stateLabel(latest.state)}</StatusChip> : null}
        <button type="button" className="ws-btn ws-btn-secondary ws-btn-small ws-card-action" disabled={going} aria-disabled={starting || undefined}
          aria-label={`${startWords}: ${repository.fullName}`} onClick={() => { if (!starting) void start(); }}>
          {starting ? 'Requesting…' : startWords}
        </button>
      </div>
      {going ? <p className="ws-card-meta">A scan is going; a new one can be asked for once it ends.</p> : null}
      {problem ? <Callout tone="critical" alert>{problem}</Callout> : null}
      {scans.kind === 'loading' ? <Reading what="Reading this repository's scans…" /> : null}
      {scans.kind === 'failed' ? <Failed said={scans.said} retry={again} /> : null}
      {scans.kind === 'ready' && list.length === 0 ? <p className="ws-text ws-muted">Never scanned, so nothing here has been assessed.</p> : null}
      {list.length ? (
        <>
          <ul className="ws-scan-list" aria-label={`Scans of ${repository.fullName}, newest first`}>
            {list.slice(0, shown).map(scan => (
              <ScanEntry key={scan.scanId} scan={scan} link={link} cancelling={cancelling === scan.scanId} onCancel={one => { void cancel(one); }} />
            ))}
          </ul>
          <div className="ws-history-foot">
            <p className="ws-row-meta" role="status">Showing {Math.min(shown, list.length)} of {list.length}{list.length >= SERVICE_SCANS ? `, the ${SERVICE_SCANS} newest the service keeps listed` : ''}</p>
            {shown < list.length ? (
              <button type="button" className="ws-btn ws-btn-secondary ws-btn-small" onClick={() => setShown(n => n + PAGE_SCANS)}>
                Show {Math.min(PAGE_SCANS, list.length - shown)} older
              </button>
            ) : null}
          </div>
          <WhatChanged send={send} assetId={repository.assetId} succeeded={list.filter(one => one.state === 'succeeded')} />
        </>
      ) : null}
    </section>
  );
}

/* The repository the address names, kept so a link or a reload opens the same one; anything else is all of them. */
/* A repository id as the plane mints it: "5a1b2c3d-0000-4000-8000-000000000001" matches; "../x" does not.
   https://regex101.com/?flavor=javascript&regex=%5E%5B0-9a-f%5D%7B8%7D-%5B0-9a-f%5D%7B4%7D-%5B0-9a-f%5D%7B4%7D-%5B0-9a-f%5D%7B4%7D-%5B0-9a-f%5D%7B12%7D%24&testString=5a1b2c3d-0000-4000-8000-000000000001%0A..%2Fx */
const MINTED = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const ALL = 'all';
const namedRepository = (): string => {
  const value = new URLSearchParams(window.location.search).get('repo');
  return value && MINTED.test(value) ? value : ALL;
};

export function ScanHistoryPage({ deps, link }: { readonly deps: PageDeps; readonly link: PageLinkOf }): ReactElement {
  const send = useSend(deps);
  const visible = useVisible();
  const { standing: overview, reload } = useOverview(send);
  const [said, say] = useState('');
  const [only, setOnly] = useState<string>(namedRepository);
  useEffect(() => {
    const search = only === ALL ? '' : `?repo=${only}`;
    if (search !== window.location.search) window.history.replaceState(window.history.state, '', `${window.location.pathname}${search}`);
  }, [only]);

  if (overview.kind === 'loading') return <Reading what="Reading the selected repositories…" />;
  if (overview.kind === 'failed') return <Failed said={overview.said} retry={reload} />;
  const selected = [...selectedRepositories(overview.value)].sort((a, b) => a.fullName.localeCompare(b.fullName));
  if (!selected.length) {
    return (
      <section className="ws-card ws-card-quiet" aria-labelledby="wsHistoryEmpty">
        <h2 className="ws-card-title" id="wsHistoryEmpty">No repository selected</h2>
        <p className="ws-text">Scans are kept for the repositories selected in Assets, and none is selected. Nothing has been scanned.</p>
        <div className="ws-actions">{link(ASSETS_PAGE, 'Select repositories in Assets')}</div>
      </section>
    );
  }
  const asked = selected.slice(0, HISTORY_REPOSITORIES);
  const choice = asked.some(one => one.assetId === only) ? only : ALL;
  const shown = choice === ALL ? asked : asked.filter(one => one.assetId === choice);
  return (
    <>
      <Outcome said={said} />
      <div className="ws-toolbar ws-history-bar">
        <div className="ws-field">
          <label className="ws-field-label" htmlFor="wsHistoryRepository">Repository</label>
          <select id="wsHistoryRepository" className="ws-select" value={choice} onChange={event => setOnly(event.target.value)}>
            <option value={ALL}>All {asked.length} selected</option>
            {asked.map(one => <option key={one.assetId} value={one.assetId}>{one.fullName}</option>)}
          </select>
        </div>
        <p className="ws-text ws-muted">Each scan reads one commit through the service and changes nothing in the repository. Open a scan for its stages and times.</p>
      </div>
      {selected.length > asked.length ? <p className="ws-text ws-muted">The first {HISTORY_REPOSITORIES} of {selected.length} selected repositories by name are shown.</p> : null}
      {shown.map(repository => <RepositoryHistory key={repository.assetId} repository={repository} send={send} link={link} visible={visible} say={say} />)}
    </>
  );
}
