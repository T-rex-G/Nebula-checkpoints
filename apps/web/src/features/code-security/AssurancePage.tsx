/*
 * Code Security -> Assurance (NX-7, ADR-127): which earlier results still stand. For each repository, what was checked of
 * it, what may be said of that now, every reason where it does not stand, and what to do next; what each result rests
 * on, and what the build is made of as four separate questions; and, when asked for, all that became of each result,
 * from what was claimed to the newer check that took its place. Every sentence is assurance-model.ts's.
 *
 * A result comes from a scan of this service or from a qualification record that the owner adds here. A record is its
 * author's word, and the page says so.
 */
import { useCallback, useEffect, useId, useRef, useState } from 'react';
import type { ReactElement } from 'react';

import type { ActivityEvent } from '../activity/activity-model.ts';
import { useLiveActivity } from '../activity/use-live-activity.ts';
import { NO_ANSWER, failureText, selectedRepositories } from '../assets/assets-model.ts';
import type { Answer } from '../assets/assets-model.ts';
import {
  Callout, ConfirmDialog, Failed, Freshness, Outcome, Reading, StatusChip, When, formatInstant, loaded, succeeded, useHeld, useOverview, useReturn, useSend, useVisible
} from '../assets/AssetPages.tsx';
import type { Loaded, PageDeps, PageLinkOf, Send } from '../assets/AssetPages.tsx';
import { RepoName } from './AssetCoverage.tsx';
import {
  ASSURANCE_PATH, EMPTY_STEP, LAYERS, LAYER_LABELS, NAMED_NOT_REACHED, REVOKE_PATH, advisoryText, assetAssurancePath, cameText, inOrder, isOpen, nextStep, overdueText, partRows,
  partText, policiesOf, readAssurance, readFile, readTaken, reasonText, recordsPath, shortSha, tallyVerdict, verdictOf
} from './assurance-model.ts';
import type { Assurance, AssuredRepository, Claim, ClaimChange, Part } from './assurance-model.ts';
import { feedProblem } from './known-model.ts';
import { namedRepository } from './ScanHistoryPage.tsx';

const UNREADABLE = 'What still stands could not be read, so nothing is shown.';
const taken = (answer: Answer | null): Loaded<Assurance> => loaded(answer, readAssurance, UNREADABLE);
/* While a result has not been asked about yet, or is being checked again, the page asks again by itself: this often, and this many times at most. */
const ASK_MS = 2500;
const ASKS = 40;
const ALL = 'all';

/* Where a result came from: a scan of this service, or a record and who says so. */
function EvidenceText({ claim, assetId, link }: { readonly claim: Claim; readonly assetId: string; readonly link: PageLinkOf }): ReactElement {
  const { record, scanId } = claim;
  if (!record) {
    return <>From a scan of this service. {link(`/workspace/security/code?asset=${encodeURIComponent(assetId)}&scan=${encodeURIComponent(scanId ?? '')}`, 'Open the scan', `Open the scan behind: ${claim.title}`)}</>;
  }
  return (
    <>
      From the record “{record.name}” <span className="ws-mono">{shortSha(record.digest)}</span>, added {record.byYou ? 'by you' : 'by a member'} on <When at={record.submittedAt} />, under policy{' '}
      <span className="ws-mono">{record.policyId} {record.policyVersion}</span>{record.artifact ? <>, of the build <span className="ws-mono">{shortSha(record.artifact)}</span></> : null}. It is its author's word.
    </>
  );
}

function PartLine({ part }: { readonly part: Part }): ReactElement {
  return (
    <li>
      <span className="ws-mono">{part.name}</span> ({part.kind}), {LAYER_LABELS[part.layer].toLowerCase()}: <span className="ws-mono">{partText(part)}</span>
      {part.version ? null : ` (${part.foundIn})`}{part.watched ? '' : '. No advisory of its kind is heard of here.'}
    </li>
  );
}

/* One result: what it was, what may be said of it now, why, and what to do. */
function ClaimItem({ claim, repository, advisories, link }: {
  readonly claim: Claim; readonly repository: AssuredRepository; readonly advisories: Assurance['advisories']; readonly link: PageLinkOf;
}): ReactElement {
  const verdict = verdictOf(claim);
  const next = nextStep(claim, repository.assetId);
  const named = [...new Set(claim.because.map(one => advisoryText(one, advisories)).filter(one => one !== null))];
  return (
    <li className="ws-mini">
      <p className="ws-row-title">{claim.title} <StatusChip look={verdict.look} live={claim.state === 'requalifying'}>{verdict.label}</StatusChip></p>
      <p className="ws-text">{cameText(claim, formatInstant)} {claim.scope}</p>
      {claim.because.length ? (
        <ul className="ws-list" aria-label={`Why: ${claim.title}`}>
          {claim.because.map(one => <li key={[one.why, one.layer, one.kind, one.name, one.advisory].join(' ')}>{reasonText(one, claim, formatInstant)}</li>)}
        </ul>
      ) : null}
      {named.map(one => <p key={one} className="ws-row-meta">{one}</p>)}
      {named.length ? <p className="ws-row-meta">{NAMED_NOT_REACHED}</p> : null}
      {next ? <p className="ws-text ws-recovery"><b>What to do: </b>{next.text}{next.link ? <> {link(next.link.to, next.link.text, `${next.link.text}: ${repository.fullName}`)}</> : null}</p> : null}
      <p className="ws-row-meta"><EvidenceText claim={claim} assetId={repository.assetId} link={link} /></p>
      {claim.restsOn.length ? (
        <details className="ws-ids">
          <summary>What it rests on: {claim.restsOn.length}</summary>
          <ul className="ws-list">{claim.restsOn.map(part => <PartLine key={`${part.layer} ${part.kind} ${part.name}`} part={part} />)}</ul>
        </details>
      ) : null}
    </li>
  );
}

const VersionText = ({ part }: { readonly part: Part | null }): ReactElement => <span className={part?.version ? 'ws-mono' : 'ws-muted'}>{partText(part)}</span>;

/* What the build is made of: what is declared, what that was resolved to, what is installed, and what was seen deployed, never one for another. */
function BuildParts({ repository }: { readonly repository: AssuredRepository }): ReactElement | null {
  const rows = partRows(repository.parts);
  if (!rows.length) return null;
  return (
    <details className="ws-ids">
      <summary>What the build is made of: {rows.length}{repository.partsTruncated ? ' and more' : ''}</summary>
      <p className="ws-text ws-muted">The latest version seen of each part in each place, by the records added here. What nobody looked at is said to be not observed.{repository.partsTruncated ? ' It has more parts than are listed here.' : ''}</p>
      <table className="ws-table ws-only-wide" aria-label={`What the build of ${repository.fullName} is made of`}>
        <thead><tr><th scope="col">Part</th>{LAYERS.map(layer => <th key={layer} scope="col">{LAYER_LABELS[layer]}</th>)}</tr></thead>
        <tbody>
          {rows.map(row => (
            <tr key={`${row.kind} ${row.name}`}>
              <th scope="row"><span className="ws-mono">{row.name}</span> <span className="ws-muted">{row.kind}</span></th>
              {LAYERS.map(layer => <td key={layer} title={row.layers[layer]?.foundIn}><VersionText part={row.layers[layer]} /></td>)}
            </tr>
          ))}
        </tbody>
      </table>
      <ul className="ws-cards ws-only-narrow" aria-label={`What the build of ${repository.fullName} is made of`}>
        {rows.map(row => (
          <li key={`${row.kind} ${row.name}`} className="ws-mini">
            <p className="ws-row-title"><span className="ws-mono">{row.name}</span> <span className="ws-muted">{row.kind}</span></p>
            <p className="ws-mini-counts">{LAYERS.map(layer => <span key={layer}>{LAYER_LABELS[layer]}: <VersionText part={row.layers[layer]} /></span>)}</p>
          </li>
        ))}
      </ul>
    </details>
  );
}

/* Why a result came to stand as it did then: its reasons, or the newer check that took its place. */
function changeText(claim: Claim, change: ClaimChange, newer: Claim | undefined): string {
  if (change.state !== 'replaced') return change.because.map(one => reasonText(one, claim, formatInstant)).join(' ');
  if (!newer) return '';
  return `The check of ${formatInstant(newer.observedAt)} took its place${newer.record ? `, record ${shortSha(newer.record.digest)}` : ''}.`;
}

/* All that became of each result: read when it is opened, and again when the page's own read says that something changed. */
function Becoming({ repository, send, link, asOf }: { readonly repository: AssuredRepository; readonly send: Send; readonly link: PageLinkOf; readonly asOf: string }): ReactElement {
  const [wanted, setWanted] = useState(false);
  const [tries, setTries] = useState(0);
  const [read, setRead] = useState<Loaded<Assurance>>({ kind: 'loading' });
  useEffect(() => {
    if (!wanted) return undefined;
    let live = true;
    void (async () => {
      const next = taken(await send('GET', assetAssurancePath(repository.assetId)));
      if (live) setRead(next);
    })();
    return () => { live = false; };
  }, [wanted, tries, asOf, send, repository.assetId]);
  const claims = read.kind === 'ready' ? read.value.assets[0]?.claims ?? [] : [];
  const titled = new Map(claims.map(one => [one.claimId, one]));
  return (
    <details className="ws-ids" onToggle={event => { if (event.currentTarget.open) setWanted(true); }}>
      <summary>What became of each result</summary>
      {read.kind === 'loading' ? <Reading what="Reading what became of each result…" /> : null}
      {read.kind === 'failed' ? <Failed said={read.said} retry={() => setTries(n => n + 1)} /> : null}
      {claims.length ? (
        <ol className="ws-rows" aria-label={`What became of each result of ${repository.fullName}, the newest check first`}>
          {claims.map(claim => {
            const newer = claim.replacedBy ? titled.get(claim.replacedBy) : undefined;
            return (
              <li key={claim.claimId} className="ws-row">
                <div className="ws-row-main">
                  <p className="ws-row-title">{claim.title}: {verdictOf(claim).label.toLowerCase()}</p>
                  <p className="ws-row-meta">{cameText(claim, formatInstant)} <EvidenceText claim={claim} assetId={repository.assetId} link={link} /></p>
                  <ul className="ws-list">
                    {(claim.changes.at(-1)?.seq ?? 1) > 1 ? <li>What was before is kept, and not listed here.</li> : null}
                    {[...claim.changes].reverse().map(change => (
                      <li key={change.seq}>
                        <When at={change.at} />: {verdictOf({ state: change.state, outcome: claim.outcome }).label.toLowerCase()}. {changeText(claim, change, newer)}
                      </li>
                    ))}
                  </ul>
                </div>
              </li>
            );
          })}
        </ol>
      ) : null}
      {read.kind === 'ready' && read.value.assets[0]?.truncated ? <p className="ws-text ws-muted">Older results are kept, and not listed here.</p> : null}
    </details>
  );
}

/* A record added, and a policy taken back: the two things an owner says here. */
function OwnersSay({ repository, send, onDone }: { readonly repository: AssuredRepository; readonly send: Send; readonly onDone: (said: string) => void }): ReactElement {
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);
  const [revoking, setRevoking] = useState<{ readonly id: string; readonly version: number } | null>(null);
  const [reason, setReason] = useState('');
  const [field, reasonField] = [useId(), useId()];
  const picker = useRef<HTMLFormElement>(null);
  const add = async (file: File | undefined): Promise<void> => {
    if (!file || busy) return;
    setBusy(true);
    setProblem(null);
    const read = readFile(await file.text());
    const answer = 'problem' in read ? null : await send('POST', recordsPath(repository.assetId), read.document);
    setBusy(false);
    /* The same file, corrected, can be chosen again. */
    picker.current?.reset();
    if ('problem' in read) { setProblem(read.problem); return; }
    const kept = answer && succeeded(answer) ? readTaken(answer.body) : null;
    if (!kept) { setProblem(answer ? failureText(answer) : NO_ANSWER); return; }
    onDone(kept.again ? `${repository.fullName}: this record had been added before, and changes nothing.` : `${repository.fullName}: the record was added. What it says is asked about now.`);
  };
  const revoke = async (): Promise<void> => {
    if (!revoking) return;
    setBusy(true);
    setProblem(null);
    const answer = await send('POST', REVOKE_PATH, { policyId: revoking.id, policyVersion: revoking.version, reason: reason.trim() });
    setBusy(false);
    setRevoking(null);
    if (!answer || !succeeded(answer)) { setProblem(answer ? failureText(answer) : NO_ANSWER); return; }
    setReason('');
    onDone(`Policy ${revoking.id} ${revoking.version} was taken back. Every result made under it is to be checked again.`);
  };
  const close = useCallback(() => setRevoking(null), []);
  const policies = policiesOf(repository.claims);
  return (
    <details className="ws-ids ws-owner-says">
      <summary>Add a record, or take a policy back</summary>
      <form ref={picker} className="ws-field" onSubmit={event => event.preventDefault()}>
        <label className="ws-field-label" htmlFor={field}>Add a qualification record (a JSON file of 32 KiB at most)</label>
        <input id={field} className="ws-input" type="file" accept="application/json,.json" aria-disabled={busy || undefined}
          onChange={event => { void add(event.currentTarget.files?.[0]); }} />
      </form>
      <p className="ws-text ws-muted">It says what one build was made of and what was checked of it. It is kept as it is, and is your word: this service does not make those checks.</p>
      {policies.length ? (
        <div className="ws-actions">
          {policies.map(policy => (
            <button key={`${policy.id} ${policy.version}`} type="button" className="ws-btn ws-btn-secondary ws-btn-small" onClick={() => setRevoking(policy)}>Take back policy {policy.id} {policy.version}</button>
          ))}
        </div>
      ) : null}
      {problem ? <Callout tone="critical" alert>{problem}</Callout> : null}
      <ConfirmDialog open={revoking !== null} title={`Take back policy ${revoking?.id ?? ''} ${revoking?.version ?? ''}?`} confirm="Take it back" busy={busy} incomplete={!reason.trim()}
        onConfirm={() => { void revoke(); }} onCancel={close}>
        <p className="ws-text">Every result of this workspace that was made under it, in any repository, is then to be checked again. It cannot be undone: what is checked under another version stands.</p>
        <div className="ws-field">
          <label className="ws-field-label" htmlFor={reasonField}>Why</label>
          <input id={reasonField} className="ws-input" type="text" maxLength={500} value={reason} onChange={event => setReason(event.currentTarget.value)} />
        </div>
      </ConfirmDialog>
    </details>
  );
}

function RepositoryCard({ repository, assurance, send, link, onDone }: {
  readonly repository: AssuredRepository; readonly assurance: Assurance; readonly send: Send; readonly link: PageLinkOf; readonly onDone: (said: string) => void;
}): ReactElement {
  const counted = tallyVerdict(repository);
  const overdue = overdueText(repository, Date.now(), formatInstant);
  const heading = useRef<HTMLHeadingElement>(null);
  const claims = inOrder(repository.claims);
  const asOf = `${repository.reviewedAt ?? ''} ${repository.claims.map(one => one.claimId).join(' ')}`;
  return (
    <section className="ws-card" aria-label={repository.fullName}>
      <div className="ws-card-head">
        <h2 className="ws-card-title" ref={heading} tabIndex={-1}><RepoName name={repository.fullName} /></h2>
        <StatusChip look={counted.look}>{counted.label}</StatusChip>
      </div>
      {overdue ? <Callout tone="warning"><p className="ws-text">{overdue}</p></Callout> : null}
      {claims.length
        ? <ul className="ws-rows ws-cards ws-claims" aria-label={`Results of ${repository.fullName}`}>{claims.map(claim => <ClaimItem key={claim.claimId} claim={claim} repository={repository} advisories={assurance.advisories} link={link} />)}</ul>
        : <p className="ws-text ws-muted">{repository.asked ? 'Nothing was checked yet. A scan of it, or a record added here, is a first result.' : 'It was checked, and what that came to is being written down.'}</p>}
      {repository.truncated ? <p className="ws-text ws-muted">More was claimed of it than is listed here.</p> : null}
      <BuildParts repository={repository} />
      {repository.claims.length ? <Becoming repository={repository} send={send} link={link} asOf={asOf} /> : null}
      <OwnersSay repository={repository} send={send} onDone={said => { heading.current?.focus(); onDone(said); }} />
    </section>
  );
}

/* A repository beyond those one answer lists: nothing is said of it until its own are read, which the owner asks for. */
function UnlistedCard({ assetId, fullName, send, link, onDone }: {
  readonly assetId: string; readonly fullName: string; readonly send: Send; readonly link: PageLinkOf; readonly onDone: (said: string) => void;
}): ReactElement {
  const [read, setRead] = useState<Loaded<Assurance> | null>(null);
  const ask = async (): Promise<void> => {
    setRead({ kind: 'loading' });
    setRead(taken(await send('GET', assetAssurancePath(assetId))));
  };
  const repository = read?.kind === 'ready' ? read.value.assets[0] : undefined;
  if (read?.kind === 'ready' && repository) {
    return <RepositoryCard repository={repository} assurance={read.value} send={send} link={link} onDone={done => { onDone(done); void ask(); }} />;
  }
  return (
    <section className="ws-card" aria-label={fullName}>
      <div className="ws-card-head"><h2 className="ws-card-title"><RepoName name={fullName} /></h2></div>
      {read?.kind === 'failed' ? <Failed said={read.said} retry={() => { void ask(); }} /> : null}
      {read?.kind === 'loading' ? <Reading what="Reading its results…" /> : null}
      {read ? null : (
        <>
          <p className="ws-text">There are more repositories than one answer lists. What was checked of this one is not shown.</p>
          <div className="ws-actions"><button type="button" className="ws-btn ws-btn-secondary" aria-label={`Read its results: ${fullName}`} onClick={() => { void ask(); }}>Read its results</button></div>
        </>
      )}
    </section>
  );
}

/* What a record of the activity changes here: earlier results asked about again, or a scan that claims anew. */
const changesResults = (event: ActivityEvent): boolean => event.stage === 'assurance' || event.reason === 'published';

export function AssurancePage({ deps, link, workspaceId }: { readonly deps: PageDeps; readonly link: PageLinkOf; readonly workspaceId: string }): ReactElement {
  const send = useSend(deps);
  const visible = useVisible();
  const { again, ...held } = useHeld(send, ASSURANCE_PATH, taken);
  const { standing: overview, reload } = useOverview(send, true);
  const [said, say] = useState('');
  const [only, setOnly] = useState<string>(namedRepository);
  const asked = useRef(0);
  useReturn(held, again);
  const assurance = held.read.kind === 'ready' ? held.read.value : null;
  useLiveActivity(assurance ? workspaceId : null, null, {
    onOpen: again, onStale: again,
    onEvents: events => { if (events.some(changesResults)) again(); }
  });
  const open = assurance?.assets.some(isOpen) ?? false;
  useEffect(() => {
    if (!open) asked.current = 0;
    if (!open || !visible || held.busy || asked.current >= ASKS) return undefined;
    const timer = window.setTimeout(() => { asked.current += 1; again(); }, ASK_MS);
    return () => window.clearTimeout(timer);
  }, [open, visible, held.busy, again]);
  useEffect(() => {
    const search = only === ALL ? '' : `?repo=${only}`;
    if (search !== window.location.search) window.history.replaceState(window.history.state, '', `${window.location.pathname}${search}`);
  }, [only]);
  const done = useCallback((what: string) => { say(what); asked.current = 0; again(); }, [again]);

  if (held.read.kind === 'loading') return <Reading what="Reading which results still stand…" />;
  if (held.read.kind === 'failed') return <Failed said={held.read.said} retry={again} busy={held.busy} />;
  const { value } = held.read;
  /* A repository that is selected and has no result yet is listed too: a record can be added to it. */
  const known = new Set(value.assets.map(one => one.assetId));
  const selected = overview.kind === 'ready' ? selectedRepositories(overview.value) : [];
  const missing = selected.filter(one => !known.has(one.assetId));
  /* Where the answer was cut, one that is not in it may have results: that is not a repository of which nothing was checked. */
  const rest = value.truncated ? [] : missing.map(({ assetId, fullName }): AssuredRepository =>
    ({ assetId, fullName, access: true, asked: true, reviewedAt: null, claims: [], parts: [], truncated: false, partsTruncated: false }));
  const listed = [...value.assets, ...rest];
  const unlisted = value.truncated ? missing : [];
  const all = [...listed, ...unlisted];
  if (!all.length && overview.kind === 'loading') return <Reading what="Reading which repositories are selected…" />;
  if (!all.length && overview.kind === 'failed') return <Failed said={overview.said} retry={reload} />;
  if (!all.length) {
    return (
      <section className="ws-card ws-card-quiet" aria-labelledby="wsAssuranceEmpty">
        <h2 className="ws-card-title" id="wsAssuranceEmpty">Nothing was checked yet</h2>
        <p className="ws-text">Results are kept for the repositories selected in Assets, and none is selected.</p>
        <div className="ws-actions">{link(EMPTY_STEP.to, EMPTY_STEP.text)}</div>
      </section>
    );
  }
  const choice = all.some(one => one.assetId === only) ? only : ALL;
  const chosen = ({ assetId }: { readonly assetId: string }): boolean => choice === ALL || assetId === choice;
  const problem = value.feed ? feedProblem(value.feed) : null;
  return (
    <>
      <Outcome said={said} />
      <div className="ws-toolbar ws-history-bar">
        <div className="ws-field">
          <label className="ws-field-label" htmlFor="wsAssuranceRepository">Repository</label>
          <select id="wsAssuranceRepository" className="ws-select" value={choice} onChange={event => setOnly(event.target.value)}>
            <option value={ALL}>All {all.length}</option>
            {all.map(one => <option key={one.assetId} value={one.assetId}>{one.fullName}</option>)}
          </select>
        </div>
        <p className="ws-text ws-muted">What a check came to never changes. Whether it can be relied on now is asked again when something it rests on does.</p>
      </div>
      <Freshness held={held} again={again} what="which results still stand" />
      <p className="ws-text ws-muted">{value.feed?.asOf
        ? <>Advisories are from {value.feed.name}, as of <When at={value.feed.asOf} />.</>
        : 'No feed of advisories was taken here yet, so whatever rests on a package that one could name is not known to hold.'}</p>
      {problem ? <Callout tone="warning"><p className="ws-text">{problem}</p></Callout> : null}
      {overview.kind === 'failed' ? <p className="ws-text ws-muted">Which repositories are selected could not be read, so one without a result may be missing here.</p> : null}
      {value.truncated ? <p className="ws-text ws-muted">There are more repositories than are listed here.</p> : null}
      {listed.filter(chosen).map(repository => <RepositoryCard key={repository.assetId} repository={repository} assurance={value} send={send} link={link} onDone={done} />)}
      {unlisted.filter(chosen).map(({ assetId, fullName }) => <UnlistedCard key={assetId} assetId={assetId} fullName={fullName} send={send} link={link} onDone={done} />)}
    </>
  );
}
