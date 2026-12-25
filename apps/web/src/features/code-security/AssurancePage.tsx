/*
 * Code Security -> Assurance (NX-7, ADR-127): which earlier results still stand. For each repository, what was checked of
 * it, what may be said of that now, every reason where it does not stand, and what to do next; what each result rests
 * on, and what the build is made of as four separate questions; and, when asked for, all that became of each result,
 * from what was claimed to the newer check that took its place. Every sentence is assurance-model.ts's.
 *
 * All repositories come in one answer, without what each result rests on, what became of it, or what a build is made of:
 * that is read of one repository when it is opened, and again whenever the page is told anything else of its results.
 *
 * A result comes from a scan of this service or from a qualification record that the owner adds here. A record is its
 * author's word, and the page says so of each result, and of the repository that has any.
 */
import { useCallback, useEffect, useId, useRef, useState } from 'react';
import type { ReactElement, ReactNode } from 'react';

import type { ActivityEvent } from '../activity/activity-model.ts';
import { useLiveActivity } from '../activity/use-live-activity.ts';
import { NO_ANSWER, failureText, selectedRepositories } from '../assets/assets-model.ts';
import type { Answer } from '../assets/assets-model.ts';
import {
  Callout, ConfirmDialog, Failed, Freshness, LeavesFocus, Outcome, Reading, StatusChip, When, formatInstant, loaded, succeeded, useHeld, useOverview, useReturn, useSend,
  useVisible
} from '../assets/AssetPages.tsx';
import type { Held, Loaded, PageDeps, PageLinkOf, Send } from '../assets/AssetPages.tsx';
import { RepoName } from './AssetCoverage.tsx';
import {
  ASSURANCE_PATH, EMPTY_STEP, LAYERS, LAYER_LABELS, NAMED_NOT_REACHED, REVOKE_PATH, UNCOMPARED, advisoryText, asOf, assetAssurancePath, cameText, inOrder, isCut, isHistoryCut, isOpen, nextStep,
  overdueText, partRows, partText, policiesOf, readAssurance, readFile, readTaken, reasonText, recordsPath, shortSha, tallyVerdict, verdictOf
} from './assurance-model.ts';
import type { Assurance, AssuredRepository, Claim, ClaimChange, Part } from './assurance-model.ts';
import { feedProblem } from './known-model.ts';
import { namedRepository } from './ScanHistoryPage.tsx';

const UNREADABLE = 'What still stands could not be read, so nothing is shown.';
const taken = (answer: Answer | null): Loaded<Assurance> => loaded(answer, readAssurance, UNREADABLE);
/* While a result has not been asked about yet, or is being checked again, the page asks again by itself: this often at first, and seldom once it has asked this many times. */
const ASK_MS = 2_500;
const ASKS = 40;
const SELDOM_MS = 30_000;
const ALL = 'all';

/* Asks again by itself while something is about to be known, and gives back what begins that anew. */
function useAsking(open: boolean, busy: boolean, again: () => void): () => void {
  const visible = useVisible();
  const asked = useRef(0);
  useEffect(() => {
    if (!open) asked.current = 0;
    if (!open || !visible || busy) return undefined;
    const timer = window.setTimeout(() => { asked.current += 1; again(); }, asked.current < ASKS ? ASK_MS : SELDOM_MS);
    return () => window.clearTimeout(timer);
  }, [open, visible, busy, again]);
  return useCallback(() => { asked.current = 0; }, []);
}

/* Reads one after the other: the service reads one of these answers of a workspace at a time, and refuses who waits long for it. What the owner does waits for none. */
function useInTurn(send: Send): Send {
  const last = useRef<Promise<unknown>>(Promise.resolve());
  return useCallback((method, path, body) => {
    if (method !== 'GET') return send(method, path, body);
    const before = last.current;
    const answer = (async () => { await before; return send(method, path, body); })();
    last.current = answer;
    return answer;
  }, [send]);
}

/* One repository from its own address: read once it is wanted, and again whenever `told` is another, for then what was read of it may not be so any more. */
interface Own { readonly held: Held<Assurance>; readonly again: () => void }
function useOwn(send: Send, assetId: string, wanted: boolean, told: unknown): Own {
  const { again, ...held } = useHeld(send, wanted ? assetAssurancePath(assetId) : null, taken);
  const last = useRef(told);
  useEffect(() => {
    if (Object.is(last.current, told)) return;
    last.current = told;
    if (wanted) again();
  }, [told, wanted, again]);
  return { held, again };
}

/* Why a read failed, with what is shown all the same, and the way to try again. Once it succeeds, the button that had the focus is gone, and `goOn` says where that goes. */
function NotRead({ own: { held: { read, busy, failed }, again }, goOn }: { readonly own: Own; readonly goOn: () => void }): ReactElement | null {
  const said = read.kind === 'failed' ? read.said : failed && `${failed} What is shown is from the read before, and may no longer be so.`;
  return said ? <LeavesFocus to={goOn}><Failed said={said} retry={again} busy={busy} /></LeavesFocus> : null;
}

/* A part of a card that only the repository's own address tells: asked for when it is first opened, and never shown as if it were newer than it is. */
interface Detail { readonly own: Own; readonly want: () => void }
function OnOpening({ summary, detail, children }: { readonly summary: string; readonly detail: Detail; readonly children: (repository: AssuredRepository) => ReactNode }): ReactElement {
  const { held: { read, busy } } = detail.own;
  const opener = useRef<HTMLElement>(null);
  const repository = read.kind === 'ready' ? read.value.assets[0] : undefined;
  return (
    <details className="ws-ids" onToggle={event => { if (event.currentTarget.open) detail.want(); }}>
      <summary ref={opener}>{summary}</summary>
      {read.kind === 'loading' ? <Reading what="Reading it…" /> : null}
      {read.kind === 'ready' && busy ? <Reading what="Something has changed. This is as it was before, and is read again now." /> : null}
      <NotRead own={detail.own} goOn={() => opener.current?.focus()} />
      {repository ? children(repository) : null}
    </details>
  );
}

/* Where a result came from: a scan of this service, or a record and who says so. */
function EvidenceText({ claim, assetId, link }: { readonly claim: Claim; readonly assetId: string; readonly link: PageLinkOf }): ReactElement {
  const { record, scanId } = claim;
  if (!record) {
    return <>From a scan of this service. {link(`/workspace/security/code?asset=${encodeURIComponent(assetId)}&scan=${encodeURIComponent(scanId ?? '')}`, 'Open the scan', `Open the scan behind: ${claim.title}`)}</>;
  }
  return (
    <>
      From the record “{record.name}” <span className="ws-mono">{shortSha(record.digest)}</span>, added {record.byYou ? 'by you' : 'by a member'} on <When at={record.submittedAt} />, under policy{' '}
      <span className="ws-mono">{record.policyId} {record.policyVersion}</span>{record.artifact ? <>, of the build <span className="ws-mono">{shortSha(record.artifact)}</span></> : null}. It is its author's word: this service did not check it.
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
function ClaimItem({ claim, repository, advisories, detail, link }: {
  readonly claim: Claim; readonly repository: AssuredRepository; readonly advisories: Assurance['advisories']; readonly detail: Detail; readonly link: PageLinkOf;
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
          {claim.because.map(one => <li key={[one.why, one.layer, one.kind, one.name, one.then, one.advisory].join(' ')}>{reasonText(one, claim, formatInstant)}</li>)}
        </ul>
      ) : null}
      {named.map(one => <p key={one} className="ws-row-meta">{one}</p>)}
      {named.length ? <p className="ws-row-meta">{NAMED_NOT_REACHED}</p> : null}
      {next ? <p className="ws-text ws-recovery"><b>What to do: </b>{next.text}{next.link ? <> {link(next.link.to, next.link.text, `${next.link.text}: ${repository.fullName}`)}</> : null}</p> : null}
      <p className="ws-row-meta"><EvidenceText claim={claim} assetId={repository.assetId} link={link} /></p>
      {claim.record ? (
        <OnOpening summary="What it rests on" detail={detail}>
          {({ claims }) => <RestsOn parts={claims.find(one => one.claimId === claim.claimId)?.restsOn ?? []} />}
        </OnOpening>
      ) : null}
    </li>
  );
}

function RestsOn({ parts }: { readonly parts: readonly Part[] }): ReactElement {
  /* Every result of a record rests on something: where nothing is here, it is not in what was read of the repository. */
  if (!parts.length) return <p className="ws-text ws-muted">What it rests on is not in what was read of this repository, and is not listed here.</p>;
  return <ul className="ws-list">{parts.map(part => <PartLine key={`${part.layer} ${part.kind} ${part.name}`} part={part} />)}</ul>;
}

const VersionText = ({ part }: { readonly part: Part | null }): ReactElement => <span className={part?.version ? 'ws-mono' : 'ws-muted'}>{partText(part)}</span>;

/* What the build is made of: what is declared, what that was resolved to, what is installed, and what was seen deployed, never one for another. */
function BuildParts({ repository }: { readonly repository: AssuredRepository }): ReactElement {
  const rows = partRows(repository.parts);
  return (
    <>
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
    </>
  );
}

/* Why a result came to stand as it did then: its reasons, or the newer check that took its place. */
function changeText(claim: Claim, change: ClaimChange, newer: Claim | undefined): string {
  if (change.state !== 'replaced') return change.because.map(one => reasonText(one, claim, formatInstant)).join(' ');
  if (!newer) return '';
  return `The check of ${formatInstant(newer.observedAt)} took its place${newer.record ? `, record ${shortSha(newer.record.digest)}` : ''}.`;
}

/* All that became of each result, those that a newer check took the place of among them. */
function Becoming({ repository, link }: { readonly repository: AssuredRepository; readonly link: PageLinkOf }): ReactElement {
  const { claims } = repository;
  const titled = new Map(claims.map(one => [one.claimId, one]));
  return (
    <>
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
                    {isHistoryCut(claim) ? <li>What was before is kept, and not listed here.</li> : null}
                    {[...claim.changes].reverse().map(change => (
                      <li key={change.seq}>
                        <When at={change.at} />: {verdictOf({ ...claim, state: change.state }).label.toLowerCase()}. {changeText(claim, change, newer)}
                      </li>
                    ))}
                  </ul>
                </div>
              </li>
            );
          })}
        </ol>
      ) : null}
      {repository.truncated ? <p className="ws-text ws-muted">Older results are kept, and not listed here.</p> : null}
    </>
  );
}

/* A record added, and a policy taken back: the two things an owner says here. */
function OwnersSay({ repository, send, onDone, onGone }: {
  readonly repository: AssuredRepository; readonly send: Send; readonly onDone: (said: string) => void; readonly onGone: () => void;
}): ReactElement {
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
            <LeavesFocus key={`${policy.id} ${policy.version}`} to={onGone}>
              <button type="button" className="ws-btn ws-btn-secondary ws-btn-small" onClick={() => setRevoking(policy)}>Take back policy {policy.id} {policy.version}</button>
            </LeavesFocus>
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

/* `readAt` is when what is shown was read. `came` where the reader asked for this card, and the button they pressed for it is gone: reading goes on at its heading. */
function RepositoryCard({ repository, assurance, readAt, came = false, send, link, onDone }: {
  readonly repository: AssuredRepository; readonly assurance: Assurance; readonly readAt: string | null; readonly came?: boolean; readonly send: Send; readonly link: PageLinkOf;
  readonly onDone: (said: string) => void;
}): ReactElement {
  const { asked, reviewedAt } = repository;
  const [wanted, setWanted] = useState(false);
  const detail: Detail = { own: useOwn(send, repository.assetId, wanted, asOf(repository)), want: useCallback(() => setWanted(true), []) };
  /* The first read that said that something changed and was not asked about; a review in between begins it anew. */
  const [toldAt, setToldAt] = useState<string | null>(null);
  useEffect(() => setToldAt(asked || !reviewedAt ? null : readAt), [asked, reviewedAt]);
  const counted = tallyVerdict(repository);
  const overdue = overdueText(toldAt, readAt);
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => { if (came && document.activeElement === document.body) heading.current?.focus(); }, [came]);
  const claims = inOrder(repository.claims);
  return (
    <section className="ws-card" aria-label={repository.fullName}>
      <div className="ws-card-head">
        <h2 className="ws-card-title" ref={heading} tabIndex={-1}><RepoName name={repository.fullName} /></h2>
        <StatusChip look={counted.look}>{counted.label}</StatusChip>
      </div>
      {overdue ? <Callout tone="warning"><p className="ws-text">{overdue}</p></Callout> : null}
      {claims.length
        ? <ul className="ws-rows ws-cards ws-claims" aria-label={`Results of ${repository.fullName}`}>{claims.map(claim => <ClaimItem key={claim.claimId} claim={claim} repository={repository} advisories={assurance.advisories} detail={detail} link={link} />)}</ul>
        : <p className="ws-text ws-muted">{asked ? 'Nothing was checked yet. A scan of it, or a record added here, is a first result.' : 'It was checked, and what that came to is being written down.'}</p>}
      {isCut(repository) ? <p className="ws-text ws-muted">More was claimed of it than is listed here.</p> : null}
      {repository.uncompared ? <p className="ws-text ws-muted">{UNCOMPARED}</p> : null}
      {repository.recorded ? <OnOpening summary="What the build is made of" detail={detail}>{own => <BuildParts repository={own} />}</OnOpening> : null}
      {repository.claims.length ? <OnOpening summary="What became of each result" detail={detail}>{own => <Becoming repository={own} link={link} />}</OnOpening> : null}
      <OwnersSay repository={repository} send={send} onDone={onDone} onGone={() => heading.current?.focus()} />
    </section>
  );
}

/* A repository that nothing was checked of. */
const unchecked = (assetId: string, fullName: string): AssuredRepository =>
  ({ assetId, fullName, access: true, asked: true, reviewedAt: null, recorded: false, uncompared: false, claims: [], parts: [], truncated: false, partsTruncated: false });

/* A repository beyond those one answer lists: nothing is said of it until its own are read, which the owner asks for. From then on it is read again whenever the page is. */
function UnlistedCard({ assetId, fullName, page, send, link, onDone }: {
  readonly assetId: string; readonly fullName: string; readonly page: Assurance; readonly send: Send; readonly link: PageLinkOf; readonly onDone: (said: string) => void;
}): ReactElement {
  const [wanted, setWanted] = useState(false);
  const own = useOwn(send, assetId, wanted, page);
  const { held: { read, busy, at }, again } = own;
  const card = useRef<HTMLDivElement>(null);
  const repository = read.kind === 'ready' ? read.value.assets[0] ?? unchecked(assetId, fullName) : null;
  const anew = useAsking(read.kind === 'ready' && repository !== null && isOpen(repository, read.value.feed), busy, again);
  if (read.kind === 'ready' && repository) {
    return (
      <div ref={card} className="ws-contents">
        <NotRead own={own} goOn={() => card.current?.querySelector('h2')?.focus()} />
        <RepositoryCard repository={repository} assurance={read.value} readAt={at} came send={send} link={link} onDone={done => { onDone(done); anew(); again(); }} />
      </div>
    );
  }
  const reading = wanted && busy;
  const ask = (): void => { if (wanted) again(); else setWanted(true); };
  return (
    <section className="ws-card" aria-label={fullName}>
      <div className="ws-card-head"><h2 className="ws-card-title"><RepoName name={fullName} /></h2></div>
      <p className="ws-text">There are more repositories than one answer lists. What was checked of this one is not shown.</p>
      {read.kind === 'failed' ? <Callout tone="critical" alert><p className="ws-text">{read.said}</p></Callout> : null}
      <div className="ws-actions">
        <button type="button" className="ws-btn ws-btn-secondary" aria-label={`Read its results: ${fullName}`} aria-disabled={reading || undefined}
          onClick={() => { if (!reading) ask(); }}>{reading ? 'Reading its results…' : 'Read its results'}</button>
      </div>
    </section>
  );
}

/* What a record of the activity changes here: earlier results asked about again, a scan that ended or was asked for, however that went, or an advisory that names what one listed, which is a result of its own. */
const CHANGING: ReadonlySet<string> = new Set(['assurance', 'admission', 'scan', 'cancel', 'advisory']);
const changesResults = (event: ActivityEvent): boolean => CHANGING.has(event.stage);

export function AssurancePage({ deps, link, workspaceId }: { readonly deps: PageDeps; readonly link: PageLinkOf; readonly workspaceId: string }): ReactElement {
  const direct = useSend(deps);
  const send = useInTurn(direct);
  const { again, ...held } = useHeld(send, ASSURANCE_PATH, taken);
  const { standing: overview, reload } = useOverview(direct, true);
  const [said, say] = useState('');
  const [only, setOnly] = useState<string>(namedRepository);
  /* The page is two reads: what still stands, and which repositories are selected. */
  const whole = useCallback(() => { again(); reload(); }, [again, reload]);
  useReturn(held, whole);
  const assurance = held.read.kind === 'ready' ? held.read.value : null;
  const anew = useAsking(assurance?.assets.some(one => isOpen(one, assurance.feed)) ?? false, held.busy, again);
  useLiveActivity(assurance ? workspaceId : null, null, {
    onOpen: again, onStale: again,
    onEvents: events => { if (events.some(changesResults)) { anew(); again(); } }
  });
  useEffect(() => {
    const search = only === ALL ? '' : `?repo=${only}`;
    if (search !== window.location.search) window.history.replaceState(window.history.state, '', `${window.location.pathname}${search}`);
  }, [only]);
  const done = useCallback((what: string) => { say(what); anew(); again(); }, [anew, again]);

  if (held.read.kind === 'loading') return <Reading what="Reading which results still stand…" />;
  if (held.read.kind === 'failed') return <Failed said={held.read.said} retry={again} busy={held.busy} />;
  const { value } = held.read;
  /* A repository that is selected and has no result yet is listed too: a record can be added to it. */
  const known = new Set(value.assets.map(one => one.assetId));
  const selected = overview.kind === 'ready' ? selectedRepositories(overview.value) : [];
  const missing = selected.filter(one => !known.has(one.assetId));
  /* Where the answer was cut, one that is not in it may have results: that is not a repository of which nothing was checked. */
  const rest = value.truncated ? [] : missing.map(({ assetId, fullName }) => unchecked(assetId, fullName));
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
      <Freshness held={held} again={whole} what="which results still stand" />
      <p className="ws-text ws-muted">{value.feed?.asOf
        ? <>Advisories are from {value.feed.name}, as of <When at={value.feed.asOf} />.</>
        : 'No feed of advisories was taken here yet, so whatever rests on a package that one could name is not known to hold.'}</p>
      {problem ? <Callout tone="warning"><p className="ws-text">{problem}</p></Callout> : null}
      {overview.kind === 'failed' ? <p className="ws-text ws-muted">Which repositories are selected could not be read, so one without a result may be missing here.</p> : null}
      {value.truncated ? <p className="ws-text ws-muted">There are more repositories than are listed here.</p> : null}
      {listed.filter(chosen).map(repository => <RepositoryCard key={repository.assetId} repository={repository} assurance={value} readAt={held.at} send={send} link={link} onDone={done} />)}
      {unlisted.filter(chosen).map(({ assetId, fullName }) => <UnlistedCard key={assetId} assetId={assetId} fullName={fullName} page={value} send={send} link={link} onDone={done} />)}
    </>
  );
}
