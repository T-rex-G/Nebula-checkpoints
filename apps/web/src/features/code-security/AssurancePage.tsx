/*
 * Code Security -> Assurance (NX-7, ADR-127): which earlier results still stand. For each repository, what was checked of
 * it, what may be said of that now, every reason where it does not stand, and what to do next; what each result rests
 * on, and what the build is made of as four separate questions; and, when asked for, all that became of each result,
 * from what was claimed to the check that took its place. Every sentence is assurance-model.ts's.
 *
 * All repositories come in one answer, without what each result rests on, what became of it, or what a build is made of:
 * that is read of one repository when it is opened, and again whenever the page is told anything else of its results.
 *
 * A result comes from a scan of this service or from a qualification record that the owner adds here. A record is its
 * author's word, and the page says so of each result, and of the repository that has any: signed, and then by whom, or
 * only stated.
 */
import { useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';
import type { ReactElement, ReactNode } from 'react';

import { About } from '../../components/controls.tsx';
import type { ActivityEvent } from '../activity/activity-model.ts';
import { useLiveActivity } from '../activity/use-live-activity.ts';
import { NO_ANSWER, failureText, selectedRepositories } from '../assets/assets-model.ts';
import type { Answer } from '../assets/assets-model.ts';
import {
  Callout, ConfirmDialog, Failed, Freshness, LeavesFocus, Outcome, Reading, StatusChip, When, WhenShort, formatInstant, loaded, succeeded, useHeld, useInTurn, useOverview, useReturn,
  useSend, useVisible
} from '../assets/AssetPages.tsx';
import type { Held, Loaded, PageDeps, PageLinkOf, Send } from '../assets/AssetPages.tsx';
import { investigateAdvisory, investigateClaim } from '../neural/neural-address.ts';
import { MetricText } from '../overview/Panel.tsx';
import { RepoName } from './AssetCoverage.tsx';
import {
  ASSURANCE_PATH, EMPTY_STEP, LAYERS, LAYER_LABELS, NAMED_NOT_REACHED, REVOKE_PATH, UNCOMPARED, WHAT_SIGNED_SAYS, advisoryText, asOf, assetAssurancePath, byUrgency, cameText, commitText, countedText, holds,
  inOrder, isCut, isFollowed, isHistoryCut, isOpen, nextStep, overdueText, partRows, partText, policiesOf, readAssurance, readFile, readTaken, reasonText, recordsPath, shortSha, standingNamed, standingOf, standings, takenText,
  tallyVerdict, verdictOf, whoseText, whyText, withinText
} from './assurance-model.ts';
import type { Assurance, AssuredRepository, Claim, ClaimChange, Part, Standing } from './assurance-model.ts';
import { feedProblem } from './known-model.ts';
import { namedRepository } from './ScanHistoryPage.tsx';
import { ShareBar } from './ShareBar.tsx';

const UNREADABLE = 'Assurance unavailable: the answer could not be read.';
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
  const said = read.kind === 'failed' ? read.said : failed && `Refresh failed. ${failed} What is shown is as last updated.`;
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
      {read.kind === 'loading' ? <Reading what="Loading…" /> : null}
      {read.kind === 'ready' && busy ? <Reading what="Something has changed. Refreshing…" /> : null}
      <NotRead own={detail.own} goOn={() => opener.current?.focus()} />
      {repository ? children(repository) : null}
    </details>
  );
}

/* Where a result came from: a scan of this service, or a record and who says so. */
function EvidenceText({ claim, assetId, link }: { readonly claim: Claim; readonly assetId: string; readonly link: PageLinkOf }): ReactElement {
  const { record, scanId } = claim;
  if (!record) {
    return <>From a scan of this service. {link(scanOf(assetId, scanId), 'Open the scan', `Open the scan behind: ${claim.title}`)}</>;
  }
  return (
    <>
      From the record “{record.name}” <span className="ws-mono">{shortSha(record.digest)}</span>, added {record.byYou ? 'by you' : 'by a member'} on <When at={record.submittedAt} />, under policy{' '}
      <span className="ws-mono">{record.policyId} {record.policyVersion}</span>{record.artifact ? <>, of the build <span className="ws-mono">{shortSha(record.artifact)}</span></> : null}. {whoseText(record, formatInstant)}{' '}
      {commitText(record)}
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

/* The scan that a result is of. */
const scanOf = (assetId: string, scanId: string | null): string => `/workspace/security/code?asset=${encodeURIComponent(assetId)}&scan=${encodeURIComponent(scanId ?? '')}`;
/*
 * One result in a line: what may be said of it now, what was checked, at which commit and when, why, and what is next. It
 * opens to all of that in sentences and to its evidence. Where it goes, or what to do of it does, under the reader's focus,
 * `onGone` says where that goes on.
 */
function ClaimItem({ claim, repository, advisories, detail, link, onGone }: {
  readonly claim: Claim; readonly repository: AssuredRepository; readonly advisories: Assurance['advisories']; readonly detail: Detail; readonly link: PageLinkOf; readonly onGone: () => void;
}): ReactElement {
  const [isOpened, setOpened] = useState(false);
  const verdict = verdictOf(claim);
  const next = nextStep(claim, repository.assetId);
  const named = [...new Set(claim.because.map(one => advisoryText(one, advisories)).filter(one => one !== null))];
  const go = next ? next.link && link(next.link.to, next.short, `${next.short}: ${claim.title}, ${repository.fullName}`, 'ws-link') : claim.scanId && link(scanOf(repository.assetId, claim.scanId), 'Open the scan', `Open the scan behind: ${claim.title}`, 'ws-link');
  return (
    <li className="ws-result">
      <LeavesFocus to={onGone}>
        <div className="ws-result-line">
          <span className="ws-result-state"><StatusChip look={verdict.look} live={claim.state === 'requalifying'}>{verdict.label}</StatusChip></span>
          <button type="button" className="ws-fold ws-row-fold" aria-expanded={isOpened} onClick={() => setOpened(now => !now)}>{claim.title}</button>
          <span className="ws-row-meta"><span className="ws-sr">Commit </span><span className="ws-mono">{shortSha(claim.revision)}</span> · <WhenShort at={claim.observedAt} /></span>
          <span className="ws-result-why ws-row-meta">{whyText(claim)}</span>
          {/* What is next can go while the result stays. */}
          <LeavesFocus key={next?.short ?? ''} to={onGone}><span className="ws-result-next ws-row-meta">{go || next?.short}</span></LeavesFocus>
        </div>
        <div className="ws-opened ws-result-more" hidden={!isOpened}>
        <p className="ws-text">{cameText(claim, formatInstant)} {claim.scope}{claim.since ? <> {verdict.label} since <When at={claim.since} />.</> : null}</p>
        {claim.because.length ? (
          <ul className="ws-list" aria-label={`Why: ${claim.title}`}>
            {claim.because.map(one => (
              <li key={[one.why, one.layer, one.kind, one.name, one.then, one.advisory].join(' ')}>
                {reasonText(one, claim, formatInstant)}{one.advisory && isFollowed(claim) ? (
                  <LeavesFocus to={onGone}> {link(investigateAdvisory(one.advisory, repository.assetId), 'Investigate', `Investigate ${one.advisory} in ${repository.fullName}`)}</LeavesFocus>
                ) : null}
              </li>
            ))}
          </ul>
        ) : null}
        {named.map(one => <p key={one} className="ws-row-meta">{one}</p>)}
        {named.length ? <p className="ws-row-meta">{NAMED_NOT_REACHED}</p> : null}
        {next ? (
          <LeavesFocus to={onGone}>
            <p className="ws-text ws-recovery"><b>What to do: </b>{next.text}{next.link ? <> {link(next.link.to, next.link.text, `${next.link.text}: ${repository.fullName}`)}</> : null}</p>
          </LeavesFocus>
        ) : null}
        <p className="ws-row-meta"><EvidenceText claim={claim} assetId={repository.assetId} link={link} /></p>
        {/* All that it rests on, was answered about it and took its place, as records that are joined. */}
        <p className="ws-row-meta">{link(investigateClaim(repository.assetId, claim.claimId), 'Investigate this result', `Investigate this result: ${claim.title} of ${repository.fullName}`)}</p>
        {claim.record ? (
          <OnOpening summary="Components it rests on" detail={detail}>
            {({ claims }) => <RestsOn parts={claims.find(one => one.claimId === claim.claimId)?.restsOn ?? []} />}
          </OnOpening>
        ) : null}
        </div>
      </LeavesFocus>
    </li>
  );
}

function RestsOn({ parts }: { readonly parts: readonly Part[] }): ReactElement {
  /* Every result of a record rests on something: where nothing is here, it is not in what was read of the repository. */
  if (!parts.length) return <p className="ws-text ws-muted">Evidence unavailable: what it rests on is not in what was read of this repository, and is not listed here.</p>;
  return <ul className="ws-list">{parts.map(part => <PartLine key={`${part.layer} ${part.kind} ${part.name}`} part={part} />)}</ul>;
}

const VersionText = ({ part }: { readonly part: Part | null }): ReactElement =>
  <><span className={part?.version ? 'ws-mono' : 'ws-muted'}>{partText(part)}</span>{part?.version && part.signed ? <span className="ws-muted"> signed</span> : null}</>;

/* What the build is made of: what is declared, what that was resolved to, what is installed, and what was seen deployed, never one for another. */
function BuildParts({ repository }: { readonly repository: AssuredRepository }): ReactElement {
  const rows = partRows(repository.parts);
  return (
    <>
      <p className="ws-text ws-muted">The latest version seen of each part in each place, by the records added here, and whether a builder that is trusted signed the one that says so. What nobody looked at is said to be not observed.{repository.partsTruncated ? ' It has more parts than are listed here.' : ''}</p>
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

/* Why a result came to stand as it did then: its reasons, or the check that took its place. Where a key is taken back, that can be an older one. */
function changeText(claim: Claim, change: ClaimChange, other: Claim | undefined): string {
  if (change.state !== 'replaced') return change.because.map(one => reasonText(one, claim, formatInstant)).join(' ');
  if (!other) return '';
  return `The check of ${formatInstant(other.observedAt)} took its place${other.record ? `, record ${shortSha(other.record.digest)}` : ''}.`;
}

/* All that became of each result, those that another check took the place of among them. */
function Becoming({ repository, link }: { readonly repository: AssuredRepository; readonly link: PageLinkOf }): ReactElement {
  const { claims } = repository;
  const titled = new Map(claims.map(one => [one.claimId, one]));
  return (
    <>
      {claims.length ? (
        <ol className="ws-rows" aria-label={`Result history of ${repository.fullName}, the newest check first`}>
          {claims.map(claim => {
            const other = claim.replacedBy ? titled.get(claim.replacedBy) : undefined;
            return (
              <li key={claim.claimId} className="ws-row">
                <div className="ws-row-main">
                  <p className="ws-row-title">{claim.title}: {withinText(verdictOf(claim).label)}</p>
                  <p className="ws-row-meta">{cameText(claim, formatInstant)} <EvidenceText claim={claim} assetId={repository.assetId} link={link} />{' '}
                    {link(investigateClaim(repository.assetId, claim.claimId), 'Investigate this result', `Investigate what became of: ${claim.title}, checked ${formatInstant(claim.observedAt)}`)}</p>
                  <ul className="ws-list">
                    {isHistoryCut(claim) ? <li>What was before is kept, and not listed here.</li> : null}
                    {[...claim.changes].reverse().map(change => (
                      <li key={change.seq}>
                        <When at={change.at} />: {withinText(verdictOf({ ...claim, state: change.state }).label)}. {changeText(claim, change, other)}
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
    onDone(`${repository.fullName}: ${takenText(kept)}`);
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
    onDone(`Policy ${revoking.id} ${revoking.version} was revoked. Every result made under it requires requalification.`);
  };
  const close = useCallback(() => setRevoking(null), []);
  const policies = policiesOf(repository.claims);
  return (
    <details className="ws-ids ws-owner-says">
      <summary>Add a record or revoke a policy</summary>
      <form ref={picker} className="ws-field" onSubmit={event => event.preventDefault()}>
        <label className="ws-field-label" htmlFor={field}>Add a qualification record, by itself or as its builder signed it (a JSON file of 32 KiB at most, or of 64 KiB where it is signed)</label>
        <input id={field} className="ws-input" type="file" accept="application/json,.json" aria-disabled={busy || undefined}
          onChange={event => { void add(event.currentTarget.files?.[0]); }} />
      </form>
      <p className="ws-text ws-muted">It says what one build was made of and what was checked of it. It is kept as it is: this service does not make those checks. By itself it is your word. In the envelope that a builder signed it is that builder's, where whoever runs this deployment trusts its key.</p>
      {policies.length ? (
        <div className="ws-actions">
          {policies.map(policy => (
            <LeavesFocus key={`${policy.id} ${policy.version}`} to={onGone}>
              <button type="button" className="ws-btn ws-btn-secondary ws-btn-small" onClick={() => setRevoking(policy)}>Revoke policy {policy.id} {policy.version}</button>
            </LeavesFocus>
          ))}
        </div>
      ) : null}
      {problem ? <Callout tone="critical" alert>{problem}</Callout> : null}
      <ConfirmDialog open={revoking !== null} title={`Revoke policy ${revoking?.id ?? ''} ${revoking?.version ?? ''}?`} confirm="Revoke policy" busy={busy} incomplete={!reason.trim()}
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

function standingFold(count: number): string {
  if (!count) return 'Current results';
  return count === 1 ? '1 current result' : `${count} current results`;
}
/*
 * The results of one repository: what asks for something is laid open, and what still stands is counted and opened on
 * request, for it asks for nothing. Where the page is narrowed to one standing, those of it are laid open.
 *
 * It is one list, with the fold as one of its rows: a result that is asked about again, or stands again, changes its
 * place there and nothing else, so what the reader opened in it stays open, and so does the fold.
 */
function Results({ repository, only, item }: { readonly repository: AssuredRepository; readonly only: Standing | null; readonly item: (claim: Claim) => ReactElement }): ReactElement {
  const [isOpened, setOpened] = useState(false);
  const claims = inOrder(repository.claims);
  const open = claims.filter(one => (only ? standingOf(one) === only : !holds(one)));
  const standing = only ? [] : claims.filter(holds);
  if (!open.length && !standing.length && !isOpened) return <p className="ws-text ws-muted">None of its results is of that kind any more.</p>;
  const fold = (
    <li key="standing" className="ws-claims-fold">
      <button type="button" className="ws-fold" aria-expanded={isOpened} onClick={() => setOpened(now => !now)}>{standingFold(standing.length)}</button>
    </li>
  );
  /* All in one array: of two beside each other React would keep neither's rows for the other. */
  const rows = [...open.map(item), ...(standing.length || (isOpened && !only) ? [fold] : []), ...(isOpened ? standing.map(item) : [])];
  return <div className="ws-room"><ul className="ws-rows ws-claims" aria-label={`Results of ${repository.fullName}`}>{rows}</ul></div>;
}

/* `readAt` is when what is shown was read. `came` where the reader asked for this card, and the button they pressed for it is gone: reading goes on at its heading. */
function RepositoryCard({ repository, assurance, readAt, only = null, came = false, send, link, onDone }: {
  readonly repository: AssuredRepository; readonly assurance: Assurance; readonly readAt: string | null; readonly only?: Standing | null; readonly came?: boolean; readonly send: Send;
  readonly link: PageLinkOf; readonly onDone: (said: string) => void;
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
  const toHeading = (): void => heading.current?.focus();
  return (
    <section className="ws-card" aria-label={repository.fullName}>
      <div className="ws-card-head">
        <h2 className="ws-card-title" ref={heading} tabIndex={-1}><RepoName name={repository.fullName} /></h2>
        <StatusChip look={counted.look}>{counted.label}</StatusChip>
      </div>
      {repository.counted ? null : <p className="ws-text ws-muted">It is no longer selected, or its installation no longer lists it. What was checked of it is kept, and is in no figure.</p>}
      {overdue ? <Callout tone="warning"><p className="ws-text">{overdue}</p></Callout> : null}
      {repository.claims.some(one => standingOf(one))
        ? (
          <Results repository={repository} only={only}
            item={claim => <ClaimItem key={claim.claimId} claim={claim} repository={repository} advisories={assurance.advisories} detail={detail} link={link} onGone={toHeading} />} />
        )
        : <p className="ws-text ws-muted">{asked ? 'Nothing was checked yet. A scan of it, or a record added here, is a first result.' : 'It was checked, and what that came to is being written down.'}</p>}
      {isCut(repository) ? <p className="ws-text ws-muted">More was claimed of it than is listed here.</p> : null}
      {repository.uncompared ? <p className="ws-text ws-muted">{UNCOMPARED}</p> : null}
      <div className="ws-folds">
        {repository.recorded ? <OnOpening summary="Build components" detail={detail}>{own => <BuildParts repository={own} />}</OnOpening> : null}
        {repository.claims.length ? <OnOpening summary="Result history" detail={detail}>{own => <Becoming repository={own} link={link} />}</OnOpening> : null}
        <OwnersSay repository={repository} send={send} onDone={onDone} onGone={toHeading} />
      </div>
    </section>
  );
}

/* A repository that nothing was checked of. */
const unchecked = (assetId: string, fullName: string): AssuredRepository =>
  ({ assetId, fullName, access: true, counted: true, asked: true, reviewedAt: null, recorded: false, uncompared: false, claims: [], parts: [], truncated: false, partsTruncated: false });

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
  const [state, setState] = useState<Standing | null>(() => standingNamed(window.location.search));
  useEffect(() => {
    const params = new URLSearchParams();
    if (only !== ALL) params.set('repo', only);
    if (state) params.set('state', state);
    const search = params.size ? `?${params.toString()}` : '';
    if (search !== window.location.search) window.history.replaceState(window.history.state, '', `${window.location.pathname}${search}`);
  }, [only, state]);
  const done = useCallback((what: string) => { say(what); anew(); again(); }, [anew, again]);
  /* The repositories that the narrowing has let in: they stay for as long as it does, though what is said of their results changes meanwhile, so nothing goes from under a reader. */
  const [kept, keep] = useState<ReadonlySet<string>>(new Set());
  const matching = useMemo(() => (state ? assurance?.assets.filter(({ claims }) => claims.some(one => standingOf(one) === state)).map(one => one.assetId) ?? [] : []), [assurance, state]);
  useEffect(() => keep(now => (matching.every(one => now.has(one)) ? now : new Set([...now, ...matching]))), [matching]);
  const narrow = (next: Standing | null): void => { keep(new Set()); setState(next); };

  if (held.read.kind === 'loading') return <Reading what="Reading which results still stand…" />;
  if (held.read.kind === 'failed') return <Failed said={held.read.said} retry={again} busy={held.busy} takesFocus={held.read.isGone} />;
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
  const told = listed.filter(chosen);
  /* As on every page only what is selected and still listed is in a figure. What was checked of the others is told after it, where the page is narrowed to no kind. */
  const of = told.filter(one => one.counted);
  const kind = of.length ? state : null;
  const shown = [
    ...byUrgency(of).filter(({ assetId }) => !kind || matching.includes(assetId) || kept.has(assetId)), ...(kind ? [] : byUrgency(told.filter(one => !one.counted)))
  ];
  /* Of a repository beyond those the answer lists nothing is counted, and so nothing is said to be none. */
  const isUntold = !told.length;
  return (
    <>
      <Outcome said={said} />
      <section className="ws-card" aria-labelledby="wsStandingTitle">
        <Freshness isAtTitle held={held} again={whole} what="assurance" />
        <div className="ws-card-head">
          <span className="ws-card-name">
            <h2 className="ws-card-title" id="wsStandingTitle">Current assurance</h2>
            <About of="Current assurance"><MetricText names={['Current assurance']}><p>What a check came to never changes. Whether it can be relied on now is asked again when something it rests on does. What an earlier feed stated counts until it is taken back.</p></MetricText></About>
          </span>
          <div>
            <label className="ws-sr" htmlFor="wsAssuranceRepository">Repository</label>
            <select id="wsAssuranceRepository" className="ws-select ws-select-quiet" value={choice} onChange={event => setOnly(event.target.value)}>
              <option value={ALL}>All {all.length} repositories</option>
              {all.map(one => <option key={one.assetId} value={one.assetId}>{one.fullName}</option>)}
            </select>
          </div>
        </div>
        <p className="ws-summary">{isUntold ? 'What was checked of this repository is not in this answer, and is not counted here.' : countedText(told, kind !== null)}</p>
        {of.length ? <ShareBar name="Results by standing" shares={standings(of)} chosen={state} onChoose={narrow} /> : null}
        <p className="ws-row-meta">
          {value.feed?.takenAt
            ? <>Advisory feed: {value.feed.name}{value.feed.asOf ? <>, as of <When at={value.feed.asOf} /></> : null}.</>
            : 'No feed of advisories was taken here yet, so whatever rests on a package that one could name is not known to hold.'}</p>
        {told.some(({ claims }) => claims.some(one => one.record?.signature)) ? <p className="ws-row-meta">{WHAT_SIGNED_SAYS}</p> : null}
      </section>
      {problem ? <Callout tone="warning"><p className="ws-text">{problem}</p></Callout> : null}
      {overview.kind === 'failed' ? <p className="ws-text ws-muted">Which repositories are selected could not be read, so one without a result may be missing here.</p> : null}
      {value.truncated ? <p className="ws-text ws-muted">There are more repositories than are listed here, and what they hold is not counted above.</p> : null}
      {!shown.length && kind ? <p className="ws-text ws-muted">No result of {choice === ALL ? 'these repositories' : 'this repository'} is of that kind now.</p> : null}
      {shown.map(repository => <RepositoryCard key={repository.assetId} repository={repository} assurance={value} readAt={held.at} only={kind} send={send} link={link} onDone={done} />)}
      {state && !isUntold ? null : unlisted.filter(chosen).map(({ assetId, fullName }) => <UnlistedCard key={assetId} assetId={assetId} fullName={fullName} page={value} send={send} link={link} onDone={done} />)}
    </>
  );
}
