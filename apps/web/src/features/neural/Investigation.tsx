/*
 * Neural, followed from one question (NX-8, ADR-129): an advisory through the workspace, or a finding or an earlier
 * result through its repository. In the workbench (Workbench.tsx) stand the records behind the answer, as they are now,
 * as they were at any moment at which something of it changed, or as what changed between two such moments.
 *
 * What is told is one answer of the plane (investigation-model.ts), with one more for each repository that is followed
 * further. Its lanes, words, moments and groups are investigation-graph.ts's. How it is looked at is one state, kept in
 * the address (neural-address.ts) and the same in every view.
 *
 * While it is open the page follows the activity and reads again when something of it is recorded, and a few times by
 * itself while something of it is still to be settled. What is shown stays until the answer is there, each record at its
 * place; a read that fails takes nothing away and is said; an answer that there is nothing here for the reader any more
 * takes all of it away, and says why.
 */
import { useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';
import type { ReactElement, ReactNode, RefObject } from 'react';

import { followingView } from '../activity/activity-model.ts';
import type { ActivityEvent, Following } from '../activity/activity-model.ts';
import { useLiveActivity, useSoon } from '../activity/use-live-activity.ts';
import { failureText, isNothingHere } from '../assets/assets-model.ts';
import type { Answer } from '../assets/assets-model.ts';
import { Callout, Failed, Reading, StatusChip, When, formatInstant, loaded, useHeld, useInTurn, useRecordAddress, useReturn, useSend } from '../assets/AssetPages.tsx';
import type { Loaded, PageDeps, PageLinkOf, Send } from '../assets/AssetPages.tsx';
import { SEVERITIES, severityLabel } from '../code-security/scan-model.ts';
import { useAskAgain } from '../code-security/use-ask-again.ts';
import { bothMoments } from './bench-model.ts';
import type { GroupBy } from './bench-model.ts';
import { Choice, GraveIcon, IconButton, KindToggles } from './bench-parts.tsx';
import type { Said } from './Inspector.tsx';
import {
  NO_STORY_FILTERS, answerText, besideOf, columnsOf, compared, comparedText, entriesOf, groupingsOf, isAwaited, isChange, isCut, knownBy, lanesOf, narrowLabel, narrowed, shownAt, storyFiltersSet, storyOf,
  tellingOf, unfollowed, unknownOf
} from './investigation-graph.ts';
import type { InvestigationNode, Story, StoryFilters } from './investigation-graph.ts';
import { KINDS, NARROWED_BY, boundText, gapText, investigationPath, kindLabel, readInvestigation } from './investigation-model.ts';
import type { Gap, Investigation as Answers, InvestigationRecord, Kind, Question } from './investigation-model.ts';
import { NEURAL_PAGE, OPENED_MAX, investigateAdvisory, investigateClaim, investigateFinding, investigationAddress, investigationSearch } from './neural-address.ts';
import type { InvestigationAddress } from './neural-address.ts';
import { Status } from './RecordViews.tsx';
import { BenchFrame, Workbench, sideBySide, useView, useWayBack } from './Workbench.tsx';
import type { Told } from './Workbench.tsx';

const ALL = 'all';

/* ---- The answers ---- */

/* An answer with the address it is of: what is held while another is read is of the one before. */
interface Answered { readonly path: string; readonly investigation: Answers | null; readonly refused: Answer | null }
const NOT_FOUND = 404;
const take = (answer: Answer | null): Loaded<Answered> => {
  const path = answer && 'path' in answer ? String(answer.path) : '';
  /* That there is nothing here for this reader is an answer of its own, for this page has more to say of it than that it was refused. */
  if (isNothingHere(answer)) return { kind: 'ready', value: { path, investigation: null, refused: answer } };
  const read = loaded(answer, readInvestigation, 'The answer about it could not be read, so nothing of it is shown.');
  return read.kind === 'ready' ? { kind: 'ready', value: { path, investigation: read.value, refused: null } } : read;
};
function useAnswer(send: Send, path: string) {
  const asking: Send = useCallback(async (method, where, body) => {
    const answer = await send(method, where, body);
    return answer && { ...answer, path: where };
  }, [send]);
  const { read, at, failed, busy, again } = useHeld(asking, path, take);
  const value = read.kind === 'ready' && read.value.path === path ? read.value : null;
  const said = read.kind === 'failed' ? read.said : failed;
  /* Why there is nothing to show, and why what is shown is of an earlier read. */
  return { value, at, busy, again, failure: value ? null : said, stale: value ? failed : null };
}

/* What is held of a repository followed further: its answer, or why there is none. It has neither while it is read. */
interface Further { readonly answer: Answers | null; readonly problem: string | null }
/* A repository followed further, by an answer of its own about the same advisory. It is read here and shown where the others are. */
function FollowedFurther({ send, root, assetId, told, onHeard }: {
  readonly send: Send; readonly root: InvestigationRecord; readonly assetId: string; readonly told: number; readonly onHeard: (assetId: string, further: Further | null) => void;
}): null {
  const { value, busy, failure, stale, again } = useAnswer(send, investigationPath({ of: 'advisory', id: root.label }, assetId));
  const last = useRef(told);
  useEffect(() => { if (last.current !== told) { last.current = told; again(); } }, [told, again]);
  const read = value?.investigation ?? null;
  /* Where several go by one id, the one that has to do with this repository may be another. */
  const answer = read?.root === root.id ? read : null;
  const other = read && !answer ? 'What is told of it alone is about another advisory that goes by the same id, and is not shown here.' : null;
  const problem = failure ?? stale ?? (value?.refused ? `${failureText(value.refused)} Nothing of it is shown.` : other);
  const heard = busy && !answer ? null : problem;
  useEffect(() => onHeard(assetId, { answer, problem: heard }), [assetId, answer, heard, onHeard]);
  useEffect(() => () => onHeard(assetId, null), [assetId, onHeard]);
  return null;
}

/* The records whose coming changes what an answer holds, and the two that may bring a repository into it beside what an advisory comes to name. */
const CHANGING: ReadonlySet<string> = new Set(['advisory', 'assurance', 'triage', 'scan', 'watch']);
const BRINGING: ReadonlySet<string> = new Set(['record_taken', 'record_signed', 'published']);

/* ---- What is left out ---- */

/* What a reader has to know before believing the rest. */
const URGENT: ReadonlySet<string> = new Set([
  'access:ended', 'claims:not_asked', 'claims:not_compared', 'advisory:not_in_feed', 'advisory:id_only', 'advisory:to_compare', 'advisory:told_before', 'advisory:of_unnamed_source',
  'advisory:others_go_by_it', 'repositories:not_compared'
]);
const isUrgent = ({ part, reason }: Gap): boolean => URGENT.has(`${part}:${reason}`);
/* The same of several repositories is said once, with their names. */
function urgentOf(story: Story): readonly string[] {
  const said = new Map<string, readonly string[]>();
  story.unknown.filter(isUrgent).forEach(one => {
    const text = gapText(one), name = one.assetId && story.names.size > 1 ? [story.names.get(one.assetId) ?? 'A repository'] : [];
    said.set(text, [...said.get(text) ?? [], ...name]);
  });
  return [...said].map(([text, names]) => (names.length ? `${names.join(', ')}: ${text}` : text));
}
/* What an earlier moment cannot show, as the answer says it, and what it leaves out. */
const LASTING: ReadonlySet<string> = new Set(['as_told_last', 'texts_not_kept', 'no_collector', 'once_not_looked_for']);
function notThen(story: Story): readonly string[] {
  const kept = story.unknown.filter(one => LASTING.has(one.reason)).map(gapText);
  const asLast = 'Where a finding is, how grave and how sure it is, and how often it was found are as the latest scan that has it says.';
  if (story.of !== 'advisory') return story.records.some(one => one.kind === 'finding') ? [...kept, asLast] : kept;
  const latest = 'Of findings only those of the latest scan are told.';
  return story.records.some(one => one.kind === 'finding') ? [...kept, latest, asLast, 'What had been decided of one by then is told where that finding is followed alone.'] : [...kept, latest];
}

/* The repositories followed further, how each went, and the ways to follow another, to stop and to try again. */
interface Follow { readonly opened: readonly string[]; readonly further: ReadonlyMap<string, Further>; readonly onFollow: (assetId: string) => void; readonly onStop: (assetId: string) => void; readonly onAgain: () => void }
function Followed({ story, opened, further, onFollow, onStop, onAgain }: Follow & { readonly story: Story }): ReactElement | null {
  const rest = unfollowed(story), next = rest.find(one => !opened.includes(one.assetId ?? '')), all = story.names.size;
  const isComing = opened.some(one => !further.get(one)?.answer && !further.get(one)?.problem);
  if (!rest.length && !opened.length) return null;
  return (
    <section>
      <h3>Repositories</h3>
      {rest.length ? <p className="ws-text">{all - rest.length} of {isCut(story, 'repositories') ? `more than ${all}` : all} are followed to their scans, findings and results. Of the others only what is named in them is told.</p> : null}
      {opened.length ? (
        <ul className="ws-story-further" aria-label="Repositories followed further">
          {opened.map(one => {
            const { answer = null, problem = null } = further.get(one) ?? {}, name = story.names.get(one) ?? 'A repository that this address names';
            return (
              <li key={one} className="ws-story-followed">
                <span role="status"><b>{name}</b>{problem ? `: ${problem}` : null}{!answer && !problem ? ': reading…' : null}</span>
                {problem ? <button type="button" className="ws-neural-button" aria-label={`Try again: ${name}`} onClick={onAgain}>Try again</button> : null}
                <button type="button" className="ws-neural-button" aria-label={`Stop following ${name}`} onClick={() => onStop(one)}>Stop following</button>
              </li>
            );
          })}
        </ul>
      ) : null}
      {next?.assetId && opened.length < OPENED_MAX ? <button type="button" className="ws-neural-button" aria-disabled={isComing || undefined} onClick={() => { if (!isComing) onFollow(next.assetId ?? ''); }}>Follow one more: {next.label}</button> : null}
      {next && opened.length >= OPENED_MAX ? <p className="ws-text">No more are followed at once. Choose one of them under Filters to see it alone.</p> : null}
    </section>
  );
}

/* All that it comes to: the answer in full, what changed, what is not known, and what was cut. */
function Summary({ story, comparison, isPast, followed }: { readonly story: Story; readonly comparison: string | null; readonly isPast: boolean; readonly followed: ReactNode }): ReactElement {
  const say = (one: Gap): string => `${one.assetId && story.names.size > 1 ? `${story.names.get(one.assetId) ?? 'A repository'}: ` : ''}${gapText(one)}`;
  const urgent = urgentOf(story), others = story.unknown.filter(one => !isUrgent(one)), cut = story.limits.filter(one => one.truncated && one.part !== 'followed');
  return (
    <>
      {comparison ? <section><h3>What changed</h3><p className="ws-text">{comparison}</p></section> : null}
      <section>
        <h3>{comparison || isPast ? 'What it comes to now' : 'What it comes to'}</h3>
        <p className="ws-story-answer">{answerText(story, formatInstant)}</p>
        {story.of === 'advisory' ? <p className="ws-row-meta">An advisory names a version. It does not say that the fault can be reached in what is built here, and neither does this page.</p> : null}
      </section>
      {urgent.length ? <section><h3>Read this first</h3><ul className="ws-list" data-tone="warning">{urgent.map(one => <li key={one}>{one}</li>)}</ul></section> : null}
      {followed}
      {cut.length ? <section><h3>What was cut</h3><p className="ws-text">Not all of it is here. This holds {cut.map(boundText).join('; ')}.</p></section> : null}
      <section><h3>What is not known</h3>{others.length ? <ul className="ws-list">{others.map(one => <li key={say(one)}>{say(one)}</li>)}</ul> : <p className="ws-text ws-muted">Nothing else is said to be missing.</p>}</section>
      {isPast ? <section><h3>What an earlier moment cannot show</h3><ul className="ws-list">{notThen(story).map(one => <li key={one}>{one}</li>)}</ul></section> : null}
    </>
  );
}

/* ---- The page ---- */

const nodeIn = (search: string): string | null => investigationAddress(search)?.node ?? null;
const OPEN_WORDS: Readonly<Partial<Record<Kind, string>>> = Object.freeze({
  dependency: 'Open it in Dependencies', part: 'Open it in Assurance', record: 'Open it in Assurance', claim: 'Open it in Assurance', standing: 'Open it in Assurance', repository: 'Open the repository',
  scan: 'Open the scan', finding: 'Open the finding', decision: 'Open the finding', event: 'Open it in Activity'
});
const RELATION_CHOICES = Object.freeze([{ value: ALL, label: 'Recorded and inferred' }, { value: 'recorded', label: 'Recorded only' }] as const);
/* A record told from its like: an answer and a recorded event by what they say, every other by its name. */
const nameOf = (node: InvestigationNode): string => (node.what === 'standing' || node.what === 'event' ? [node.status, node.label, node.what === 'event' ? node.detail : ''].filter(Boolean).join(' · ') : node.label);
const ASKED: Readonly<Record<Question['of'], string>> = Object.freeze({ advisory: 'Following one advisory', finding: 'Following one finding', claim: 'Following one result' });
const titleOf = (question: Question): string => (question.of === 'advisory' ? question.id : `A ${question.of === 'finding' ? 'finding' : 'result'}`);

/* Why there is nothing here: what was asked about, and what that may mean. Of an advisory it is said of this workspace alone, for the service does not tell whether its feed has one that nothing here has to do with. */
function goneText(question: Question, repo: string | null, refused: Answer): string {
  if (refused.status !== NOT_FOUND) return `${failureText(refused)} What was shown of it is not kept here.`;
  if (question.of === 'finding') return 'None of the latest scans of its repository has this finding, or this workspace does not hold that repository, or not any more. What earlier scans found and what was decided of it is kept.';
  if (question.of === 'claim') return 'None of the results that this workspace has of that repository is this one, or it does not hold that repository, or not any more. An older result may be kept and not be told here: Assurance lists those that are.';
  return `${repo ? 'This workspace does not hold that repository, or nothing of it' : 'Nothing in this workspace'} has to do with ${question.id}: no version that a scan listed, no finding of its latest scans, no record and no earlier result. That is not a clean result: the id may be written otherwise, and what is still to be compared with the feed is not known yet.`;
}
/* The way from an advisory asked of one repository to the same question of all of them. */
const wholeOf = (id: string, link: PageLinkOf): ReactElement => link(investigateAdvisory(id), 'Ask it of the whole workspace', `Ask it of the whole workspace: ${id}`);

function Live({ following }: { readonly following: Following }): ReactElement {
  const { label, look, sentence } = followingView(following);
  return <span title={sentence}><StatusChip look={look}>{label}</StatusChip><span className="ws-sr">. {sentence}</span></span>;
}

/* What is asked, how it is rated or stands, and when it was read. */
function Head({ question, repo, story, titleId, title, link, following, main, again }: {
  readonly question: Question; readonly repo: string | null; readonly story: Story | null; readonly titleId: string; readonly title: RefObject<HTMLHeadingElement | null>; readonly link: PageLinkOf;
  readonly following: Following; readonly main: { readonly busy: boolean; readonly stale: string | null }; readonly again: () => void;
}): ReactElement {
  const root = useMemo(() => (story ? shownAt(story, null).nodes.find(one => one.id === story.root.id) ?? null : null), [story]);
  const facts = story?.root.facts ?? {}, about = question.of === 'advisory' ? [facts.summary, facts.aliases && `also ${String(facts.aliases)}`].filter(Boolean).join(' · ') : root?.detail;
  return (
    <>
      <span className="ws-bench-back">{link(NEURAL_PAGE, 'All records')}</span>
      <h2 className="ws-bench-title" id={titleId} ref={title} tabIndex={-1} title={ASKED[question.of]}>{root?.label ?? titleOf(question)}</h2>
      {root?.status ? <span className="ws-bench-mark">{root.severity ? <GraveIcon grave={root.severity} /> : null}<Status node={root} /></span> : null}
      <p className="ws-bench-about">{about}{story && repo && question.of === 'advisory' ? <> · asked of {story.names.get(repo) ?? 'one repository'} alone. {wholeOf(question.id, link)}</> : null}</p>
      {story ? (
        <div className="ws-bench-read">
          <p className="ws-row-meta" role="status">{main.busy ? 'Refreshing…' : <><span className="ws-bench-asof">As of </span><When at={story.asOf} />{main.stale ? ', could not be read again' : null}</>}</p>
          <Live following={following} />
          <IconButton tool="refresh" name="Refresh this investigation" isOff={main.busy} onPress={again} />
        </div>
      ) : null}
    </>
  );
}

export function Investigation({ deps, link, workspaceId, start, takesFocus }: {
  readonly deps: PageDeps; readonly link: PageLinkOf; readonly workspaceId: string; readonly start: InvestigationAddress;
  /* Whether it was asked for on this page, so that the focus goes on here. */
  readonly takesFocus: boolean;
}): ReactElement {
  const send = useInTurn(useSend(deps));
  const [shown, setShown] = useState(start);
  const change = useCallback((next: Partial<InvestigationAddress>): void => setShown(now => ({ ...now, ...next })), []);
  const { question, repo, opened } = shown;
  const path = investigationPath(question, repo);
  const main = useAnswer(send, path);
  const [further, setFurther] = useState<ReadonlyMap<string, Further>>(new Map());
  const [told, setTold] = useState(0);
  const { again: mainAgain } = main;
  const again = useCallback((): void => { mainAgain(); setTold(n => n + 1); }, [mainAgain]);
  const keep = useCallback((assetId: string, one: Further | null): void => setFurther(now => {
    const next = new Map(now);
    if (one) next.set(assetId, one); else next.delete(assetId);
    return next;
  }), []);
  const titleId = useId(), title = useRef<HTMLHeadingElement>(null);

  const answer = main.value?.investigation ?? null, refused = main.value?.refused ?? null;
  const story = useMemo(() => (answer ? storyOf(answer, opened.flatMap(one => further.get(one)?.answer ?? [])) : null), [answer, opened, further]);
  useEffect(() => { if (takesFocus) title.current?.focus(); }, [takesFocus]);
  const leaves = useWayBack(story !== null);
  useRecordAddress(investigationSearch(shown), shown.node, nodeIn, sideBySide);
  useReturn(main, again);

  /* A burst of records is one read. Of one repository those of it count; of the whole workspace those of a repository that is told of, and those that may bring in another. */
  const soon = useSoon(again);
  const [heard, setHeard] = useState(0);
  const alone = question.of === 'advisory' ? repo : question.assetId;
  const concerns = ({ stage, reason, assetId }: ActivityEvent): boolean => CHANGING.has(stage)
    && (alone ? assetId === alone : stage === 'advisory' || BRINGING.has(reason) || (assetId !== null && (story?.names.has(assetId) ?? false)));
  const following = useLiveActivity(main.value ? workspaceId : null, null, {
    onOpen: again, onStale: again, onEvents: events => { if (events.some(concerns)) { setHeard(n => n + 1); soon([]); } }
  });
  /* What is awaited may come to nothing new, and then nobody tells of it. A read that failed is the reader's to ask for again. */
  useAskAgain(story !== null && isAwaited(story) && !main.busy && !main.stale, `${heard} ${path}`, again);

  const head = <Head {...{ question, repo, story, titleId, title, link, following, main, again }} />;
  const follow: Follow = {
    opened, further, onAgain: again,
    /* One that is followed already, and could not be read, is asked for again. */
    onFollow: assetId => { if (opened.includes(assetId)) again(); else change({ opened: [...opened, assetId] }); }, onStop: assetId => change({ opened: opened.filter(one => one !== assetId) })
  };
  return (
    <div className="ws-contents" onClickCapture={leaves}>
      {story ? (
        <>
          {opened.map(one => <FollowedFurther key={one} send={send} root={story.root} assetId={one} told={told} onHeard={keep} />)}
          <Followable key={path} {...{ story, path, shown, change, titleId, head, link, follow }} main={main} />
        </>
      ) : (
        <BenchFrame source={question.of} titleId={titleId} head={head}>
          {!main.value && !main.failure ? <Reading what="Following it through the records…" /> : null}
          {main.failure ? <Failed said={main.failure} retry={again} busy={main.busy} /> : null}
          {refused ? (
            <Callout tone="info" alert>
              <p className="ws-text">{goneText(question, repo, refused)}{main.stale ? ` ${main.stale}` : null}</p>
              <div className="ws-actions">
                <button type="button" className="ws-btn ws-btn-secondary" aria-disabled={main.busy || undefined} onClick={() => { if (!main.busy) again(); }}>{main.busy ? 'Trying again…' : 'Try again'}</button>
                {question.of === 'advisory' && repo ? wholeOf(question.id, link) : null}
              </div>
            </Callout>
          ) : null}
        </BenchFrame>
      )}
    </div>
  );
}

/* What the way out of a record is: the page of its own, where it has one, or a question of its own. */
function WayOut({ node, story, link }: { readonly node: InvestigationNode; readonly story: Story; readonly link: PageLinkOf }): ReactElement | null {
  const isRoot = node.id === story.root.id, own = node.id.slice(node.id.lastIndexOf('/') + 1), key = node.id.slice(node.id.indexOf(':') + 1), text = OPEN_WORDS[node.what];
  const asked: Partial<Record<Kind, readonly [string, string]>> = node.assetId === null ? {} : {
    finding: [investigateFinding(node.assetId, own), 'Investigate this finding'], claim: [investigateClaim(node.assetId, key), 'Investigate this result']
  };
  const question = node.what === 'advisory' ? [investigateAdvisory(node.label, story.root.assetId), 'Investigate this advisory'] as const : asked[node.what];
  if (!question && !(node.to && text)) return null;
  return <>{node.to && text ? link(node.to, text, `${text}: ${node.label}`) : null}{question && !isRoot ? link(question[0], question[1], `${question[1]}: ${node.label}`) : null}</>;
}
/* What is shown for a record that is not shown for itself at a moment, or between two; null where nothing is. */
function shownFor(kind: Kind, isCompared: boolean): string | null {
  if (kind === 'text') return 'An earlier text is not shown for itself here: the advisory says what it said then, and from what to what it went.';
  return kind === 'standing' && isCompared ? 'An answer is not compared for itself: its result says from what to what it went.' : null;
}
/* Why a record is not there at the moment looked at. */
function Absent({ kind, isCompared, at }: { readonly kind: Kind; readonly isCompared: boolean; readonly at: string | null }): ReactElement {
  const said = shownFor(kind, isCompared), when = isCompared ? 'It is there at neither of the two moments' : <>It is not there as of {at ? <When at={at} isExact /> : 'this moment'}</>;
  return <>{said ?? <>{when}. What is told of it here is all that is kept.</>}</>;
}
/* The way to follow the repository of a record further, where that is not done. */
function FollowOn({ node, story, follow }: { readonly node: InvestigationNode; readonly story: Story; readonly follow: Follow }): ReactElement {
  const assetId = unfollowed(story).find(one => one.id === node.id)?.assetId ?? null, isAsked = assetId !== null && follow.opened.includes(assetId);
  const problem = isAsked ? follow.further.get(assetId)?.problem ?? null : null, isReading = isAsked && !problem;
  return (
    <>
      {isReading || problem ? <p className="ws-neural-aside" role="status">{isReading ? 'Reading its scans, findings and results…' : problem}</p> : null}
      {assetId && (isAsked || follow.opened.length < OPENED_MAX) ? <button type="button" className="ws-neural-button" aria-disabled={isReading || undefined} onClick={() => { if (!isReading) follow.onFollow(assetId); }}>{problem ? 'Try again' : 'Follow it to its scans, findings and results'}</button> : null}
    </>
  );
}

const NONE: ReadonlySet<string> = new Set();
/* An answer in the workbench, as it is looked at. */
function Followable({ story, path, shown, change, titleId, head, link, follow, main }: {
  readonly story: Story; readonly path: string; readonly shown: InvestigationAddress; readonly change: (next: Partial<InvestigationAddress>) => void; readonly titleId: string; readonly head: ReactNode;
  readonly link: PageLinkOf; readonly follow: Follow; readonly main: { readonly busy: boolean; readonly stale: string | null };
}): ReactElement {
  const { question, repo, at, against, filters } = shown;
  const everything = useMemo(() => shownAt(story, null), [story]);
  const moments = useMemo(() => (against ? bothMoments(story.asOf, at, against) : null), [story, at, against]);
  const comparison = useMemo(() => (moments ? compared(story, ...moments) : null), [story, moments]);
  const then = useMemo(() => comparison ?? (at ? shownAt(story, at) : everything), [story, at, comparison, everything]);
  /* The timeline is of what happened up to the moment looked at, so also of what was over by then. */
  const seen = useView(shown.view) === 'timeline' ? everything : then;
  const recorded = useCallback(<T extends { readonly basis: string }>(edges: readonly T[]): readonly T[] => (filters.inferred ? edges : edges.filter(edge => edge.basis !== 'inferred')), [filters.inferred]);
  const told = useMemo((): Told<InvestigationNode> => {
    const nodes = narrowed<InvestigationNode>(seen.nodes, filters), changed = comparison ? comparison.nodes.filter(one => isChange(one.change)) : [];
    return {
      key: `${path} ${[...filters.hidden].join()} ${filters.severity} ${filters.state}`, nodes, edges: recorded(seen.edges), ever: narrowed<InvestigationNode>(everything.nodes, filters),
      pool: { nodes: everything.nodes, edges: recorded(everything.edges) }, lanes: lanesOf(story, filters.hidden), columns: columnsOf(story), tellingBy: (by: GroupBy | null) => tellingOf(story, by ?? 'asset'),
      beside: besideOf, rootOf: () => story.root.id, standing: changed.length ? new Set(changed.map(one => one.id)) : null, isCompared: comparison !== null
    };
  }, [story, path, seen, everything, comparison, filters, recorded]);

  const thereNow = useMemo(() => new Set(then.nodes.map(one => one.id)), [then]);
  const narrow = (next: Partial<StoryFilters>): void => change({ filters: { ...filters, ...next } });
  const findings = seen.nodes.filter(one => one.what === 'finding');
  const states = NARROWED_BY.map(key => ({ value: key, label: narrowLabel(key), count: seen.nodes.filter(one => one.state === key).length })).filter(one => one.count > 0 || one.value === filters.state);
  const unhidden = narrowed<InvestigationNode>(seen.nodes, { ...filters, hidden: NO_STORY_FILTERS.hidden }), kinds = KINDS.filter(kind => story.records.some(one => one.kind === kind));
  /* The one asked of alone is a choice, whatever its answer names. */
  const repositories = [...new Map([...(repo ? [[repo, 'The repository asked for'] as const] : []), ...story.names])].sort(([, a], [, b]) => a.localeCompare(b)).map(([value, label]) => ({ value, label }));

  const latest = story.steps.at(-1)?.at, opening = useRef(story.asOf), isChanged = latest !== undefined && latest > opening.current && against !== opening.current;
  const step = story.steps.find(one => one.at === at), changes = comparison ? comparedText(comparison) : null;
  const answer = moments && changes ? `From ${formatInstant(moments[0], true)} to ${at === null ? 'now' : formatInstant(moments[1], true)}: ${changes}` : null;
  const asItWas = at ? `As it was ${formatInstant(at, true)}${step?.said ? `: ${step.said}` : ''}.` : null;
  const events = useMemo(() => story.steps.map(one => ({ ...one, key: one.at })).reverse(), [story]);
  const nodeOf = (node: InvestigationNode): Said => ({
    sure: knownBy(story, node.id), unknown: unknownOf(story, node.id), unlinked: 'Nothing in this answer is joined to it.', scope: node.assetId ? story.names.get(node.assetId) ?? 'One repository of this workspace' : 'The whole of this workspace',
    open: <WayOut node={node} story={story} link={link} />, actions: <FollowOn {...{ node, story, follow }} />, absent: thereNow.has(node.id) ? null : <Absent kind={node.what} isCompared={comparison !== null} at={at} />
  });
  const isComing = follow.opened.some(one => !follow.further.get(one)?.answer && !follow.further.get(one)?.problem);
  return (
    <Workbench source={question.of} name={titleOf(question)} titleId={titleId} head={head} looked={shown} look={change} told={told} placeholder="A name, state, path or commit" isReading={main.busy || isComing}
      notices={main.stale ? <Callout tone="serious" alert><p className="ws-text">{main.stale} What is shown is of the moment above, and may no longer be so.</p></Callout> : null}
      groupings={groupingsOf(story)} answer={answer ?? asItWas ?? answerText(story, formatInstant)} unknown={{ count: story.unknown.length, first: urgentOf(story) }}
      aside={isChanged ? <button type="button" className="ws-neural-button" data-tone="info" onClick={() => change({ at: null, against: opening.current })}>Changed since you opened it</button> : null}
      summary={<Summary story={story} comparison={answer} isPast={at !== null || against !== null} followed={<Followed story={story} {...follow} />} />}
      legend={{ bases: ['observed', 'inferred'], more: null }} nothing="No record is there under these filters at this moment." missing="The record this address names is not in this answer. It may be of a repository that is not followed here, or not be kept any more."
      time={{ past: story.steps.length ? { steps: story.steps, at, against, onChange: change } : null, note: 'Nothing in it has a time of its own.', events, onEvent: one => change({ at: one.at, against: null }) }}
      timeline={{ onMoment: moment => change({ at: moment, against: null }), entriesOf: nodes => entriesOf(story, nodes.length ? new Set(nodes.map(one => one.id)) : NONE, moments ? moments[0] : null, moments ? moments[1] : at) }}
      saidOf={nodeOf} nameOf={nameOf}
      filters={{
        set: storyFiltersSet(filters) + (repo ? 1 : 0), onClear: () => change({ filters: NO_STORY_FILTERS, repo: null }), body: (
          <>
            {question.of === 'advisory' ? <Choice label="Repository (asked at once)" value={repo ?? ALL} onChange={value => change({ repo: value === ALL ? null : value, opened: [], node: null, toward: null, near: ALL })} options={[{ value: ALL, label: 'All that it names' }, ...repositories]} /> : null}
            {findings.length > 1 || filters.severity !== ALL ? <Choice label="Severity of findings" value={filters.severity} onChange={severity => narrow({ severity })} options={[{ value: ALL, label: 'Any' }, ...SEVERITIES.map(one => ({ value: one, label: `${severityLabel(one)} (${findings.filter(found => found.severity === one).length})` }))]} /> : null}
            {states.length ? <Choice label="State" value={filters.state} onChange={state => narrow({ state })} options={[{ value: ALL, label: 'Any' }, ...states.map(one => ({ value: one.value, label: `${one.label} (${one.count})` }))]} /> : null}
            <Choice label="Relations" value={filters.inferred ? ALL : 'recorded'} onChange={value => narrow({ inferred: value === ALL })} options={RELATION_CHOICES} />
            <KindToggles kinds={kinds} isShown={kind => !filters.hidden.has(kind)} label={kindLabel} count={kind => unhidden.filter(one => one.what === kind).length} onToggle={kind => narrow({ hidden: new Set(KINDS.filter(one => (one === kind) !== filters.hidden.has(one))) })} />
          </>
        )
      }} />
  );
}
