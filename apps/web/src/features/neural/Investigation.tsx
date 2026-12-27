/*
 * Neural, followed from one question (NX-8, ADR-129): an advisory through the workspace, or a finding through its
 * repository. The page says first what the question comes to; then it shows the records behind that as a list, a map or a
 * timeline, at any moment something of it changed, or as what changed between two; and beside them the record chosen,
 * with what holds each of its relations and how it is joined to where the question starts.
 *
 * What is told is one answer of the plane (investigation-model.ts), with one more for each repository that is followed
 * further. Its lanes, words, moments and places are investigation-graph.ts's. How it is looked at is one state, kept in
 * the address (neural-address.ts) and the same in all three views.
 *
 * While it is open the page follows the activity and reads again when something of it is recorded. What is shown stays
 * until the answer is there, each record at its place; a read that fails takes nothing away and is said; an answer that
 * there is nothing here for the reader any more takes all of it away, and says why.
 */
import { useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';
import type { MouseEvent as ReactMouseEvent, ReactElement, ReactNode, RefObject } from 'react';

import { byDay, dayHeading, followingView, localDay } from '../activity/activity-model.ts';
import type { ActivityEvent, Following } from '../activity/activity-model.ts';
import { useLiveActivity, useSoon } from '../activity/use-live-activity.ts';
import { failureText } from '../assets/assets-model.ts';
import type { Answer } from '../assets/assets-model.ts';
import { Callout, Failed, Reading, StatusChip, When, formatInstant, loaded, useHeld, useInTurn, useRecordAddress, useReturn, useSend } from '../assets/AssetPages.tsx';
import type { Loaded, PageDeps, PageLinkOf, Send } from '../assets/AssetPages.tsx';
import { SeverityMark } from '../code-security/FindingsPage.tsx';
import { SEVERITIES, severityLabel } from '../code-security/scan-model.ts';
import {
  CHANGE_COLUMNS, NO_PLACES, NO_STORY_FILTERS, STORY_GRID, answerText, around, columnsOf, compared, comparedText, entriesOf, isCut, layoutPlaces, narrowLabel, narrowed, placesOf, shownAt, storyFiltersSet, storyOf,
  unfollowed
} from './investigation-graph.ts';
import type { ComparedNode, Comparison, Entry, InvestigationNode, Lane, Places, Story, StoryFilters } from './investigation-graph.ts';
import { KINDS, NARROWED_BY, boundText, gapText, investigationPath, kindLabel, readInvestigation } from './investigation-model.ts';
import type { Gap, Investigation as Answers, Kind, Question } from './investigation-model.ts';
import { NEAR, NEURAL_PAGE, OPENED_MAX, investigateAdvisory, investigationAddress, investigationSearch } from './neural-address.ts';
import type { InvestigationAddress, Near, View } from './neural-address.ts';
import { Choice, KindToggles, LIST_ROWS, NeuralFilters, NeuralKey, NeuralView, PathTo, RecordDetail, RecordRow, Rest, returnTo, searchSaid, sideBySide, usualView } from './NeuralViews.tsx';
import type { Fixed, Framed, Lines } from './NeuralViews.tsx';
import { pathBetween, relationsOf, searchNodes } from './workspace-graph.ts';

const ALL = 'all';
const plural = (count: number, one: string, many = `${one}s`): string => `${count} ${count === 1 ? one : many}`;

/* ---- The answers ---- */

/* An answer with the address it is of: what is held while another is read is of the one before. */
interface Answered { readonly path: string; readonly investigation: Answers | null; readonly refused: Answer | null }
/* There is nothing here for this reader, or not any more. That is an answer, and what was shown before it goes. */
const NOT_FOUND = 404;
const SIGNED_OUT = 401;
const REFUSED = 403;
const NOTHING_HERE: ReadonlySet<number> = new Set([SIGNED_OUT, REFUSED, NOT_FOUND]);
const take = (answer: Answer | null): Loaded<Answered> => {
  const path = answer && 'path' in answer ? String(answer.path) : '';
  if (answer && NOTHING_HERE.has(answer.status)) return { kind: 'ready', value: { path, investigation: null, refused: answer } };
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

/* A repository followed further, by an answer of its own: said with how it went, and given up again here. */
function FollowedFurther({ send, question, assetId, name, told, onAnswer, onLeave }: {
  readonly send: Send; readonly question: Question; readonly assetId: string; readonly name: string; readonly told: number;
  readonly onAnswer: (assetId: string, answer: Answers | null) => void; readonly onLeave: (assetId: string) => void;
}): ReactElement {
  const { value, busy, failure, stale, again } = useAnswer(send, investigationPath(question, assetId));
  const last = useRef(told);
  useEffect(() => { if (last.current !== told) { last.current = told; again(); } }, [told, again]);
  const investigation = value?.investigation ?? null;
  useEffect(() => onAnswer(assetId, investigation), [assetId, investigation, onAnswer]);
  useEffect(() => () => onAnswer(assetId, null), [assetId, onAnswer]);
  const problem = failure ?? stale ?? (value?.refused ? `${failureText(value.refused)} Nothing of it is shown.` : null);
  return (
    <li className="ws-story-followed">
      <span><b>{name}</b>{problem ? `: ${problem}` : null}{busy && !investigation && !problem ? ': reading…' : null}</span>
      {failure || stale ? <button type="button" className="ws-btn ws-btn-secondary ws-btn-small" aria-label={`Try again: ${name}`} aria-disabled={busy || undefined} onClick={() => { if (!busy) again(); }}>Try again</button> : null}
      <button type="button" className="ws-btn ws-btn-secondary ws-btn-small" aria-label={`Stop following ${name}`} onClick={() => onLeave(assetId)}>Stop following</button>
    </li>
  );
}

/* The records whose coming changes what an answer holds. */
const CHANGING: ReadonlySet<string> = new Set(['advisory', 'assurance', 'triage', 'scan', 'watch']);

/* ---- A moment, and another to compare it with ---- */

const momentText = (at: string): string => formatInstant(at, true);
/* The instants at which something changed, with the one that is looked at where it is none of them. */
function momentsWith({ steps }: Story, at: string | null): readonly { readonly at: string; readonly said: string }[] {
  if (at === null || steps.some(one => one.at === at)) return steps;
  const [before, after] = [steps.some(one => one.at < at), steps.some(one => one.at > at)];
  const beside = before ? 'after the last change' : 'before the first change';
  return [...steps, { at, said: before && after ? 'between two changes' : beside }].sort((a, b) => a.at.localeCompare(b.at));
}
/* What an earlier moment cannot show, as the answer says it, and what it leaves out. */
const LASTING: ReadonlySet<string> = new Set(['kept_as_it_is_now', 'no_collector']);
function notThen(story: Story): readonly string[] {
  const kept = story.unknown.filter(one => LASTING.has(one.reason)).map(gapText);
  const hasFindings = story.of === 'advisory' && story.records.some(one => one.kind === 'finding');
  return hasFindings ? [...kept, 'What had been decided of a finding by then is told where that finding is followed alone.'] : kept;
}

/* The two moments of a comparison, the earlier first: where only one is named the other is now. */
const between = (story: Story, { at, against }: Pick<InvestigationAddress, 'at' | 'against'>): readonly [string, string] => {
  const [first = '', second = ''] = [against ?? '', at ?? story.asOf].sort();
  return [first, second];
};

function Moments({ story, at, against, comparison, onChange }: {
  readonly story: Story; readonly at: string | null; readonly against: string | null; readonly comparison: Comparison | null; readonly onChange: (next: Partial<InvestigationAddress>) => void;
}): ReactElement | null {
  const moments = momentsWith(story, at);
  if (!moments.length) return null;
  const place = at === null ? moments.length : moments.findIndex(one => one.at === at), then = moments[place];
  const option = ({ at: value, said }: { readonly at: string; readonly said: string }) => ({ value, label: `${momentText(value)}${said ? `: ${said}` : ''}` });
  /* The end of the row is not a moment but all that is kept. */
  const move = (to: number): void => { if (to >= 0 && to <= moments.length) onChange({ at: moments[to]?.at ?? null, ...(moments[to]?.at === against && { against: null }) }); };
  const [first, second] = between(story, { at, against });
  return (
    <>
      <div className="ws-story-moment" role="group" aria-label="The moment looked at">
        <Choice label="As of" value={at ?? ''} onChange={value => move(value ? moments.findIndex(one => one.at === value) : moments.length)} options={[...moments.map(option), { value: '', label: 'Now, with all that is kept' }]} />
        <div className="ws-actions">
          <button type="button" className="ws-btn ws-btn-secondary" aria-disabled={place === 0 || undefined} onClick={() => move(place - 1)}>Earlier</button>
          <button type="button" className="ws-btn ws-btn-secondary" aria-disabled={at === null || undefined} onClick={() => move(place + 1)}>Later</button>
        </div>
        <Choice label="Compared with" value={against ?? ''} onChange={value => onChange({ against: value || null })}
          options={[{ value: '', label: 'No other moment' }, ...momentsWith(story, against).filter(one => one.at !== at).map(option)]} />
      </div>
      <p className="ws-text ws-story-then" role="status">
        {comparison ? <>From <When at={first} isExact /> to {at === null ? 'now' : <When at={second} isExact />}: {comparedText(comparison)}</> : null}
        {!comparison && then ? <>As it was <When at={then.at} isExact />{then.said ? `: ${then.said}` : null}.</> : null}
      </p>
      {at || against ? <p className="ws-row-meta">{notThen(story).join(' ')}</p> : null}
    </>
  );
}

/* ---- What is left out ---- */

/* What a reader has to know before believing the rest; the others are folded. */
const LAID_OPEN: ReadonlySet<string> = new Set(['access:ended', 'claims:not_asked', 'claims:not_compared', 'advisory:not_in_feed', 'repositories:none_named']);
function Gaps({ story }: { readonly story: Story }): ReactElement | null {
  const say = (one: Gap): string => `${one.assetId && story.names.size > 1 ? `${story.names.get(one.assetId) ?? 'A repository'}: ` : ''}${gapText(one)}`;
  const isOpen = ({ part, reason }: Gap): boolean => LAID_OPEN.has(`${part}:${reason}`);
  const [open, folded] = [story.unknown.filter(isOpen), story.unknown.filter(one => !isOpen(one))];
  return (
    <>
      {open.length ? <Callout tone="info">{open.map(one => <p key={say(one)} className="ws-text">{say(one)}</p>)}</Callout> : null}
      {folded.length ? (
        <details className="ws-ids">
          <summary>What is not known here ({folded.length})</summary>
          <ul className="ws-list">{folded.map(one => <li key={say(one)}>{say(one)}</li>)}</ul>
        </details>
      ) : null}
    </>
  );
}

/* What was cut at its bound, and the way to follow one repository more. */
function Bounds({ story, opened, onFollow, children }: { readonly story: Story; readonly opened: readonly string[]; readonly onFollow: (assetId: string) => void; readonly children: ReactNode }): ReactElement | null {
  const cut = story.limits.filter(one => one.truncated && one.part !== 'followed');
  const rest = unfollowed(story), next = rest[0];
  if (!cut.length && !next && !opened.length) return null;
  const all = story.names.size;
  return (
    <Callout tone="warning">
      {next ? (
        <p className="ws-text">
          {all - rest.length} of {isCut(story, 'repositories') ? `more than ${all}` : all} repositories are followed to their scans, findings and results. Of the others only what is named in them is told.
        </p>
      ) : null}
      {cut.length ? <p className="ws-text">Not all of it is here: this holds {cut.map(boundText).join('; ')}.</p> : null}
      {children}
      {next?.assetId && opened.length < OPENED_MAX ? (
        <div className="ws-actions"><button type="button" className="ws-btn ws-btn-secondary ws-btn-small" onClick={() => onFollow(next.assetId ?? '')}>Follow one more: {next.label}</button></div>
      ) : null}
      {next && opened.length >= OPENED_MAX ? <p className="ws-text">No more are followed at once. Choose one of them under Repository to see it alone.</p> : null}
    </Callout>
  );
}

/* ---- The timeline: what began and ended, in order ---- */

const clock = (at: string): string => new Date(at).toLocaleTimeString(undefined, { timeStyle: 'medium' });
const DAY_MS = 86_400_000;
/* From the first on, as it happened: under each day its instants, and under each what began then and what ended. Records of no time stand apart. */
function StoryTimeline({ entries, undated, selected, onSelect, onMoment }: {
  readonly entries: readonly Entry[]; readonly undated: readonly InvestigationNode[]; readonly selected: string | null; readonly onSelect: (id: string) => void; readonly onMoment: (at: string) => void;
}): ReactElement {
  const days = useMemo(() => byDay(entries.slice(0, LIST_ROWS)), [entries]);
  const now = Date.now();
  const [today, yesterday] = [localDay(new Date(now).toISOString()), localDay(new Date(now - DAY_MS).toISOString())];
  return (
    <div className="ws-neural-list">
      {days.map(({ day, events }) => (
        <section key={day} className="ws-neural-group" aria-label={dayHeading(day, today, yesterday)}>
          <h3 className="ws-subtitle">{dayHeading(day, today, yesterday)}</h3>
          <div className="ws-story-day">
            {byDay(events, at => at).map(({ day: at, events: held }) => (
              <div key={at} className="ws-story-instant">
                <h4 className="ws-story-when">
                  <button type="button" className="ws-link-button" aria-label={`${clock(at)}: see all as it was then`} onClick={() => onMoment(at)}>{clock(at)}</button>
                </h4>
                <ol className="ws-rows">
                  {held.map(({ node, isEnd }) => <RecordRow key={`${node.id} ${String(isEnd)}`} node={node} kind={node.word} selected={node.id === selected} when={isEnd ? 'ended' : null} onSelect={onSelect} />)}
                </ol>
              </div>
            ))}
          </div>
        </section>
      ))}
      <Rest count={entries.length} />
      {undated.length ? (
        <section className="ws-neural-group" aria-label={`No time recorded, ${plural(undated.length, 'record')}`}>
          <h3 className="ws-subtitle">No time recorded <span className="ws-muted">{undated.length}</span></h3>
          <ol className="ws-rows">{undated.slice(0, LIST_ROWS).map(node => <RecordRow key={node.id} node={node} kind={node.word} selected={node.id === selected} onSelect={onSelect} />)}</ol>
        </section>
      ) : null}
    </div>
  );
}

/* ---- Coming back ---- */

/*
 * A link followed from here is remembered with this step of the browser's history, and whoever comes back to it finds the
 * focus on that link again, once what it stands in has been read. A focus the reader has moved since is left alone.
 */
function useWayBack(card: RefObject<HTMLElement | null>, isReady: boolean): (event: ReactMouseEvent) => void {
  useEffect(() => {
    const { left, ...state } = (window.history.state ?? {}) as { readonly left?: string };
    if (!isReady || !left) return;
    window.history.replaceState(state, '');
    const here = document.activeElement;
    if (here && here !== document.body && !here.matches('h1, h3')) return;
    const link = [...card.current?.querySelectorAll<HTMLAnchorElement>('a[href]') ?? []].find(one => one.getAttribute('href') === left);
    link?.focus({ preventScroll: true });
    link?.scrollIntoView({ block: 'center' });
  }, [card, isReady]);
  return event => {
    const link = (event.target as Element).closest('a[href]');
    if (link && event.button === 0 && !event.metaKey && !event.ctrlKey && !event.shiftKey && !event.altKey) window.history.replaceState({ ...window.history.state, left: link.getAttribute('href') }, '');
  };
}

/* ---- The page ---- */

const nodeIn = (search: string): string | null => investigationAddress(search)?.node ?? null;
const OPEN_WORDS: Readonly<Partial<Record<Kind, string>>> = Object.freeze({
  dependency: 'Open it in Dependencies', part: 'Open it in Assurance', record: 'Open it in Assurance', claim: 'Open it in Assurance', standing: 'Open it in Assurance', repository: 'Open the repository',
  scan: 'Open the scan', finding: 'Open the finding', decision: 'Open the finding', event: 'Open it in Activity'
});
/* How much is shown around the record chosen. */
const NEAR_WORDS: Readonly<Record<Near, string>> = Object.freeze({ all: 'Everything', '1': 'One step', '2': 'Two steps' });
const RELATION_CHOICES = Object.freeze([{ value: ALL, label: 'Recorded and inferred' }, { value: 'recorded', label: 'Recorded only' }] as const);
/* A record told from its like: an answer and a recorded event by what they say, every other by its name. */
const nameOf = (node: InvestigationNode): string => (node.what === 'standing' || node.what === 'event' ? [node.status, node.label, node.what === 'event' ? node.detail : ''].filter(Boolean).join(' · ') : node.label);

/* Why there is nothing here: what was asked about, and what that may mean. */
function goneText(question: Question, repo: string | null, refused: Answer): string {
  if (refused.status !== NOT_FOUND) return `${failureText(refused)} What was shown of it is not kept here.`;
  if (question.of === 'finding') return 'This workspace holds no such finding, or no longer: its repository may have been given up, or the scans that had it are not kept any more.';
  return `Neither the feed of advisories nor any record ${repo ? 'of that repository' : 'of this workspace'} names ${question.id}. That is not a clean result: it may be written otherwise, or not be known here yet.`;
}

export function Investigation({ deps, link, workspaceId, start, takesFocus }: {
  readonly deps: PageDeps; readonly link: PageLinkOf; readonly workspaceId: string; readonly start: InvestigationAddress;
  /* Whether it was asked for on this page, so that the focus goes on here. */
  readonly takesFocus: boolean;
}): ReactElement {
  const send = useInTurn(useSend(deps));
  const [shown, setShown] = useState(start);
  const change = useCallback((next: Partial<InvestigationAddress>): void => setShown(now => ({ ...now, ...next })), []);
  const { question, repo, opened, at, against, filters, query, near } = shown;
  const path = investigationPath(question, repo);
  const main = useAnswer(send, path);
  const [further, setFurther] = useState<ReadonlyMap<string, Answers>>(new Map());
  const [told, setTold] = useState(0);
  const { again: mainAgain } = main;
  const again = useCallback((): void => { mainAgain(); setTold(n => n + 1); }, [mainAgain]);
  const keepAnswer = useCallback((assetId: string, answer: Answers | null): void => setFurther(now => {
    if ((now.get(assetId) ?? null) === answer) return now;
    const next = new Map(now);
    if (answer) next.set(assetId, answer); else next.delete(assetId);
    return next;
  }), []);
  const ids = { title: useId(), search: useId() };
  const card = useRef<HTMLElement>(null);
  const title = useRef<HTMLHeadingElement>(null);
  const [usual] = useState(usualView);
  const [said, setSaid] = useState('');
  const view = shown.view ?? usual;

  const answer = main.value?.investigation ?? null;
  const story = useMemo(() => (answer ? storyOf(answer, opened.flatMap(one => further.get(one) ?? [])) : null), [answer, opened, further]);
  useEffect(() => { if (takesFocus) title.current?.focus(); }, [takesFocus]);
  const leaves = useWayBack(card, story !== null);
  useRecordAddress(investigationSearch(shown), shown.node, nodeIn, sideBySide);
  useReturn(main, again);

  /* A burst of records is one read. An advisory asked of the whole workspace may come to name a version of any repository in it. */
  const soon = useSoon(again);
  const concerns = (event: ActivityEvent): boolean => CHANGING.has(event.stage)
    && ((event.assetId !== null && (story?.names.has(event.assetId) ?? false)) || (question.of === 'advisory' && repo === null && event.stage === 'advisory'));
  const following = useLiveActivity(main.value ? workspaceId : null, null, {
    onOpen: again, onStale: again, onEvents: events => { if (events.some(concerns)) soon([]); }
  });

  const isOpen = story?.records.some(one => one.id === shown.node) ?? false;
  return (
    <section className="ws-card ws-neural ws-story" aria-labelledby={ids.title} ref={card} data-detail={isOpen ? 'true' : 'false'} onClickCapture={leaves}>
      <Head question={question} story={story} titleId={ids.title} title={title} link={link} />
      {story ? (
        <div className="ws-fresh">
          <p className="ws-row-meta" role="status">{main.busy ? 'Reading again…' : <>As of <When at={story.asOf} isExact />{main.stale ? ', could not be read again' : null}</>}</p>
          <Live following={following} />
          <button type="button" className="ws-btn ws-btn-secondary ws-btn-small" aria-label="Read again: this investigation" aria-disabled={main.busy || undefined} onClick={() => { if (!main.busy) again(); }}>Read again</button>
        </div>
      ) : null}
      {story && main.stale ? <Callout tone="serious" alert><p className="ws-text">{main.stale} What is shown is of the moment above, and may no longer be so.</p></Callout> : null}
      {!main.value && !main.failure ? <Reading what="Following it through the records…" /> : null}
      {main.failure ? <Failed said={main.failure} retry={again} busy={main.busy} /> : null}
      {main.value?.refused ? <Callout tone="info" alert><p className="ws-text">{goneText(question, repo, main.value.refused)}</p></Callout> : null}
      {story ? (
        <Told key={path} {...{ story, path, shown, change, view, ids, link, title }} reading={main.busy} said={said} say={setSaid}
          followed={opened.length ? (
            <ul className="ws-story-further" aria-label="Repositories followed further">
              {opened.map(one => (
                <FollowedFurther key={one} send={send} question={question} assetId={one} name={story.names.get(one) ?? 'A repository that this address names'} told={told} onAnswer={keepAnswer}
                  onLeave={assetId => { change({ opened: opened.filter(other => other !== assetId) }); title.current?.focus(); }} />
              ))}
            </ul>
          ) : null} />
      ) : null}
    </section>
  );
}

function Live({ following }: { readonly following: Following }): ReactElement {
  const { label, look, sentence } = followingView(following);
  return <span title={sentence}><StatusChip look={look}>{label}</StatusChip><span className="ws-sr">. {sentence}</span></span>;
}

/* What is asked, and what it comes to. */
function Head({ question, story, titleId, title, link }: {
  readonly question: Question; readonly story: Story | null; readonly titleId: string; readonly title: RefObject<HTMLHeadingElement | null>; readonly link: PageLinkOf;
}): ReactElement {
  const root = useMemo(() => (story ? shownAt(story, null).nodes.find(one => one.id === story.root.id) ?? null : null), [story]);
  const asked = question.of === 'advisory' ? question.id : 'A finding';
  const { aliases, feedName, feedAsOf, summary } = story?.root.facts ?? {};
  const isAdvisory = question.of === 'advisory';
  return (
    <div className="ws-story-top">
      <div className="ws-story-back">{link(NEURAL_PAGE, 'All records')}<p className="ws-caption">{isAdvisory ? 'Following one advisory' : 'Following one finding'}</p></div>
      <div className="ws-story-head">
        <h2 className="ws-story-title" id={titleId} ref={title} tabIndex={-1}>{root?.label ?? asked}</h2>
        {root ? <StatusChip look={root.look}>{root.status}</StatusChip> : null}
        {root?.severity ? <p className="ws-row-meta"><SeverityMark severity={root.severity}>{root.detail}</SeverityMark></p> : null}
        {root && isAdvisory ? <p className="ws-row-meta">{[summary, aliases && `also ${String(aliases)}`].filter(Boolean).join(' · ')}{feedName ? <> · by {String(feedName)}, as of <When at={String(feedAsOf)} /></> : null}</p> : null}
      </div>
      {story ? <p className="ws-story-answer">{answerText(story, formatInstant)}</p> : null}
      {isAdvisory ? <p className="ws-row-meta">An advisory names a version. It does not say that the fault can be reached in what is built here, and neither does this page.</p> : null}
    </div>
  );
}

/* The records behind it, as they are looked at. */
function Told({ story, path, shown, change, view, ids, link, title, reading, said, say, followed }: {
  readonly story: Story; readonly path: string; readonly shown: InvestigationAddress; readonly change: (next: Partial<InvestigationAddress>) => void; readonly view: View;
  readonly ids: { readonly title: string; readonly search: string }; readonly link: PageLinkOf; readonly title: RefObject<HTMLHeadingElement | null>; readonly reading: boolean;
  readonly said: string; readonly say: (said: string) => void; readonly followed: ReactNode;
}): ReactElement {
  const { question, repo, opened, at, against, filters, query, near } = shown;
  /* The rows given out so far: a newer answer adds to them. */
  const places = useRef<Places>(NO_PLACES);
  const rows = useMemo(() => { places.current = placesOf(story, places.current); return places.current; }, [story]);
  const framed = useRef<Framed | null>(null);
  const everything = useMemo(() => shownAt(story, null), [story]);
  const comparison = useMemo(() => (against ? compared(story, ...between(story, { at, against })) : null), [story, at, against]);
  const then = useMemo(() => comparison ?? (at ? shownAt(story, at) : everything), [story, at, comparison, everything]);
  /* The timeline is of what happened up to the moment looked at, so also of what was over by then. */
  const seen = view === 'timeline' ? everything : then;
  const edges = useMemo(() => (filters.inferred ? seen.edges : seen.edges.filter(edge => edge.basis !== 'inferred')), [seen, filters.inferred]);
  const here = then.nodes.find(one => one.id === shown.node) ?? null;
  /* One that is not there at the moment looked at is still told, with all that is kept of it. */
  const node = here ?? everything.nodes.find(one => one.id === shown.node) ?? null;
  const pool = here ? then : everything;
  const from = shown.toward ?? story.root.id;
  const way = useMemo(() => {
    if (!node || node.id === from) return null;
    return pathBetween(pool.nodes, pool.edges, from, node.id) ?? (shown.byRule ? pathBetween(pool.nodes, pool.edges, from, node.id, true) : null);
  }, [pool, node, from, shown.byRule]);
  const kept = useMemo(() => narrowed<InvestigationNode>(seen.nodes, filters), [seen, filters]);
  const nodes = useMemo(() => {
    if (!node || near === ALL) return kept;
    const close = around(edges, node.id, Number(near));
    return kept.filter(one => close.has(one.id));
  }, [kept, node, near, edges]);
  const matches = useMemo(() => (query.trim() ? searchNodes(nodes, query) : null), [nodes, query]);
  const listed = useMemo(() => (matches ? nodes.filter(one => matches.has(one.id)) : nodes), [nodes, matches]);
  /* Compared, what happened between the two moments; else all of it up to the one looked at. */
  const entries = useMemo(() => {
    const [after, upTo] = against ? between(story, { at, against }) : [null, at];
    return view === 'timeline' ? entriesOf(story, new Set(listed.map(one => one.id)), after, upTo) : [];
  }, [view, story, listed, at, against]);
  const lit = useMemo(() => (here ? new Set([...around(edges, here.id, 1), ...(way?.nodeIds ?? [])]) : null), [here, edges, way]);
  const lines = useMemo((): Lines | null => (here ? new Map([
    ...edges.filter(edge => edge.source === here.id || edge.target === here.id).map(edge => [edge.id, 'own'] as const), ...(way?.edges ?? []).map(edge => [edge.id, 'way'] as const)
  ]) : null), [here, edges, way]);
  const columns = useMemo(() => columnsOf(story, filters.hidden), [story, filters.hidden]);
  const fixed = useMemo((): Fixed<InvestigationNode> => ({
    key: path, layout: layoutPlaces(nodes, columns, rows), grid: STORY_GRID, keep: one => { framed.current = one; }, kept: () => framed.current
  }), [path, nodes, columns, rows]);

  const choose = useCallback((id: string): void => {
    const next = everything.nodes.find(one => one.id === id);
    change({ node: id, toward: null, byRule: false });
    if (next) say(`Chosen: ${next.word.toLowerCase()} ${next.label}.`);
  }, [everything, change, say]);
  const leave = (): void => {
    change({ node: null, toward: null, byRule: false, near: ALL });
    say('Nothing is chosen.');
    returnTo(shown.node, ids.search);
  };
  const narrow = (next: Partial<StoryFilters>): void => change({ filters: { ...filters, ...next } });
  /* Following one more, or none of the others, takes away what was pressed: the focus goes on at the title. */
  const follow = (assetId: string): void => { change({ opened: [...opened, assetId] }); title.current?.focus(); };

  const findings = seen.nodes.filter(one => one.what === 'finding');
  const states = NARROWED_BY.map(key => ({ value: key, label: narrowLabel(key), count: seen.nodes.filter(one => one.state === key).length })).filter(one => one.count > 0 || one.value === filters.state);
  const kinds = KINDS.filter(kind => story.records.some(one => one.kind === kind));
  const unhidden = narrowed<InvestigationNode>(seen.nodes, { ...filters, hidden: NO_STORY_FILTERS.hidden });
  const latest = story.steps.at(-1)?.at;
  const opening = useRef(story.asOf);
  const isChanged = latest !== undefined && latest > opening.current && against !== opening.current;
  const changedNodes = useMemo(() => (comparison ? (nodes as readonly ComparedNode[]).flatMap(one => (one.change ? [{ ...one, kind: one.change }] : [])) : []), [comparison, nodes]);
  const repositories = [...story.names].sort(([, a], [, b]) => a.localeCompare(b)).map(([value, label]) => ({ value, label }));
  /* With nothing chosen or searched for, a comparison has what changed stand out. */
  const changed = useMemo(() => (changedNodes.length && !matches ? new Set(changedNodes.map(one => one.id)) : null), [changedNodes, matches]);
  const wide = { view, selected: shown.node, onSelect: choose, matches, path: lit ?? changed, lines, edges };
  return (
    <>
      <Gaps story={story} />
      <Bounds story={story} opened={opened} onFollow={follow}>{followed}</Bounds>
      {isChanged ? (
        <Callout tone="info">
          <p className="ws-text">Something of it has changed since this page was opened.</p>
          <div className="ws-actions"><button type="button" className="ws-btn ws-btn-secondary ws-btn-small" onClick={() => change({ at: null, against: opening.current })}>See what changed</button></div>
        </Callout>
      ) : null}
      <Moments story={story} at={at} against={against} comparison={comparison} onChange={change} />
      <NeuralFilters searchId={ids.search} query={query} placeholder="A name, state, path or commit" onQuery={next => change({ query: next })} set={storyFiltersSet(filters) + (repo ? 1 : 0)} view={view}
        onView={next => change({ view: next })} onClear={() => change({ query: '', filters: NO_STORY_FILTERS, repo: null })}>
        {question.of === 'advisory' ? (
          <Choice label="Repository" value={repo ?? ALL} onChange={value => change({ repo: value === ALL ? null : value, opened: [], node: null, toward: null, near: ALL })}
            options={[{ value: ALL, label: 'All that it names' }, ...repositories]} />
        ) : null}
        {findings.length > 1 || filters.severity !== ALL ? (
          <Choice label="Severity of findings" value={filters.severity} onChange={severity => narrow({ severity })}
            options={[{ value: ALL, label: 'Any' }, ...SEVERITIES.map(one => ({ value: one, label: `${severityLabel(one)} (${findings.filter(found => found.severity === one).length})` }))]} />
        ) : null}
        {states.length ? <Choice label="State" value={filters.state} onChange={state => narrow({ state })} options={[{ value: ALL, label: 'Any' }, ...states.map(one => ({ value: one.value, label: `${one.label} (${one.count})` }))]} /> : null}
        <Choice label="Relations" value={filters.inferred ? ALL : 'recorded'} onChange={value => narrow({ inferred: value === ALL })} options={RELATION_CHOICES} />
        <KindToggles kinds={kinds} isShown={kind => !filters.hidden.has(kind)} label={kindLabel} count={kind => unhidden.filter(one => one.what === kind).length}
          onToggle={kind => narrow({ hidden: new Set(KINDS.filter(one => (one === kind) !== filters.hidden.has(one))) })} />
      </NeuralFilters>
      {shown.node && !node && !reading ? (
        <Callout tone="info">
          <p className="ws-text">The record this address names is not in this answer. It may be of a repository that is not followed here, or not be kept any more.</p>
          <div className="ws-actions"><button type="button" className="ws-btn ws-btn-secondary ws-btn-small" onClick={leave}>Go on without it</button></div>
        </Callout>
      ) : null}
      <p className="ws-row-meta ws-story-then" role="status">{nodes.length ? searchSaid(query, matches?.size ?? 0) : 'No record is there under these filters at this moment.'}</p>
      <div className="ws-sr" role="status" aria-live="polite" aria-atomic="true">{said}</div>
      <div className="ws-neural-body" data-detail={node ? 'true' : 'false'}>
        {view === 'timeline' ? <StoryTimeline entries={entries} undated={against ? [] : listed.filter(one => !one.at && !one.until)} selected={shown.node} onSelect={choose} onMoment={moment => change({ at: moment, against: null })} /> : null}
        {view === 'list' && comparison ? <NeuralView {...wide} columns={CHANGE_COLUMNS} nodes={changedNodes} /> : null}
        {view === 'map' || (view === 'list' && !comparison) ? <NeuralView<Lane, InvestigationNode> {...wide} columns={columns} nodes={nodes} fixed={fixed} /> : null}
        {node ? (
          <RecordDetail kind={node.word} node={node} back="Back to the records" onBack={leave} onSelect={choose} nameOf={one => nameOf(one as InvestigationNode)}
            open={<WayOut node={node} story={story} link={link} />} relations={relationsOf(pool.nodes, filters.inferred ? pool.edges : pool.edges.filter(edge => edge.basis !== 'inferred'), node.id)}
            unlinked="Nothing in this answer is joined to it."
            actions={<Beside {...{ node, story, at, opened, near }} isHere={here !== null} isCompared={comparison !== null} onFollow={follow} onNear={next => change({ near: next })} />}>
            {go => (node.id === story.root.id && !shown.toward ? null : (
              <PathTo nodes={pool.nodes} columns={columns} choices={pool.nodes.filter(one => one.id !== node.id)} toward={from} onToward={next => change({ toward: next === story.root.id ? null : next, byRule: false })}
                path={way} reading={reading} byRule={shown.byRule} onByRule={() => change({ byRule: true })} onSelect={go} wordOf={one => one.word} nameOf={nameOf} />
            ))}
          </RecordDetail>
        ) : null}
      </div>
      <NeuralKey bases={['observed', 'inferred']} view={view} {...(way && here && { way: 'The way to the record chosen, step by step in its detail.' })} />
    </>
  );
}

/* The page of its own, where a record has one; an advisory that a finding names is a question of its own. */
function WayOut({ node, story, link }: { readonly node: InvestigationNode; readonly story: Story; readonly link: PageLinkOf }): ReactElement | null {
  if (node.what === 'advisory' && node.id !== story.root.id) return link(investigateAdvisory(node.label, story.root.assetId), 'Investigate this advisory', `Investigate this advisory: ${node.label}`);
  const text = OPEN_WORDS[node.what];
  return node.to && text ? link(node.to, text, `${text}: ${node.label}`) : null;
}

/* What stands before the facts of a record: that it is not there at the moment looked at, or that its repository is not followed; and how much is shown around it. */
function Beside({ node, story, at, opened, near, isHere, isCompared, onFollow, onNear }: {
  readonly node: InvestigationNode; readonly story: Story; readonly at: string | null; readonly opened: readonly string[]; readonly near: Near; readonly isHere: boolean; readonly isCompared: boolean;
  readonly onFollow: (assetId: string) => void; readonly onNear: (near: Near) => void;
}): ReactElement {
  const label = useId();
  const isFollowed = !unfollowed(story).some(one => one.id === node.id);
  return (
    <>
      {isHere ? null : (
        <Callout tone="info">
          <p className="ws-text">{isCompared ? 'It is there at neither of the two moments' : <>It is not there as of {at ? <When at={at} isExact /> : 'this moment'}</>}. What is told of it here is all that is kept.</p>
        </Callout>
      )}
      {isFollowed || !node.assetId || opened.length >= OPENED_MAX ? null : (
        <div className="ws-actions"><button type="button" className="ws-btn ws-btn-secondary ws-btn-small" onClick={() => onFollow(node.assetId ?? '')}>Follow it to its scans, findings and results</button></div>
      )}
      <div className="ws-story-near">
        <span className="ws-field-label" id={label}>Show around it</span>
        <div className="ws-toggles" role="group" aria-labelledby={label}>
          {([ALL, ...NEAR] as const).map(one => <button key={one} type="button" className="ws-toggle" aria-pressed={near === one} onClick={() => onNear(one)}>{NEAR_WORDS[one]}</button>)}
        </div>
      </div>
    </>
  );
}
