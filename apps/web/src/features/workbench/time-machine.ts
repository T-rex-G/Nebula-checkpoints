/*
 * The Time Machine: the branch's last commits laid out oldest to newest on a
 * timeline, and the repository at any one of them compared with the
 * repository now -- how many files were born since, deleted after and
 * changed after, and each by name -- a file that existed then, or was
 * different, brought back by its own button, and the commit itself reverted
 * or the whole repository restored to it.
 *
 * It is a layer over the workbench: focus goes in as it opens, Tab stays
 * inside, Escape closes it, and focus goes back to what opened it. Each
 * opening is its own: an answer read for an earlier one, or for a repository
 * the reader has left, is drawn nowhere, and the timeline's controls wait
 * until there is a timeline. A comparison that failed is asked for again the
 * next time, not remembered failed. A file brought back is brought back once,
 * however often its button is pressed, and the timeline is read again so the
 * comparison is with the repository as it now is.
 */

import { field, items } from '../../platform/values.ts';

/* The repository and branch the timeline is read for. */
export interface TimelinePlace {
  readonly owner: string;
  readonly repo: string;
  readonly branch: string;
}

interface Sent { readonly method: string; readonly body: unknown }

/* The controls the time machine draws on and answers. */
export interface TimeMachineElements {
  readonly sub: HTMLElement;
  readonly message: HTMLElement;
  readonly meta: HTMLElement;
  readonly range: HTMLInputElement;
  readonly prev: HTMLElement;
  readonly next: HTMLElement;
  readonly play: HTMLElement;
  readonly stats: HTMLElement;
  readonly files: HTMLElement;
  readonly revert: HTMLButtonElement;
  readonly restore: HTMLButtonElement;
  readonly close: HTMLElement;
}

export interface TimeMachineDeps {
  readonly document: { createElement(tag: string): HTMLElement };
  readonly elements: () => TimeMachineElements;
  /* The repository open, or none. */
  readonly place: () => TimelinePlace | null;
  /* Whether the provider keeps the history the time machine reads. */
  readonly supported: () => boolean;
  /* Whether this deployment serves reverting and restoring; where it does not, both stay shown and disabled, and say why. */
  readonly writable: () => boolean;
  readonly api: (path: string, options?: Sent) => Promise<unknown>;
  /* A write's body, with the head it expects the branch to be at. */
  readonly guarded: (body: Record<string, unknown>, branch: string) => Record<string, unknown>;
  /* A commit landed on the branch: the head it made. */
  readonly committed: (commit: unknown, branch: string) => void;
  /* The repository changed under the page: its files read again. */
  readonly reread: () => void;
  /* The commit reverted, or the repository restored to it, each asked about first. */
  readonly history: (kind: 'revert' | 'restore', sha: string, message: string) => void;
  readonly toast: (message: unknown, kind: 'ok' | 'err') => void;
  readonly timeAgo: (date: unknown) => string;
  /* The layer the time machine is drawn in. */
  readonly layer: { open(): void; close(): void; isOpen(): boolean };
  readonly later: (run: () => void, ms: number) => unknown;
  readonly cancel: (timer: unknown) => void;
}

export interface TimeMachine {
  open(): Promise<void>;
  close(): void;
  isOpen(): boolean;
  /* The commit at a place on the timeline, compared with now. */
  select(index: number): Promise<void>;
}

interface Commit { readonly sha: string; readonly message: string; readonly author: unknown }
interface Snapshot { readonly files: ReadonlyMap<string, string>; readonly count: unknown; readonly truncated: boolean }

/* How long a drag along the timeline rests before the commit under it is compared. */
export const SCRUB_REST_MS = 220;
/* How long each commit is shown while the history plays. */
export const PLAY_STEP_MS = 650;
/* The most files listed for one comparison. */
export const LISTED_FILES = 60;

/* Why reverting and restoring are disabled where the deployment no longer serves them (C2). */
const WRITES_WITHDRAWN = 'Reverting and restoring are not available in this release.';
const text = (value: unknown): string => (value == null ? '' : String(value));
const firstLine = (message: string): string => message.split('\n')[0] ?? '';
const repositoryPath = (place: TimelinePlace): string => `${place.owner}/${place.repo}`;
const samePlace = (a: TimelinePlace | null, b: TimelinePlace | null): boolean =>
  Boolean(a && b && a.owner === b.owner && a.repo === b.repo && a.branch === b.branch);

function commitOf(value: unknown): Commit | null {
  const sha = text(field(value, 'sha'));
  return sha ? { sha, message: text(field(value, 'message')), author: field(value, 'author') } : null;
}

export function createTimeMachine(deps: TimeMachineDeps): TimeMachine {
  let opened = 0;
  let place: TimelinePlace | null = null;
  let commits: Commit[] = [];
  let at = 0;
  let headSha = '';
  let snapshots = new Map<string, Promise<Snapshot>>();
  let drawn = 0;
  let playing = false;
  let plays = 0;
  let resting: unknown = null;

  const el = (): TimeMachineElements => deps.elements();
  /* Whether this opening is still the one on screen, for the repository open. */
  const current = (mine: number): boolean => mine === opened && deps.layer.isOpen() && samePlace(place, deps.place());

  function paintPlay(): void {
    el().play.textContent = playing ? 'Stop' : 'Play history';
  }
  function stopPlaying(): void {
    plays += 1;
    if (!playing) return;
    playing = false;
    paintPlay();
  }
  function fill(range: HTMLInputElement, index: number): void {
    range.style.setProperty('--tmfill', `${(index / Math.max(1, commits.length - 1)) * 100}%`);
  }
  /* The timeline's controls, usable only once there is a timeline. */
  function controls(ready: boolean): void {
    const { range, prev, next, play, revert, restore } = el();
    for (const control of [range, prev, next, play] as { disabled?: boolean }[]) control.disabled = !ready;
    if (!ready) { revert.disabled = true; restore.disabled = true; }
  }

  function snapshot(sha: string): Promise<Snapshot> {
    const kept = snapshots.get(sha);
    if (kept) return kept;
    const cache = snapshots;
    const asked = deps.api(`/api/repo/${repositoryPath(place as TimelinePlace)}/snapshot?sha=${encodeURIComponent(sha)}`).then(answer => ({
      files: new Map(items(field(answer, 'files')).map(file => [text(field(file, 'path')), text(field(file, 'sha'))] as [string, string])),
      count: field(answer, 'count'),
      truncated: Boolean(field(answer, 'truncated'))
    }));
    cache.set(sha, asked);
    /* A comparison that failed is asked for again next time. */
    asked.catch(() => { if (cache.get(sha) === asked) cache.delete(sha); });
    return asked;
  }

  function stat(kind: string, words: string): HTMLElement {
    const span = deps.document.createElement('span');
    span.className = `tm-stat ${kind}`;
    span.textContent = words;
    return span;
  }

  function row(commit: Commit, path: string, verdict: string, label: string, restorable: boolean): HTMLElement {
    const line = deps.document.createElement('div');
    line.className = 'tm-file';
    line.innerHTML = `<span class="mono"></span><span class="uq-verdict ${verdict}"></span>${restorable ? '<button class="btn btn-ghost small">Restore</button>' : ''}`;
    (line.querySelector('.mono') as HTMLElement).textContent = path;
    (line.querySelector('.uq-verdict') as HTMLElement).textContent = label;
    const button = line.querySelector('button') as HTMLButtonElement | null;
    if (button) {
      button.setAttribute('aria-label', `Restore ${path} as it was at ${commit.sha.slice(0, 7)}`);
      button.addEventListener('click', () => { void bringBack(commit, path, button); });
    }
    return line;
  }

  async function bringBack(commit: Commit, path: string, button: HTMLButtonElement): Promise<void> {
    const mine = opened;
    const there = place;
    if (!there || button.disabled || !current(mine)) return;
    button.disabled = true;
    try {
      const answer = await deps.api(`/api/repo/${repositoryPath(there)}/restore-paths`, {
        method: 'POST', body: deps.guarded({ sha: commit.sha, branch: there.branch, prefix: path }, there.branch)
      });
      deps.committed(field(answer, 'commit'), there.branch);
      deps.toast(`Restored ${path} from ${commit.sha.slice(0, 7)} \u2726`, 'ok');
      deps.reread();
      /* The branch has a new head: the timeline is read again, and the commit compared with it. */
      if (current(mine)) await load(mine, commit.sha);
    } catch (error) {
      deps.toast(text(field(error, 'message')) || 'The file could not be restored', 'err');
      button.disabled = false;
    }
  }

  async function select(index: number): Promise<void> {
    const chosen = Math.max(0, Math.min(index, commits.length - 1));
    const commit = commits[chosen];
    if (!commit) return;
    at = chosen;
    const { range, message, meta, revert, restore, stats, files } = el();
    range.value = String(at);
    fill(range, at);
    const words = firstLine(commit.message);
    range.setAttribute('aria-valuetext', `${at + 1} of ${commits.length}: ${words}`);
    message.textContent = words;
    const isHead = commit.sha === headSha;
    const author = field(commit.author, 'name');
    meta.textContent = `${commit.sha.slice(0, 7)} \u00b7 ${text(author) || '?'} \u00b7 ${deps.timeAgo(field(commit.author, 'date'))} \u00b7 ${at + 1}/${commits.length}${isHead ? ' \u00b7 NOW' : ''}`;
    const writable = deps.writable();
    revert.disabled = !writable;
    restore.disabled = isHead || !writable;
    for (const control of [revert, restore]) control.title = writable ? '' : WRITES_WITHDRAWN;
    drawn += 1;
    const mine = drawn;
    const opening = opened;
    stats.replaceChildren(stat('same', 'comparing with now\u2026'));
    files.replaceChildren();
    try {
      const [head, past] = await Promise.all([snapshot(headSha), snapshot(commit.sha)]);
      /* Only the commit last asked for, in the opening it was asked in, is drawn. */
      if (mine !== drawn || !current(opening)) return;
      if (isHead) {
        stats.replaceChildren(stat('same', `You are at the present \u2014 ${text(past.count)} files`));
        return;
      }
      const added: string[] = [];
      const removed: string[] = [];
      const modified: string[] = [];
      head.files.forEach((sha, path) => {
        if (!past.files.has(path)) added.push(path);
        else if (past.files.get(path) !== sha) modified.push(path);
      });
      past.files.forEach((_sha, path) => { if (!head.files.has(path)) removed.push(path); });
      const said = [stat('add', `+${added.length} since here`), stat('del', `\u2212${removed.length} deleted after`), stat('mod', `~${modified.length} changed after`)];
      if (head.truncated || past.truncated) said.push(stat('same', 'large repo \u2014 partial'));
      stats.replaceChildren(...said);
      const listed = [
        ...removed.map(path => row(commit, path, 'v-skip', 'existed here', true)),
        ...modified.map(path => row(commit, path, 'v-update', 'was different', true)),
        ...added.map(path => row(commit, path, 'v-new', 'not yet born', false))
      ].slice(0, LISTED_FILES);
      files.replaceChildren(...listed);
    } catch (error) {
      if (mine === drawn && current(opening)) stats.replaceChildren(stat('same', `\u26a0 ${text(field(error, 'message'))}`));
    }
  }

  /* The timeline read for this opening; the commit `keep` chosen again if it is still on it, else now. */
  async function load(mine: number, keep: string | null): Promise<boolean> {
    const there = place as TimelinePlace;
    const answer = await deps.api(`/api/repo/${repositoryPath(there)}/commits?ref=${encodeURIComponent(there.branch)}`);
    if (!current(mine)) return false;
    const listed = items(answer).map(commitOf).filter((commit): commit is Commit => commit !== null);
    if (!listed.length) {
      deps.toast('No commits on this branch yet', 'err');
      close();
      return false;
    }
    commits = listed.slice().reverse();
    /* A commit's snapshot never changes: those read for this opening are kept when the timeline is read again. */
    headSha = (listed[0] as Commit).sha;
    const { range } = el();
    range.max = String(commits.length - 1);
    controls(true);
    const kept = keep ? commits.findIndex(commit => commit.sha === keep) : -1;
    await select(kept === -1 ? commits.length - 1 : kept);
    return true;
  }

  async function open(): Promise<void> {
    if (!deps.supported()) {
      deps.toast('The Time Machine currently supports GitHub repos', 'err');
      return;
    }
    const there = deps.place();
    if (!there) return;
    opened += 1;
    const mine = opened;
    place = there;
    commits = [];
    headSha = '';
    snapshots = new Map();
    stopPlaying();
    if (resting !== null) { deps.cancel(resting); resting = null; }
    const { sub, message, meta, stats, files, range } = el();
    sub.textContent = `${repositoryPath(there)} @ ${there.branch} \u2014 last commits, oldest \u2192 newest`;
    message.textContent = 'Charting the timeline\u2026';
    meta.textContent = '';
    stats.replaceChildren();
    files.replaceChildren();
    range.max = '0';
    range.value = '0';
    range.removeAttribute('aria-valuetext');
    controls(false);
    deps.layer.open();
    try {
      await load(mine, null);
    } catch (error) {
      if (!current(mine)) return;
      deps.toast(text(field(error, 'message')) || 'The timeline could not be read', 'err');
      close();
    }
  }

  function close(): void {
    opened += 1;
    stopPlaying();
    if (resting !== null) { deps.cancel(resting); resting = null; }
    if (deps.layer.isOpen()) deps.layer.close();
  }

  async function play(): Promise<void> {
    if (playing) { stopPlaying(); return; }
    if (!commits.length) return;
    const mine = opened;
    plays += 1;
    const run = plays;
    playing = true;
    paintPlay();
    for (let index = 0; index < commits.length; index += 1) {
      if (run !== plays || !current(mine)) break;
      await select(index);
      await new Promise<void>(resolve => { deps.later(resolve, PLAY_STEP_MS); });
    }
    /* A play stopped, or replaced by another or by another opening, leaves the button to what replaced it. */
    if (run === plays) stopPlaying();
  }

  function scrub(index: number): void {
    stopPlaying();
    const commit = commits[index];
    const { message, range } = el();
    if (commit) message.textContent = firstLine(commit.message);
    fill(range, index);
    if (resting !== null) deps.cancel(resting);
    resting = deps.later(() => { resting = null; void select(index); }, SCRUB_REST_MS);
  }

  function leave(kind: 'revert' | 'restore'): void {
    const commit = commits[at];
    if (!commit) return;
    close();
    deps.history(kind, commit.sha, commit.message);
  }

  const parts = el();
  parts.range.addEventListener('input', () => scrub(Number(parts.range.value)));
  parts.prev.addEventListener('click', () => { stopPlaying(); void select(at - 1); });
  parts.next.addEventListener('click', () => { stopPlaying(); void select(at + 1); });
  parts.play.addEventListener('click', () => { void play(); });
  parts.revert.addEventListener('click', () => leave('revert'));
  parts.restore.addEventListener('click', () => leave('restore'));
  parts.close.addEventListener('click', () => close());

  return { open, close, isOpen: () => deps.layer.isOpen(), select };
}
