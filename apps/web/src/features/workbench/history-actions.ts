/*
 * The history's own actions on a commit: revert it, restore the repository
 * to it, restore a file or folder from it, or hard-reset the branch to it.
 * Each asks first, saying what it will do to which branch, and is sent as a
 * guarded write; a hard reset also needs the branch's name typed and the
 * reader's own step up.
 *
 * An action belongs to the repository and branch it was asked on. Confirmed
 * after the reader has gone elsewhere -- the address changed under the open
 * question -- it is not sent, to the repository moved to or any other. An
 * answer that lands after the reader has left records the new head only on
 * that repository, never on the one open now, and reads nothing again. One
 * action is on its way at a time: asked for again before it lands, the
 * second is refused with a word, not sent as a second commit.
 */

/* Where an action is asked: a repository and one of its branches. */
export interface HistoryPlace { readonly owner: string; readonly repo: string; readonly branch: string }

export type HistoryKind = 'revert' | 'restore' | 'paths' | 'reset';

interface Sent { readonly method: string; readonly body: Record<string, unknown> }

export interface HistoryActionsDeps {
  /* The repository and branch open, or null where none is. */
  readonly place: () => HistoryPlace | null;
  readonly confirm: (options: { readonly title: string; readonly bodyHTML: string; readonly okText: string; readonly danger?: boolean }) => Promise<unknown>;
  /* A field of the question just answered, by its id. */
  readonly value: (id: string) => string | null;
  readonly api: (path: string, options: Sent) => Promise<unknown>;
  readonly stepUp: (action: string, scope: unknown, path: string, options: Sent, label: string) => Promise<unknown>;
  /* The body with the head the branch open is expected to be at. */
  readonly guarded: (body: Record<string, unknown>, branch: string) => Record<string, unknown>;
  /* A new head of a branch of the repository open, remembered. */
  readonly committed: (commit: unknown, branch: string) => void;
  /* The files, the commits and the rate limit read again. */
  readonly reread: () => void;
  readonly toast: (message: unknown, kind: 'ok' | 'err') => void;
  readonly escape: (text: unknown) => string;
}

export interface HistoryActions {
  run(kind: string, sha: string, message: unknown): Promise<void>;
  /* Whether an action is between its question and its answer. */
  busy(): boolean;
}

const KINDS: readonly HistoryKind[] = ['revert', 'restore', 'paths', 'reset'];
const isKind = (kind: string): kind is HistoryKind => (KINDS as readonly string[]).includes(kind);

const sameRepository = (a: HistoryPlace | null, b: HistoryPlace | null): boolean => !!a && !!b && a.owner === b.owner && a.repo === b.repo;
const samePlace = (a: HistoryPlace | null, b: HistoryPlace | null): boolean => sameRepository(a, b) && !!a && !!b && a.branch === b.branch;
const field = (value: unknown, key: string): unknown => (value && typeof value === 'object' ? (value as Record<string, unknown>)[key] : undefined);
const count = (value: unknown): number => (typeof value === 'number' ? value : Number(value));

/* What each action is called when it cannot be sent. */
const NOUN: Readonly<Record<HistoryKind, string>> = { revert: 'revert', restore: 'restore', paths: 'restore', reset: 'hard reset' };

export function createHistoryActions(deps: HistoryActionsDeps): HistoryActions {
  let running = false;

  /* The question for `kind`, as the reader sees it. */
  function question(kind: HistoryKind, place: HistoryPlace, short: string, first: string): { title: string; bodyHTML: string; okText: string; danger?: boolean } {
    const br = deps.escape(place.branch);
    if (kind === 'revert') {
      return {
        title: 'Revert commit',
        bodyHTML: `<p style="font-size:.9rem;line-height:1.6">Creates a <b>new commit</b> on <b>${br}</b> that undoes <b class="mono">${short}</b> \u2014 \u201c${deps.escape(first)}\u201d.<br><br>Files it touched go back to how they were just before it. History stays intact. If later commits changed the same files, those changes are rolled back too.</p>`,
        okText: 'Revert \u2726'
      };
    }
    if (kind === 'restore') {
      return {
        title: 'Restore repository to this point',
        bodyHTML: `<p style="font-size:.9rem;line-height:1.6">Makes the <b>entire repo</b> on <b>${br}</b> exactly as it was at <b class="mono">${short}</b> \u2014 \u201c${deps.escape(first)}\u201d \u2014 via a <b>new commit</b>.<br><br>Everything committed after that point is undone in content, but <b>history is fully preserved</b>: you can always come back forward.</p>`,
        okText: 'Restore \u2726'
      };
    }
    if (kind === 'paths') {
      return {
        title: 'Restore from this commit',
        bodyHTML: `<p style="font-size:.9rem;line-height:1.6">Bring back a file or a whole folder <b>as it was at</b> <b class="mono">${short}</b>, without touching anything else. Perfect for un-deleting.</p>
          <label class="field-label" for="tmPath">Path to restore <span class="muted">(e.g. <span class="mono">public</span> or <span class="mono">src/app.js</span>)</span></label>
          <input id="tmPath" type="text" autocapitalize="off" autocorrect="off" spellcheck="false" autocomplete="off">`,
        okText: 'Restore path \u2726'
      };
    }
    return {
      title: 'Hard reset \u2014 destructive',
      bodyHTML: `<p style="font-size:.9rem;line-height:1.6">Moves <b>${br}</b> back to <b class="mono">${short}</b> and <b style="color:var(--red)">erases every later commit from this branch</b> \u2014 they vanish from its history. Use Revert or Restore instead unless you truly need history rewritten.</p>
          <label class="field-label" for="tmReset">Type the branch name <b class="mono">${br}</b> to confirm</label>
          <input id="tmReset" type="text" autocapitalize="off" autocorrect="off" spellcheck="false" autocomplete="off">`,
      okText: 'Hard reset', danger: true
    };
  }

  /*
   * Sends a confirmed action for `place`; resolves to what to say once it has
   * landed and the head it left the branch at, or null when it was not sent.
   */
  async function send(kind: HistoryKind, place: HistoryPlace, sha: string, short: string): Promise<{ said: string; head: unknown } | null> {
    const at = `/api/repo/${place.owner}/${place.repo}`;
    const br = place.branch;
    if (kind === 'revert') {
      const out = await deps.api(`${at}/revert`, { method: 'POST', body: deps.guarded({ sha, branch: br }, br) });
      const changed = count(field(out, 'changed'));
      return { said: `Reverted \u2014 ${field(out, 'changed')} path${changed > 1 ? 's' : ''} restored in ${String(field(out, 'commit')).slice(0, 7)}`, head: field(out, 'commit') };
    }
    if (kind === 'restore') {
      const out = await deps.api(`${at}/restore`, { method: 'POST', body: deps.guarded({ sha, branch: br }, br) });
      return { said: `Repository restored to ${short} in ${String(field(out, 'commit')).slice(0, 7)} \u2726`, head: field(out, 'commit') };
    }
    if (kind === 'paths') {
      const prefix = (deps.value('tmPath') ?? '').trim().replace(/^\/+|\/+$/g, '');
      if (!prefix) { deps.toast('Name a file or folder to restore', 'err'); return null; }
      const out = await deps.api(`${at}/restore-paths`, { method: 'POST', body: deps.guarded({ sha, branch: br, prefix }, br) });
      const restored = count(field(out, 'restored'));
      return { said: `Restored ${field(out, 'restored')} file${restored > 1 ? 's' : ''} from ${short} \u2726`, head: field(out, 'commit') };
    }
    if ((deps.value('tmReset') ?? '').trim() !== br) { deps.toast('Branch name mismatch \u2014 aborted', 'err'); return null; }
    const body = deps.guarded({ sha, branch: br }, br);
    const reset = await deps.stepUp('branch.reset', {
      owner: place.owner, repo: place.repo, branch: br,
      targetSha: sha, expectedHeadSha: field(body, 'expectedHeadSha') || ''
    }, `${at}/reset`, { method: 'POST', body }, `Hard reset ${br} to ${short}`);
    if (!reset) return null;
    return { said: `Branch ${br} hard-reset to ${short}`, head: sha };
  }

  async function run(kind: string, sha: string, message: unknown): Promise<void> {
    if (!isKind(kind)) return;
    const place = deps.place();
    if (!place) return;
    if (running) { deps.toast('Another change to the history is still on its way \u2014 wait for it to land', 'err'); return; }
    running = true;
    const short = sha.slice(0, 7);
    const first = String(message ?? '').split('\n')[0] ?? '';
    try {
      if (!await deps.confirm(question(kind, place, short, first))) return;
      /* Confirmed elsewhere: the question was about a repository and branch no longer open. */
      if (!samePlace(deps.place(), place)) {
        deps.toast(`Nothing was sent: the ${NOUN[kind]} was for ${place.owner}/${place.repo} on ${place.branch}, which is no longer open`, 'err');
        return;
      }
      const landed = await send(kind, place, sha, short);
      if (!landed) return;
      const now = deps.place();
      /* The new head belongs to the repository it was made in, and is remembered only while that is open. */
      if (sameRepository(now, place)) deps.committed(landed.head, place.branch);
      deps.toast(sameRepository(now, place) ? landed.said : `${place.owner}/${place.repo}: ${landed.said}`, 'ok');
      if (samePlace(now, place)) deps.reread();
    } catch (error) {
      deps.toast(field(error, 'message'), 'err');
    } finally {
      running = false;
    }
  }

  return { run, busy: () => running };
}
