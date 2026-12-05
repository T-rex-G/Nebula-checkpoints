/*
 * The upload queue: the files a reader chooses -- picked, dropped, or
 * extracted from a zip -- each given where it lands and how it travels, then
 * sent one at a time, and what did not land offered again.
 *
 * Where a file lands and how it travels are fixed as it is queued: the folder
 * and message typed, the transport and mode chosen, and the account,
 * repository and branch open. A form changed, or another repository or
 * branch opened, while the queue runs does not retarget the files still
 * waiting, and a retry is sent as it was first queued. A file is sent only
 * where it was queued (`atPlace`). A selection waiting its turn took the
 * form and the place as they stood when its turn came, so one queued with
 * ordinary Git went by Git LFS if LFS was chosen meanwhile, and one queued in
 * a repository landed in whichever repository and branch were open by then:
 * each is now placed as it is queued (`placingFor`).
 *
 * One file at a time, across selections and retries too. A second selection
 * made while the first was uploading went out alongside it, both carrying the
 * head the first had read, so the provider refused one of them as stale and
 * the two selections landed interleaved; a file's Retry pressed meanwhile did
 * the same. A selection or a retry now waits for what is ahead of it, and
 * says so. A selection of nothing but the files a system leaves behind
 * -- __MACOSX, .DS_Store, Thumbs.db -- is said to hold nothing to upload,
 * where nothing at all happened. A file sent again on its own that does not
 * land is said, as a selection's files are, not only shown on its card.
 */

/* Where a file lands and how it travels, fixed as it is queued. */
export interface UploadSettings {
  readonly owner: string;
  readonly repo: string;
  readonly branch: string;
  readonly provider: unknown;
  readonly account: unknown;
  readonly login: unknown;
  readonly targetPath: string;
  readonly message: string;
  readonly transport: string;
  readonly mode: string;
}

/* The upload form as the reader left it. */
export interface UploadForm {
  readonly folder: string;
  readonly message: string;
  readonly transport: string;
  readonly mode: string;
}

/* The repository and branch open, and who reads it. */
export interface UploadWork { readonly owner: string; readonly repo: string; readonly branch: string }
export interface UploadReader { readonly provider?: unknown; readonly offlineCacheScope?: unknown; readonly login?: unknown }
/* Whether `value` is a repository and branch a file can be sent to: its owner, name and branch, strings. */
export function isUploadWork(value: unknown): value is UploadWork {
  if (typeof value !== 'object' || value === null) return false;
  return ['owner', 'repo', 'branch'].every(name => typeof Reflect.get(value, name) === 'string');
}
/* Where a file or a batch was queued: the repository, the branch and the reader. */
export type UploadPlace = Pick<UploadSettings, 'owner' | 'repo' | 'branch' | 'provider' | 'account' | 'login'>;

export function settingsFor(form: UploadForm, work: UploadWork, me: UploadReader | null | undefined, product: string, name: string, rel: string): UploadSettings {
  const folder = form.folder.trim().replace(/^\/+|\/+$/g, '');
  const targetPath = (folder ? folder + '/' : '') + (rel || name);
  return Object.freeze({
    owner: work.owner, repo: work.repo, branch: work.branch,
    provider: me && me.provider,
    account: me && me.offlineCacheScope,
    login: me && me.login,
    targetPath,
    message: form.message.trim() || `Sync ${targetPath} via ${product}`,
    transport: form.transport, mode: form.mode
  });
}

/* Whether the page is where a file was queued: the same account, repository and branch. */
export function atPlace(settings: UploadPlace, work: UploadWork | null | undefined, me: UploadReader | null | undefined): boolean {
  return Boolean(work && me
    && settings.owner === work.owner && settings.repo === work.repo
    && settings.branch === work.branch && settings.provider === me.provider
    && settings.account === me.offlineCacheScope && settings.login === me.login);
}

/*
 * A selection's placing: the form, the repository and the reader as they
 * are now, kept apart from what the page changes later; each file is placed
 * by them once the selection's wrapper folder is settled.
 */
export function placingFor(form: UploadForm, work: UploadWork, me: UploadReader | null | undefined, product: string): (name: string, rel: string) => UploadSettings {
  const kept: UploadForm = Object.freeze({ folder: form.folder, message: form.message, transport: form.transport, mode: form.mode });
  const where: UploadWork = Object.freeze({ owner: work.owner, repo: work.repo, branch: work.branch });
  const who: UploadReader | null | undefined = me ? Object.freeze({ provider: me.provider, offlineCacheScope: me.offlineCacheScope, login: me.login }) : me;
  return (name, rel) => settingsFor(kept, where, who, product, name, rel);
}

/* What a system leaves among the files it is asked for. */
export const LEFT_BEHIND = /(^|\/)(__MACOSX\/|\.DS_Store$|Thumbs\.db$)/;

export interface QueuedFile<F> {
  readonly file: F;
  readonly rel: string;
  readonly upload?: UploadSettings;
}

/* How a file's sending ended, and the card it is shown on. */
export interface Sent {
  readonly status: 'uploaded' | 'queued' | 'skipped' | 'failed';
  readonly message?: unknown;
  readonly item?: unknown;
}

export interface UploadQueueDeps<F> {
  readonly ask: (request: { title: string; okText: string; bodyHTML: string }) => Promise<unknown>;
  /* Whether the reader left "upload its contents directly" ticked in the question just answered. */
  readonly strip: () => boolean;
  /* Where a selection's files will land and how they travel, taken as it is queued (`placingFor`). */
  readonly placing: () => (file: F, rel: string) => UploadSettings;
  readonly send: (file: F, rel: string, settings: UploadSettings) => Promise<Sent>;
  /* The folders read for this selection forgotten, so each is read afresh. */
  readonly fresh: () => void;
  /* The selection sent: the batch bar painted for what waits. */
  readonly settled: () => void;
  /* A failed file's card taken away before it is sent again. */
  readonly discard: (item: unknown) => void;
  readonly toast: (message: string, kind?: string) => void;
  readonly escape: (text: string) => string;
}

export interface UploadQueue<F> {
  /* A selection queued: sent once what is ahead of it has been. */
  queue(entries: readonly QueuedFile<F>[]): Promise<void>;
  /* A failed file sent again on its own, as it was first queued, once what is ahead of it has been; said if it fails again. */
  retry(entry: QueuedFile<F> & { readonly upload: UploadSettings }): Promise<void>;
}

const files = (count: number): string => `${count} file${count === 1 ? '' : 's'}`;
const LABELS: Readonly<Record<'uploaded' | 'queued' | 'skipped', string>> = Object.freeze({
  uploaded: 'uploaded', queued: 'queued \u2014 commit pending', skipped: 'unchanged \u2014 skipped'
});

export function createUploadQueue<F>(deps: UploadQueueDeps<F>): UploadQueue<F> {
  let tail: Promise<void> = Promise.resolve();
  let ahead = 0;

  async function run(chosen: readonly QueuedFile<F>[], retrying: boolean, place: (file: F, rel: string) => UploadSettings): Promise<void> {
    let entries = chosen;
    /* Everything inside one wrapper folder: its contents offered directly (recommended). */
    const tops = new Set(entries.map(entry => entry.rel.split('/')[0]));
    if (!retrying && tops.size === 1 && entries.some(entry => entry.rel.includes('/'))) {
      const top = [...tops][0] || '';
      const ok = await deps.ask({
        title: 'Wrapper folder detected',
        bodyHTML: `<p style="font-size:.9rem;line-height:1.6">Everything you selected lives inside <b class="mono">${deps.escape(top)}/</b>.</p>
        <label class="check"><input type="checkbox" id="stripTop" checked> Upload its <b>contents</b> directly \u2014 don't create a <span class="mono">${deps.escape(top)}/</span> folder in the repo <span class="muted">(recommended)</span></label>`,
        okText: 'Continue'
      });
      if (!ok) return;
      if (deps.strip()) {
        entries = entries
          .map(entry => ({ file: entry.file, rel: entry.rel.split('/').slice(1).join('/') }))
          .filter(entry => entry.rel);
      }
    }
    /* Where each lands and how, as the selection was queued, after the wrapper folder is settled; a retry keeps its own. */
    let placed = entries.map(entry => ({ ...entry, upload: entry.upload || place(entry.file, entry.rel) }));
    const forcedBatch = placed.filter(entry => entry.upload.transport === 'lfs' && entry.upload.mode === 'batch');
    if (forcedBatch.length) {
      const count = forcedBatch.length;
      const approved = await deps.ask({
        title: 'Git LFS uses separate commits',
        okText: 'Upload with LFS',
        bodyHTML: `<p class="sp-lead">Choosing Git LFS cannot currently use the ordinary batch-commit route.</p>
        <p class="sp-lead">This selection will upload one file at a time using Git LFS, creating up to <b>${count} separate commit${count === 1 ? '' : 's'}</b>. These files will not be added to an ordinary batch.</p>
        <p class="hint">Existing queued batches are unchanged. Cancel to adjust your choices; no files from this selection have been sent.</p>`
      });
      if (!approved) return;
      /* The approval is this selection's, kept by its retries; other files and later selections are asked again. */
      placed = placed.map(entry => (entry.upload.transport === 'lfs' && entry.upload.mode === 'batch'
        ? { ...entry, upload: Object.freeze({ ...entry.upload, mode: 'single' }) }
        : entry));
    }
    deps.fresh();
    const failed: { entry: QueuedFile<F> & { upload: UploadSettings }; message: unknown; item?: unknown }[] = [];
    const counts = { uploaded: 0, queued: 0, skipped: 0 };
    for (const entry of placed) {
      try {
        const result = await deps.send(entry.file, entry.rel, entry.upload);
        if (result.status === 'failed') failed.push({ entry, message: result.message, item: result.item });
        else counts[result.status] += 1;
      } catch (error) {
        failed.push({ entry, message: (error && (error as { message?: unknown }).message) || 'failed' });
      }
    }
    deps.settled();
    if (failed.length) {
      const retry = await deps.ask({
        title: `${failed.length} of ${placed.length} didn't upload`,
        okText: 'Retry failed',
        bodyHTML: `<div style="max-height:40vh;overflow-y:auto">${failed.slice(0, 30).map(f =>
          `<p class="hint" style="margin:3px 0"><span class="mono">${deps.escape(f.entry.rel)}</span> \u2014 ${deps.escape(f.message === undefined || f.message === null ? '' : String(f.message))}</p>`).join('')}
        ${failed.length > 30 ? `<p class="hint">\u2026and ${failed.length - 30} more</p>` : ''}</div>`
      });
      if (retry) {
        for (const f of failed) if (f.item) deps.discard(f.item);
        await run(failed.map(f => f.entry), true, place);
      }
    } else if (placed.length > 1) {
      const summary = (Object.keys(LABELS) as (keyof typeof LABELS)[]).filter(outcome => counts[outcome])
        .map(outcome => `${files(counts[outcome])} ${LABELS[outcome]}`).join('; ');
      deps.toast(summary, counts.queued ? '' : 'ok');
    }
  }

  function queue(chosen: readonly QueuedFile<F>[]): Promise<void> {
    const entries = chosen.filter(entry => !LEFT_BEHIND.test(entry.rel));
    if (!entries.length) {
      if (chosen.length) deps.toast(`Nothing to upload: ${chosen.length === 1 ? 'the file chosen is' : `all ${chosen.length} files chosen are`} what a system leaves behind (__MACOSX, .DS_Store, Thumbs.db).`, 'err');
      return Promise.resolve();
    }
    /* The form and the place as they stand now: a selection waiting its turn goes as it was chosen, where it was chosen. */
    const place = deps.placing();
    return enqueue(entries.length, () => run(entries, false, place));
  }

  /* A turn after what is ahead, said when something is; one that ends in error does not stop the turns after it. */
  function enqueue(count: number, work: () => Promise<void>): Promise<void> {
    if (ahead) deps.toast(`${files(count)} will upload once the files ahead of ${count === 1 ? 'it' : 'them'} have.`);
    ahead += 1;
    const turn = tail.then(work).finally(() => { ahead -= 1; });
    tail = turn.catch(() => undefined);
    return turn;
  }

  function retry(entry: QueuedFile<F> & { readonly upload: UploadSettings }): Promise<void> {
    return enqueue(1, async () => {
      deps.fresh();
      const result = await deps.send(entry.file, entry.rel, entry.upload);
      deps.settled();
      /* Said as well as shown on its card: no summary follows a file sent again on its own. */
      if (result.status === 'failed') {
        const why = result.message === undefined || result.message === null ? '' : String(result.message);
        deps.toast(`${entry.upload.targetPath} didn't upload${why ? `: ${why}` : '.'}`, 'err');
      }
    });
  }

  return { queue, retry };
}
