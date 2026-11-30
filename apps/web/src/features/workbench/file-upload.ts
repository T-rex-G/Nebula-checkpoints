/*
 * One file's upload: its card, the checks before it is sent, the comparison
 * with the repository's own copy, the hand-off to the batch, the request that
 * carries it, and how it landed.
 *
 * Checked before a byte is sent: the page still where the file was queued,
 * the deployment's limits known and the file within them, and Git LFS not
 * asked of a batch. A file in a batch goes into the batch commit when the
 * plan the server routes uploads by would carry it through the Git Data API,
 * and on its own otherwise.
 *
 * A file the repository already holds byte for byte is not sent: its folder
 * is read once per selection (`createFolderIndex`, keyed by the account,
 * repository and branch it was queued for) and the file's Git blob hash
 * (`gitBlobSha`) compared with the one listed.
 *
 * The request is awaited to its end, so the queue sends one file at a time,
 * and a request that ends without an answer is a failure, never a success.
 */
import { APP_HEADER, APP_HEADER_VALUE, CSRF_HEADER } from '../../../../../packages/contracts/src/api-envelope.ts';
import type { TransportPlan } from '../../../../../packages/contracts/src/upload-planning.ts';
import type { Sent, UploadSettings } from './upload-queue.ts';

/* The card a file is shown on in the queue. */
export interface UploadCard {
  readonly item: unknown;
  fill(percent: number): void;
  say(text: string): void;
  /* What the repository holds of the file: unchanged, an update, or new. */
  verdict(kind: 'skip' | 'update' | 'new', text: string): void;
  done(): void;
  failed(text: string): void;
  /* Carried by a transport the reader did not choose. */
  fellBack(): void;
}

/* What the upload needs of an XMLHttpRequest. */
export interface UploadRequest<F> {
  open(method: string, url: string): void;
  setRequestHeader(name: string, value: string): void;
  readonly upload: { onprogress: ((event: { lengthComputable: boolean; loaded: number; total: number }) => void) | null };
  onload: (() => void) | null;
  onerror: (() => void) | null;
  onabort: (() => void) | null;
  ontimeout: (() => void) | null;
  readonly status: number;
  readonly responseText: string;
  addEventListener(type: 'loadend', listener: () => void, options: { once: true }): void;
  send(body: F): void;
}

export interface UploadFile { readonly name: string; readonly size: number }

export interface FileUploadDeps<F extends UploadFile> {
  readonly card: (file: F, settings: UploadSettings) => UploadCard;
  /* Whether the page is where the file was queued. */
  readonly here: (settings: UploadSettings) => boolean;
  readonly limits: { known(): boolean; load(): Promise<unknown>; maxMb(): number };
  /* How the deployment would carry a file of this size, as the server plans it; throws while the limits are unknown. */
  readonly plan: (size: number, transport: string) => TransportPlan;
  readonly index: (settings: UploadSettings, dir: string) => Promise<ReadonlyMap<string, string>>;
  readonly blobSha: (file: F) => Promise<string>;
  /* The file handed to the batch waiting; the words why when it cannot join it. */
  readonly batch: (file: F, targetPath: string, settings: UploadSettings, card: UploadCard) => string | null;
  readonly csrf: () => Promise<string>;
  /* The head the page last read of a branch, sent so a commit on a head moved since is refused; empty when unknown. */
  readonly head: (branch: string) => string;
  readonly request: () => UploadRequest<F>;
  /* Landed with the page still where it was queued: the branch's head written, the tree and rate read again. */
  readonly landed: (settings: UploadSettings, commit: unknown) => void;
  readonly toast: (message: string, kind?: string) => void;
  /* A Retry offered on a failed file's card. */
  readonly retry: (file: F, rel: string, settings: UploadSettings, card: UploadCard) => void;
}

/* The largest file compared with the repository's copy before it is sent. */
export const COMPARE_MAX_BYTES = 32 * 1048576;

const STRATEGY: Readonly<Record<string, string>> = Object.freeze({
  'contents-api': 'Git Data API', 'git-data-api': 'Git Data API', 'git-push': 'native git push \u27f4', 'git-data-blob': 'Git Data API', lfs: 'Git LFS'
});

type Answer = { ok?: unknown; error?: unknown; strategy?: unknown; commit?: unknown; transport?: { fallback?: { from?: unknown; reason?: unknown } | null } | null };

export function createFileUpload<F extends UploadFile>(deps: FileUploadDeps<F>): { send(file: F, rel: string, settings: UploadSettings): Promise<Sent> } {
  async function send(file: F, rel: string, settings: UploadSettings): Promise<Sent> {
    const { targetPath, message, transport, mode, owner, repo, branch } = settings;
    const card = deps.card(file, settings);
    const fail = (said: string): Sent => {
      card.failed(said);
      deps.retry(file, rel, settings, card);
      return { status: 'failed', message: said, item: card.item };
    };
    const stay = (): void => {
      if (!deps.here(settings)) throw new Error(`Return to the original account and ${owner}/${repo} on ${branch} before retrying this upload.`);
    };
    try {
      stay();
      /* Refused rather than guessed: a file sent against an assumed ceiling spends the whole transfer before the server refuses it. */
      if (!deps.limits.known()) {
        await deps.limits.load();
        if (!deps.limits.known()) return fail(`${file.name}: upload limits are unavailable, so the size cannot be checked. Retry once the service responds.`);
      }
      if (file.size > deps.limits.maxMb() * 1048576) return fail(`${file.name}: exceeds the ${deps.limits.maxMb()} MB per-file limit`);
      if (mode === 'batch' && transport === 'lfs') return fail('Select the files again and confirm separate LFS commits before uploading.');

      /* The repository's own copy, compared before anything is sent. */
      try {
        const dir = targetPath.includes('/') ? targetPath.slice(0, targetPath.lastIndexOf('/')) : '';
        const listed = await deps.index(settings, dir);
        stay();
        const existing = listed.get(targetPath.split('/').pop() || '');
        /* Equal Git bytes do not satisfy a request to convert the file to LFS. */
        if (transport !== 'lfs' && existing && file.size <= COMPARE_MAX_BYTES) {
          if (await deps.blobSha(file) === existing) {
            card.done();
            card.fill(100);
            card.verdict('skip', 'unchanged');
            card.say('\u2713 Identical to the repo version \u2014 skipped, nothing to commit.');
            return { status: 'skipped', item: card.item };
          }
        }
        card.verdict(existing ? 'update' : 'new', existing ? 'update' : 'new');
      } catch { /* Not compared: the file is sent. */ }
      stay();
      if (mode === 'batch') {
        /* The ordinary batch carries what the Git Data API can; larger files go on their own through the smart router. */
        let plan: TransportPlan | null = null;
        try { plan = deps.plan(file.size, transport); } catch { /* Not known yet: the server's own router decides. */ }
        if (plan && plan.route === 'git-data') {
          const refused = deps.batch(file, targetPath, settings, card);
          if (refused) return fail(refused);
          card.say('Queued for the batch commit.');
          return { status: 'queued', item: card.item };
        }
        card.say('Big file \u2014 pushing individually via the smart router (GitHub cannot batch blobs this large)\u2026');
      } else {
        card.say('Launching\u2026');
      }

      const csrf = await deps.csrf();
      stay();
      const xhr = deps.request();
      let outcome: Sent | null = null;
      const query = new URLSearchParams({ path: targetPath, branch, message, lfs: transport });
      const expectedHeadSha = deps.head(branch);
      if (expectedHeadSha) query.set('expectedHeadSha', expectedHeadSha);
      xhr.open('POST', `/api/repo/${owner}/${repo}/upload?${query}`);
      xhr.setRequestHeader('Content-Type', 'application/octet-stream');
      xhr.setRequestHeader(APP_HEADER, APP_HEADER_VALUE);
      xhr.setRequestHeader(CSRF_HEADER, csrf);
      xhr.upload.onprogress = event => {
        if (!event.lengthComputable) return;
        const percent = Math.round(event.loaded / event.total * 100);
        card.fill(Math.min(percent, 92));
        card.say(percent < 100 ? `Transmitting\u2026 ${percent}%` : 'Relay received \u2014 pushing to GitHub\u2026');
      };
      xhr.onload = () => {
        let answer: Answer = {};
        try { answer = JSON.parse(xhr.responseText) as Answer; } catch { /* Said below as the status it came with. */ }
        if (xhr.status >= 200 && xhr.status < 300 && answer && answer.ok) {
          card.fill(100);
          card.done();
          const strategy = STRATEGY[String(answer.strategy)] || answer.strategy;
          /* A transport the reader did not choose is named on the file that got it. */
          const swap = answer.transport && answer.transport.fallback;
          const because = swap ? ` \u2014 asked for ${swap.from === 'git' ? 'Git' : 'Git LFS'}, but ${String(swap.reason)}` : '';
          card.say(`\u2726 Landed on ${branch} via ${String(strategy)}${because} \u2014 commit ${String(answer.commit || '').slice(0, 7)}`);
          if (swap) card.fellBack();
          outcome = { status: 'uploaded', item: card.item };
          deps.toast(`${file.name} pushed \u2726`, 'ok');
          if (deps.here(settings)) deps.landed(settings, answer.commit);
        } else {
          outcome = fail(String((answer && answer.error) || `Upload failed (${xhr.status})`));
        }
      };
      xhr.onerror = () => { outcome = fail('Network error during upload'); };
      xhr.onabort = () => { outcome = fail('Upload cancelled'); };
      xhr.ontimeout = () => { outcome = fail('Upload timed out'); };
      /* Awaited to its end, failure included, so the next file is sent only once this one has an outcome. */
      await new Promise<void>(resolve => { xhr.addEventListener('loadend', () => resolve(), { once: true }); xhr.send(file); });
      return outcome || fail('Upload ended without a confirmed result');
    } catch (error) {
      return fail(String((error && (error as { message?: unknown }).message) || 'Upload failed'));
    }
  }

  return { send };
}

/*
 * A repository folder's files and their blob hashes, read once and kept until
 * cleared -- for each selection -- under the account, repository, branch and
 * folder a file was queued for. A folder that cannot be read is empty: every
 * file in it is new.
 */
export function createFolderIndex(read: (settings: UploadSettings, dir: string) => Promise<unknown>): {
  get(settings: UploadSettings, dir: string): Promise<ReadonlyMap<string, string>>;
  clear(): void;
} {
  const kept = new Map<string, Promise<ReadonlyMap<string, string>>>();
  function get(settings: UploadSettings, dir: string): Promise<ReadonlyMap<string, string>> {
    const key = `${String(settings.account)}:${settings.owner}/${settings.repo}:${settings.branch}:${dir}`;
    const known = kept.get(key);
    if (known) return known;
    const reading = (async () => {
      const files = new Map<string, string>();
      try {
        const items = await read(settings, dir);
        if (Array.isArray(items)) {
          for (const item of items as { type?: unknown; name?: unknown; sha?: unknown }[]) {
            if (item && item.type === 'file') files.set(String(item.name), String(item.sha));
          }
        }
      } catch { /* A folder not there yet: everything in it is new. */ }
      return files;
    })();
    kept.set(key, reading);
    return reading;
  }
  return { get, clear: () => kept.clear() };
}

/* The Git blob hash of a file's bytes: SHA-1 over "blob <size>\0" and the bytes. */
export async function gitBlobSha(bytes: ArrayBuffer): Promise<string> {
  const header = new TextEncoder().encode(`blob ${bytes.byteLength}\u0000`);
  const full = new Uint8Array(header.length + bytes.byteLength);
  full.set(header);
  full.set(new Uint8Array(bytes), header.length);
  const digest = await crypto.subtle.digest('SHA-1', full);
  return [...new Uint8Array(digest)].map(byte => byte.toString(16).padStart(2, '0')).join('');
}
