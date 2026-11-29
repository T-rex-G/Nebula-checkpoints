/*
 * The batch commit: files queued in batch mode, their blobs sent first and
 * then landed as one commit -- or, past the most one commit carries, as
 * several, each atomic, in queue order, once the reader agrees.
 *
 * A batch belongs to where it was queued: the account, the repository and the
 * branch. It is committed there and nowhere else. A reader who changes
 * account or opens another repository leaves it behind with the cards it was
 * shown on; the batch kept the files and went on offering them, so the next
 * account to open the repository committed the last reader's files as its
 * own. A branch changed meanwhile keeps the batch for the branch it was
 * queued on, names that branch, and asks the reader to go back to it before
 * committing; a file queued for another branch while it waits is refused,
 * not mixed in.
 *
 * Only what was committed leaves the queue: a file queued while a commit was
 * under way waits for the next one, where it was dropped unsent as the commit
 * finished. A blob request that ends any way but answered -- aborted, timed
 * out -- stops the commit with the words why, where it left the commit
 * waiting with its button disabled for good.
 */
import { APP_HEADER, APP_HEADER_VALUE, CSRF_HEADER } from '../../../../../packages/contracts/src/api-envelope.ts';
import { planBatchCommits, type BatchPlan } from '../../../../../packages/contracts/src/upload-planning.ts';

/* Where a batch was queued: by whom, in which repository and on which branch. */
export interface BatchPlace {
  readonly owner: string;
  readonly repo: string;
  readonly branch: string;
  readonly provider: unknown;
  readonly account: unknown;
  readonly login: unknown;
}

/* The card a queued file is shown on: its bar filled, its line said, and marked done. */
export interface BatchCard {
  fill(percent: number): void;
  say(text: string): void;
  done(): void;
}

export interface BatchEntry<F> {
  readonly file: F;
  readonly targetPath: string;
  readonly place: BatchPlace;
  readonly card: BatchCard;
}

/* What the commit needs of an XMLHttpRequest to send a blob. */
export interface BlobRequest<F> {
  open(method: string, url: string): void;
  setRequestHeader(name: string, value: string): void;
  readonly upload: { onprogress: ((event: { lengthComputable: boolean; loaded: number; total: number }) => void) | null };
  onload: (() => void) | null;
  onerror: (() => void) | null;
  onloadend: (() => void) | null;
  readonly responseText: string;
  send(body: F): void;
}

export interface BatchCommitDeps<F> {
  /* Whether the page is where a batch was queued: the same account, repository and branch. */
  readonly here: (place: BatchPlace) => boolean;
  readonly ask: (request: { title: string; okText: string; bodyHTML: string }) => Promise<unknown>;
  readonly bar: {
    show(shown: boolean): void;
    info(text: string): void;
    label(text: string): void;
    busy(busy: boolean): void;
  };
  /* The commit message the reader typed, trimmed; empty for the default. */
  readonly message: () => string;
  readonly product: string;
  /* The request-security token, asked for each blob so a long batch never sends one that has lapsed. */
  readonly csrf: () => Promise<string>;
  readonly request: () => BlobRequest<F>;
  /* The commit of a part: its files' blobs put at their paths on the place's branch. */
  readonly commit: (place: BatchPlace, message: string, ops: readonly { op: 'put'; path: string; sha: string }[]) => Promise<unknown>;
  /* A part committed, with the page still where the batch was queued: the branch's head is now that commit. */
  readonly head: (place: BatchPlace, commit: unknown) => void;
  /* Something landed, with the page still there: the tree read again, and the rate too when the whole batch landed. */
  readonly reread: (rate: boolean) => void;
  readonly toast: (message: string, kind?: string) => void;
  readonly escape: (text: string) => string;
  /* The most files one commit carries; the server's own limit when not given. */
  readonly limit?: number;
}

export interface BatchCommit<F> {
  /* A file queued for the batch; the words why when it cannot join the one waiting, else null. */
  add(entry: BatchEntry<F>): string | null;
  /* The batch let go: its repository closed, or its reader gone. */
  clear(): void;
  /* The bar painted for what waits. */
  paint(): void;
  /* The batch committed, as the bar offers. */
  commit(): Promise<void>;
  /* How many files wait. */
  count(): number;
}

const files = (count: number): string => `${count} file${count === 1 ? '' : 's'}`;
const samePlace = (a: BatchPlace, b: BatchPlace): boolean =>
  a.owner === b.owner && a.repo === b.repo && a.branch === b.branch
  && a.provider === b.provider && a.account === b.account && a.login === b.login;

export function createBatchCommit<F>(deps: BatchCommitDeps<F>): BatchCommit<F> {
  const plan = (count: number): BatchPlan => planBatchCommits(count, deps.limit);
  let waiting: BatchEntry<F>[] = [];
  let committing = false;

  function paint(): void {
    deps.bar.show(waiting.length > 0);
    if (!waiting.length) return;
    const { branch } = waiting[0]!.place;
    const planned = plan(waiting.length);
    /* One commit is what the control promises; more than one is what the queue has outgrown, said before the upload. */
    deps.bar.info(planned.atomic
      ? `${files(planned.total)} ready \u2014 will land as one commit on ${branch}`
      : `${files(planned.total)} ready \u2014 more than ${planned.limit} per commit, so this will land as ${planned.commits} commits on ${branch}`);
    deps.bar.label(planned.atomic ? 'Commit all as one \u2726' : `Commit in ${planned.commits} parts \u2726`);
  }

  function add(entry: BatchEntry<F>): string | null {
    const first = waiting[0];
    if (first && !samePlace(first.place, entry.place)) {
      const { owner, repo, branch } = first.place;
      return `A batch of ${files(waiting.length)} waits to be committed to ${owner}/${repo} on ${branch}: commit it there first.`;
    }
    waiting.push(entry);
    return null;
  }

  function clear(): void {
    waiting = [];
    paint();
  }

  function sendBlob(entry: BatchEntry<F>, csrf: string): Promise<string> {
    return new Promise((resolve, reject) => {
      const xhr = deps.request();
      const { owner, repo } = entry.place;
      xhr.open('POST', `/api/repo/${owner}/${repo}/blob?path=${encodeURIComponent(entry.targetPath)}`);
      xhr.setRequestHeader('Content-Type', 'application/octet-stream');
      xhr.setRequestHeader(APP_HEADER, APP_HEADER_VALUE);
      xhr.setRequestHeader(CSRF_HEADER, csrf);
      xhr.upload.onprogress = event => {
        if (event.lengthComputable) entry.card.fill(Math.min(Math.round(event.loaded / event.total * 100), 90));
      };
      xhr.onload = () => {
        let answer: unknown = null;
        try { answer = JSON.parse(xhr.responseText); } catch { /* Said below as a blob that failed. */ }
        const said = answer && typeof answer === 'object' ? answer as { ok?: unknown; sha?: unknown; error?: unknown } : null;
        if (said && said.ok && typeof said.sha === 'string' && said.sha) resolve(said.sha);
        else reject(new Error(said && typeof said.error === 'string' && said.error ? said.error : 'blob failed'));
      };
      xhr.onerror = () => reject(new Error('network error'));
      /* Every request ends; one that ended aborted or timed out, unanswered, is refused here, and an answered one is already settled. */
      xhr.onloadend = () => reject(new Error('the blob upload ended without an answer'));
      xhr.send(entry.file);
    });
  }

  async function commit(): Promise<void> {
    const first = waiting[0];
    if (!first || committing) return;
    /* Held from the press: a second press, while the question is open or the batch is sent, does nothing. */
    committing = true;
    try { await commitFrom(first); } finally { committing = false; }
  }

  async function commitFrom(first: BatchEntry<F>): Promise<void> {
    const { place } = first;
    const { owner, repo, branch } = place;
    const away = `Return to ${owner}/${repo} on ${branch}, as the account that queued them, to commit these files.`;
    if (!deps.here(place)) { deps.toast(away, 'err'); return; }
    const planned = plan(waiting.length);
    /* Planned before a single blob leaves the browser: a queue past the limit used to upload every blob and only then be refused. */
    if (!planned.atomic) {
      const proceed = await deps.ask({
        title: 'More than one commit',
        okText: `Commit in ${planned.commits} parts`,
        bodyHTML: `<p class="sp-lead">A single commit carries at most <b>${planned.limit}</b> files, and this queue holds <b>${planned.total}</b>.</p>
        <p class="sp-lead">It can go as <b>${planned.commits} commits</b> on <b class="mono">${deps.escape(branch)}</b> instead \u2014 each one atomic, in queue order. Nothing is uploaded until you choose.</p>
        <p class="hint">To keep it to one commit, cancel and push fewer files at a time.</p>`
      });
      if (!proceed) return;
    }
    /* What is committed is what waited when the reader pressed; files queued meanwhile wait for the next commit. */
    if (waiting[0] !== first || !deps.here(place)) { deps.toast(away, 'err'); return; }
    const taken = waiting.slice(0, planned.total);
    deps.bar.busy(true);
    const committed: unknown[] = [];
    let landed = 0;
    const stay = (): void => { if (!deps.here(place)) throw new Error(away); };
    try {
      await deps.csrf();
      for (const [index, group] of planned.groups.entries()) {
        const part = taken.slice(group.start, group.end);
        const partLabel = planned.atomic ? '' : ` (part ${index + 1} of ${planned.commits})`;
        const message = (deps.message() || `Sync ${files(planned.total)} via ${deps.product}`) + partLabel;
        const ops: { op: 'put'; path: string; sha: string }[] = [];
        for (const entry of part) {
          entry.card.say(`Uploading blob\u2026${partLabel}`);
          const csrf = await deps.csrf();
          stay();
          ops.push({ op: 'put', path: entry.targetPath, sha: await sendBlob(entry, csrf) });
          entry.card.say('Blob stored \u2014 waiting for the commit\u2026');
        }
        stay();
        const answer = await deps.commit(place, message, ops);
        const sha = (answer as { commit: unknown }).commit;
        committed.push(sha);
        landed = group.end;
        for (const entry of part) {
          entry.card.done();
          entry.card.fill(100);
          entry.card.say(`\u2726 Committed in ${String(sha).slice(0, 7)}${partLabel || ' (one atomic commit)'}`);
        }
        if (deps.here(place)) deps.head(place, sha);
      }
      deps.toast(planned.atomic
        ? `\u2726 ${files(planned.total)} landed as one commit`
        : `\u2726 ${planned.total} files landed as ${planned.commits} commits`, 'ok');
    } catch (error) {
      const said = error instanceof Error ? error.message : String(error);
      /* What did land is said: a part that committed is on the branch whatever happens next. */
      deps.toast(committed.length
        ? `Batch stopped after ${committed.length} of ${planned.commits} commits: ${said}`
        : 'Batch failed: ' + said, 'err');
      for (const entry of taken.slice(landed)) entry.card.say(`Not committed: ${said} \u2014 commit again to retry.`);
    } finally {
      const gone = new Set(taken.slice(0, landed));
      waiting = waiting.filter(entry => !gone.has(entry));
      deps.bar.busy(false);
      paint();
      if (landed && deps.here(place)) deps.reread(landed === taken.length);
    }
  }

  return { add, clear, paint, commit, count: () => waiting.length };
}
