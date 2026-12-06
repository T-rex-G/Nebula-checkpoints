/*
 * The staged changes: files staged from the editor, new files and deletions,
 * listed in a panel, unstaged one by one, and reviewed -- every file's
 * patch read against the exact commit the branch is at -- before they are
 * committed together, as one commit, on that commit. A commit refused for
 * want of a connection is kept in the offline queue.
 *
 * What is committed is what was reviewed: a change to the staged set, the
 * repository, the branch, its head or the session while the review is
 * prepared or open refuses it. Once the provider has taken the commit it is
 * said, and what it took is no longer staged, whatever changed meanwhile.
 */
import { field } from '../../platform/values.ts';
import { escapeHtml } from '../../platform/html.ts';
import { lineDiff } from './line-diff.ts';

export interface StagedChange {
  readonly op: string;
  readonly path: string;
  readonly content?: string;
  readonly newFile?: boolean;
}

/* Whether `value` is a staged change: what is done, to which path. */
export function isStagedChange(value: unknown): value is StagedChange {
  return typeof field(value, 'op') === 'string' && typeof field(value, 'path') === 'string';
}

export interface StagedScope {
  readonly path: string;
  readonly owner: string;
  readonly repo: string;
  readonly branch: string;
  readonly head: string;
}

export interface StagedPreview {
  readonly op: StagedChange;
  readonly sha: unknown;
  readonly html: string;
}

/* Past these a staged diff is not reviewed here: two megabytes of text, ten thousand lines. */
export const PREVIEW_BYTES = 2 * 1024 * 1024;
export const PREVIEW_LINES = 10000;

const text = (value: unknown): string => (value == null ? '' : String(value));

/*
 * The preview reads the exact expected commit, never a moving branch name.
 * Missing files are allowed only for puts; failures and unrenderable content
 * stop review rather than being presented as an empty original.
 */
export async function previewStaged(
  deps: { readonly api: (path: string) => Promise<unknown>; readonly decode: (base64: string) => string },
  scope: StagedScope,
  ops: readonly StagedChange[]
): Promise<StagedPreview[]> {
  const previews: StagedPreview[] = [];
  let previewBytes = 0;
  let previewLines = 0;
  for (const op of ops) {
    let remote: unknown = null;
    try {
      remote = await deps.api(`/api/repo/${scope.path}/file?ref=${encodeURIComponent(scope.head)}&path=${encodeURIComponent(op.path)}`);
    } catch (error) {
      if (field(error, 'status') !== 404 || op.op !== 'put') throw error;
    }
    if (op.newFile && remote) throw new Error(`${op.path} already exists. Open it in the editor to stage an update instead.`);
    if (remote && (field(remote, 'tooLarge') || field(remote, 'lfs') || field(remote, 'binary') || typeof field(remote, 'content') !== 'string')) {
      throw new Error(`${op.path} cannot be previewed as text here. Review it with a tool that supports this file before committing.`);
    }
    const before = remote ? deps.decode(text(field(remote, 'content'))) : '';
    const after = op.op === 'delete' ? '' : text(op.content);
    previewBytes += before.length + after.length;
    if (previewBytes > PREVIEW_BYTES || before.includes('\0') || after.includes('\0')) {
      throw new Error('This staged diff is too large or contains binary content. Split it into smaller text changes for review.');
    }
    const beforeLines = before ? before.split('\n') : [];
    const afterLines = after ? after.split('\n') : [];
    previewLines += beforeLines.length + afterLines.length;
    if (previewLines > PREVIEW_LINES) throw new Error('This staged diff has too many lines to review here. Split it into smaller changes.');
    const lines = lineDiff(beforeLines, afterLines);
    const changed = lines.some(line => line[0] !== ' ');
    const description = !remote ? (after ? 'Create file' : 'Create empty file')
      : op.op === 'delete' ? 'Delete file' : changed ? 'Update file' : 'No content changes';
    /* A file with no lines to show is described once, not again as an empty patch. */
    const patch = changed ? `<pre class="diff-patch mono">${lines.map(([tag, line]) =>
      `<span class="${tag === '+' ? 'add' : tag === '-' ? 'del' : ''}">${escapeHtml(`${tag} ${line}`)}</span>`).join('')}</pre>` : '';
    previews.push({ op, sha: field(remote, 'sha'),
      html: `<section class="stage-preview-file"><h3 class="mono">${escapeHtml(op.path)}</h3><p class="stage-preview-kind">${description}</p>${patch}</section>` });
  }
  return previews;
}

interface Row {
  className: string;
  innerHTML: string;
  querySelector(selector: string): { textContent: string | null; addEventListener(type: string, run: () => void): void } | null;
}
interface Focusable { focus(options?: { preventScroll?: boolean }): void }
/* What held focus before the panel opened, to be given it back. */
export interface ReturnTarget extends Focusable {
  readonly isConnected: boolean;
  closest(selector: string): unknown;
}

export interface StagedChangesDeps {
  readonly api: (path: string, options?: { readonly method: string; readonly body: unknown }) => Promise<unknown>;
  /* The open repository: owner, name and branch. */
  readonly work: () => unknown;
  readonly epoch: () => unknown;
  readonly identity: () => unknown;
  /* The staged changes as they are now, all of them replaced, and a change made to them. */
  readonly staged: () => readonly StagedChange[];
  readonly setStaged: (changes: StagedChange[]) => void;
  readonly mutateStaged: (change: (changes: StagedChange[]) => void) => void;
  readonly headSha: () => string;
  readonly rememberHead: (commit: unknown, branch: string) => void;
  readonly decode: (base64: string) => string;
  readonly modal: (request: { readonly title: string; readonly okText: string; readonly bodyHTML: string; readonly wide?: boolean }) => Promise<unknown>;
  readonly ensureCsrf: () => Promise<unknown>;
  readonly queueCommit: (op: Record<string, unknown>, error: unknown) => Promise<unknown>;
  readonly presentError: (error: unknown) => void;
  readonly toast: (message: string, kind?: string) => void;
  /* The tree read again, and the file index with it; the rate read again. */
  readonly reloadTree: () => void;
  readonly refreshRate: () => void;
  readonly productName: string;
  readonly closeIcon: string;
  readonly ui: {
    count(n: number): void;
    list(): { innerHTML: string; appendChild(row: unknown): void };
    row(): Row;
    message(): string;
    clearMessage(): void;
    /* The review button: busy while the review is prepared. */
    busy(on: boolean): void;
    /* The panel: whether it is open, opened, closed, and what holds and takes focus. */
    isOpen(): boolean;
    open(): void;
    close(): void;
    active(): unknown;
    returnable(element: unknown): element is ReturnTarget;
    holdsFocus(): boolean;
    /* Whether focus is on nothing or the page's body: lost, not taken somewhere on purpose. */
    lost(): boolean;
    commitButton(): Focusable;
    closeButton(): Focusable;
  };
}

export interface StagedChanges {
  add(change: StagedChange): void;
  unstage(path: string): void;
  count(): void;
  render(): void;
  open(): void;
  close(): void;
  commit(): Promise<void>;
}

export function createStagedChanges(deps: StagedChangesDeps): StagedChanges {
  function count(): void { deps.ui.count(deps.staged().length); }

  function render(): void {
    const host = deps.ui.list();
    const staged = deps.staged();
    if (!staged.length) {
      host.innerHTML = '<div class="stage-empty">Nothing staged yet.<br><br>Use <b>Stage</b> in the editor (or stage new files &amp; deletions) to build up a set of changes, then commit them all here as <b>one atomic commit</b>.</div>';
      return;
    }
    host.innerHTML = '';
    for (const change of staged) {
      const row = deps.ui.row();
      row.className = 'stage-item';
      row.innerHTML = `<span class="stage-op ${change.op === 'put' ? 'op-put' : 'op-del'}">${change.op === 'put' ? 'PUT' : 'DEL'}</span>
      <span class="stage-path mono"></span>
      <button class="stage-x" aria-label="Unstage">${deps.closeIcon}</button>`;
      const name = row.querySelector('.stage-path');
      if (name) name.textContent = change.path;
      /* By its path: the list may have changed since it was drawn. */
      row.querySelector('.stage-x')?.addEventListener('click', () => unstage(change.path));
      host.appendChild(row);
    }
  }

  /* The list drawn again, if the panel shows it. */
  function redraw(): void {
    count();
    if (deps.ui.isOpen()) render();
  }

  function add(change: StagedChange): void {
    deps.setStaged(deps.staged().filter(held => held.path !== change.path));
    deps.mutateStaged(changes => { changes.push(change); });
    redraw();
  }

  function unstage(path: string): void {
    deps.mutateStaged(changes => {
      const at = changes.findIndex(held => held.path === path);
      if (at !== -1) changes.splice(at, 1);
    });
    redraw();
  }

  /*
   * The panel takes keyboard focus when it opens -- on its commit control when
   * there is something to review, else on its close control -- and hands it
   * back when it closes, so Tab never walks the page hidden behind it.
   */
  let returnFocus: ReturnTarget | null = null;
  function open(): void {
    if (!deps.ui.isOpen()) {
      const active = deps.ui.active();
      returnFocus = deps.ui.returnable(active) ? active : null;
    }
    render();
    deps.ui.open();
    (deps.staged().length ? deps.ui.commitButton() : deps.ui.closeButton()).focus({ preventScroll: true });
  }
  function close(): void {
    const held = deps.ui.holdsFocus();
    deps.ui.close();
    const restore = returnFocus;
    returnFocus = null;
    if (held && restore && restore.isConnected && !restore.closest('[hidden], [inert]')) restore.focus({ preventScroll: true });
  }

  async function commit(): Promise<void> {
    const work = deps.work();
    const asked = deps.staged();
    if (!work || !asked.length) { deps.toast('Nothing staged', 'err'); return; }
    const owner = text(field(work, 'owner'));
    const repo = text(field(work, 'repo'));
    const scope = { path: `${owner}/${repo}`, owner, repo, branch: text(field(work, 'branch')), head: deps.headSha(), epoch: deps.epoch(), identity: deps.identity() };
    if (!scope.head) { deps.toast('Refresh repository metadata before reviewing changes; the expected commit is unavailable.', 'err'); return; }
    const staged = JSON.stringify(asked);
    const ops = asked.map(op => ({ ...op }));
    /* The repository the commit is for, in the same session: its head and staged changes may differ. */
    const sameRepository = (): boolean => {
      const now = deps.work();
      return Boolean(now) && `${text(field(now, 'owner'))}/${text(field(now, 'repo'))}` === scope.path && scope.epoch === deps.epoch() && scope.identity === deps.identity();
    };
    const current = (): boolean => sameRepository() && scope.branch === text(field(deps.work(), 'branch')) &&
      scope.head === deps.headSha() && staged === JSON.stringify(deps.staged());
    const message = deps.ui.message().trim() || (ops.length === 1 && ops[0]?.newFile
      ? `Create ${ops[0].path} via ${deps.productName}` : `Batch commit (${ops.length} changes) via ${deps.productName}`);
    deps.ui.busy(true);
    let queuedOperation: Record<string, unknown> | null = null;
    try {
      const preview = await previewStaged(deps, scope, ops);
      if (!current()) throw new Error('The staged changes or repository changed. Review the current changes again.');
      const ok = await deps.modal({
        title: 'Review staged changes', wide: true,
        bodyHTML: `<dl class="stage-review-facts">
          <dt>Repository</dt><dd>${escapeHtml(scope.owner)}/${escapeHtml(scope.repo)}</dd>
          <dt>Branch</dt><dd>${escapeHtml(scope.branch)}</dd>
          <dt>Expected commit</dt><dd><code class="stage-preview-head mono">${escapeHtml(scope.head)}</code></dd>
          <dt>Message</dt><dd>${escapeHtml(message)}</dd>
        </dl>${preview.map(item => item.html).join('')}
        <p class="hint">Commit only if these changes match your intent. A moved branch head is refused by the server.</p>`,
        okText: `Commit ${ops.length} ${ops.length === 1 ? 'change' : 'changes'}`
      });
      if (!ok) return;
      await deps.ensureCsrf();
      if (!current()) throw new Error('The reviewed repository, head or staged changes changed. Review again before committing.');
      const common = { branch: scope.branch, message, expectedHeadSha: scope.head };
      let out: unknown;
      const only = ops.length === 1 ? ops[0] : undefined;
      if (only && only.op === 'put') {
        const sha = preview[0]?.sha;
        const body = { ...common, path: only.path, content: only.content, ...(sha ? { sha } : {}) };
        queuedOperation = { kind: 'put', owner: scope.owner, repo: scope.repo, ...body };
        out = await deps.api(`/api/repo/${scope.path}/file`, { method: 'PUT', body });
      } else {
        const body = { ...common, ops: ops.map(op => (op.op === 'put'
          ? { op: 'put', path: op.path, content: op.content } : { op: 'delete', path: op.path })) };
        queuedOperation = { kind: 'batch', owner: scope.owner, repo: scope.repo, ...body };
        out = await deps.api(`/api/repo/${scope.path}/batch`, { method: 'POST', body });
      }
      /*
       * The provider has taken the commit. It is said, and what it took is
       * no longer staged, even when the staged changes, the branch or its
       * head moved while it was out: left staged, it would be committed again.
       */
      const unchanged = current();
      const commitSha = text(field(out, 'commit'));
      if (sameRepository()) deps.rememberHead(field(out, 'commit'), scope.branch);
      deps.toast(only && only.newFile ? `Created ${only.path} \u2726`
        : `\u2726 ${ops.length} ${ops.length === 1 ? 'change' : 'changes'} committed${commitSha ? ` as ${commitSha.slice(0, 7)}` : ''}`, 'ok');
      if (unchanged) {
        deps.setStaged([]);
        deps.ui.clearMessage();
        count();
        close();
      } else if (sameRepository()) {
        const taken = new Set(asked.map(op => JSON.stringify(op)));
        deps.setStaged(deps.staged().filter(op => !taken.has(JSON.stringify(op))));
        redraw();
      } else return;
      deps.reloadTree();
      deps.refreshRate();
    } catch (error) {
      const queued = queuedOperation && current() && await deps.queueCommit(queuedOperation, error);
      if (queued) { deps.setStaged([]); count(); render(); }
      else deps.presentError(error);
    } finally {
      deps.ui.busy(false);
      /*
       * The button is busy while the review is prepared, so the review's
       * dialog opened with nothing to give focus back to: closed, cancelled
       * or refused with the panel still open, it left a keyboard reader on
       * the page's body, outside the panel in front of them.
       */
      if (deps.ui.isOpen() && deps.ui.lost()) deps.ui.commitButton().focus();
    }
  }

  return { add, unstage, count, render, open, close, commit };
}
