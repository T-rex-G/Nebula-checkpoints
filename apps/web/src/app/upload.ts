/*
 * Files sent to the open repository, composed: the drop zone and the
 * pickers; how the next files are sent -- a commit for each or one for all,
 * by Git, Git LFS or by size; a zip given whole, read and checked before
 * anything in it is queued; the queue, sending one selection at a time; one
 * file's upload, with its card and its Retry; and the batch, landed as one
 * commit. What it asks of the rest of the page is the repository's tree and
 * rate read again once something lands, which the repository composition
 * gives.
 */

import { selectSegment as markSegment } from '../components/segments.ts';
import { escapeHtml } from '../platform/html.ts';
import { state } from '../platform/page-state.ts';
import { formatSize } from '../platform/text.ts';
import { createUploadDrop, createUploadCards } from '../features/workbench/upload-panel.ts';
import type { UploadCards } from '../features/workbench/upload-panel.ts';
import { createUploadChoices } from '../features/workbench/upload-choices.ts';
import type { UploadChoices } from '../features/workbench/upload-choices.ts';
import { createZipIntake, walkDropped } from '../features/workbench/zip-intake.ts';
import { createUploadQueue, atPlace, isUploadWork, placingFor } from '../features/workbench/upload-queue.ts';
import type { UploadPlace, UploadQueue, UploadSettings } from '../features/workbench/upload-queue.ts';
import { createFileUpload, createFolderIndex, gitBlobSha } from '../features/workbench/file-upload.ts';
import type { FileUpload } from '../features/workbench/file-upload.ts';
import { createBatchCommit } from '../features/workbench/batch-commit.ts';
import type { BatchCommit } from '../features/workbench/batch-commit.ts';
import type { Shell } from './shell.ts';
import type { PageSession } from './session.ts';
import type { Repository } from './repository.ts';
import { find, findAll, need, record } from './dom.ts';
import { branchHead, guardedWrite, rememberHead } from './work.ts';
import { PRODUCT_NAME } from './product.ts';

export interface PageUpload {
  readonly choices: UploadChoices;
  readonly queue: UploadQueue<File>;
  readonly cards: UploadCards<File>;
  readonly batch: BatchCommit<File>;
  /* Entries queued as one selection, sent in turn. */
  readonly queueEntries: (entries: readonly { readonly file: File; readonly rel: string }[]) => Promise<unknown>;
}

export function composeUpload(shell: Shell, reader: PageSession, repository: Repository): PageUpload {
  const { api, ensureCsrfToken } = shell.transport;
  const toast = (message: unknown, kind?: string): void => { shell.toast(message, kind === 'ok' || kind === 'err' ? kind : ''); };
  /* The repository open and the reader, as a queued file's place is compared with them. */
  const here = (settings: UploadPlace): boolean => atPlace(settings, isUploadWork(state.work) ? state.work : null, record(state.me));
  const reread = (): void => { state.fileIndex = null; void repository.loadTree('', need('#tree'), true); };

  /* The drop zone (features/workbench/upload-panel.ts): files dropped or chosen, a folder dropped read whole. */
  createUploadDrop({
    zone: need('#dropzone'),
    picker: need<HTMLInputElement>('#filePicker'),
    files: files => zipIntake.pick(files),
    folders: entries => walkDropped<File>(entries).then(found => queueEntries(found))
  });
  /*
   * How the next files are sent -- a commit for each or one for all, by Git,
   * Git LFS or by size -- and the route each queued file is labelled with,
   * read again when the deployment's limits arrive
   * (features/workbench/upload-choices.ts).
   */
  const choices = createUploadChoices({
    paint: (control, value) => markSegment(find(control === 'mode' ? '#uploadMode' : '#uploadTransport'), button => button.dataset.v === value),
    limits: () => state.runtime,
    provider: () => record(state.me)?.provider,
    queued: () => findAll('#uploadQueue .uq-strategy')
  });
  /* The repository's folders as a selection reads them, for the comparison before a file is sent. */
  const folderIndex = createFolderIndex((settings, dir) =>
    api(`/api/repo/${settings.owner}/${settings.repo}/tree?ref=${encodeURIComponent(settings.branch)}&path=${encodeURIComponent(dir)}`));
  need('#uploadTransport').addEventListener('click', event => {
    const choice = event.target instanceof Element ? event.target.closest<HTMLElement>('.seg-btn') : null;
    if (!choice || choice.dataset.capabilityBlocked === 'true') return;
    choices.chooseTransport(choice.dataset.v);
  });
  need('#uploadMode').addEventListener('click', event => {
    const choice = event.target instanceof Element ? event.target.closest<HTMLElement>('.seg-btn') : null;
    if (!choice) return;
    choices.chooseMode(choice.dataset.v);
  });
  const folderPicker = need<HTMLInputElement>('#folderPicker');
  need('#folderPickBtn').addEventListener('click', () => folderPicker.click());
  folderPicker.addEventListener('change', () => {
    const entries = Array.from(folderPicker.files ?? [], file => ({ file, rel: file.webkitRelativePath || file.name }));
    void queueEntries(entries);
    folderPicker.value = '';
  });

  /*
   * A zip given to the upload, and the folders dropped on it
   * (features/workbench/zip-intake.ts): the archive read and checked whole
   * before anything in it is queued, each entry inflated within the size it
   * declares; a zip chosen alone asks whether to extract it or push it whole.
   */
  const zipIntake = createZipIntake<File>({
    ask: request => shell.modal(request),
    extract: () => Boolean(find<HTMLInputElement>('#zipExtract')?.checked),
    inflate: typeof DecompressionStream === 'function' ? bytes => new Blob([bytes]).stream().pipeThrough(new DecompressionStream('deflate-raw')) : null,
    fileOf: (data, name) => new File([data], name),
    queue: entries => queueEntries(entries),
    batch: {
      chosen: () => choices.mode() === 'batch',
      choose: () => choices.chooseMode('batch')
    },
    toast: (message, kind) => toast(message, kind),
    size: bytes => formatSize(bytes),
    escape: text => escapeHtml(text)
  });
  const zipPicker = need<HTMLInputElement>('#zipPicker');
  need('#zipUploadBtn').addEventListener('click', () => zipPicker.click());
  zipPicker.addEventListener('change', () => {
    const zip = zipPicker.files?.[0];
    if (zip) void zipIntake.take(zip);
    zipPicker.value = '';
  });

  /*
   * The upload queue (features/workbench/upload-queue.ts): a selection's
   * files given where they land and how they travel, sent one at a time once
   * the selections before it have been, and what did not land offered again.
   */
  const queue: UploadQueue<File> = createUploadQueue<File>({
    ask: request => shell.modal(request),
    strip: () => Boolean(find<HTMLInputElement>('#stripTop')?.checked),
    placing: () => placing(),
    send: (file, rel, settings) => fileUpload.send(file, rel, settings),
    fresh: () => folderIndex.clear(),
    settled: () => batch.paint(),
    discard: item => { if (item instanceof Element) item.remove(); },
    toast: (message, kind) => toast(message, kind),
    escape: text => escapeHtml(text)
  });
  function queueEntries(entries: readonly { readonly file: File; readonly rel: string }[]): Promise<unknown> {
    return queue.queue(entries);
  }
  /* The form, the repository and the reader as they stand as a selection is queued: where its files land and how they travel. */
  function placing(): (file: File, rel: string) => UploadSettings {
    const work = isUploadWork(state.work) ? state.work : null;
    if (!work) throw new Error('Open a repository to upload to.');
    const place = placingFor({
      folder: need<HTMLInputElement>('#uploadDir').value,
      message: need<HTMLInputElement>('#uploadMsg').value,
      transport: choices.transport(),
      mode: choices.mode()
    }, work, record(state.me), PRODUCT_NAME);
    return (file, rel) => place(file.name, rel);
  }

  /*
   * One file's upload (features/workbench/file-upload.ts): its card, the
   * checks before it is sent, the comparison with the repository's copy, the
   * hand-off to the batch, and the request that carries it.
   */
  const fileUpload: FileUpload<File> = createFileUpload<File>({
    card: (file, settings) => cards.card(file, settings),
    here: settings => here(settings),
    limits: { known: () => reader.runtimeLimitsKnown(), load: () => reader.loadRuntimeConfig(), maxMb: () => state.runtime.uploadMaxMb ?? 0 },
    plan: (size, transport) => choices.plan(size, transport),
    index: (settings, dir) => folderIndex.get(settings, dir),
    blobSha: file => file.arrayBuffer().then(gitBlobSha),
    batch: (file, targetPath, place, card) => batch.add({ file, targetPath, place, card }),
    csrf: () => ensureCsrfToken(),
    head: branch => branchHead(branch),
    request: () => new XMLHttpRequest(),
    landed: (settings, commit) => {
      rememberHead(commit, settings.branch);
      reread();
      void repository.refreshRate();
    },
    toast: (message, kind) => toast(message, kind),
    retry: (file, rel, settings, card) => cards.retry(file, rel, settings, card)
  });
  /*
   * A queued file's card, at the top of the queue: its path, size and route,
   * its bar, its verdict and its words; a failed one's Retry, named for its
   * file, keeps the focus on its card until the file is sent again
   * (features/workbench/upload-panel.ts).
   */
  const cards: UploadCards<File> = createUploadCards<File>({
    document,
    queue: () => need('#uploadQueue'),
    size: bytes => formatSize(bytes),
    route: (size, transport) => choices.label(size, transport),
    again: entry => queue.retry(entry)
  });

  /*
   * The batch commit (features/workbench/batch-commit.ts): the files queued
   * in batch mode, their blobs sent and landed as one commit, or as several
   * once the reader agrees; kept for the account, repository and branch they
   * were queued on, committed there, and let go with them.
   */
  const batchButton = need<HTMLButtonElement>('#batchCommitBtn');
  const batch = createBatchCommit<File>({
    here: place => here(place),
    ask: request => shell.modal(request),
    bar: {
      show: shown => { need('#batchBar').hidden = !shown; },
      info: text => { need('#batchInfo').textContent = text; },
      label: text => { batchButton.textContent = text; },
      busy: busy => { batchButton.disabled = busy; }
    },
    message: () => need<HTMLInputElement>('#uploadMsg').value.trim(),
    product: PRODUCT_NAME,
    csrf: () => ensureCsrfToken(),
    request: () => new XMLHttpRequest(),
    commit: (place, message, ops) => api(`/api/repo/${place.owner}/${place.repo}/batch`, {
      method: 'POST', body: guardedWrite({ branch: place.branch, message, ops }, place.branch)
    }),
    head: (place, commit) => rememberHead(commit, place.branch),
    reread: rate => {
      reread();
      if (rate) void repository.refreshRate();
    },
    toast: (message, kind) => toast(message, kind),
    escape: text => escapeHtml(text)
  });
  batchButton.addEventListener('click', () => { void batch.commit(); });

  return Object.freeze({ choices, queue, cards, batch, queueEntries });
}
