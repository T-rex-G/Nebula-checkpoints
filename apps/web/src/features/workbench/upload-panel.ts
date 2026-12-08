/*
 * The upload panel's own parts: the drop zone files are given to, and the
 * card each queued file is shown on, with the Retry a failed one offers.
 *
 * The drop zone takes files dropped on it, a folder among them read whole,
 * and files chosen. Its browse is a button, so a keyboard reaches it; a
 * press anywhere else on the zone opens the same chooser.
 *
 * A card names the file where it lands, its size and the route it is sent
 * by, with its bar, its verdict and its words. A failed file's card offers
 * a Retry named for that file. The file is sent again in turn, after any
 * selection or retry ahead of it (upload-queue.ts). Until then its card
 * stays, saying so, and keeps the focus its Retry had; the card its sending
 * draws takes its place, and the focus with it.
 */

import type { UploadCard } from './file-upload.ts';
import type { UploadSettings } from './upload-queue.ts';

export interface UploadDropDeps {
  readonly zone: HTMLElement;
  readonly picker: HTMLInputElement;
  /* Files chosen, or dropped with no folder among them. */
  readonly files: (files: FileList) => void;
  /* What was dropped, a folder among it, to be read whole. */
  readonly folders: (entries: FileSystemEntry[]) => unknown;
}

export function createUploadDrop(deps: UploadDropDeps): void {
  const { zone, picker } = deps;
  /* The chooser's own click passes through the zone; it is not asked again. */
  zone.addEventListener('click', event => { if (event.target !== picker) picker.click(); });
  for (const type of ['dragenter', 'dragover']) zone.addEventListener(type, event => { event.preventDefault(); zone.classList.add('drag'); });
  for (const type of ['dragleave', 'drop']) zone.addEventListener(type, event => { event.preventDefault(); zone.classList.remove('drag'); });
  zone.addEventListener('drop', event => {
    const given = (event as DragEvent).dataTransfer;
    if (!given) return;
    const entries = [...(given.items || [])]
      .map(item => (item.webkitGetAsEntry ? item.webkitGetAsEntry() : null))
      .filter((entry): entry is FileSystemEntry => Boolean(entry));
    if (entries.length && entries.some(entry => entry.isDirectory)) deps.folders(entries);
    else deps.files(given.files);
  });
  picker.addEventListener('change', () => {
    if (picker.files) deps.files(picker.files);
    picker.value = '';
  });
}

/* What a card needs of the document: elements made, and the one with focus. */
export interface CardDocument {
  createElement(tag: string): HTMLElement;
  readonly activeElement: Element | null;
}

export interface UploadCardsDeps<F> {
  readonly document: CardDocument;
  /* The queue the cards are shown in, newest first. */
  readonly queue: () => HTMLElement;
  readonly size: (bytes: number) => string;
  /* The route a file of this size is sent by, with the transport it was queued with. */
  readonly route: (bytes: number, transport: string) => string;
  /* The file sent again, in turn, as it was first queued. */
  readonly again: (entry: { readonly file: F; readonly rel: string; readonly upload: UploadSettings }) => unknown;
}

export interface UploadCards<F> {
  card(file: F, settings: UploadSettings): UploadCard & { readonly item: HTMLElement };
  /* A Retry offered on a failed file's card. */
  retry(file: F, rel: string, settings: UploadSettings, card: UploadCard): void;
}

export function createUploadCards<F extends { readonly size: number }>(deps: UploadCardsDeps<F>): UploadCards<F> {
  /* Each file pressed Retry on, and the card that waits for it to be sent again. */
  const waiting = new WeakMap<F, HTMLElement>();

  function make(tag: string, className: string, text?: string): HTMLElement {
    const element = deps.document.createElement(tag);
    element.className = className;
    if (text !== undefined) element.textContent = text;
    return element;
  }

  /* Focus moved to a card, held there rather than dropped to the page. */
  function hold(item: HTMLElement): void {
    item.setAttribute('tabindex', '-1');
    item.focus({ preventScroll: true });
  }

  function card(file: F, settings: UploadSettings): UploadCard & { readonly item: HTMLElement } {
    const item = make('div', 'uq-item');
    item.setAttribute('role', 'group');
    item.setAttribute('aria-label', settings.targetPath);
    const top = make('div', 'uq-top');
    const verdict = make('span', 'uq-verdict');
    verdict.setAttribute('hidden', '');
    const route = make('span', 'uq-strategy', deps.route(file.size, settings.transport));
    route.dataset.size = String(file.size);
    route.dataset.transport = settings.transport;
    top.append(make('span', 'uq-name', settings.targetPath), make('span', 'uq-size', deps.size(file.size)), verdict, route);
    const bar = make('div', 'uq-bar');
    const fill = make('div', 'uq-fill');
    bar.append(fill);
    const status = make('div', 'uq-status', 'Comparing with repo\u2026');
    item.append(top, bar, status);
    deps.queue().prepend(item);
    const before = waiting.get(file);
    if (before) {
      waiting.delete(file);
      const held = before.contains(deps.document.activeElement);
      before.remove();
      if (held) hold(item);
    }
    return {
      item,
      fill: percent => { fill.style.width = percent + '%'; },
      say: text => { status.textContent = text; },
      verdict: (kind, text) => { verdict.removeAttribute('hidden'); verdict.textContent = text; verdict.classList.add('v-' + kind); },
      done: () => item.classList.add('done'),
      failed: text => { item.classList.add('error'); status.textContent = '\u2717 ' + text; },
      fellBack: () => item.classList.add('fell-back')
    };
  }

  function retry(file: F, rel: string, settings: UploadSettings, shown: UploadCard): void {
    const item = shown.item as HTMLElement;
    const button = make('button', 'btn btn-ghost small', 'Retry');
    button.setAttribute('type', 'button');
    button.setAttribute('aria-label', `Retry ${settings.targetPath}`);
    button.style.marginTop = '8px';
    button.addEventListener('click', () => {
      if (item.contains(deps.document.activeElement)) hold(item);
      button.remove();
      item.classList.remove('error');
      shown.fill(0);
      shown.say('Waiting to be sent again\u2026');
      waiting.set(file, item);
      deps.again({ file, rel, upload: settings });
    });
    item.append(button);
  }

  return { card, retry };
}
