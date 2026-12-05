/*
 * A commit's, a pull request's or a comparison's changed files, as the page
 * shows them: each file's name, the lines it adds and removes and its
 * status, and its patch line by line -- added, removed and each hunk's
 * header marked, and a line removed and the line that replaced it marked
 * where the two differ.
 *
 * Everything the provider sent is set as text: a file name, a status or a
 * patch line carrying markup is shown, never run. The document is handed
 * in, so the same code runs on the page and under a test.
 */

import { escapeHtml } from '../platform/html.ts';
import { field, items } from '../platform/values.ts';

/* The parts of the document this writes with. */
export interface DiffDocument {
  createElement(tag: string): HTMLElement;
}

/*
 * The span of a changed line's text that differs from the line it pairs
 * with: the start, and the end in each, with what both share before and
 * after left out.
 */
export function changedSpan(removed: string, added: string): { readonly start: number; readonly removedEnd: number; readonly addedEnd: number } {
  let start = 0;
  while (start < removed.length && start < added.length && removed[start] === added[start]) start += 1;
  let removedEnd = removed.length;
  let addedEnd = added.length;
  while (removedEnd > start && addedEnd > start && removed[removedEnd - 1] === added[addedEnd - 1]) {
    removedEnd -= 1;
    addedEnd -= 1;
  }
  return { start, removedEnd, addedEnd };
}

/* One side of a changed pair: its sign, what it shares, the part that differs marked, and the rest. */
function pairedLine(doc: DiffDocument, kind: 'del' | 'add', sign: string, text: string, start: number, end: number): HTMLElement {
  const line = doc.createElement('span');
  line.className = kind;
  line.append(sign + text.slice(0, start));
  const mark = doc.createElement('mark');
  mark.textContent = text.slice(start, end);
  line.appendChild(mark);
  line.append(text.slice(end));
  return line;
}

/* A patch's lines, into `box`. */
function writePatch(doc: DiffDocument, box: HTMLElement, patch: string): void {
  const lines = patch.split('\n');
  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index] ?? '';
    const next = lines[index + 1];
    if (line.startsWith('-') && next !== undefined && next.startsWith('+')) {
      const removed = line.slice(1);
      const added = next.slice(1);
      const span = changedSpan(removed, added);
      box.appendChild(pairedLine(doc, 'del', '-', removed, span.start, span.removedEnd));
      box.appendChild(pairedLine(doc, 'add', '+', added, span.start, span.addedEnd));
      index += 1;
      continue;
    }
    const plain = doc.createElement('span');
    plain.textContent = line;
    if (line.startsWith('+')) plain.className = 'add';
    else if (line.startsWith('-')) plain.className = 'del';
    else if (line.startsWith('@@')) plain.className = 'hunk';
    box.appendChild(plain);
  }
}

/* Each changed file of `files`, appended to `host`. */
export function renderDiffFiles(doc: DiffDocument, host: HTMLElement, files: unknown): void {
  for (const file of items(files)) {
    const patch = field(file, 'patch');
    const card = doc.createElement('div');
    card.className = 'diff-file';
    card.innerHTML = `
      <div class="diff-file-head mono">
        <span></span>
        <span class="diff-adds">+${Number(field(file, 'additions')) || 0}</span><span class="diff-dels">\u2212${Number(field(file, 'deletions')) || 0}</span>
        <span style="margin-left:auto;color:var(--muted)">${escapeHtml(field(file, 'status'))}</span>
      </div>
      ${patch ? '<div class="diff-patch mono"></div>' : ''}`;
    const name = card.querySelector('.diff-file-head span');
    const filename = field(file, 'filename');
    if (name) name.textContent = filename == null ? '' : String(filename);
    const box = patch ? card.querySelector<HTMLElement>('.diff-patch') : null;
    if (box) writePatch(doc, box, String(patch));
    host.appendChild(card);
  }
}
