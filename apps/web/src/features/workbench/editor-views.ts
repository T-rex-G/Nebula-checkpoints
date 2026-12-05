/*
 * The views of the file open: the editor itself, a Markdown file's preview,
 * and the diff of the edits not yet saved against the file as it was
 * loaded. One is shown at a time: each button shows its view, or the
 * editor again if its view is the one shown, and the other's view is put
 * away, never left showing under or beside it. The diff's button says
 * whether the diff is shown.
 *
 * The diff shows the lines changed, each with up to two lines either side,
 * and a gap mark where lines are left out -- only there, not above a first
 * line shown that is the file's first; a file with no change says so.
 */

import { lineDiff } from './line-diff.ts';

export type EditorView = 'editor' | 'preview' | 'diff';

export interface EditorViewElements {
  readonly host: HTMLElement;
  readonly preview: HTMLElement;
  readonly previewButton: HTMLElement;
  readonly diff: HTMLElement;
  readonly diffBody: HTMLElement;
  readonly diffButton: HTMLElement;
}

export interface EditorViewsDeps {
  readonly document: { createElement(tag: string): HTMLElement };
  readonly elements: () => EditorViewElements;
  /* The file as it was loaded, and the editor's text now. */
  readonly original: () => string;
  readonly text: () => string;
  /* Markdown drawn into `host`, sanitised. */
  readonly markdown: (host: HTMLElement, source: string) => void;
  /* The editor told it is shown again, once it is laid out. */
  readonly refresh: () => void;
}

export interface EditorViews {
  togglePreview(): void;
  toggleDiff(): void;
  /* A file opened: the editor shown. */
  reset(): void;
  shown(): EditorView;
}

/* A line of the diff as it is shown: changed, kept for context, or the mark of lines left out. */
export interface EditLine { readonly kind: 'add' | 'del' | 'same' | 'gap'; readonly text: string }

const CONTEXT = 2;

/* The lines of `now` changed from `original`, each with up to two lines either side; none when nothing changed. */
export function editLines(original: string, now: string): EditLine[] {
  const lines = lineDiff(original.split('\n'), now.split('\n'));
  const keep = new Set<number>();
  lines.forEach((line, i) => { if (line[0] !== ' ') for (let k = i - CONTEXT; k <= i + CONTEXT; k += 1) keep.add(k); });
  const out: EditLine[] = [];
  /* A gap is marked only where lines are left out: none before the first line. */
  let lastShown = -1;
  lines.forEach(([tag, text], i) => {
    if (!keep.has(i)) return;
    if (i > lastShown + 1) out.push({ kind: 'gap', text: '\u00b7\u00b7\u00b7' });
    lastShown = i;
    out.push({ kind: tag === '+' ? 'add' : tag === '-' ? 'del' : 'same', text: (tag === '+' ? '+ ' : tag === '-' ? '\u2212 ' : '  ') + text });
  });
  return out;
}

export function createEditorViews(deps: EditorViewsDeps): EditorViews {
  let view: EditorView = 'editor';

  function show(next: EditorView): void {
    const { host, preview, previewButton, diff, diffButton } = deps.elements();
    const back = view !== 'editor' && next === 'editor';
    view = next;
    host.style.display = next === 'editor' ? '' : 'none';
    preview.hidden = next !== 'preview';
    diff.hidden = next !== 'diff';
    previewButton.textContent = next === 'preview' ? 'Edit' : 'Preview';
    diffButton.setAttribute('aria-pressed', String(next === 'diff'));
    if (back) deps.refresh();
  }

  function drawDiff(): void {
    const body = deps.elements().diffBody;
    body.innerHTML = '';
    const lines = editLines(deps.original(), deps.text());
    if (!lines.length) { body.innerHTML = '<span style="color:var(--muted)">No changes vs the loaded version.</span>'; return; }
    for (const line of lines) {
      const span = deps.document.createElement('span');
      span.textContent = line.text;
      if (line.kind === 'gap') span.className = 'hunk';
      else if (line.kind !== 'same') span.className = line.kind;
      body.appendChild(span);
    }
  }

  function togglePreview(): void {
    if (view === 'preview') { show('editor'); return; }
    deps.markdown(deps.elements().preview, deps.text());
    show('preview');
  }

  function toggleDiff(): void {
    if (view === 'diff') { show('editor'); return; }
    drawDiff();
    show('diff');
  }

  function reset(): void {
    view = 'editor';
    show('editor');
  }

  return { togglePreview, toggleDiff, reset, shown: () => view };
}
