'use strict';

/*
 * An editor small enough to read, with the part of CodeMirror's surface the
 * workbench's finding uses: the text and places in it, marks that can be
 * cleared, a selection, replacements -- in an operation, the changes said
 * once it ends, as CodeMirror says them -- a read-only option, and focus.
 */

function createFakeEditor(text = '', { readOnly = false } = {}) {
  let value = text;
  const marks = new Set();
  const listeners = { changes: [] };
  let depth = 0;
  let changed = false;
  const editor = {
    selection: null,
    scrolled: [],
    focused: 0,
    getValue: () => value,
    posFromIndex(index) {
      const at = Math.max(0, Math.min(index, value.length));
      const before = value.slice(0, at).split('\n');
      return { line: before.length - 1, ch: before[before.length - 1].length };
    },
    indexFromPos({ line, ch }) {
      const lines = value.split('\n');
      let index = 0;
      for (let i = 0; i < line && i < lines.length; i += 1) index += lines[i].length + 1;
      return index + Math.min(ch, (lines[line] || '').length);
    },
    markText(from, to, options) {
      const mark = { from, to, className: options.className, clear: () => marks.delete(mark) };
      marks.add(mark);
      return mark;
    },
    marks: () => [...marks].map(mark => [editor.indexFromPos(mark.from), editor.indexFromPos(mark.to), mark.className]),
    setSelection(from, to) { editor.selection = [editor.indexFromPos(from), editor.indexFromPos(to)]; },
    scrollIntoView(range, margin) { editor.scrolled.push([editor.indexFromPos(range.from), margin]); },
    replaceRange(words, from, to) {
      const start = editor.indexFromPos(from);
      const end = editor.indexFromPos(to);
      value = value.slice(0, start) + words + value.slice(end);
      changed = true;
      if (!depth) editor.flush();
    },
    operation(run) {
      depth += 1;
      try { run(); } finally { depth -= 1; }
      if (!depth) editor.flush();
    },
    flush() {
      if (!changed) return;
      changed = false;
      for (const handler of listeners.changes.slice()) handler();
    },
    somethingSelected: () => Boolean(editor.selection && editor.selection[0] !== editor.selection[1]),
    getSelection: () => (editor.selection ? value.slice(editor.selection[0], editor.selection[1]) : ''),
    getOption: name => (name === 'readOnly' ? readOnly : undefined),
    setReadOnly(on) { readOnly = on; },
    on(event, handler) { listeners[event].push(handler); },
    off(event, handler) { listeners[event] = listeners[event].filter(other => other !== handler); },
    listening: event => listeners[event].length,
    focus() { editor.focused += 1; },
    /* The reader typing: `words` put in at `index`, said as a change. */
    type(words, index) { editor.replaceRange(words, editor.posFromIndex(index), editor.posFromIndex(index)); }
  };
  return editor;
}

module.exports = { createFakeEditor };
