/*
 * The workspace's command palette (NX-6): Ctrl+K or Command+K, or the search button in the top bar. A modal dialog
 * holding a box to type in over a list of what can be opened or done (palette-model.ts ranks it); the arrow keys
 * move through the list, Enter or a press chooses, Escape closes, and focus goes back to what held it.
 *
 * The box is a combobox and the list its listbox, so the entry a reader sees marked is the one a screen reader
 * says. The page behind is inert while the dialog is open, as the browser's own modal dialog makes it.
 */
import { useEffect, useId, useMemo, useRef, useState } from 'react';
import type { KeyboardEvent as ReactKeyboardEvent, ReactElement } from 'react';

import { rankEntries } from './palette-model.ts';
import type { PaletteEntry } from './palette-model.ts';
import { PageMark } from './WorkspaceRail.tsx';
import type { PageIcon } from '../../account/workspace-routes.ts';

export interface PaletteItem extends PaletteEntry {
  readonly icon: PageIcon | null;
  run(): void;
}

export function CommandPalette({ open, items, onClose, fallback }: {
  readonly open: boolean; readonly items: readonly PaletteItem[]; readonly onClose: () => void;
  /* Where focus goes back to when what held it is no longer shown. */
  readonly fallback?: () => HTMLElement | null;
}): ReactElement {
  const dialog = useRef<HTMLDialogElement>(null);
  const input = useRef<HTMLInputElement>(null);
  const from = useRef<Element | null>(null);
  const [query, setQuery] = useState('');
  const [selected, setSelected] = useState(0);
  const listId = useId();
  const shown = useMemo(() => rankEntries(query, items), [query, items]);

  useEffect(() => {
    const node = dialog.current;
    if (!node) return;
    if (open && !node.open) {
      from.current = document.activeElement;
      setQuery('');
      setSelected(0);
      node.showModal();
      input.current?.focus();
    } else if (!open && node.open) {
      node.close();
      const held = from.current instanceof HTMLElement && from.current !== document.body && from.current.checkVisibility() ? from.current : null;
      (held ?? fallback?.())?.focus();
    }
  }, [open]);
  /* The list scrolls; the browser does not follow the active descendant, so the entry marked is brought into view. */
  useEffect(() => {
    if (open) document.getElementById(`${listId}-${selected}`)?.scrollIntoView({ block: 'nearest' });
  }, [open, selected, shown, listId]);

  const choose = (item: PaletteItem | undefined): void => {
    if (!item) return;
    onClose();
    item.run();
  };
  const key = (event: ReactKeyboardEvent<HTMLInputElement>): void => {
    if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
      event.preventDefault();
      if (!shown.length) return;
      setSelected(now => (event.key === 'ArrowDown' ? Math.min(now + 1, shown.length - 1) : Math.max(now - 1, 0)));
      return;
    }
    if (event.key === 'Enter') { event.preventDefault(); choose(shown[selected]); }
  };
  const optionId = (at: number): string => `${listId}-${at}`;

  return (
    <dialog ref={dialog} className="ws-palette" aria-label="Search the workspace" onCancel={event => { event.preventDefault(); onClose(); }}
      onClick={event => { if (event.target === dialog.current) onClose(); }}>
      <div className="ws-palette-box">
        <svg className="ws-palette-glass" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="M11 4.2a6.8 6.8 0 1 0 0 13.6 6.8 6.8 0 0 0 0-13.6zM15.9 15.9l4.4 4.4" /></svg>
        <input ref={input} className="ws-palette-input" type="text" role="combobox" aria-expanded="true" aria-controls={listId} aria-autocomplete="list"
          aria-activedescendant={shown.length ? optionId(selected) : undefined} aria-label="Go to a page or run an action" placeholder="Go to a page or run an action"
          value={query} onChange={event => { setQuery(event.target.value); setSelected(0); }} onKeyDown={key} autoComplete="off" spellCheck={false} />
        <kbd className="ws-kbd">Esc</kbd>
      </div>
      <ul className="ws-palette-list" id={listId} role="listbox" aria-label="Results">
        {shown.length ? shown.map((item, at) => (
          <li key={item.id} id={optionId(at)} role="option" aria-selected={at === selected} className="ws-palette-option"
            onPointerMove={() => setSelected(at)} onClick={() => choose(item)}>
            {item.icon ? <PageMark icon={item.icon} className="ws-palette-icon" /> : <span className="ws-palette-icon" aria-hidden="true" />}
            <span className="ws-palette-label">{item.label}</span>
            <span className="ws-palette-hint">{item.hint}</span>
          </li>
        )) : <li role="option" aria-selected="false" aria-disabled="true" className="ws-palette-option ws-palette-none">Nothing matches “{query}”</li>}
      </ul>
      <p className="ws-palette-foot" aria-hidden="true"><kbd className="ws-kbd">↑</kbd><kbd className="ws-kbd">↓</kbd> to move · <kbd className="ws-kbd">Enter</kbd> to open</p>
    </dialog>
  );
}
