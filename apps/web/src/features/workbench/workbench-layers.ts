/*
 * The layers laid over the workbench and the page's own keys.
 *
 * A layer -- the sheet of more actions, and on a phone the file drawer --
 * opens from the phone's bar, takes focus as it opens, keeps Tab inside it
 * while it is open, and gives focus back to what opened it as it closes,
 * unless the reader has gone somewhere on purpose.
 *
 * The keys the page answers wherever focus is: Ctrl+K, Ctrl+F and Ctrl+S, Tab
 * inside an open dialog or layer, and Escape, which closes the top layer and
 * nothing beneath it.
 */

export interface Focusable {
  focus(options?: { preventScroll?: boolean }): void;
}
interface Returnable extends Focusable {
  readonly isConnected: boolean;
}

/* A tab stop of a layer: shown, not disabled, and laid out. */
export function visibleStop(element: HTMLElement): boolean {
  const disabled = 'disabled' in element && element.disabled === true;
  return !element.hidden && !disabled && element.getClientRects().length > 0;
}

/* How a layer keeps and gives back focus: lost when on nothing, the page's body or inside it; given back to what can take it. */
export function focusWithin(layer: () => Element): Pick<LayerDeps['ui'], 'active' | 'strayed' | 'returnable'> {
  return {
    active: () => document.activeElement,
    strayed: active => !active || active === document.body || layer().contains(active instanceof Node ? active : null),
    returnable: (element): element is HTMLElement | SVGElement => element instanceof HTMLElement || element instanceof SVGElement
  };
}

export interface LayerDeps {
  /* Whether the layer is a layer here at all: the file drawer is one only on a phone. */
  readonly applies: () => boolean;
  readonly ui: {
    isOpen(): boolean;
    open(): void;
    close(): void;
    /* Where focus goes as it opens. */
    first(): Focusable | null;
    /* The layer's tab stops, in order. */
    stops(): readonly Focusable[];
    active(): unknown;
    /* Whether focus is lost: on nothing, the page's body, or inside the layer. */
    strayed(active: unknown): boolean;
    returnable(element: unknown): element is Returnable;
  };
}

export interface Layer {
  open(): void;
  close(): void;
  isOpen(): boolean;
  /* Tab pressed while open: true when the layer kept focus inside. */
  tab(shift: boolean): boolean;
}

export function createLayer(deps: LayerDeps): Layer {
  let returnFocus: unknown = null;

  function open(): void {
    if (!deps.applies()) return;
    /* Opened again while open, it keeps the place it came from. */
    if (!deps.ui.isOpen()) returnFocus = deps.ui.active();
    deps.ui.open();
    const first = deps.ui.first();
    /* Without preventScroll the browser scrolls the focused entry into view while the layer is still moving in. */
    if (first) first.focus({ preventScroll: true });
  }

  function close(): void {
    if (!deps.applies()) return;
    const strayed = deps.ui.strayed(deps.ui.active());
    deps.ui.close();
    const restore = returnFocus;
    returnFocus = null;
    if (strayed && deps.ui.returnable(restore) && restore.isConnected) restore.focus();
  }

  /* A layer that is not one here is never open: on a desk the file drawer is the page's own column. */
  function isOpen(): boolean {
    return deps.applies() && deps.ui.isOpen();
  }

  function tab(shift: boolean): boolean {
    if (!isOpen()) return false;
    return keepTab(deps.ui.stops(), deps.ui.active(), shift);
  }

  return { open, close, isOpen, tab };
}

/* Tab at either end of a layer's stops goes round to the other end: true when it did. */
export function keepTab(stops: readonly Focusable[], active: unknown, shift: boolean): boolean {
  if (!stops.length) return false;
  const first = stops[0];
  const last = stops[stops.length - 1];
  if (shift && active === first && last) {
    last.focus();
    return true;
  }
  if (!shift && active === last && first) {
    first.focus();
    return true;
  }
  return false;
}

export interface KeyPress {
  readonly key: string;
  readonly ctrlKey: boolean;
  readonly metaKey: boolean;
  readonly shiftKey: boolean;
}

export interface PageKeysDeps {
  readonly screen: () => string;
  readonly dialog: { isOpen(): boolean; tab(shift: boolean): boolean; close(): void };
  /* The layers, top first: the first open one is the one Escape closes, and whose Tab is kept, and nothing beneath it. */
  readonly layers: readonly { isOpen(): boolean; close(): void; tab?(shift: boolean): boolean }[];
  /* Closed by Escape when no layer is open. */
  readonly last: () => void;
  readonly toRepositories: () => void;
  readonly openPalette: () => void;
  /* A file open for editing, as text, and the editor the section shown. */
  readonly editing: () => boolean;
  readonly editorShown: () => boolean;
  readonly find: () => void;
  readonly stage: () => void;
}

export function createPageKeys(deps: PageKeysDeps): { press(event: KeyPress): boolean } {
  /* A key the page answers: true when its default is to be stopped. */
  function press(event: KeyPress): boolean {
    const command = event.ctrlKey || event.metaKey;
    const key = event.key.toLowerCase();
    if (event.key === 'Tab') {
      if (deps.dialog.isOpen()) return deps.dialog.tab(event.shiftKey);
      /* The top open layer's, and only its: one that answers Tab itself, as the palette does, leaves the layers beneath alone. */
      const top = deps.layers.find(layer => layer.isOpen());
      return top && top.tab ? top.tab(event.shiftKey) : false;
    }
    if (command && key === 'k') {
      /* Not away from an open confirmation or Settings dialog. */
      if (deps.dialog.isOpen()) return false;
      if (deps.screen() === 'overview') { deps.toRepositories(); return true; }
      if (deps.screen() === 'work') { deps.openPalette(); return true; }
      return false;
    }
    if (command && key === 'f' && deps.screen() === 'work' && deps.editing() && deps.editorShown()) {
      deps.find();
      return true;
    }
    if (command && key === 's' && deps.screen() === 'work' && deps.editing()) {
      deps.stage();
      return true;
    }
    if (event.key === 'Escape') {
      /* The dialog is drawn above every layer, so it is the top one whenever it is open. */
      if (deps.dialog.isOpen()) { deps.dialog.close(); return false; }
      const top = deps.layers.find(layer => layer.isOpen());
      if (top) top.close();
      else deps.last();
      return false;
    }
    return false;
  }
  return { press };
}
