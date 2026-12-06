/*
 * The page's elements, by selector, as its composition reaches them. `find`
 * answers an element that may be absent -- a control only one width or one
 * deployment offers; `need` one the page cannot run without, and names the
 * one missing rather than failing later on a null. Each is an HTML element
 * unless the call names another kind; what the result is handed to never
 * decides it.
 *
 * And what the controllers hand back, said for what it is: the controllers
 * name what they are given as loosely as they can use it, so the composition
 * narrows it at the one place it meets the page.
 */

export function find<E extends Element = HTMLElement>(selector: string, root: ParentNode = document): NoInfer<E> | null {
  return root.querySelector<E>(selector);
}

export function findAll<E extends Element = HTMLElement>(selector: string, root: ParentNode = document): NoInfer<E>[] {
  return Array.from(root.querySelectorAll<E>(selector));
}

export function need<E extends Element = HTMLElement>(selector: string, root: ParentNode = document): NoInfer<E> {
  const element = root.querySelector<E>(selector);
  if (!element) throw new Error(`The page has no ${selector}`);
  return element;
}

/* An element of the page, or null: a layer, a panel or a root a controller hands back. */
export function element(value: unknown): HTMLElement | null {
  return value instanceof HTMLElement ? value : null;
}

/*
 * Where a press or a key landed, when it landed on an element, which the
 * controls ask for the one around it. An icon's drawing inside a button is
 * an element too, so this is any element, not only an HTML one.
 */
export function pressed(target: EventTarget | null): Element | null {
  return target instanceof Element ? target : null;
}

/* Whether a node is still part of the page: one a later answer would draw into. */
export function attached(node: unknown): boolean {
  return node instanceof Node && document.contains(node);
}

/*
 * The editor, as the composition reaches it: its options set and drawn again,
 * its cursor placed and brought into view, and focus given to it. Each is
 * asked of the value before it is called one; null with no editor made.
 */
export interface Editor {
  setOption(name: string, value: unknown): void;
  refresh(): void;
  setCursor(at: unknown): void;
  scrollIntoView(at: unknown, margin: number): void;
  focus(): void;
}
const EDITOR_METHODS = ['setOption', 'refresh', 'setCursor', 'scrollIntoView', 'focus'] as const;
export function editor(value: unknown): Editor | null {
  return isEditor(value) ? value : null;
}
function isEditor(value: unknown): value is Editor {
  const candidate = record(value);
  return !!candidate && EDITOR_METHODS.every(name => typeof candidate[name] === 'function');
}

/* A record the page keeps -- who is signed in, the editor -- read field by field; null for anything else. */
export function record(value: unknown): Readonly<Record<string, unknown>> | null {
  return isRecord(value) ? value : null;
}
function isRecord(value: unknown): value is Readonly<Record<string, unknown>> {
  return typeof value === 'object' && value !== null;
}
