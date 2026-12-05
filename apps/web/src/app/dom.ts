/*
 * The page's elements, by selector, as its composition reaches them. `find`
 * answers an element that may be absent -- a control only one width or one
 * deployment offers; `need` one the page cannot run without, and names the
 * one missing rather than failing later on a null.
 */

export function find<E extends Element = HTMLElement>(selector: string, root: ParentNode = document): E | null {
  return root.querySelector<E>(selector);
}

export function findAll<E extends Element = HTMLElement>(selector: string, root: ParentNode = document): E[] {
  return Array.from(root.querySelectorAll<E>(selector));
}

export function need<E extends Element = HTMLElement>(selector: string, root: ParentNode = document): E {
  const element = root.querySelector<E>(selector);
  if (!element) throw new Error(`The page has no ${selector}`);
  return element;
}
