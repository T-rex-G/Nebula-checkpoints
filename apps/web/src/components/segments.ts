/*
 * A segmented control: one choice of a few, drawn as a row of buttons and
 * exposed as a radio group (`.seg[role="radiogroup"]` of `.seg-btn[role="radio"]`).
 *
 * The choice made is marked and checked. And a radio group is used by
 * keyboard as one stop: Tab reaches the choice made and leaves the group,
 * and the arrow keys move to the next choice that can be made and make it,
 * round from the last to the first. Each choice used to be a stop of its
 * own, and the arrows did nothing -- the group a screen reader announced as
 * radio buttons answered none of the keys it promised. A choice the
 * deployment withholds is passed over; a group withheld whole is left as
 * it is, its refusal still said when a choice is pressed.
 *
 * The document is handed in, so the same code runs on the page and under a
 * test.
 */

/* An arrow key in a radio group: one choice on (right, down) or back (left, up), or none. */
export function radioStep(key: string): -1 | 0 | 1 {
  if (key === 'ArrowRight' || key === 'ArrowDown') return 1;
  if (key === 'ArrowLeft' || key === 'ArrowUp') return -1;
  return 0;
}

/* The parts of a choice this reads and writes. */
export interface SegmentChoice {
  readonly dataset: { readonly [name: string]: string | undefined };
  readonly classList: { toggle(name: string, on: boolean): unknown };
  readonly parentElement: SegmentChoice | null;
  tabIndex: number;
  setAttribute(name: string, value: string): void;
  getAttribute(name: string): string | null;
  closest(selector: string): unknown;
  focus(): void;
  click(): void;
}

/* The parts of a group this reads. */
export interface SegmentGroup {
  querySelectorAll(selector: string): ArrayLike<SegmentChoice>;
}

const CHOICE = '.seg-btn';

/* Whether the deployment withholds this choice, or the group it is in. */
function withheld(choice: SegmentChoice | null): boolean {
  for (let node = choice; node; node = node.parentElement) {
    if (node.dataset && node.dataset.capabilityBlocked === 'true') return true;
  }
  return false;
}

/*
 * Marks the choice `isChosen` picks as made, and only it: checked, and the
 * group's one stop for Tab. With none picked, the first is the stop, so the
 * group can still be reached.
 */
export function selectSegment(group: SegmentGroup | null, isChosen: (choice: SegmentChoice, index: number) => boolean): void {
  if (!group) return;
  const choices = Array.from(group.querySelectorAll(CHOICE));
  const chosen = choices.map((choice, index) => Boolean(isChosen(choice, index)));
  const stop = chosen.includes(true) ? chosen.indexOf(true) : 0;
  choices.forEach((choice, index) => {
    choice.classList.toggle('active', chosen[index] === true);
    choice.setAttribute('aria-checked', String(chosen[index] === true));
    choice.tabIndex = index === stop ? 0 : -1;
  });
}

/* Makes the group's checked choice its one stop for Tab, as the page first draws it. */
export function settleSegment(group: SegmentGroup | null): void {
  selectSegment(group, choice => choice.getAttribute('aria-checked') === 'true');
}

/*
 * An arrow key pressed on a choice: the next choice that can be made, on or
 * back and round, is given focus and pressed, so the group's own handler
 * makes it. True when the key was the group's.
 */
export function segmentKey(target: unknown, key: string): boolean {
  const step = radioStep(key);
  if (!step || !target || typeof (target as { closest?: unknown }).closest !== 'function') return false;
  const choice = (target as SegmentChoice).closest(CHOICE) as SegmentChoice | null;
  const group = choice ? choice.closest('.seg[role="radiogroup"]') as SegmentGroup | null : null;
  if (!choice || !group) return false;
  const choices = Array.from(group.querySelectorAll(CHOICE));
  let index = choices.indexOf(choice);
  for (let tried = 0; tried < choices.length; tried += 1) {
    index = (index + step + choices.length) % choices.length;
    const next = choices[index];
    if (next && !withheld(next)) {
      if (next !== choice) {
        next.focus();
        next.click();
      }
      return true;
    }
  }
  return true;
}

/* The arrow keys answered for every segmented control in the document, now and drawn later. */
export function installSegmentKeys(doc: { addEventListener(type: 'keydown', run: (event: KeyboardEvent) => void): void }): void {
  doc.addEventListener('keydown', event => {
    if (event.altKey || event.ctrlKey || event.metaKey) return;
    if (segmentKey(event.target, event.key)) event.preventDefault();
  });
}
