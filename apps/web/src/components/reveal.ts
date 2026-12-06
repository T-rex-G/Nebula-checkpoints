/*
 * A detail opened under its row -- a pull request's, an issue's, a workflow
 * run's jobs -- brought into view. Its head is what the reader needs first:
 * a detail taller than most of the screen starts at its top, a shorter one
 * just comes into view, smoothly unless the page's motion is off.
 *
 * Where a smooth scroll ends is not where it was aimed, though. What arrives
 * while it moves -- the detail drawn over its placeholder, its comments read
 * after it -- and the browser keeping what it shows in place as content
 * grows can carry it past the head; and on a busy page a smooth scroll can
 * start late, after a quiet spell, and undo a correction made before it. So
 * each time the scrolling has been quiet for a moment the head is looked at:
 * out of view, it is brought to the top at once and looked at again after
 * the next quiet spell; in view, the watch is over. It is over too when the
 * reader takes the scroll in hand, and after LONGEST_MS, with a last look. A
 * reveal asked for again replaces the one before it, so only the latest
 * measure of the detail is acted on.
 */

/* What a reveal needs of the page. */
export interface RevealDeps {
  readonly frame: (run: () => void) => number;
  readonly cancelFrame: (handle: number) => void;
  readonly later: (run: () => void, ms: number) => number;
  readonly cancelLater: (handle: number) => void;
  /* A listener on the whole page, in the capture phase; answers a way to remove it. */
  readonly listen: (type: string, handler: () => void) => () => void;
  readonly smooth: () => boolean;
  readonly viewportHeight: () => number;
  /* Whether an element scrolls what it holds, and so cuts off what lies outside it. */
  readonly scrolls: (el: Element) => boolean;
}

/* A detail taller than this share of the screen starts at its top. */
export const TALL = 0.6;
/* Scrolling has stopped when nothing has scrolled for this long. */
export const QUIET_MS = 160;
/* However long it goes on, the reveal stops waiting after this. */
export const LONGEST_MS = 3000;
/* What a reader does to take the scroll in hand. */
export const TAKEN = Object.freeze(['wheel', 'touchstart', 'pointerdown', 'keydown']);

interface Box { top: number; bottom: number }
const boxOf = (el: Element): Box => { const r = el.getBoundingClientRect(); return { top: r.top, bottom: r.bottom }; };

/* Whether the whole of `el` can be seen: inside the screen and inside every ancestor that scrolls. */
export function wholeInView(el: Element, deps: Pick<RevealDeps, 'viewportHeight' | 'scrolls'>): boolean {
  const own = boxOf(el);
  if (own.top < 0 || own.bottom > deps.viewportHeight()) return false;
  for (let up = el.parentElement; up; up = up.parentElement) {
    if (!deps.scrolls(up)) continue;
    const port = boxOf(up);
    if (own.top < port.top || own.bottom > port.bottom) return false;
  }
  return true;
}

export interface Reveal {
  (box: HTMLElement): void;
}

export function createReveal(deps: RevealDeps): Reveal {
  let pending: (() => void) | null = null;

  /*
   * Looks, each time the scrolling has been quiet for a moment, until a look
   * finds nothing to do (`look` answers whether it corrected anything), the
   * reader takes the scroll in hand, or LONGEST_MS has passed, with a last
   * look; answers a way to stop watching.
   */
  function watch(look: () => boolean): () => void {
    const stops: Array<() => void> = [];
    let quiet = 0;
    /* Lets go of every timer and listener of the watch; letting go twice is letting go once. */
    function release(): void {
      deps.cancelLater(quiet);
      deps.cancelLater(longest);
      for (const stop of stops.splice(0)) stop();
    }
    const hush = (): void => { deps.cancelLater(quiet); quiet = deps.later(settle, QUIET_MS); };
    function settle(): void {
      if (look()) hush();
      else release();
    }
    const longest = deps.later(() => { release(); look(); }, LONGEST_MS);
    stops.push(deps.listen('scroll', hush));
    for (const type of TAKEN) stops.push(deps.listen(type, release));
    hush();
    return release;
  }

  return function reveal(box: HTMLElement): void {
    if (pending) pending();
    let stopWatching = (): void => {};
    const handle = deps.frame(() => {
      const tall = box.getBoundingClientRect().height > deps.viewportHeight() * TALL;
      box.scrollIntoView({ behavior: deps.smooth() ? 'smooth' : 'auto', block: tall ? 'start' : 'nearest' });
      stopWatching = watch(() => {
        if (!box.isConnected || box.hidden) return false;
        const head = box.querySelector('.detail-head') || box.firstElementChild || box;
        if (wholeInView(head, deps)) return false;
        box.scrollIntoView({ behavior: 'auto', block: 'start' });
        return true;
      });
    });
    pending = () => { deps.cancelFrame(handle); stopWatching(); };
  };
}
