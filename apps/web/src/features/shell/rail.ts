/*
 * The rail, as what it decides: the title an entry has where its name is not shown, and what a drag on the drawer
 * means. No DOM here.
 */

/* What a pointer is told about an entry on a rail narrowed to marks; nothing when the rail shows its names. */
export function entryTitle(name: string, sub: string, collapsed: boolean): string | null {
  if (!collapsed) return null;
  return sub ? `${name} — ${sub}` : name;
}

/*
 * A drag on the drawer. Past eight pixels it is decided: horizontal moves the
 * drawer with the finger (only ever to the left), vertical is the list
 * scrolling and is left alone. Let go past a third of the drawer's width, or
 * with a flick faster than half a pixel a millisecond over more than 24
 * pixels, and it closes; otherwise it springs back.
 */
export const DRAG_DECIDES = 8;
export function dragAxis(dx: number, dy: number, decided: boolean | null): boolean | null {
  if (decided !== null) return decided;
  return Math.abs(dx) > DRAG_DECIDES || Math.abs(dy) > DRAG_DECIDES ? Math.abs(dx) > Math.abs(dy) : null;
}
export const dragOffset = (dx: number): number => Math.min(0, dx);
export function dragCloses(dx: number, elapsedMs: number, width: number): boolean {
  const fast = Math.abs(dx) / Math.max(1, elapsedMs) > 0.5;
  return -dx > width / 3 || (fast && dx < -24);
}
