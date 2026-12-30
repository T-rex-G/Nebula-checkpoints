/*
 * How a reader laid out Neural's workbench last, kept in this browser: whether as a map, a list or a timeline, and how
 * wide the details are. No DOM here: the store is given.
 *
 * It is one field of the settings that the workspace keeps already (workspace-preferences.ts), so the privacy page names
 * it and forgets it with them. Nothing of what was looked at is kept: that is in the address alone.
 */
import { SETTINGS_KEY } from '../shell/workspace-preferences.ts';
import type { Store } from '../shell/workspace-preferences.ts';
import { clamp } from './map-geometry.ts';
import { VIEWS } from './neural-address.ts';
import type { View } from './neural-address.ts';

/* How wide the details may be, and how wide they are until somebody drags them. */
const NARROW = 300;
const WIDE = 560;
const USUAL = 360;
export const SIDE = Object.freeze({ least: NARROW, most: WIDE, usual: USUAL });

export interface Kept { readonly view: View | null; readonly side: number }
const FIELD = 'neural';
const isRecord = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value);
function settingsIn(store: Store | null): Record<string, unknown> {
  try {
    const parsed: unknown = JSON.parse(store?.getItem(SETTINGS_KEY) ?? 'null');
    return isRecord(parsed) ? parsed : {};
  } catch {
    return {};
  }
}
/* What is kept, as only what it may be. */
export function readKept(store: Store | null): Kept {
  const field = settingsIn(store)[FIELD], { view, side } = isRecord(field) ? field : {};
  return { view: VIEWS.find(one => one === view) ?? null, side: typeof side === 'number' && Number.isFinite(side) ? clamp(Math.round(side), SIDE.least, SIDE.most) : SIDE.usual };
}
/* Written into what is there, never over it; a browser that keeps nothing goes on without. */
export function keepLayout(store: Store | null, next: Partial<Kept>): void {
  try { store?.setItem(SETTINGS_KEY, JSON.stringify({ ...settingsIn(store), [FIELD]: { ...readKept(store), ...next } })); } catch { /* As said above. */ }
}
