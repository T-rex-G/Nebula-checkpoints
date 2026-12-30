/*
 * What the workspace keeps in this browser for the person (NX-6): the appearance, the motion switch and whether the
 * rail is narrowed to its marks. Each is kept under the key that the earlier product had for it -- nv_theme and
 * nv_settings, which theme-boot.js applies before the first paint, and nv_rail_collapsed -- so a choice made there
 * still holds, and one made here holds after a reload. No DOM here: the store and the root are given.
 *
 * What is kept is read back only as what it may be (appearance.ts). Motion is one field of nv_settings, which may still
 * hold the earlier product's other settings: it is written into what is there, never over it.
 */
import { appearanceFrom, resolveTheme, themeColor } from './appearance.ts';
import type { AppearanceChoice } from './appearance.ts';

export const THEME_KEY = 'nv_theme';
export const SETTINGS_KEY = 'nv_settings';
export const RAIL_KEY = 'nv_rail_collapsed';
/* Every key this file writes, for the privacy page to name and to remove. */
export const PREFERENCE_KEYS: readonly string[] = Object.freeze([THEME_KEY, SETTINGS_KEY, RAIL_KEY]);

export interface Store {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
}

export interface Preferences {
  readonly appearance: AppearanceChoice;
  /* The product's own motion switch; null when none was chosen, so the system's wish decides. */
  readonly motion: boolean | null;
  readonly railCollapsed: boolean;
}

const isRecord = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value);

function settingsOf(store: Store | null): Record<string, unknown> {
  try {
    const parsed: unknown = JSON.parse(store?.getItem(SETTINGS_KEY) ?? 'null');
    return isRecord(parsed) ? parsed : {};
  } catch {
    return {};
  }
}

/* What is kept, as only what it may be; a store that cannot be read keeps nothing. */
export function readPreferences(store: Store | null): Preferences {
  const read = (key: string): string | null => { try { return store?.getItem(key) ?? null; } catch { return null; } };
  const motion = settingsOf(store).motion;
  return { appearance: appearanceFrom(read(THEME_KEY)), motion: typeof motion === 'boolean' ? motion : null, railCollapsed: read(RAIL_KEY) === '1' };
}

/* Each writer reports whether the store took it: a choice the browser will not keep is still made for this page. */
function attempt(run: () => void): boolean {
  try { run(); return true; } catch { return false; }
}

/* The system's appearance is the absence of a choice, as theme-boot.js reads it. */
export const keepAppearance = (store: Store | null, choice: AppearanceChoice): boolean =>
  Boolean(store) && attempt(() => (choice === 'system' ? store?.removeItem(THEME_KEY) : store?.setItem(THEME_KEY, choice)));

/* The motion switch, or null to give it back to the device: the field taken out, every other field of nv_settings left as it is. */
export function keepMotion(store: Store | null, on: boolean | null): boolean {
  if (!store) return false;
  const { motion: _was, ...rest } = settingsOf(store);
  return attempt(() => store.setItem(SETTINGS_KEY, JSON.stringify(on === null ? rest : { ...rest, motion: on })));
}

export const keepRail = (store: Store | null, collapsed: boolean): boolean =>
  Boolean(store) && attempt(() => store?.setItem(RAIL_KEY, collapsed ? '1' : '0'));

/* Forget every preference this file keeps; the page goes back to the system's appearance and motion. */
export const forgetPreferences = (store: Store | null): boolean =>
  Boolean(store) && attempt(() => PREFERENCE_KEYS.forEach(key => store?.removeItem(key)));

export interface Dressing {
  readonly theme: 'dark' | 'light';
  readonly appearance: AppearanceChoice;
  /* data-motion on the root: 'on' or 'off' as chosen, null to leave it to the system. */
  readonly motion: 'on' | 'off' | null;
  /* The browser chrome's colour. */
  readonly color: string;
}

function motionWord(motion: boolean | null): 'on' | 'off' | null {
  if (motion === null) return null;
  return motion ? 'on' : 'off';
}

/* How the document is dressed for the preferences, as theme-boot.js dresses it before the first paint. */
export function dressing(preferences: Preferences, systemPrefersLight: boolean): Dressing {
  const theme = resolveTheme(preferences.appearance, systemPrefersLight);
  return { theme, appearance: preferences.appearance, motion: motionWord(preferences.motion), color: themeColor(theme) };
}
