/*
 * How the page looks: its appearance, motion, and how the editor writes.
 *
 * One design system, Obsidian, in two themes. The appearance a reader
 * chooses is light, dark, or the system's own: with the system's, the theme
 * follows the device and changes when it does. theme-boot.js applies the
 * stored choice before the first paint, so a reload never flashes the other
 * theme; this applies it again once the page runs, keeps it, and changes it.
 *
 * A change of theme is revealed rather than cut: the new one grows as a
 * circle from the control that asked for it, drawn by the browser's own view
 * transition on the compositor. Without the API, with motion off, or while a
 * layer is still leaving, the change is simply made.
 *
 * What is kept is read back only as what it may be: an appearance that is
 * one of the three, a size that is a number the editor can show, a theme and
 * a font the editor offers. Storage written by an older page, or by hand, is
 * read past, not applied -- a design preset an older page kept among them.
 */
import type { EditorSettings } from '../../platform/page-state.ts';

export type Theme = 'dark' | 'light';

/* What a reader may choose: the system's theme, or one of the two whatever the system says. */
export const APPEARANCES = Object.freeze(['system', 'light', 'dark'] as const);
export type AppearanceChoice = (typeof APPEARANCES)[number];
export const APPEARANCE_LABELS: Readonly<Record<AppearanceChoice, string>> = Object.freeze({ system: 'System', light: 'Light', dark: 'Dark' });

/* The browser's own chrome, coloured as the page's ground in each theme. */
export const THEME_COLOR: Readonly<Record<Theme, string>> = Object.freeze({ dark: '#0A0A0A', light: '#F3F3F3' });

/* The editor's colour themes, as [CodeMirror name, what the reader is shown]. */
export const EDITOR_THEMES: readonly (readonly [string, string])[] = Object.freeze([
  ['material-ocean', 'Material Ocean'], ['dracula', 'Dracula'], ['monokai', 'Monokai'],
  ['nord', 'Nord'], ['ayu-mirage', 'Ayu Mirage'], ['base16-light', 'Base16 Light'], ['eclipse', 'Eclipse (light)']
] as const);
/*
 * Source Code Pro is not offered: its served subsets would carry its Reserved Font Name (test/licence-notices.test.js).
 * IBM Plex Mono is not offered either: it is no longer distributed. A kept choice of either falls back to the default.
 */
export const EDITOR_FONTS: readonly string[] = Object.freeze(['DM Mono', 'JetBrains Mono', 'Fira Code']);

/* The sizes the editor's text may take, in pixels: the settings' slider's own range. */
export const FONT_SIZES = Object.freeze({ min: 11, max: 20 });

export const isAppearance = (value: unknown): value is AppearanceChoice => value === 'system' || value === 'light' || value === 'dark';

/* The appearance kept in storage, read as only what it may be: anything else is the system's. */
export function appearanceFrom(stored: unknown): AppearanceChoice {
  return stored === 'light' || stored === 'dark' ? stored : 'system';
}

/* The theme an appearance comes to on this device. */
export function resolveTheme(choice: AppearanceChoice, systemPrefersLight: boolean): Theme {
  if (choice === 'system') return systemPrefersLight ? 'light' : 'dark';
  return choice;
}

/* The browser chrome's colour for a theme; anything not light is dark. */
export function themeColor(theme: unknown): string {
  return THEME_COLOR[theme === 'light' ? 'light' : 'dark'];
}

/* The theme a press of the toggle turns to. */
export function nextTheme(current: unknown): Theme {
  return current === 'dark' ? 'light' : 'dark';
}

/*
 * The settings kept in storage, read as only what they may be: each a field
 * of the right kind and range, the rest left as it is. Nothing kept, and a
 * reader who asked their system for less motion, starts with motion off.
 */
export function settingsFrom(stored: unknown, reducedMotion: boolean): Partial<EditorSettings> {
  if (stored === null || stored === undefined) return reducedMotion ? { motion: false } : {};
  if (typeof stored !== 'object') return {};
  const read: Partial<EditorSettings> = {};
  const value = (name: keyof EditorSettings): unknown => Reflect.get(stored, name);
  const size = value('fontSize');
  if (typeof size === 'number' && Number.isFinite(size) && size >= FONT_SIZES.min && size <= FONT_SIZES.max) read.fontSize = size;
  for (const name of ['wrap', 'motion'] as const) {
    const flag = value(name);
    if (typeof flag === 'boolean') read[name] = flag;
  }
  const theme = value('editorTheme');
  if (typeof theme === 'string' && EDITOR_THEMES.some(([id]) => id === theme)) read.editorTheme = theme;
  const font = value('editorFont');
  if (typeof font === 'string' && EDITOR_FONTS.includes(font)) read.editorFont = font;
  return read;
}

/* Where a revealed change grows from, and how far it must grow to cover the screen. */
export function revealCircle(box: { readonly left: number; readonly top: number; readonly width: number; readonly height: number } | null, width: number, height: number): { readonly x: number; readonly y: number; readonly radius: number } {
  const x = box ? box.left + box.width / 2 : width / 2;
  const y = box ? box.top + box.height / 2 : height / 2;
  return { x, y, radius: Math.hypot(Math.max(x, width - x), Math.max(y, height - y)) };
}

/* An arrow key in a radio group, stepped as every radio group on the page steps (components/segments.ts). */
export { radioStep } from '../../components/segments.ts';
