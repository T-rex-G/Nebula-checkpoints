/*
 * How the page looks: light, dark, or the system's own, which follows the device and changes when it does.
 * theme-boot.js applies the stored choice before the first paint, so a reload never flashes the other theme; the
 * workspace applies it again once it runs, keeps it, and changes it (workspace-preferences.ts).
 *
 * What is kept is read back only as what it may be. Storage written by an older page, or by hand, is read past.
 */
export type Theme = 'dark' | 'light';

/* What a reader may choose: the system's theme, or one of the two whatever the system says. */
export const APPEARANCES = Object.freeze(['system', 'light', 'dark'] as const);
export type AppearanceChoice = (typeof APPEARANCES)[number];
export const APPEARANCE_LABELS: Readonly<Record<AppearanceChoice, string>> = Object.freeze({ system: 'System', light: 'Light', dark: 'Dark' });

/* The browser's own chrome, coloured as the page's ground in each theme. */
export const THEME_COLOR: Readonly<Record<Theme, string>> = Object.freeze({ dark: '#0A0A0A', light: '#F3F3F3' });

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

/* An arrow key in a radio group: one choice on (right, down) or back (left, up), or none. */
export function radioStep(key: string): -1 | 0 | 1 {
  if (key === 'ArrowRight' || key === 'ArrowDown') return 1;
  if (key === 'ArrowLeft' || key === 'ArrowUp') return -1;
  return 0;
}
