/*
 * The page's look, applied: the stored choices read back, the document
 * dressed in them, a change revealed from the control that asked for it, and
 * the choices kept. What each choice may be is appearance.ts's; this is
 * where they meet the document.
 */
import type { EditorSettings } from '../../platform/page-state.ts';
import { appearanceFrom, isAppearance, nextTheme, radioStep, resolveTheme, revealCircle, settingsFrom, themeColor, type AppearanceChoice, type Theme } from './appearance.ts';
import { field } from '../../platform/values.ts';

interface Box {
  readonly left: number;
  readonly top: number;
  readonly width: number;
  readonly height: number;
}

interface Choice {
  readonly dataset: { readonly appearanceChoice?: string };
  setAttribute(name: string, value: string): void;
  tabIndex: number;
  focus?(): void;
  getBoundingClientRect?(): Box;
}

interface ViewTransition {
  readonly ready: Promise<unknown>;
  readonly finished: Promise<unknown>;
}

export interface AppearanceDeps {
  readonly root: {
    readonly dataset: { theme?: string; appearance?: string; motion?: string };
    readonly style: { setProperty(name: string, value: string): void };
    readonly classList: { add(name: string): void; remove(name: string): void };
    animate?(keyframes: unknown, options: unknown): unknown;
  };
  /* The browser chrome's colour, where the page sets one. */
  readonly themeMeta: () => { content: string } | null;
  /* The appearance choices showing, wherever they are drawn. */
  readonly appearanceChoices: () => readonly Choice[];
  /* Whether the device asks for a light theme, and a call whenever that changes. */
  readonly systemPrefersLight: () => boolean;
  readonly onSystemThemeChange: (listener: () => void) => void;
  readonly themeSwitches: () => readonly { setAttribute(name: string, value: string): void }[];
  /* The logo's animated drawings, paused with motion. */
  readonly logos: () => readonly { pauseAnimations(): void; unpauseAnimations(): void }[];
  readonly storage: () => { getItem(key: string): string | null; setItem(key: string, value: string): void } | null;
  readonly settings: () => EditorSettings;
  readonly mutateSettings: (change: (settings: EditorSettings) => void) => void;
  readonly prefersReducedMotion: () => boolean;
  readonly anyOverlayClosing: () => boolean;
  readonly viewport: () => { readonly width: number; readonly height: number };
  readonly startViewTransition: ((change: () => void) => ViewTransition) | null;
  readonly repaintVisuals: () => void;
  readonly editor: () => { setOption(name: string, value: unknown): void; refresh(): void } | null;
}

export interface Appearance {
  load(): void;
  apply(): void;
  /* The appearance chosen: the system's, light or dark. */
  choice(): AppearanceChoice;
  setAppearance(next: unknown, origin?: unknown): void;
  /* The other theme from the one showing, chosen outright. */
  toggleTheme(origin?: unknown): void;
  /* A press inside the page: a theme switch or an appearance choice. */
  onClick(target: { closest(selector: string): unknown } | null): void;
  /* A key on an appearance choice: the arrows move the choice, as in any radio group. Whether it was used. */
  onKey(target: { closest?(selector: string): unknown } | null, key: string): boolean;
}

const SETTINGS_KEY = 'nv_settings';

/* The box of whatever asked for a change, or null when it has none to give. */
function boxOf(origin: unknown): Box | null {
  const measure = field(origin, 'getBoundingClientRect');
  if (typeof measure !== 'function') return null;
  const box: unknown = measure.call(origin);
  const [left, top, width, height] = ['left', 'top', 'width', 'height'].map(name => field(box, name));
  return typeof left === 'number' && typeof top === 'number' && typeof width === 'number' && typeof height === 'number' ? { left, top, width, height } : null;
}

/* The appearance a choice names. */
const choiceOf = (choice: unknown): unknown => field(field(choice, 'dataset'), 'appearanceChoice');
const THEME_KEY = 'nv_theme';

export function createAppearance(deps: AppearanceDeps): Appearance {
  const root = deps.root;
  const read = (key: string): string | null => {
    try { const storage = deps.storage(); return storage ? storage.getItem(key) : null; } catch { return null; }
  };
  const keep = (key: string, value: string): void => {
    try { const storage = deps.storage(); if (storage) storage.setItem(key, value); } catch { /* not kept: the look still changes */ }
  };

  /*
   * The appearance the reader last asked for. A change of theme that is
   * revealed is made a frame after it is asked for, so what is wanted and
   * what the document wears can differ for that frame: every decision here
   * is made from what is wanted, and a change that is no longer wanted when
   * its frame comes is not made.
   */
  let wanted: AppearanceChoice = 'system';
  /* The reveal still running, if one is. */
  let revealing: ViewTransition | null = null;

  function paintThemeColor(): void {
    const meta = deps.themeMeta();
    if (meta) meta.content = themeColor(root.dataset.theme);
  }

  /* The document dressed in a theme, and every control that shows the theme or the choice told so. */
  function dress(theme: Theme): void {
    root.dataset.theme = theme;
    root.dataset.appearance = wanted;
    paintThemeColor();
    for (const control of deps.themeSwitches()) control.setAttribute('aria-checked', String(theme === 'dark'));
    for (const choice of deps.appearanceChoices()) {
      const on = choice.dataset.appearanceChoice === wanted;
      choice.setAttribute('aria-checked', String(on));
      choice.tabIndex = on ? 0 : -1;
    }
  }

  function reveal(change: () => void, origin: unknown): void {
    const reduce = !deps.settings().motion || root.dataset.motion === 'off' || deps.prefersReducedMotion();
    const start = deps.startViewTransition;
    /*
     * One reveal at a time: a change asked for while one still runs is made at
     * once, under it. Starting a transition over a running one crashed the
     * renderer of Chromium 158 on this page, and shows nothing more.
     */
    if (reduce || !start || deps.anyOverlayClosing() || revealing) { change(); return; }
    const { width, height } = deps.viewport();
    const { x, y, radius } = revealCircle(boxOf(origin), width, height);
    root.classList.add('vt-reveal');
    const transition = start(change);
    revealing = transition;
    transition.ready.then(() => root.animate && root.animate(
      { clipPath: [`circle(0px at ${x}px ${y}px)`, `circle(${radius}px at ${x}px ${y}px)`] },
      { duration: 560, easing: 'cubic-bezier(.16,1,.3,1)', pseudoElement: '::view-transition-new(root)' }
    )).catch(() => {});
    transition.finished.finally(() => {
      if (revealing === transition) revealing = null;
      root.classList.remove('vt-reveal');
    }).catch(() => {});
  }

  function apply(): void {
    const settings = deps.settings();
    paintThemeColor();
    root.style.setProperty('--ed-font', `${settings.fontSize / 16}rem`);
    root.style.setProperty('--ed-family', `'${settings.editorFont}', ui-monospace, monospace`);
    root.dataset.motion = settings.motion ? 'on' : 'off';
    for (const logo of deps.logos()) {
      try { if (settings.motion) logo.unpauseAnimations(); else logo.pauseAnimations(); } catch { /* a drawing that cannot pause keeps moving */ }
    }
    const editor = deps.editor();
    if (editor) {
      editor.setOption('lineWrapping', Boolean(settings.wrap));
      editor.setOption('theme', settings.editorTheme);
      editor.refresh();
    }
    keep(SETTINGS_KEY, JSON.stringify(settings));
  }

  function load(): void {
    /* As theme-boot.js reads it: light or dark where one was chosen, and the system's otherwise. */
    wanted = appearanceFrom(read(THEME_KEY));
    dress(resolveTheme(wanted, deps.systemPrefersLight()));
    deps.onSystemThemeChange(() => {
      if (wanted !== 'system') return;
      const theme = resolveTheme('system', deps.systemPrefersLight());
      if (theme === root.dataset.theme) return;
      dress(theme);
      deps.repaintVisuals();
    });
    let stored: unknown = null;
    /* Kept settings that cannot be read are no settings, but they were kept: the system's wish for less motion does not replace them. */
    try { stored = JSON.parse(read(SETTINGS_KEY) || 'null'); } catch { stored = 'unreadable'; }
    const kept = settingsFrom(stored, deps.prefersReducedMotion());
    if (Object.keys(kept).length) deps.mutateSettings(settings => { Object.assign(settings, kept); });
    apply();
  }

  function setAppearance(next: unknown, origin?: unknown): void {
    if (!isAppearance(next) || next === wanted) return;
    const choice: AppearanceChoice = next;
    wanted = choice;
    /* The choice is the reader's from the moment it is made, whenever the document comes to wear it. */
    keep(THEME_KEY, choice);
    const theme = resolveTheme(choice, deps.systemPrefersLight());
    const change = (): void => {
      /* Another appearance has been asked for since: this one is not made over it. */
      if (wanted !== choice) return;
      dress(theme);
      /* What draws itself has its own palettes; it follows the theme like everything else. */
      deps.repaintVisuals();
    };
    /* A choice that leaves the theme as it is has nothing to reveal. */
    if (theme === root.dataset.theme) change(); else reveal(change, origin);
  }

  function toggleTheme(origin?: unknown): void {
    /* The other theme from the one wanted, which is the one showing unless a change is on its way. */
    setAppearance(nextTheme(resolveTheme(wanted, deps.systemPrefersLight())), origin);
  }

  function onClick(target: { closest(selector: string): unknown } | null): void {
    if (!target) return;
    const toggle = target.closest('.theme-toggle');
    if (toggle) toggleTheme(toggle);
    const choice = target.closest('[data-appearance-choice]');
    if (choice) setAppearance(choiceOf(choice), choice);
  }

  function onKey(target: { closest?(selector: string): unknown } | null, key: string): boolean {
    const choice = target && typeof target.closest === 'function' ? target.closest('[data-appearance-choice]') : null;
    if (!choice) return false;
    const step = radioStep(key);
    if (!step) return false;
    const all = deps.appearanceChoices();
    const next = all[(all.findIndex(item => item === choice) + step + all.length) % all.length];
    if (!next) return false;
    if (next.focus) next.focus();
    setAppearance(next.dataset.appearanceChoice, next);
    return true;
  }

  return { load, apply, choice: () => wanted, setAppearance, toggleTheme, onClick, onKey };
}
