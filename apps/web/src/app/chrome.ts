/*
 * The chrome around the page's screens, composed: the screens themselves, one
 * in view; the rail and its drawer; the floating action; how the page looks;
 * Settings, with the GitHub App's part and the alpha's privacy actions; and
 * the sign-in screen's own panels. What it asks of the rest of the page -- the
 * Time Machine closed as the workbench is left, the repository in hand kept
 * for offline use, the reader's local data cleared, an account signed out or
 * changed -- is handed in by `hooks`, and asked for only when it is needed,
 * by which time the rest is composed.
 */

import { pageStore, state } from '../platform/page-state.ts';
import { NO_ROUTE, writeRoute } from '../platform/router.ts';
import { createPages, watchLean } from '../features/shell/pages-controller.ts';
import type { Pages } from '../features/shell/pages-controller.ts';
import { createRail } from '../features/shell/rail-controller.ts';
import type { Rail } from '../features/shell/rail-controller.ts';
import { createFloatingActions } from '../features/shell/floating-actions-controller.ts';
import type { FloatingActions } from '../features/shell/floating-actions-controller.ts';
import { createAppearance } from '../features/shell/appearance-controller.ts';
import type { Appearance } from '../features/shell/appearance-controller.ts';
import { createGithubApp } from '../features/settings/github-app-controller.ts';
import type { GithubApp } from '../features/settings/github-app-controller.ts';
import { createSettingsPanel } from '../features/settings/settings-panel.ts';
import type { SettingControl, SettingsPanel } from '../features/settings/settings-panel.ts';
import { createAlphaPrivacy } from '../features/access/alpha-privacy.ts';
import type { AlphaPrivacy } from '../features/access/alpha-privacy.ts';
import { createLoginChrome } from '../features/access/login-screen.ts';
import type { LoginChrome } from '../features/access/login-screen.ts';
import AlphaUI from '../features/access/alpha-ui.ts';
import CapabilityUI from '../features/capabilities/capability-ui.ts';
import Visuals from '../visualizations/nebula-visuals.ts';
import { anchorOverlayOrigin } from '../components/overlay-origin.ts';
import { watchSpotlights } from '../components/spotlight.ts';
import type { ToastKind } from '../components/toasts.ts';
import type { Shell } from './shell.ts';
import { attached, editor, element, find, findAll, need, pressed, record } from './dom.ts';

export interface ChromeHooks {
  /* The workbench is being left: the Time Machine, which belongs to it, closes. */
  readonly leavingWorkbench: () => void;
  /* Whether the repository in hand is kept for offline use, or null with none in hand. */
  readonly offline: () => boolean | null;
  readonly setOffline: (enabled: boolean) => Promise<void>;
  /* The reader's local data cleared: the private caches, and with `full` the queued commits too. */
  readonly purgeLocalData: (full: boolean) => Promise<void>;
  /* Every other tab of the page told that the account changed. */
  readonly broadcastIdentityBoundary: () => void;
  /* The last account left the session. */
  readonly signedOut: () => void;
  /* Another account of the session is the one in use now. */
  readonly identityChanged: () => Promise<void>;
}

export interface Chrome {
  readonly pages: Pages;
  readonly rail: Rail;
  readonly floatingActions: FloatingActions;
  readonly look: Appearance;
  readonly githubApp: GithubApp;
  readonly settingsPanel: SettingsPanel;
  readonly alphaPrivacy: AlphaPrivacy;
  readonly loginChrome: LoginChrome;
  /* Bring a screen in; any but the workbench closes the Time Machine. Settles once it is the one showing. */
  readonly showPage: (name: string) => Promise<void>;
  /* The sign-in screen, with the controlled alpha's two panels where its gate is on. */
  readonly showSignIn: () => void;
  readonly openSettings: () => Promise<void>;
}

/* A control of Settings as its panel reads it: an input as it is, a list's choice with nothing to tick. */
function settingControl(target: EventTarget | null): SettingControl | null {
  if (target instanceof HTMLInputElement) return target;
  if (target instanceof HTMLSelectElement) return { id: target.id, value: target.value, checked: false };
  return null;
}

/* A notice's tone, as the controllers name it; any other word has none. */
const toneOf = (kind: string | undefined): ToastKind => (kind === 'ok' || kind === 'err' ? kind : '');
/* The reader's motion preference, as the system states it. */
const reducedMotion = (): boolean => window.matchMedia('(prefers-reduced-motion: reduce)').matches;
/* The device's own wish for a light theme, read and listened to by the appearance. */
const systemLight = window.matchMedia('(prefers-color-scheme: light)');
/* A cross-fade between two states of the page, where the browser offers one. */
const viewTransition = typeof document.startViewTransition === 'function'
  ? (change: () => void) => document.startViewTransition(change)
  : null;

export function composeChrome(shell: Shell, hooks: ChromeHooks): Chrome {
  const { api } = shell.transport;
  const { openOverlay, closeOverlay, overlayOpen, anyOverlayClosing } = shell.overlays;
  const toast = (message: string, kind?: string): void => { shell.toast(message, toneOf(kind)); };
  const presentError = (error: unknown): void => { shell.presentError(error); };

  /*
   * The design's WebGL pieces mount when their screen is shown, never at boot.
   * They pull three.js behind them, so a session that never opens the screen
   * never pays for the download -- and a device that cannot draw them, or a
   * reader on a metered connection, never does either. The loader decides;
   * this only says which host belongs to which screen.
   */
  function mountVisual(kind: string, selector: string): void {
    const host = find(selector);
    if (host) void Visuals.mount(kind, host);
  }

  /* The screens: one in view, the next brought in, the top bar measured (features/shell/pages-controller.ts). */
  const pages = createPages({
    screens: () => findAll('.page'),
    screen: name => find(`#page-${name}`),
    activeTopbar: () => find('.page.active .topbar'),
    setRootProperty: (name, value) => document.documentElement.style.setProperty(name, value),
    startViewTransition: viewTransition,
    motion: () => !!state.settings.motion,
    layerLeaving: () => anyOverlayClosing(),
    reducedMotion,
    scrollToTop: () => window.scrollTo(0, 0),
    setTimeout: (run, ms) => setTimeout(run, ms),
    requestAnimationFrame: run => requestAnimationFrame(run),
    paintRail: name => rail.paint(name),
    mountVisual,
    clearAddress: () => writeRoute(NO_ROUTE),
    paintDock: name => floatingActions.paint(name)
  });
  const measureTopbar = (): void => pages.measureTopbar();
  window.addEventListener('resize', measureTopbar);
  window.addEventListener('orientationchange', measureTopbar);

  /* The rail: narrowed or not, Magnetar Sec folded or open, the screen marked, the drawer (features/shell/rail-controller.ts). */
  const rail = createRail({
    body: document.body,
    collapseToggle: () => find('#railCollapse'),
    entries: () => findAll('#navRail .nv-rail-item'),
    securityEntries: () => findAll('#railSecurityFold .nv-rail-item'),
    fold: () => find('#railSecurityFold'),
    foldHead: () => find('#railSecurityLabel'),
    rail: () => find('#navRail'),
    scrim: () => find('#navScrim'),
    menuButtons: () => findAll('.nav-menu-btn'),
    user: () => find('#navUser'),
    userText: part => find(part === 'initial' ? '#navUserInitial' : part === 'name' ? '#navUserName' : '#navUserSub'),
    storage: () => localStorage,
    viewportWidth: () => window.innerWidth,
    openOverlay: layer => openOverlay(element(layer)),
    closeOverlay: (layer, settled) => closeOverlay(element(layer), settled),
    activeTab: () => find('.tabpane.active')?.id || '',
    me: () => record(state.me),
    now: () => Date.now(),
    attached,
    setTimeout: (run, ms) => setTimeout(run, ms),
    clearTimeout: timer => clearTimeout(typeof timer === 'number' ? timer : undefined)
  });
  const railFold = find('#railSecurityFold');
  if (railFold) railFold.addEventListener('transitionend', event => rail.foldSettled(event));
  const railFoldHead = find('#railSecurityLabel');
  if (railFoldHead) railFoldHead.addEventListener('click', () => rail.toggleSecurityFold());
  const railCollapse = find('#railCollapse');
  if (railCollapse) railCollapse.addEventListener('click', () => rail.toggleCollapsed());
  rail.restore();

  /* The floating action: the controls a screen's top bar had no room for (features/shell/floating-actions-controller.ts). */
  const floatingActions = createFloatingActions({
    dock: () => find('#paletteFab'),
    menu: () => find('#fabMenu'),
    screen: name => find(`#page-${name}`),
    create: tag => document.createElement(tag),
    openOverlay: layer => openOverlay(element(layer)),
    closeOverlay: layer => closeOverlay(element(layer)),
    overlayOpen: layer => overlayOpen(element(layer)),
    anchor: (overlay, origin) => {
      const panel = element(overlay);
      if (panel) anchorOverlayOrigin(panel, origin);
    },
    applyCapabilities: root => { CapabilityUI.apply(element(root) || document); },
    activeElement: () => document.activeElement
  });
  const dock = find('#paletteFab');
  if (dock) dock.addEventListener('click', () => floatingActions.toggle());
  /* Escape closes it and hands focus back; a press outside closes it without taking focus from where the reader went. */
  document.addEventListener('keydown', event => { floatingActions.onKey(event.key); });
  document.addEventListener('pointerdown', event => floatingActions.onPointerDown(event.target));

  /* The galaxy leans a few degrees toward the pointer on a desk; never on a touch screen (features/shell/pages-controller.ts). */
  const hero = find('.gx-hero');
  const heroArt = find('#gxHeroArt');
  if (hero && heroArt && window.matchMedia && window.matchMedia('(hover: hover) and (pointer: fine)').matches) {
    watchLean({ hero, art: heroArt, motionOff: () => document.documentElement.dataset.motion === 'off', requestAnimationFrame: run => requestAnimationFrame(run) });
  }

  /* Settles once the screen is the one showing. */
  function showPage(name: string): Promise<void> {
    /* The Time Machine belongs to the workbench: any other screen closes it. */
    if (name !== 'work') hooks.leavingWorkbench();
    return pages.show(name);
  }

  /* How the page looks: its appearance, motion and the editor (features/shell/appearance-controller.ts). */
  const look = createAppearance({
    root: document.documentElement,
    themeMeta: () => find<HTMLMetaElement>('meta[name=theme-color]'),
    appearanceChoices: () => findAll('[data-appearance-choice]'),
    systemPrefersLight: () => systemLight.matches,
    onSystemThemeChange: listener => { systemLight.addEventListener('change', listener); },
    themeSwitches: () => findAll('.theme-toggle'),
    logos: () => findAll<SVGSVGElement>('.nv-logo svg'),
    storage: () => localStorage,
    settings: () => state.settings,
    mutateSettings: change => pageStore.mutate('settings', change),
    prefersReducedMotion: reducedMotion,
    anyOverlayClosing,
    viewport: () => ({ width: window.innerWidth, height: window.innerHeight }),
    startViewTransition: viewTransition,
    repaintVisuals: () => Visuals.repaint(),
    editor: () => editor(state.cm)
  });
  document.addEventListener('click', event => look.onClick(pressed(event.target)));
  /* The appearance choices are a radio group: the arrows move the choice, and the group is one tab stop. */
  document.addEventListener('keydown', event => { if (look.onKey(pressed(event.target), event.key)) event.preventDefault(); });
  need('#settingsBtnRepos').addEventListener('click', () => { void openSettings(); });
  const overviewSettings = find('#settingsBtnOv');
  if (overviewSettings) overviewSettings.addEventListener('click', () => { void openSettings(); });
  need('#settingsBtnWork').addEventListener('click', () => { void openSettings(); });

  /* The GitHub App's part of Settings (features/settings/github-app-controller.ts). */
  const githubApp = createGithubApp({
    api, toast, presentError,
    confirm: question => window.confirm(question),
    configured: () => !!(state.runtime.githubApp && state.runtime.githubApp.enabled),
    me: () => record(state.me),
    body: () => find('#githubAppSettingsBody'),
    formatDate: date => date.toLocaleString(),
    navigate: url => location.assign(url),
    attached,
    purgeLocalData: full => hooks.purgeLocalData(full),
    broadcastIdentityBoundary: () => hooks.broadcastIdentityBoundary(),
    signedOut: () => hooks.signedOut(),
    /* The page told first; the rail then names the account now in use, not the one that left. */
    identityChanged: async () => { await hooks.identityChanged(); rail.paint(pages.current()); },
    address: () => location,
    replaceAddress: url => history.replaceState(null, '', url)
  });
  document.addEventListener('click', event => { void githubApp.onClick(pressed(event.target)); });

  /* Settings (features/settings/settings-panel.ts). */
  const settingsPanel = createSettingsPanel({
    modal: request => shell.modal(request),
    modalOwner: () => shell.dialog.owner(),
    view: () => {
      const me = record(state.me);
      return {
        settings: state.settings,
        appearance: look.choice(),
        offline: hooks.offline(),
        alphaActions: AlphaUI.gateEnabled() ? need('#alphaPrivacyActions').innerHTML : '',
        release: me && me.release ? String(me.release) : ''
      };
    },
    mutateSettings: change => pageStore.mutate('settings', change),
    apply: () => look.apply(),
    sectionTabs: () => findAll<HTMLElement>('[data-settings-tab]'),
    sectionPanes: () => findAll<HTMLElement>('[data-settings-pane]'),
    element: selector => find(selector),
    setOffline: enabled => hooks.setOffline(enabled),
    purgeLocalData: full => hooks.purgeLocalData(full),
    toast,
    githubApp
  });
  function openSettings(): Promise<void> { return settingsPanel.open(); }

  /* The alpha's privacy actions (features/access/alpha-privacy.ts). */
  const alphaPrivacy = createAlphaPrivacy({
    api,
    modal: request => shell.modal(request),
    closeModal: confirmed => shell.dialog.close(confirmed),
    toast,
    presentError,
    purgeLocalData: full => hooks.purgeLocalData(full),
    broadcastIdentityBoundary: () => hooks.broadcastIdentityBoundary(),
    restoreLoginChrome: () => { loginChrome.ensureGuidance(); loginChrome.ensureSessionControls(); },
    showSignIn: () => { void showPage('login'); },
    typedConfirmation: () => String(find<HTMLInputElement>('#alphaDeleteConfirm')?.value || ''),
    attached
  });
  document.addEventListener('click', event => { void alphaPrivacy.onClick(pressed(event.target)); });
  document.addEventListener('click', event => settingsPanel.onClick(pressed(event.target)));
  /* The sections of Settings are a tab list: the arrows, Home and End move along it. */
  document.addEventListener('keydown', event => { if (settingsPanel.onKey(pressed(event.target), event.key)) event.preventDefault(); });
  document.addEventListener('input', event => settingsPanel.onInput(settingControl(event.target)));
  document.addEventListener('change', event => { void settingsPanel.onChange(settingControl(event.target)); });

  /* The cursor's spotlight on the cards that carry one (components/spotlight.ts). */
  watchSpotlights(document, window);

  /* The sign-in screen's alpha panels and its words (features/access/login-screen.ts). */
  const loginChrome = createLoginChrome({
    gateEnabled: () => AlphaUI.gateEnabled(),
    card: () => find('.login-card'),
    find: selector => find(selector),
    create: tag => document.createElement(tag)
  });
  /*
   * The sign-in screen, with the controlled alpha's two panels where its gate
   * is on. Built whichever way the reader arrives: one signed in when the page
   * opened never saw the sign-in screen the start builds, so signing out
   * showed it with no word on provider permissions and no way to end the
   * alpha session.
   */
  function showSignIn(): void {
    loginChrome.ensureGuidance();
    loginChrome.ensureSessionControls();
    void showPage('login');
  }

  /*
   * Below the wide breakpoint the rail is a drawer rather than standing
   * chrome, so something has to open it. Three top bars carry the control --
   * overview, inventory and workspace -- because each screen draws its own
   * bar. Focus returns to whichever bar opened it: a reader dismissed back to
   * the top of the document has lost their place.
   */
  for (const button of findAll('.nav-menu-btn')) button.addEventListener('click', () => rail.setMenu(!rail.menuOpen(), button));
  const navScrim = find('#navScrim');
  if (navScrim) navScrim.addEventListener('click', () => rail.closeMenu());
  const navClose = find('#navClose');
  if (navClose) navClose.addEventListener('click', () => rail.closeMenu());
  /* A drawer follows the finger that closes it (features/shell/rail.ts). */
  const drawer = find('#navRail');
  if (drawer) {
    drawer.addEventListener('touchstart', event => rail.dragStart([...event.touches]), { passive: true });
    drawer.addEventListener('touchmove', event => { const touch = event.touches[0]; if (touch) rail.dragMove(touch); }, { passive: true });
    drawer.addEventListener('touchend', () => rail.dragEnd());
    drawer.addEventListener('touchcancel', () => rail.dragEnd());
  }
  document.addEventListener('keydown', event => { if (rail.onKey(event.key)) event.preventDefault(); });
  window.addEventListener('resize', () => rail.onResize());

  return Object.freeze({ pages, rail, floatingActions, look, githubApp, settingsPanel, alphaPrivacy, loginChrome, showPage, showSignIn, openSettings });
}
