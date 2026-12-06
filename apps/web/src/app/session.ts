/*
 * Who the page is for, composed: the start, which learns who is signed in or
 * that nobody is; signing in with a token, and out; the accounts of the
 * session and the one in use; what this browser holds for a reader, let go
 * of when the reader changes, and the other tabs told; the repositories kept
 * for offline use; what the deployment and the account allow; and the bell.
 * What it asks of the rest of the page -- the overview drawn, the
 * repositories listed, the address restored, the views that hold a reader's
 * readings emptied -- is handed in by `hooks`, and asked for only when it is
 * needed, by which time the rest is composed.
 */

import { state } from '../platform/page-state.ts';
import { probeSource } from '../platform/probe.ts';
import { escapeHtml } from '../platform/html.ts';
import { timeAgo } from '../platform/text.ts';
import { localStore } from '../platform/storage.ts';
import { offlineRepoKey, offlineRepoList as readOfflineRepos, offlineRepoStorageKey, withOfflineRepo } from '../platform/offline-repos.ts';
import { createAccountBoundary, IDENTITY_BOUNDARY_CHANNEL } from '../features/access/account-boundary.ts';
import type { AccountBoundary } from '../features/access/account-boundary.ts';
import { createSession, githubIdentity, requireGithubIdentity } from '../features/access/session.ts';
import type { Session } from '../features/access/session.ts';
import { createAccountsDialog } from '../features/access/accounts-dialog.ts';
import type { AccountsDialog } from '../features/access/accounts-dialog.ts';
import { limitsText, loginGuidanceHtml, runtimeLimitsKnown as limitsKnown } from '../features/access/login-screen.ts';
import AlphaUI from '../features/access/alpha-ui.ts';
import CapabilityUI from '../features/capabilities/capability-ui.ts';
import { createNotifications } from '../features/shell/notifications.ts';
import type { Notifications } from '../features/shell/notifications.ts';
import { discardHeldRepaints } from '../components/held-repaint.ts';
import { openQueueDatabase } from '../features/workbench/commit-queue-store.ts';
import type { Shell } from './shell.ts';
import type { Chrome } from './chrome.ts';
import { find, findAll, need, record } from './dom.ts';

export interface SessionHooks {
  /* The upload's choices offered as the deployment and the account allow, and their names said again. */
  readonly offerUploads: (offer: { readonly batch?: boolean; readonly lfs?: boolean }) => void;
  readonly relabelUploads: () => void;
  /* Where a start lands: the address it was opened on, or the overview. */
  readonly restoreRoute: () => Promise<boolean>;
  readonly showOverview: (arrive?: boolean) => void;
  /* What a start reads for the reader once it knows them. */
  readonly refreshSafety: () => unknown;
  readonly flushQueue: () => unknown;
  readonly loadPosture: () => unknown;
  readonly loadSecurityPosture: () => unknown;
  readonly loadRepos: (reset: boolean) => unknown;
  /* The offline bar drawn again. */
  readonly updateNetBar: () => unknown;
  readonly isOfflineError: (error: unknown) => boolean;
  /* The views that hold a reader's readings, each emptied at an identity boundary. */
  readonly clearActivityFeed: () => void;
  readonly clearPosture: () => void;
  readonly clearGovernanceState: () => void;
  readonly clearExposureState: () => void;
  readonly clearAuditState: () => void;
  readonly clearSiteScanState: () => void;
  readonly forgetRepositoryWork: () => void;
  /* The Time Machine closed, as the alpha's gate replaces the screens. */
  readonly closeTimeMachine: () => void;
}

export interface PageSession {
  readonly accountBoundary: AccountBoundary;
  readonly session: Session;
  readonly accountsDialog: AccountsDialog;
  readonly notifications: Notifications;
  /* The start in flight, until it knows who is signed in or that nobody is; null once it does. */
  readonly arriving: () => Promise<void> | null;
  /* Start the page as whoever the server answers for. */
  readonly boot: () => Promise<void>;
  /* What the deployment and the account allow, applied to the page. */
  readonly applyCaps: () => void;
  /* An action the account may or may not take: refused aloud when it may not. */
  readonly runCapabilityAction: (feature: unknown, action: () => void) => boolean;
  /* Whether every limit an upload is checked against is known, and the deployment asked for them again. */
  readonly runtimeLimitsKnown: () => boolean;
  readonly loadRuntimeConfig: () => Promise<void>;
  /* Whether the repository in hand is kept for offline use. */
  readonly isOfflineRepoEnabled: () => boolean;
  readonly setOfflineRepoEnabled: (enabled: boolean) => Promise<void>;
  readonly purgeLocalData: (full: boolean) => Promise<void>;
  readonly broadcastIdentityBoundary: () => void;
  readonly setAvatar: (url: unknown) => void;
  readonly openAccounts: () => Promise<void>;
  readonly refreshUnread: () => Promise<void>;
  readonly signOut: () => Promise<void>;
  /* The alpha session ended or was revoked: the page cleared, and why said on the door. */
  readonly alphaEnded: (code: string) => Promise<void>;
  /* The alpha's door asked, once the page is composed, and the page started where it lets the reader through. */
  readonly start: () => void;
}

/* The capabilities assumed before an account has said what it may do. */
const ASSUMED_CAPS = Object.freeze({ prs: 1, issues: 1, releases: 1, actions: 1, lfs: 1, tm: 1, batch: 1, search: 1, notif: 1, compare: 1 });

export function composeSession(shell: Shell, chrome: Chrome, hooks: SessionHooks): PageSession {
  const { api, clearCsrfToken } = shell.transport;
  const toast = (message: string, kind?: string): void => { shell.toast(message, kind === 'ok' || kind === 'err' ? kind : ''); };

  /* The repositories kept for offline use, under the reader's cache scope (platform/offline-repos.ts). */
  const offlineRepoList = (): string[] => readOfflineRepos(state.me, localStore());
  function workOfflineRepoKey(): string {
    const work = record(state.work);
    if (!work || !state.me) return '';
    return offlineRepoKey(state.me, work.owner, work.repo);
  }
  function isOfflineRepoEnabled(): boolean {
    const key = workOfflineRepoKey();
    return !!key && offlineRepoList().includes(key);
  }
  async function setOfflineRepoEnabled(enabled: boolean): Promise<void> {
    const storageKey = offlineRepoStorageKey(state.me);
    const repoKey = workOfflineRepoKey();
    if (!storageKey || !repoKey) throw new Error('Sign in and open a repository first');
    localStorage.setItem(storageKey, JSON.stringify(withOfflineRepo(offlineRepoList(), repoKey, enabled)));
    if (!enabled) await accountBoundary.purgePrivateCaches();
  }

  /*
   * A sign-in that did not finish, said once. The alpha's door takes the
   * marker out of the address before this page runs, and says it itself to a
   * reader it keeps; one it lets straight through is handed the words instead
   * (features/access/alpha-ui.ts), and they are said here.
   */
  let handedSignInNotice = '';
  function oauthCallbackNotice(): void {
    const notice = handedSignInNotice;
    handedSignInNotice = '';
    if (notice) toast(notice, 'err');
  }

  function renderLoginGuidance(): void {
    need('#loginHint').innerHTML = loginGuidanceHtml(!!(state.runtime.githubApp && state.runtime.githubApp.enabled));
    need('#loginLimits').textContent = limitsText(state.runtime);
  }

  function applyCaps(): void {
    const caps = record(state.caps) || ASSUMED_CAPS;
    hooks.offerUploads({ batch: !!caps.batch });
    CapabilityUI.apply();
    /*
     * Read after apply(), because apply() is what decides whether Git LFS is
     * reachable here. A blocked choice that stays selected is a choice the
     * upload cannot honour, so it returns to Automatic.
     */
    const lfsChoice = find('#uploadTransport .seg-btn[data-v="lfs"]');
    hooks.offerUploads({ lfs: !(lfsChoice && lfsChoice.dataset.capabilityBlocked === 'true') });
    hooks.relabelUploads();
  }
  async function loadProviderCapabilities(): Promise<void> {
    const me = record(state.me);
    const provider = (me && me.provider) || 'github';
    const authority = (me && (me.authority || me.host || me.baseUrl)) || (provider === 'github' ? 'github.com' : '');
    await CapabilityUI.load(provider, authority, { connected: !!me });
    CapabilityUI.apply();
  }
  function runCapabilityAction(feature: unknown, action: () => void): boolean {
    return CapabilityUI.attempt(feature, action, sentence => toast(sentence, 'err'));
  }
  /*
   * The same answer for a control that is pressed directly rather than chosen
   * from the palette. capability-ui stops the press -- it owns what is
   * refused; the sentence is spoken here, because the toast is this module's.
   */
  window.addEventListener('nebula:capability-refused', event => {
    const refused = record(event instanceof CustomEvent ? event.detail : null);
    toast(CapabilityUI.explain(refused ? refused.feature : undefined), 'err');
  });
  /* Unknown means no number, not a small one (features/access/login-screen.ts). */
  const runtimeLimitsKnown = (): boolean => limitsKnown(state.runtime);
  /* The limits as the browser suite may read them, under the test harness only. */
  probeSource('runtime', () => ({ ...state.runtime, known: runtimeLimitsKnown() }));

  /* Whether the deployment offers GitHub sign-in, as /api/config last said. */
  let oauthOn = false;
  async function loadRuntimeConfig(attempt = 0): Promise<void> {
    try {
      const config = record(await api('/api/config'));
      if (!config) throw new Error('The deployment did not say how it is configured.');
      oauthOn = !!config.oauth;
      state.runtime = { ...state.runtime, ...config };
      hooks.relabelUploads();
      need('#oauthBtn').hidden = !config.oauth;
      renderLoginGuidance();
    } catch {
      /* One retry: a free instance's first request can arrive while it wakes. */
      if (attempt === 0) return loadRuntimeConfig(1);
      renderLoginGuidance();
    }
  }
  need('#oauthBtn').addEventListener('click', () => { location.href = '/api/oauth/login'; });

  /*
   * A start in flight, until it has learned who is signed in or that nobody
   * is. The page starts once when it is opened and again at every change of
   * account, and until a start knows its reader nothing may be opened for them.
   */
  let sessionArriving: Promise<void> | null = null;
  async function boot(): Promise<void> {
    let sessionKnown = (): void => {};
    const arriving = new Promise<void>(resolve => { sessionKnown = resolve; });
    sessionArriving = arriving;
    /*
     * Where a start ends: at the address the page was opened on, or the
     * overview. A reader who has gone to another screen since the start began
     * is left on it -- a start that ended late used to send them back -- and
     * the overview is drawn behind them for whoever is now signed in.
     */
    const arrivals = chrome.pages.arrivals();
    const land = async (): Promise<void> => { if (!(await hooks.restoreRoute())) hooks.showOverview(arrivals === chrome.pages.arrivals()); };
    chrome.look.load();
    chrome.githubApp.notice();
    oauthCallbackNotice();
    if ('serviceWorker' in navigator) navigator.serviceWorker.register('/sw.js').catch(() => {});
    void hooks.updateNetBar();
    /*
     * Awaited, and retried once. It was fire-and-forget with a swallowed
     * rejection, so a cold start -- which is the ordinary first request to a
     * free instance -- left every size decision running on the defaults for
     * the rest of the session, with nothing said.
     */
    await loadRuntimeConfig();
    try {
      const me = requireGithubIdentity(await api('/api/me'));
      state.me = me;
      try { sessionStorage.setItem('nv_me', JSON.stringify(me)); } catch { /* a tab that keeps nothing starts online only */ }
      void hooks.refreshSafety();
      state.caps = me.caps || null;
      await loadProviderCapabilities();
      applyCaps();
      sessionKnown();
      setAvatar(me.avatar);
      void hooks.flushQueue();
      /* After capabilities, so a deployment that refuses notifications is not
         asked; not awaited, so the marker never delays the first screen. */
      void refreshUnread();
      void hooks.loadPosture();
      void hooks.loadSecurityPosture();
      void hooks.loadRepos(true);
      await land();
    } catch (error) {
      const cached: unknown = (() => { try { return JSON.parse(sessionStorage.getItem('nv_me') || 'null'); } catch { return null; } })();
      const code = record(error)?.code;
      if (githubIdentity(cached) && hooks.isOfflineError(error)) {
        /* offline launch: proceed with the last-known identity and cached data */
        state.me = cached;
        state.caps = cached.caps || null;
        await loadProviderCapabilities();
        applyCaps();
        sessionKnown();
        setAvatar(cached.avatar);
        void hooks.updateNetBar();
        void hooks.loadRepos(true);
        await land();
        toast('Offline mode \u2014 showing cached data \u2726', 'ok');
      } else if (code === 'ACCOUNT_SELECTION_REQUIRED') {
        /* A retired account is still the selected one: the person chooses a GitHub
           account or removes it; nothing acts as another account meanwhile. */
        await purgeLocalData(false);
        state.me = null;
        chrome.showSignIn();
        void openAccounts();
      } else if (code !== 'ALPHA_SESSION_EXPIRED' && code !== 'ALPHA_ACCESS_REVOKED') {
        if (cached && !githubIdentity(cached)) await purgeLocalData(true);
        state.me = null;
        chrome.showSignIn();
      }
    } finally {
      /* Known, or known to be nobody's: whatever waited on this start goes on, and finds out which. */
      sessionKnown();
      if (sessionArriving === arriving) sessionArriving = null;
    }
  }
  need('#loginBackBtn').addEventListener('click', () => session.back());
  need('#loginBtn').addEventListener('click', () => { void session.signIn(); });
  need<HTMLInputElement>('#tokenInput').addEventListener('keydown', event => { if (event.key === 'Enter') void session.signIn(); });
  function setAvatar(url: unknown): void {
    /* Both home screens carry an account control, so both carry the avatar. */
    for (const img of [find<HTMLImageElement>('#meAvatar'), find<HTMLImageElement>('#meAvatarOv')]) {
      if (!img) continue;
      img.hidden = true;
      if (!url) continue;
      img.onload = () => { img.hidden = false; };
      img.onerror = () => { img.hidden = true; };
      img.src = String(url);
    }
  }

  /*
   * The account boundary (features/access/account-boundary.ts): what this
   * browser holds for a reader, let go of when the reader changes, and the
   * other tabs told.
   */
  const accountBoundary = createAccountBoundary({
    state,
    discardHeldRepaints: () => discardHeldRepaints(),
    clearActivityFeed: () => hooks.clearActivityFeed(),
    clearPosture: () => hooks.clearPosture(),
    paintUnread: list => notifications.paint(list),
    clearCsrfToken: () => clearCsrfToken(),
    clearGovernanceState: () => hooks.clearGovernanceState(),
    clearExposureState: () => hooks.clearExposureState(),
    clearAuditState: () => hooks.clearAuditState(),
    clearSiteScanState: () => hooks.clearSiteScanState(),
    forgetRepositoryWork: () => hooks.forgetRepositoryWork(),
    cacheNames: () => caches.keys(),
    deleteCache: name => caches.delete(name),
    sessionStorage: () => sessionStorage,
    localStorage: () => localStorage,
    serviceWorker: () => navigator.serviceWorker.controller,
    openQueue: () => openQueueDatabase(indexedDB),
    queueCleared: () => { void hooks.updateNetBar(); },
    find: selector => find(selector),
    forgetReads: () => shell.transport.cache.clear(),
    channel: () => (typeof BroadcastChannel === 'function' ? new BroadcastChannel(IDENTITY_BOUNDARY_CHANNEL) : null),
    writeStorage: (key, value) => localStorage.setItem(key, value),
    onStorage: listener => window.addEventListener('storage', listener),
    marker: () => `${Date.now()}:${Math.random().toString(36).slice(2)}`,
    reload: () => window.location.reload()
  });
  accountBoundary.listen();
  const purgeLocalData = (full: boolean): Promise<void> => accountBoundary.purge(full);
  const broadcastIdentityBoundary = (): void => accountBoundary.broadcast();

  /* Signing in with a token and signing out (features/access/session.ts). */
  const session = createSession({
    api,
    purge: full => purgeLocalData(full),
    broadcast: () => broadcastIdentityBoundary(),
    token: () => need<HTMLInputElement>('#tokenInput').value.trim(),
    clearToken: () => { need<HTMLInputElement>('#tokenInput').value = ''; },
    hideError: () => { need('#loginError').hidden = true; },
    setBusy: busy => {
      const button = need<HTMLButtonElement>('#loginBtn');
      button.disabled = busy;
      button.textContent = busy ? 'Docking\u2026' : 'Enter orbit';
    },
    backShown: () => !need('#loginBackBtn').hidden,
    showBack: shown => { need('#loginBackBtn').hidden = !shown; },
    adopt: me => { state.me = me; },
    adoptCapabilities: caps => { state.caps = caps; },
    remember: me => sessionStorage.setItem('nv_me', JSON.stringify(me)),
    loadProviderCapabilities: () => loadProviderCapabilities(),
    applyCaps: () => applyCaps(),
    setAvatar: url => setAvatar(url),
    toast,
    presentError: error => { shell.presentError(error); },
    showRevocationGuidance: guidance => chrome.alphaPrivacy.showRevocationGuidance(guidance),
    arrive: () => { hooks.showOverview(); void hooks.loadRepos(true); void refreshUnread(); },
    showSignIn: () => chrome.showSignIn(),
    showWorkspace: () => { void chrome.showPage('repos'); },
    restart: () => boot()
  });
  const signOut = (): Promise<void> => session.signOut();
  need('#logoutBtn').addEventListener('click', () => { void signOut(); });
  need('#logoutBtnM').addEventListener('click', () => { void signOut(); });
  const overviewLogout = find('#logoutBtnOv');
  if (overviewLogout) overviewLogout.addEventListener('click', () => { void signOut(); });

  /* Both home screens open the same account sheet (features/access/accounts-dialog.ts). */
  const accountsDialog = createAccountsDialog({
    api,
    modal: request => shell.modal(request),
    owner: () => shell.dialog.owner(),
    generation: () => shell.dialog.generation(),
    closeModal: confirmed => shell.dialog.close(confirmed),
    setBody: html => { need('#modalBody').innerHTML = html; },
    controls: selector => findAll<HTMLButtonElement>(selector),
    oauthOn: () => oauthOn,
    purge: full => purgeLocalData(full),
    broadcast: () => broadcastIdentityBoundary(),
    clearAddress: () => { location.hash = ''; },
    restart: () => boot(),
    forgetRemembered: () => sessionStorage.removeItem('nv_me'),
    showSignIn: () => chrome.showSignIn(),
    addAccount: () => { need('#loginBackBtn').hidden = false; chrome.showSignIn(); },
    signOut: () => signOut(),
    toast,
    showRevocationGuidance: guidance => chrome.alphaPrivacy.showRevocationGuidance(guidance)
  });
  const openAccounts = (): Promise<void> => accountsDialog.open();
  need('#accountBtn').addEventListener('click', () => { void openAccounts(); });
  const overviewAccount = find('#accountBtnOv');
  if (overviewAccount) overviewAccount.addEventListener('click', () => { void openAccounts(); });

  /*
   * The bell, its unread marker and the dialog it opens (features/shell/
   * notifications.ts): counted from the list the dialog renders, cleared for
   * nobody, not asked where the deployment refuses, and an answer for another
   * reader or screen dropped.
   */
  const notifications = createNotifications({
    find: selector => find(selector),
    identity: () => state.me,
    epoch: () => state.uiEpoch,
    api: path => api(path),
    /* Refused by the server's answer: before it answers, asking is no harm (capability-ui.ts's withheld). */
    blocked: () => CapabilityUI.withheld('notifications'),
    modal: request => shell.modal(request),
    modalOwner: () => shell.dialog.owner(),
    create: tag => document.createElement(tag),
    escape: text => escapeHtml(text),
    ago: iso => timeAgo(iso),
    open: url => { window.open(url, '_blank', 'noopener'); }
  });
  const refreshUnread = (): Promise<void> => notifications.refresh();
  need('#notifBtn').addEventListener('click', () => { void notifications.show(); });

  /* The alpha session ended or was revoked: the page cleared before the refusal is thrown. */
  let alphaBootStarted = false;
  async function alphaEnded(code: string): Promise<void> {
    await purgeLocalData(true);
    broadcastIdentityBoundary();
    alphaBootStarted = false;
    AlphaUI.showExpired(code);
    chrome.pages.setCurrent('alpha-access');
  }
  function startAuthorizedApp(): void {
    if (alphaBootStarted) return;
    alphaBootStarted = true;
    void boot();
  }
  /*
   * The alpha's door, asked once the page is composed. The chrome belongs to
   * the screens, and the gate replaces them. Naming the screen in view does
   * not repaint it: showPage returns early when handed the screen that is
   * already current, which the gate paths have just made true. So an expired
   * session left the workbench's floating action over the gate's own
   * Continue, offering an action against a workspace that was already gone.
   */
  function start(): void {
    window.addEventListener('nebula:alpha-access-granted', startAuthorizedApp);
    window.addEventListener('nebula:alpha-access-gated', () => {
      chrome.rail.paint('alpha-access');
      chrome.floatingActions.paint('alpha-access');
      chrome.rail.closeMenu();
      hooks.closeTimeMachine();
    });
    AlphaUI.boot().then(result => {
      if (result.allowed) {
        handedSignInNotice = result.notice || '';
        startAuthorizedApp();
      }
    }).catch(() => {
      AlphaUI.showWaking('Temporarily unavailable');
    });
  }

  return Object.freeze({
    accountBoundary, session, accountsDialog, notifications,
    arriving: () => sessionArriving,
    boot, applyCaps, runCapabilityAction, runtimeLimitsKnown, loadRuntimeConfig: () => loadRuntimeConfig(),
    isOfflineRepoEnabled, setOfflineRepoEnabled, purgeLocalData, broadcastIdentityBoundary,
    setAvatar, openAccounts, refreshUnread, signOut, alphaEnded, start
  });
}
