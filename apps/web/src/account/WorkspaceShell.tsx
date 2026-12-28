/*
 * The signed-in workspace (NX-2, NX-6): one shell, mounted into the account
 * page once the server has opened the workspace, and emptied whenever
 * anything else is true (account-main.ts decides which). Its pages are
 * workspace-routes.ts's; what each may show is the workspace contract's.
 *
 * The frame is the legacy product's, drawn in React: the rail beside the page
 * (features/shell/WorkspaceRail.tsx), narrowed to its marks on request and a
 * modal drawer on a narrow screen; a top bar with where the person is, the
 * command palette (Ctrl+K or Command+K) and the account menu, which holds the
 * person's own pages and signing out. The workspace's management is in the
 * rail, the person's own settings are not.
 *
 * Moving between pages is the browser's own history: a link pushes the
 * address, back and forward move between addresses, and every change of page
 * moves focus to the page's heading and names the page in the tab's title. A
 * direct address -- a bookmark, a refresh, a link from elsewhere -- opens the
 * same page, and an address the table does not name says so. A page may keep
 * its own view in the address's query (Findings' filters, the scan open).
 *
 * The contract is asked for when the workspace opens and again each time the
 * session is confirmed, so a change on the server reaches an open page. A
 * refusal of the session goes back to the account flow, which signs the page
 * in again or closes it; it is asked once, and a second refusal in a row is
 * reported rather than asked again. A contract of another version says the
 * page is out of date. Until a contract is read, no capability is shown as
 * available or not.
 *
 * Where the service was asked too often, all that is read here waits and is
 * asked for again (features/assets/asked-too-often.ts), and the shell says so
 * above the page.
 */
import { useCallback, useEffect, useMemo, useRef, useState, useSyncExternalStore } from 'react';
import type { MouseEvent as ReactMouseEvent, ReactElement, ReactNode, RefObject } from 'react';
import { createRoot } from 'react-dom/client';

import { PRODUCT_NAME } from '../../../../packages/contracts/src/product.ts';
import type { WorkspaceContract } from '../../../../packages/contracts/src/workspace-contract.ts';
import type { AccountState, ApiAnswer } from './account-flow.ts';
import {
  GROUP_LABELS, NOT_ASSESSED, WORKSPACE_HOME, addressWhenOpen, capabilityOf, documentTitle, explanation, navigationView, pagesOf, readContract, resolvePage, stateLabel
} from './workspace-routes.ts';
import type { WorkspacePage } from './workspace-routes.ts';
import { AssetsPage, Callout, IntegrationsPage, LeavesFocus, StatusChip, formatInstant, ownWayBack } from '../features/assets/AssetPages.tsx';
import { createGate, waitingText } from '../features/assets/asked-too-often.ts';
import type { Gate, Waiting } from '../features/assets/asked-too-often.ts';
import { CodeSecurityPage } from '../features/code-security/CodeSecurityPage.tsx';
import { FindingsPage, ReportsPage } from '../features/code-security/FindingsPage.tsx';
import type { FindingsScope } from '../features/code-security/FindingsPage.tsx';
import { AssurancePage } from '../features/code-security/AssurancePage.tsx';
import { ScanHistoryPage } from '../features/code-security/ScanHistoryPage.tsx';
import { DependenciesPage } from '../features/code-security/DependenciesPage.tsx';
import { ActivityPage } from '../features/activity/ActivityPage.tsx';
import { NeuralPage } from '../features/neural/NeuralPage.tsx';
import { SitesPage } from '../features/sites/SitesPage.tsx';
import { WorkspaceOverview } from '../features/overview/WorkspaceOverview.tsx';
import { WorkspaceRail } from '../features/shell/WorkspaceRail.tsx';
import type { RailFoot } from '../features/shell/WorkspaceRail.tsx';
import { AccountMenu } from '../features/shell/AccountMenu.tsx';
import { CommandPalette } from '../features/shell/CommandPalette.tsx';
import type { PaletteItem } from '../features/shell/CommandPalette.tsx';
import { opensPalette } from '../features/shell/palette-model.ts';
import { AccountTabs, AppearancePage, PrivacyPage, ProfilePage, SessionsPage, WorkspaceAdminPage } from '../features/shell/AccountPages.tsx';
import { dressing, forgetPreferences, keepAppearance, keepMotion, keepRail, readPreferences } from '../features/shell/workspace-preferences.ts';
import type { Preferences, Store } from '../features/shell/workspace-preferences.ts';
import { attachSpotlight } from '../components/spotlight.ts';

type SignedIn = Extract<AccountState, { kind: 'signed-in' }>;

export interface WorkspaceShellDeps {
  readonly api: (method: 'GET' | 'POST' | 'DELETE', path: string, body?: unknown) => Promise<ApiAnswer>;
  readonly signOut: () => void;
  /* The server refused the session: the account flow looks again, and signs the page in again or closes it. */
  readonly reauthenticate: () => void;
}

type Standing =
  | { readonly kind: 'loading' }
  | { readonly kind: 'ready'; readonly contract: WorkspaceContract }
  | { readonly kind: 'failed' }
  | { readonly kind: 'incompatible' };

const CONTRACT_PATH = '/api/workspaces/current/contract';
const OK = 200;
const SIGNED_OUT = 401;
/* From this width the rail stands beside the page; below it, it is a drawer (workspace.css says the same). */
const WIDE = '(min-width: 1024px)';
const LIGHT = '(prefers-color-scheme: light)';
const REDUCED = '(prefers-reduced-motion: reduce)';
const FINE_POINTER = '(hover: hover) and (pointer: fine)';

/* A link to a page of the workspace: the browser's own for a modified click, the shell's for a plain one. */
function PageLink({ to, current, onGo, className, name, children }: {
  readonly to: string; readonly current?: boolean; readonly onGo: (to: string) => void; readonly className?: string;
  /* The link's name when its text alone does not say all of it; it starts with that text, so the name heard is the name seen. */
  readonly name?: string; readonly children: ReactNode;
}): ReactElement {
  const follow = (event: ReactMouseEvent<HTMLAnchorElement>): void => {
    if (event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    onGo(to);
  };
  return <a href={to} className={className} aria-label={name} aria-current={current ? 'page' : undefined} onClick={follow}>{children}</a>;
}

/* Where the contract stands, as the rail's foot says it. */
const FOOT_STATES: Readonly<Record<Standing['kind'], RailFoot['state']>> = Object.freeze({ loading: 'reading', ready: 'ready', failed: 'failed', incompatible: 'failed' });

const storage = (): Store | null => { try { return window.localStorage; } catch { return null; } };
const matches = (query: string): boolean => window.matchMedia(query).matches;

/* What the person keeps in this browser, applied to the document and followed when the device changes its own. */
function usePreferences(): { readonly preferences: Preferences; readonly change: (next: Partial<Preferences>) => void; readonly forget: () => void } {
  const [preferences, setPreferences] = useState<Preferences>(() => readPreferences(storage()));
  useEffect(() => {
    const apply = (): void => {
      const dressed = dressing(preferences, matches(LIGHT));
      const root = document.documentElement;
      root.dataset.theme = dressed.theme;
      root.dataset.appearance = dressed.appearance;
      if (dressed.motion === null) delete root.dataset.motion; else root.dataset.motion = dressed.motion;
      for (const meta of document.querySelectorAll<HTMLMetaElement>('meta[name="theme-color"]')) meta.setAttribute('content', dressed.color);
    };
    apply();
    const device = window.matchMedia(LIGHT);
    device.addEventListener('change', apply);
    return () => device.removeEventListener('change', apply);
  }, [preferences]);
  const change = useCallback((next: Partial<Preferences>): void => {
    setPreferences(now => {
      const merged = { ...now, ...next };
      if (next.appearance !== undefined) keepAppearance(storage(), next.appearance);
      if (next.motion !== undefined) keepMotion(storage(), next.motion);
      if (next.railCollapsed !== undefined) keepRail(storage(), next.railCollapsed);
      return merged;
    });
  }, []);
  const forget = useCallback((): void => { forgetPreferences(storage()); setPreferences(readPreferences(storage())); }, []);
  return { preferences, change, forget };
}

/* The capability of a page is not there to use: its state, why, what it needs, and one way on. */
function ClosedPage({ target, contract, onGo }: { readonly target: WorkspacePage; readonly contract: WorkspaceContract; readonly onGo: (to: string) => void }): ReactElement {
  const capability = capabilityOf(contract, target.capability);
  const said = capability ? stateLabel(capability) ?? 'Not available' : 'Unconfirmed';
  const why = capability ? explanation(target, capability) : `Whether ${target.label} is available in this workspace could not be confirmed.`;
  const results = ['workspace', 'code', 'operations'].includes(target.group);
  return (
    <section className="ws-card ws-closed" aria-labelledby="wsStateTitle">
      <div className="ws-card-head">
        <h2 className="ws-card-title" id="wsStateTitle">{said}</h2>
        <StatusChip look={{ tone: 'neutral', glyph: 'dash' }}>{target.label}</StatusChip>
      </div>
      <p className="ws-text">{why} {target.needs}</p>
      {results ? <p className="ws-text ws-muted">{NOT_ASSESSED}</p> : null}
      <div className="ws-actions"><PageLink to={WORKSPACE_HOME} onGo={onGo} className="ws-link">Back to Overview</PageLink></div>
    </section>
  );
}

const SECRETS: FindingsScope = Object.freeze({
  categories: Object.freeze(['secrets']),
  lead: (
    <>
      <p className="ws-text">Secrets and credentials Uranus found in the files a scan read, at the commit it read: the kind of credential, the file and line, and what was decided about each.</p>
      <p className="ws-text ws-muted">Evidence is redacted: no credential's value is kept or shown. Earlier commits are not searched, and no secret is tried against its service to see whether it still works.</p>
    </>
  ),
  none: 'No credential is listed from the files the latest scans read. One waived in the source, or in a test file and perhaps made up, is not listed here. Code review says how much of each repository was read, and what was set aside.'
});
const DEPENDENCIES: FindingsScope = Object.freeze({
  categories: Object.freeze(['dependencies', 'supply-chain', 'licences']),
  lead: <p className="ws-text">What Uranus found in manifests, lockfiles and build pipelines: install steps, pinning and licences, from the files themselves. Each package's advisory check is shown above, by repository.</p>,
  none: 'Nothing was found in the manifests, lockfiles and pipelines the latest scans read. Each package\'s advisory check is shown above, by repository.'
});

interface BodyProps {
  readonly target: WorkspacePage | null; readonly standing: Standing; readonly state: SignedIn; readonly deps: WorkspaceShellDeps;
  readonly onGo: (to: string) => void; readonly retry: () => void;
  readonly preferences: Preferences; readonly change: (next: Partial<Preferences>) => void; readonly forget: () => void;
}

function PageBody({ target, standing, state, deps, onGo, retry, preferences, change, forget }: BodyProps): ReactElement {
  if (!target) {
    return (
      <section className="ws-card ws-closed" aria-labelledby="wsStateTitle">
        <h2 className="ws-card-title" id="wsStateTitle">No such page</h2>
        <p className="ws-text">There is no page at this address in your workspace.</p>
        <div className="ws-actions"><PageLink to={WORKSPACE_HOME} onGo={onGo} className="ws-link">Go to Overview</PageLink></div>
      </section>
    );
  }
  if (standing.kind === 'loading') return <p className="ws-text ws-status" role="status">Reading what this workspace can do…</p>;
  if (standing.kind === 'failed') {
    return (
      <Callout tone="critical" alert>
        <p className="ws-text">What this workspace can do could not be read, so nothing is shown as available.</p>
        <div className="ws-actions"><button type="button" className="ws-btn ws-btn-primary" onClick={retry}>Try again</button></div>
      </Callout>
    );
  }
  if (standing.kind === 'incompatible') {
    return (
      <Callout tone="critical" alert>
        <p className="ws-text">This page is out of date: {PRODUCT_NAME} has changed since it loaded. Reload to use the current version.</p>
        <div className="ws-actions"><button type="button" className="ws-btn ws-btn-primary" onClick={() => window.location.reload()}>Reload</button></div>
      </Callout>
    );
  }
  const { contract } = standing;
  const capability = capabilityOf(contract, target.capability);
  if (!capability || explanation(target, capability)) return <ClosedPage target={target} contract={contract} onGo={onGo} />;
  const link = (to: string, text: string, name?: string): ReactElement => <PageLink to={to} onGo={onGo} className="ws-link" name={name}>{text}</PageLink>;
  const available = (id: string): boolean => capabilityOf(contract, id)?.state === 'available';
  const pages: Readonly<Record<string, () => ReactElement>> = {
    '/workspace': () => <WorkspaceOverview contract={contract} deps={deps} link={link} />,
    '/workspace/assets': () => <AssetsPage deps={deps} link={link} />,
    '/workspace/assets/sites': () => <SitesPage deps={deps} link={link} />,
    '/workspace/findings': () => <FindingsPage deps={deps} link={link} />,
    '/workspace/activity': () => <ActivityPage deps={deps} link={link} workspaceId={contract.workspace.id} />,
    '/workspace/reports': () => <ReportsPage deps={deps} link={link} workspaceId={contract.workspace.id} />,
    '/workspace/neural': () => <NeuralPage deps={deps} link={link} repositories={available('workspace.assets')} sites={available('workspace.sites')} workspaceId={contract.workspace.id} />,
    '/workspace/security/code': () => <CodeSecurityPage deps={deps} link={link} workspaceId={contract.workspace.id} />,
    '/workspace/security/code/exposure': () => <FindingsPage deps={deps} link={link} scope={SECRETS} />,
    '/workspace/security/code/dependencies': () => <DependenciesPage deps={deps} link={link} scope={DEPENDENCIES} workspaceId={contract.workspace.id} />,
    '/workspace/security/code/scans': () => <ScanHistoryPage deps={deps} link={link} />,
    '/workspace/security/code/assurance': () => <AssurancePage deps={deps} link={link} workspaceId={contract.workspace.id} />,
    '/workspace/management/integrations': () => <IntegrationsPage deps={deps} />,
    '/workspace/management/workspace': () => <WorkspaceAdminPage contract={contract} link={link} />,
    '/workspace/account': () => <ProfilePage state={state} />,
    '/workspace/account/sessions': () => <SessionsPage state={state} onSignOut={deps.signOut} />,
    '/workspace/account/appearance': () => <AppearancePage preferences={preferences} systemReducesMotion={matches(REDUCED)} onChange={change} />,
    '/workspace/account/privacy': () => <PrivacyPage onForgetPreferences={forget} />
  };
  const draw = pages[target.path];
  return draw ? draw() : <p className="ws-text">{target.label} is available in this workspace, and this page cannot show it.</p>;
}

/* Every card lit at its edge where a fine pointer is near it, as the legacy cards were (components/spotlight.ts). */
function useSpotlight(host: RefObject<HTMLElement | null>): void {
  useEffect(() => {
    const root = host.current;
    if (!root || !matches(FINE_POINTER)) return undefined;
    const light = (): void => root.querySelectorAll<HTMLElement>('.ws-card').forEach(attachSpotlight);
    light();
    const watch = new MutationObserver(light);
    watch.observe(root, { childList: true, subtree: true });
    return () => watch.disconnect();
  }, [host]);
}

/*
 * The one gate that all reads of the workspace go through. What waited for a page is let go when it is left, and all of it
 * when the workspace is closed; the contract is no page's.
 */
function useGate(given: WorkspaceShellDeps, page: string): { readonly deps: WorkspaceShellDeps; readonly gate: Gate; readonly waiting: Waiting | null } {
  const [gate] = useState(() => createGate({ api: given.api }));
  const deps = useMemo(() => ({ ...given, api: gate.api }), [given, gate]);
  const waiting = useSyncExternalStore(gate.subscribe, gate.waiting);
  useEffect(() => () => gate.leave(path => path === CONTRACT_PATH), [gate, page]);
  useEffect(() => {
    const closed = new AbortController(), { signal } = closed;
    const seen = (): void => gate.seen(document.visibilityState === 'visible');
    seen();
    document.addEventListener('visibilitychange', seen, { signal });
    /* A button, a link, or a choice in a list: known here before whatever it asks for. */
    ['click', 'change'].forEach(name => document.addEventListener(name, gate.pressed, { signal, capture: true }));
    return () => { closed.abort(); gate.leave(); };
  }, [gate]);
  return { deps, gate, waiting };
}

/* That the page waits, until when, and the way not to; or that it has stopped. Said once to a screen reader, and kept in view for as long as it is so. */
function AskedTooOften({ waiting, onNow, onAnew, toTitle }: {
  readonly waiting: Waiting | null; readonly onNow: () => void; readonly onAnew: () => void; readonly toTitle: () => void;
}): ReactElement {
  const said = waitingText(waiting, at => formatInstant(at, true)), isStopped = waiting?.kind === 'stopped';
  return (
    <>
      <div className="ws-sr" role="status" aria-live="polite" aria-atomic="true">{said}</div>
      {said ? (
        <LeavesFocus to={toTitle}>
          <Callout tone="warning">
            <p className="ws-text">{said}</p>
            <div className="ws-actions">
              <button type="button" className="ws-btn ws-btn-secondary ws-btn-small" onClick={isStopped ? onAnew : onNow}>{isStopped ? 'Read this page again' : 'Ask now'}</button>
            </div>
          </Callout>
        </LeavesFocus>
      ) : null}
    </>
  );
}

function Shell({ state, deps: given }: { readonly state: SignedIn; readonly deps: WorkspaceShellDeps }): ReactElement {
  const [path, setPath] = useState(() => window.location.pathname);
  const [visit, setVisit] = useState(0);
  const { deps, gate, waiting } = useGate(given, `${path}#${visit}`);
  const [standing, setStanding] = useState<Standing>({ kind: 'loading' });
  const [menu, setMenu] = useState(false);
  const [palette, setPalette] = useState(false);
  const [attempt, setAttempt] = useState(0);
  const { preferences, change, forget } = usePreferences();
  const heading = useRef<HTMLHeadingElement>(null);
  const menuButton = useRef<HTMLButtonElement>(null);
  const nav = useRef<HTMLElement>(null);
  const frame = useRef<HTMLDivElement>(null);
  const refused = useRef(false);
  const target = resolvePage(path);
  const confirmedUntil = state.body.session.verifiedUntil;
  useSpotlight(frame);

  /* Back and forward. The account entry is not a page of the workspace: while it is open, it stands for the overview. */
  useEffect(() => {
    const moved = (): void => {
      if (ownWayBack()) return;
      const to = addressWhenOpen(window.location.pathname, null);
      if (to) window.history.replaceState(null, '', to);
      setMenu(false);
      setPath(window.location.pathname);
      setVisit(n => n + 1);
    };
    /* The page says where it stands after a move, and what takes the focus is brought into view. Left to itself the browser scrolls back after that, and away from it. */
    window.history.scrollRestoration = 'manual';
    window.addEventListener('popstate', moved);
    return () => window.removeEventListener('popstate', moved);
  }, []);

  /* A new page: its name in the tab's title, and focus on its heading, so a screen reader says where the person is. */
  useEffect(() => {
    document.title = documentTitle(resolvePage(path));
    heading.current?.focus({ preventScroll: true });
    window.scrollTo(0, 0);
  }, [path, visit]);

  /* The contract, read again at each confirmation; what is shown stays until a newer answer replaces it. */
  useEffect(() => {
    let live = true;
    setStanding(now => (now.kind === 'ready' ? now : { kind: 'loading' }));
    const read = async (): Promise<void> => {
      let answer: ApiAnswer;
      try { answer = await deps.api('GET', CONTRACT_PATH); } catch { if (live) setStanding({ kind: 'failed' }); return; }
      if (!live) return;
      if (answer.status === SIGNED_OUT) {
        if (refused.current) { setStanding({ kind: 'failed' }); return; }
        refused.current = true;
        deps.reauthenticate();
        return;
      }
      const contract = answer.status === OK ? readContract(answer.body) : null;
      if (contract === 'incompatible') { setStanding({ kind: 'incompatible' }); return; }
      if (!contract) { setStanding({ kind: 'failed' }); return; }
      /* Another workspace than the session's: the flow looks again rather than show one workspace under another's name -- once; a second in a row is reported. */
      if (contract.workspace.id !== state.body.workspace.id) {
        if (refused.current) { setStanding({ kind: 'failed' }); return; }
        refused.current = true;
        setStanding({ kind: 'loading' });
        deps.reauthenticate();
        return;
      }
      refused.current = false;
      setStanding({ kind: 'ready', contract });
    };
    void read();
    return () => { live = false; };
  }, [deps, state.body.workspace.id, confirmedUntil, attempt]);

  /*
   * The drawer, on a narrow screen: open, focus moves into it and the page behind it is inert; closed with its close
   * control, Escape, the scrim or a swipe, focus returns to the menu's button. Widened past the drawer's width, it closes.
   */
  const refocus = useRef(false);
  const closeMenu = useCallback((): void => {
    refocus.current = true;
    setMenu(false);
  }, []);
  /* The button is in the inert part of the page while the drawer is open, so focus goes back once the drawer has closed. */
  useEffect(() => {
    if (menu || !refocus.current) return;
    refocus.current = false;
    menuButton.current?.focus();
  }, [menu]);
  useEffect(() => {
    if (!menu) return undefined;
    nav.current?.querySelector<HTMLElement>('.ws-rail-item')?.focus();
    const close = (event: KeyboardEvent): void => { if (event.key === 'Escape') closeMenu(); };
    const wide = window.matchMedia(WIDE);
    const widened = (): void => { if (wide.matches) setMenu(false); };
    document.addEventListener('keydown', close);
    wide.addEventListener('change', widened);
    return () => { document.removeEventListener('keydown', close); wide.removeEventListener('change', widened); };
  }, [menu, closeMenu]);

  /* Ctrl+K or Command+K, anywhere in the workspace: the palette. */
  useEffect(() => {
    const open = (event: KeyboardEvent): void => {
      if (!opensPalette(event)) return;
      event.preventDefault();
      setMenu(false);
      setPalette(true);
    };
    document.addEventListener('keydown', open);
    return () => document.removeEventListener('keydown', open);
  }, []);

  const go = useCallback((to: string): void => {
    setMenu(false);
    const url = new URL(to, window.location.origin);
    if (url.pathname === window.location.pathname && url.search === window.location.search) { heading.current?.focus({ preventScroll: true }); return; }
    window.history.pushState(null, '', `${url.pathname}${url.search}`);
    setPath(url.pathname);
    setVisit(n => n + 1);
  }, []);
  /* The page read once more, and before it the contract where that was not read. */
  const anew = (): void => {
    if (standing.kind === 'failed') setAttempt(n => n + 1);
    setVisit(n => n + 1);
  };
  const toContent = (event: ReactMouseEvent<HTMLAnchorElement>): void => { event.preventDefault(); heading.current?.focus(); };
  const contract = standing.kind === 'ready' ? standing.contract : null;
  const view = useMemo(() => navigationView(contract), [contract]);
  const current = target?.path ?? null;
  const personal = target?.group === 'personal';
  const collapsed = preferences.railCollapsed;
  const kind = state.body.workspace.kind === 'personal' ? 'Personal workspace' : 'Workspace';
  const foot: RailFoot = { workspace: kind, role: state.body.workspace.role === 'owner' ? 'Owner' : state.body.workspace.role, state: FOOT_STATES[standing.kind] };

  const items = useMemo((): readonly PaletteItem[] => {
    const theme = document.documentElement.dataset.theme === 'light' ? 'dark' : 'light';
    return [
      ...view.sections.flatMap(section => section.entries.map(({ page }) => ({ id: page.path, label: page.label, hint: section.label, icon: page.icon, run: () => go(page.path) }))),
      ...pagesOf('personal').map(page => ({ id: page.path, label: page.label, hint: GROUP_LABELS.personal, icon: page.icon, run: () => go(page.path) })),
      { id: 'theme', label: `Switch to the ${theme} theme`, hint: 'Action', icon: 'appearance' as const, run: () => change({ appearance: theme }) },
      { id: 'rail', label: collapsed ? 'Widen the sidebar' : 'Narrow the sidebar', hint: 'Action', icon: null, run: () => change({ railCollapsed: !collapsed }) },
      { id: 'signout', label: 'Sign out', hint: 'Action', icon: null, run: deps.signOut }
    ];
  }, [view, go, change, collapsed, deps.signOut, preferences.appearance]);

  return (
    <div ref={frame} className="ws" data-menu={menu ? 'open' : 'closed'} data-rail={collapsed ? 'collapsed' : 'wide'}>
      <a className="ws-skip" href="#wsMain" onClick={toContent} inert={menu ? true : undefined}>Skip to content</a>
      <header className="ws-top" inert={menu ? true : undefined}>
        <button ref={menuButton} type="button" className="ws-menu" aria-expanded={menu} aria-controls="wsNav" onClick={() => setMenu(open => !open)}>
          <svg className="ws-menu-icon" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="M4 7h16M4 12h16M4 17h16" /></svg>
          <span className="ws-menu-text">Menu</span>
        </button>
        <PageLink to={WORKSPACE_HOME} onGo={go} className="ws-brand">
          <svg className="ws-mark" aria-hidden="true" focusable="false"><use href="#nvMark" /></svg>
          <span className="ws-word">{PRODUCT_NAME}</span>
        </PageLink>
        <p className="ws-crumbs">
          <span className="ws-crumb">{!target || target.group === 'workspace' ? kind : GROUP_LABELS[target.group]}</span>
          {target ? <><span className="ws-crumb-sep" aria-hidden="true">/</span><span className="ws-crumb ws-crumb-here">{target.label}</span></> : null}
        </p>
        <button type="button" className="ws-search" onClick={() => setPalette(true)} aria-keyshortcuts="Control+K Meta+K" aria-label="Search or jump to: pages and actions">
          <svg className="ws-search-icon" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="M11 4.2a6.8 6.8 0 1 0 0 13.6 6.8 6.8 0 0 0 0-13.6zM15.9 15.9l4.4 4.4" /></svg>
          <span className="ws-search-text" aria-hidden="true">Search or jump to…</span>
          <kbd className="ws-kbd ws-search-key" aria-hidden="true">Ctrl K</kbd>
        </button>
        <AccountMenu email={state.email ?? ''} current={current} onGo={go} onSignOut={deps.signOut} />
      </header>
      <div className="ws-scrim" aria-hidden="true" onClick={closeMenu} />
      <WorkspaceRail view={view} current={current} collapsed={collapsed} onCollapse={() => change({ railCollapsed: !collapsed })} drawer={menu} onClose={closeMenu}
        onGo={go} foot={foot} navRef={nav} />
      <main id="wsMain" className="ws-main" inert={menu ? true : undefined}>
        <header className="ws-page-head">
          {target ? <p className="ws-eyebrow">{GROUP_LABELS[target.group]}</p> : null}
          <h1 ref={heading} className="ws-title" tabIndex={-1}>{target ? target.label : 'Page not found'}</h1>
          {target && !personal && standing.kind === 'ready' ? <p className="ws-lede">{target.purpose}</p> : null}
        </header>
        {personal && target ? <AccountTabs current={target.path} onGo={go} /> : null}
        <AskedTooOften waiting={waiting} onNow={gate.askNow} onAnew={anew} toTitle={() => heading.current?.focus()} />
        <div className="ws-page" key={`${path}#${visit}`}>
          <PageBody target={target} standing={standing} state={state} deps={deps} onGo={go} retry={() => setAttempt(n => n + 1)}
            preferences={preferences} change={change} forget={forget} />
        </div>
      </main>
      {/* What held focus may be gone when the palette closes (Ctrl+K pressed in the drawer): the menu's button, or the page's heading, takes it. */}
      <CommandPalette open={palette} items={items} onClose={() => setPalette(false)}
        fallback={() => (menuButton.current?.checkVisibility() ? menuButton.current : heading.current)} />
    </div>
  );
}

export interface WorkspaceShellHandle {
  /* Draw the workspace for this state, or nothing. */
  update(state: SignedIn | null): void;
  unmount(): void;
}

export function mountWorkspaceShell(host: HTMLElement, deps: WorkspaceShellDeps): WorkspaceShellHandle {
  const root = createRoot(host);
  /* Keyed by workspace: another workspace is a new shell, never the last one's pages and contract under a new name. */
  return Object.freeze({
    update(state: SignedIn | null) { root.render(state ? <Shell key={state.body.workspace.id} state={state} deps={deps} /> : null); },
    unmount() { root.unmount(); }
  });
}
