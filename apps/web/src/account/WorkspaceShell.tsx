/*
 * The signed-in workspace (NX-2): one shell, mounted into the account page
 * once the server has opened the workspace, and emptied whenever anything
 * else is true (account-main.ts decides which). Its pages are
 * workspace-routes.ts's; what each may show is the workspace contract's.
 *
 * Moving between pages is the browser's own history: a link pushes the
 * address, back and forward move between addresses, and every change of page
 * moves focus to the page's heading and names the page in the tab's title. A
 * direct address -- a bookmark, a refresh, a link from elsewhere -- opens the
 * same page, and an address the table does not name says so.
 *
 * The contract is asked for when the workspace opens and again each time the
 * session is confirmed, so a change on the server reaches an open page. A
 * refusal of the session goes back to the account flow, which signs the page
 * in again or closes it; it is asked once, and a second refusal in a row is
 * reported rather than asked again. A contract of another version says the
 * page is out of date. Until a contract is read, no capability is shown as
 * available or not.
 */
import { useCallback, useEffect, useRef, useState } from 'react';
import type { MouseEvent as ReactMouseEvent, ReactElement, ReactNode } from 'react';
import { createRoot } from 'react-dom/client';

import { PRODUCT_NAME } from '../../../../packages/contracts/src/product.ts';
import type { WorkspaceContract } from '../../../../packages/contracts/src/workspace-contract.ts';
import type { AccountState, ApiAnswer } from './account-flow.ts';
import {
  NAVIGATION, NOT_ASSESSED, WORKSPACE_HOME, addressWhenOpen, capabilityOf, coverage, documentTitle, explanation, readContract, resolvePage, stateLabel
} from './workspace-routes.ts';
import type { WorkspacePage } from './workspace-routes.ts';

type SignedIn = Extract<AccountState, { kind: 'signed-in' }>;

export interface WorkspaceShellDeps {
  readonly api: (method: 'GET', path: string) => Promise<ApiAnswer>;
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

function formatTime(value: string): string {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' });
}

/* When the session ends: its time, and its day as well when that is not today -- a session lasts twelve hours. */
function formatEnd(value: string): string {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return date.toDateString() === new Date().toDateString()
    ? formatTime(value)
    : `${date.toLocaleDateString(undefined, { weekday: 'short', month: 'short', day: 'numeric' })}, ${formatTime(value)}`;
}

function formatDate(value: string): string {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleDateString(undefined, { year: 'numeric', month: 'long', day: 'numeric' });
}

const familyOf = (target: WorkspacePage): string => NAVIGATION.find(group => group.pages.includes(target))?.label ?? '';

/* A link to a page of the workspace: the browser's own for a modified click, the shell's for a plain one. */
function PageLink({ to, current, onGo, className, children }: {
  readonly to: string; readonly current?: boolean; readonly onGo: (to: string) => void; readonly className?: string; readonly children: ReactNode;
}): ReactElement {
  const follow = (event: ReactMouseEvent<HTMLAnchorElement>): void => {
    if (event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    onGo(to);
  };
  return <a href={to} className={className} aria-current={current ? 'page' : undefined} onClick={follow}>{children}</a>;
}

function Fact({ label, children, mono = false }: { readonly label: string; readonly children: ReactNode; readonly mono?: boolean }): ReactElement {
  return (
    <div className="ws-fact">
      <dt className="ws-fact-label">{label}</dt>
      <dd className={mono ? 'ws-fact-value ws-mono' : 'ws-fact-value'}>{children}</dd>
    </div>
  );
}

/* The session's two times change at every confirmation; they are written in place, not announced. */
function SessionFacts({ state }: { readonly state: SignedIn }): ReactElement {
  return (
    <>
      <Fact label="Signed in as">{state.email || 'Your Clerk account'}</Fact>
      <Fact label="Confirmed until"><span aria-live="off">{formatTime(state.body.session.verifiedUntil)}, with Clerk</span></Fact>
      <Fact label="Session ends"><span aria-live="off">{formatEnd(state.body.session.expiresAt)}</span></Fact>
    </>
  );
}

function Overview({ state, contract, onGo }: { readonly state: SignedIn; readonly contract: WorkspaceContract; readonly onGo: (to: string) => void }): ReactElement {
  const { available, total } = coverage(contract);
  const personal = contract.workspace.kind === 'personal';
  return (
    <>
      <section className="ws-card" aria-labelledby="wsWorkspaceTitle">
        <h2 className="ws-card-title" id="wsWorkspaceTitle">{personal ? 'Personal workspace' : 'Workspace'}</h2>
        <dl className="ws-facts">
          <Fact label="Your role">{contract.workspace.role === 'owner' ? 'Owner' : contract.workspace.role}</Fact>
          {personal ? <Fact label="Members">You alone</Fact> : null}
          <Fact label="Created">{formatDate(contract.workspace.createdAt)}</Fact>
          <Fact label="Workspace ID" mono>{contract.workspace.id}</Fact>
        </dl>
      </section>
      <section className="ws-card" aria-labelledby="wsCapabilitiesTitle">
        <h2 className="ws-card-title" id="wsCapabilitiesTitle">What this workspace can do</h2>
        <p className="ws-text">{available} of {total} capabilities are available in this workspace. The rest have checked nothing here, so none of them has a result to show.</p>
        <div className="ws-coverage">
          {NAVIGATION.map(group => (
            <div className="ws-coverage-group" key={group.family}>
              <p className="ws-coverage-family" id={`wsCoverage-${group.family}`}>{group.label}</p>
              <ul className="ws-coverage-list" aria-labelledby={`wsCoverage-${group.family}`}>
                {group.pages.map(target => {
                  const capability = capabilityOf(contract, target.capability);
                  return (
                    <li key={target.path} className="ws-coverage-item">
                      <PageLink to={target.path} onGo={onGo} className="ws-link">{target.label}</PageLink>
                      <span className="ws-state">{capability ? stateLabel(capability) ?? 'Available' : 'Unconfirmed'}</span>
                    </li>
                  );
                })}
              </ul>
            </div>
          ))}
        </div>
      </section>
      <section className="ws-card" aria-labelledby="wsSessionTitle">
        <h2 className="ws-card-title" id="wsSessionTitle">Session</h2>
        <dl className="ws-facts"><SessionFacts state={state} /></dl>
      </section>
    </>
  );
}

function AccountPage({ state, contract, signOut }: { readonly state: SignedIn; readonly contract: WorkspaceContract; readonly signOut: () => void }): ReactElement {
  return (
    <section className="ws-card" aria-labelledby="wsAccountTitle">
      <h2 className="ws-card-title" id="wsAccountTitle">Account and session</h2>
      <dl className="ws-facts">
        <SessionFacts state={state} />
        <Fact label="Workspace ID" mono>{contract.workspace.id}</Fact>
      </dl>
      <div className="ws-actions"><button type="button" className="ws-btn ws-btn-secondary" onClick={signOut}>Sign out</button></div>
    </section>
  );
}

function PageBody({ target, standing, state, deps, onGo, retry }: {
  readonly target: WorkspacePage | null; readonly standing: Standing; readonly state: SignedIn; readonly deps: WorkspaceShellDeps;
  readonly onGo: (to: string) => void; readonly retry: () => void;
}): ReactElement {
  if (!target) {
    return (
      <section className="ws-card ws-card-quiet" aria-labelledby="wsStateTitle">
        <h2 className="ws-card-title" id="wsStateTitle">No such page</h2>
        <p className="ws-text">There is no page at this address in your workspace.</p>
        <PageLink to={WORKSPACE_HOME} onGo={onGo} className="ws-link">Go to Overview</PageLink>
      </section>
    );
  }
  if (standing.kind === 'loading') return <p className="ws-text ws-status" role="status">Reading what this workspace can do…</p>;
  if (standing.kind === 'failed') {
    return (
      <div className="ws-card ws-card-quiet" role="alert">
        <p className="ws-text">What this workspace can do could not be read, so nothing is shown as available.</p>
        <div className="ws-actions"><button type="button" className="ws-btn ws-btn-primary" onClick={retry}>Try again</button></div>
      </div>
    );
  }
  if (standing.kind === 'incompatible') {
    return (
      <div className="ws-card ws-card-quiet" role="alert">
        <p className="ws-text">This page is out of date: {PRODUCT_NAME} has changed since it loaded. Reload to use the current version.</p>
        <div className="ws-actions"><button type="button" className="ws-btn ws-btn-primary" onClick={() => window.location.reload()}>Reload</button></div>
      </div>
    );
  }
  const { contract } = standing;
  const capability = capabilityOf(contract, target.capability);
  const why = capability ? explanation(target, capability) : null;
  if (!capability || why) {
    return (
      <section className="ws-card ws-card-quiet" aria-labelledby="wsStateTitle">
        <h2 className="ws-card-title" id="wsStateTitle">{capability ? stateLabel(capability) : 'Unconfirmed'}</h2>
        <p className="ws-text">{why ?? `Whether ${target.label} is available in this workspace could not be confirmed.`}</p>
        <p className="ws-text ws-muted">{NOT_ASSESSED}</p>
        <p className="ws-text ws-muted">What it is for: {target.purpose}</p>
        <PageLink to={WORKSPACE_HOME} onGo={onGo} className="ws-link">Back to Overview</PageLink>
      </section>
    );
  }
  if (target.capability === 'workspace.overview') return <Overview state={state} contract={contract} onGo={onGo} />;
  if (target.capability === 'account.session') return <AccountPage state={state} contract={contract} signOut={deps.signOut} />;
  return <p className="ws-text">{target.label} is available in this workspace, and this page cannot show it.</p>;
}

function Shell({ state, deps }: { readonly state: SignedIn; readonly deps: WorkspaceShellDeps }): ReactElement {
  const [path, setPath] = useState(() => window.location.pathname);
  const [standing, setStanding] = useState<Standing>({ kind: 'loading' });
  const [menu, setMenu] = useState(false);
  const [attempt, setAttempt] = useState(0);
  const heading = useRef<HTMLHeadingElement>(null);
  const menuButton = useRef<HTMLButtonElement>(null);
  const nav = useRef<HTMLElement>(null);
  const refused = useRef(false);
  const target = resolvePage(path);
  const confirmedUntil = state.body.session.verifiedUntil;

  /* Back and forward. The account entry is not a page of the workspace: while it is open, it stands for the overview. */
  useEffect(() => {
    const moved = (): void => {
      const to = addressWhenOpen(window.location.pathname, null);
      if (to) window.history.replaceState(null, '', to);
      setMenu(false);
      setPath(window.location.pathname);
    };
    window.addEventListener('popstate', moved);
    return () => window.removeEventListener('popstate', moved);
  }, []);

  /* A new page: its name in the tab's title, and focus on its heading, so a screen reader says where the person is. */
  useEffect(() => {
    document.title = documentTitle(resolvePage(path));
    heading.current?.focus({ preventScroll: true });
    window.scrollTo(0, 0);
  }, [path]);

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

  /* The menu, on a narrow screen: open, focus moves into it; closed with Escape, focus returns to its button. */
  useEffect(() => {
    if (!menu) return undefined;
    nav.current?.querySelector('a')?.focus();
    const close = (event: KeyboardEvent): void => {
      if (event.key !== 'Escape') return;
      setMenu(false);
      menuButton.current?.focus();
    };
    document.addEventListener('keydown', close);
    return () => document.removeEventListener('keydown', close);
  }, [menu]);

  const go = useCallback((to: string): void => {
    setMenu(false);
    if (to === window.location.pathname) { heading.current?.focus({ preventScroll: true }); return; }
    window.history.pushState(null, '', to);
    setPath(to);
  }, []);
  const toContent = (event: ReactMouseEvent<HTMLAnchorElement>): void => { event.preventDefault(); heading.current?.focus(); };
  const contract = standing.kind === 'ready' ? standing.contract : null;
  const current = target?.path ?? null;

  return (
    <div className="ws" data-menu={menu ? 'open' : 'closed'}>
      <a className="ws-skip" href="#wsMain" onClick={toContent}>Skip to content</a>
      <header className="ws-top">
        <button ref={menuButton} type="button" className="ws-menu" aria-expanded={menu} aria-controls="wsNav" onClick={() => setMenu(open => !open)}>
          <svg className="ws-menu-icon" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="M4 7h16M4 12h16M4 17h16" /></svg>
          <span className="ws-menu-text">Menu</span>
        </button>
        <PageLink to={WORKSPACE_HOME} onGo={go} className="ws-brand">
          <svg className="ws-mark" aria-hidden="true" focusable="false"><use href="#nvMark" /></svg>
          <span className="ws-word">{PRODUCT_NAME}</span>
        </PageLink>
        <span className="ws-context">{state.body.workspace.kind === 'personal' ? 'Personal workspace' : 'Workspace'}</span>
        <div className="ws-account">
          {state.email ? <span className="ws-email">{state.email}</span> : null}
          <button type="button" className="ws-btn ws-btn-secondary ws-btn-small" onClick={deps.signOut}>Sign out</button>
        </div>
      </header>
      <div className="ws-scrim" aria-hidden="true" onClick={() => setMenu(false)} />
      <nav ref={nav} id="wsNav" className="ws-nav" aria-label="Workspace">
        {NAVIGATION.map(group => (
          <div className="ws-nav-group" key={group.family}>
            <p className="ws-nav-family" id={`wsFamily-${group.family}`}>{group.label}</p>
            <ul className="ws-nav-list" aria-labelledby={`wsFamily-${group.family}`}>
              {group.pages.map(one => {
                const capability = contract ? capabilityOf(contract, one.capability) : null;
                const badge = capability ? stateLabel(capability) : null;
                return (
                  <li key={one.path}>
                    <PageLink to={one.path} current={one.path === current} onGo={go} className="ws-nav-link">
                      <span className="ws-nav-label">{one.label}</span>
                      {badge ? <span className="ws-badge">{badge}</span> : null}
                    </PageLink>
                  </li>
                );
              })}
            </ul>
          </div>
        ))}
      </nav>
      <main id="wsMain" className="ws-main">
        <header className="ws-page-head">
          {target ? <p className="ws-eyebrow">{familyOf(target)}</p> : null}
          <h1 ref={heading} className="ws-title" tabIndex={-1}>{target ? target.label : 'Page not found'}</h1>
        </header>
        <PageBody target={target} standing={standing} state={state} deps={deps} onGo={go} retry={() => setAttempt(n => n + 1)} />
      </main>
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
