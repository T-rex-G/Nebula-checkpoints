/*
 * The person's own pages (NX-6), opened from the account menu and outside the workspace's navigation: profile and
 * security, sessions, appearance and privacy; and, under Management, the workspace's own administration page.
 *
 * Every control here does what it says and keeps it: the appearance and motion are kept under the keys theme-boot.js
 * applies before the first paint (workspace-preferences.ts), what the earlier application left is removed only when
 * asked (legacy-browser-data.ts), and signing out is the account flow's own. What this page cannot change -- how the
 * person signs in, other devices' sessions -- is said once, with who manages it, and is not drawn as a control.
 */
import { useEffect, useId, useRef, useState } from 'react';
import type { KeyboardEvent as ReactKeyboardEvent, ReactElement, ReactNode } from 'react';

import type { WorkspaceContract } from '../../../../../packages/contracts/src/workspace-contract.ts';
import type { AccountState } from '../../account/account-flow.ts';
import { WORKSPACE_PAGES, capabilityOf, coverage, pagesOf, stateLabel } from '../../account/workspace-routes.ts';
import { clearLegacyHoldings, legacyNotice, queuedCommits, storedHoldings } from '../../account/legacy-browser-data.ts';
import { MINT_CLOCK_KEY } from '../../account/exchange-lock.ts';
import type { Cleared, LegacyHoldings } from '../../account/legacy-browser-data.ts';
import { APPEARANCES, APPEARANCE_LABELS, radioStep } from './appearance.ts';
import type { AppearanceChoice } from './appearance.ts';
import { PREFERENCE_KEYS } from './workspace-preferences.ts';
import type { Preferences } from './workspace-preferences.ts';
import { StatusChip, When } from '../assets/AssetPages.tsx';
import type { PageLinkOf } from '../assets/AssetPages.tsx';
import { PageMark } from './WorkspaceRail.tsx';

export type SignedIn = Extract<AccountState, { kind: 'signed-in' }>;

/* A value and a button that copies it, with the outcome said once to a screen reader. */
export function Copyable({ value, label }: { readonly value: string; readonly label: string }): ReactElement {
  const [said, setSaid] = useState('');
  const copy = async (): Promise<void> => {
    try { await navigator.clipboard.writeText(value); setSaid(`${label} copied.`); } catch { setSaid(`${label} could not be copied: select it and copy it instead.`); }
  };
  return (
    <span className="ws-copy">
      <code className="ws-mono ws-id ws-copy-value">{value}</code>
      <button type="button" className="ws-btn ws-btn-secondary ws-btn-small ws-copy-button" aria-label={`Copy ${label}`} onClick={() => { void copy(); }}>Copy</button>
      <span className="ws-sr" role="status" aria-live="polite">{said}</span>
    </span>
  );
}

function Row({ label, children }: { readonly label: string; readonly children: ReactNode }): ReactElement {
  return <div className="ws-fact"><dt className="ws-fact-label">{label}</dt><dd className="ws-fact-value">{children}</dd></div>;
}

/* The tabs between the person's pages, each a link to its own address. */
export function AccountTabs({ current, onGo }: { readonly current: string; readonly onGo: (to: string) => void }): ReactElement {
  return (
    <nav className="ws-tabs" aria-label="Your account">
      {pagesOf('personal').map(one => (
        <a key={one.path} href={one.path} className="ws-tab" aria-current={one.path === current ? 'page' : undefined}
          onClick={event => { if (event.button === 0 && !event.metaKey && !event.ctrlKey && !event.shiftKey && !event.altKey) { event.preventDefault(); onGo(one.path); } }}>
          <PageMark icon={one.icon} className="ws-tab-icon" />{one.label}
        </a>
      ))}
    </nav>
  );
}

export function ProfilePage({ state }: { readonly state: SignedIn }): ReactElement {
  return (
    <div className="ws-sections">
      <section className="ws-section" aria-labelledby="wsProfileTitle">
        <div className="ws-section-head">
          <h2 className="ws-section-title" id="wsProfileTitle">Profile</h2>
          <p className="ws-section-text">The account you are signed in with. It is yours, not the workspace's.</p>
        </div>
        <div className="ws-section-body">
          <dl className="ws-facts">
            <Row label="Email">{state.email || 'Not shared by the identity provider'}</Row>
            <Row label="Signed in with">Clerk</Row>
            <Row label="Account id"><Copyable value={state.body.account.subject} label="the account id" /></Row>
          </dl>
        </div>
      </section>
      <section className="ws-section" aria-labelledby="wsSecurityTitle">
        <div className="ws-section-head">
          <h2 className="ws-section-title" id="wsSecurityTitle">Security</h2>
          <p className="ws-section-text">How you sign in.</p>
        </div>
        <div className="ws-section-body">
          <p className="ws-text">Your password, sign-in methods and two-step verification are kept by Clerk, the identity provider, and are changed there. This workspace holds none of them and cannot change them.</p>
          <p className="ws-text ws-muted">Your session is confirmed with Clerk every few minutes while the workspace is open; a session Clerk no longer confirms is closed here.</p>
        </div>
      </section>
    </div>
  );
}

export function SessionsPage({ state, onSignOut }: { readonly state: SignedIn; readonly onSignOut: () => void }): ReactElement {
  const { session } = state.body;
  return (
    <div className="ws-sections">
      <section className="ws-section" aria-labelledby="wsThisSessionTitle">
        <div className="ws-section-head">
          <h2 className="ws-section-title" id="wsThisSessionTitle">This browser</h2>
          <p className="ws-section-text">The session you are using now.</p>
        </div>
        <div className="ws-section-body">
          <div className="ws-session">
            <PageMark icon="sessions" className="ws-session-icon" />
            <div className="ws-session-body">
              <p className="ws-row-title">This browser <StatusChip look={{ tone: 'good', glyph: 'check' }}>Signed in</StatusChip></p>
              <dl className="ws-facts">
                <Row label="Confirmed until"><span aria-live="off"><When at={session.verifiedUntil} />, with Clerk</span></Row>
                <Row label="Session ends"><span aria-live="off"><When at={session.expiresAt} /></span></Row>
                <Row label="Session id"><Copyable value={session.providerSession} label="the session id" /></Row>
              </dl>
            </div>
          </div>
          <div className="ws-actions"><button type="button" className="ws-btn ws-btn-secondary" onClick={onSignOut}>Sign out of this browser</button></div>
        </div>
      </section>
      <section className="ws-section" aria-labelledby="wsOtherSessionsTitle">
        <div className="ws-section-head">
          <h2 className="ws-section-title" id="wsOtherSessionsTitle">Other devices</h2>
          <p className="ws-section-text">Sessions elsewhere.</p>
        </div>
        <div className="ws-section-body">
          <p className="ws-text ws-muted">Sessions on your other devices are kept by Clerk and are not listed here. Signing out here ends only this browser&apos;s session.</p>
        </div>
      </section>
    </div>
  );
}

/* A radio group stepped with the arrow keys (appearance.ts). */
function Choice({ value, label, onChange }: { readonly value: AppearanceChoice; readonly label: string; readonly onChange: (next: AppearanceChoice) => void }): ReactElement {
  const group = useRef<HTMLDivElement>(null);
  const key = (event: ReactKeyboardEvent<HTMLDivElement>): void => {
    const step = radioStep(event.key);
    if (!step) return;
    event.preventDefault();
    const next = (APPEARANCES.indexOf(value) + step + APPEARANCES.length) % APPEARANCES.length;
    const chosen = APPEARANCES[next];
    if (!chosen) return;
    onChange(chosen);
    group.current?.querySelectorAll<HTMLElement>('[role="radio"]')[next]?.focus();
  };
  return (
    <div ref={group} className="ws-segments" role="radiogroup" aria-labelledby={label} onKeyDown={key}>
        {APPEARANCES.map(choice => (
          <button key={choice} type="button" role="radio" aria-checked={choice === value} tabIndex={choice === value ? 0 : -1} className="ws-segment"
            onClick={() => onChange(choice)}>
            <span className={`ws-swatch ws-swatch-${choice}`} aria-hidden="true" />{APPEARANCE_LABELS[choice]}
          </button>
      ))}
    </div>
  );
}

export function AppearancePage({ preferences, systemReducesMotion, onChange }: {
  readonly preferences: Preferences; readonly systemReducesMotion: boolean; readonly onChange: (next: Partial<Preferences>) => void;
}): ReactElement {
  const motionOn = preferences.motion ?? !systemReducesMotion;
  const switchLabel = useId();
  return (
    <div className="ws-sections">
      <section className="ws-section" aria-labelledby="wsThemeTitle">
        <div className="ws-section-head">
          <h2 className="ws-section-title" id="wsThemeTitle">Theme</h2>
          <p className="ws-section-text">Kept in this browser, and applied before the page is drawn. System follows your device as it changes.</p>
        </div>
        <div className="ws-section-body">
          <Choice value={preferences.appearance} label="wsThemeTitle" onChange={appearance => onChange({ appearance })} />
        </div>
      </section>
      <section className="ws-section" aria-labelledby="wsMotionTitle">
        <div className="ws-section-head">
          <h2 className="ws-section-title" id="wsMotionTitle">Motion</h2>
          <p className="ws-section-text">Transitions as pages, menus and results arrive.</p>
        </div>
        <div className="ws-section-body">
          <div className="ws-switch-row">
            <span className="ws-switch-text">
              <span className="ws-row-title" id={switchLabel}>Animate the interface</span>
              <span className="ws-row-meta">{systemReducesMotion ? 'Your device asks for reduced motion, so nothing moves whatever this says.' : 'Off keeps every page still.'}</span>
            </span>
            <button type="button" role="switch" className="ws-switch" aria-checked={motionOn} aria-labelledby={switchLabel} onClick={() => onChange({ motion: !motionOn })}>
              <span className="ws-switch-knob" aria-hidden="true" />
            </button>
          </div>
          {preferences.motion !== null ? (
            <div className="ws-actions"><button type="button" className="ws-btn ws-btn-secondary ws-btn-small" onClick={() => onChange({ motion: null })}>Follow my device</button></div>
          ) : null}
        </div>
      </section>
    </div>
  );
}

const CLEARED_QUEUE: Readonly<Record<Cleared['queue'], string>> = Object.freeze({
  removed: 'Its queue of unsent commits was deleted.',
  absent: 'It had no queue of unsent commits here.',
  unknown: 'Whether its queue of unsent commits is gone could not be confirmed: another tab may hold it open. Close the other tabs of this site and try again.'
});

export function PrivacyPage({ onForgetPreferences }: { readonly onForgetPreferences: () => void }): ReactElement {
  const [held, setHeld] = useState<LegacyHoldings | null>(null);
  const [asking, setAsking] = useState(false);
  const [busy, setBusy] = useState(false);
  const [said, setSaid] = useState('');
  const [counted, setCounted] = useState(0);
  const dialog = useRef<HTMLDialogElement>(null);
  const keep = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    let live = true;
    void (async () => {
      const area = (read: () => Storage): Storage | null => { try { return read(); } catch { return null; } };
      const factory = (() => { try { return window.indexedDB; } catch { return undefined; } })();
      const queued = await queuedCommits(factory);
      if (live) setHeld({ queued, ...storedHoldings(area(() => window.localStorage)) });
    })();
    return () => { live = false; };
  }, [counted]);
  useEffect(() => {
    const node = dialog.current;
    if (!node) return;
    if (asking && !node.open) { node.showModal(); keep.current?.focus(); } else if (!asking && node.open) node.close();
  }, [asking]);
  const notice = held ? legacyNotice(held) : null;
  const remove = async (): Promise<void> => {
    setBusy(true);
    const area = (read: () => Storage): Storage | null => { try { return read(); } catch { return null; } };
    const factory = (() => { try { return window.indexedDB; } catch { return undefined; } })();
    const cleared = await clearLegacyHoldings([area(() => window.localStorage), area(() => window.sessionStorage)], factory);
    setBusy(false);
    setAsking(false);
    setSaid(`Removed ${cleared.keys} saved ${cleared.keys === 1 ? 'item' : 'items'} the earlier application left. ${CLEARED_QUEUE[cleared.queue]}`);
    setCounted(n => n + 1);
  };
  return (
    <div className="ws-sections">
      <div className="ws-sr" role="status" aria-live="polite">{said}</div>
      {said ? <p className="ws-notice" key={said}>{said}</p> : null}
      <section className="ws-section" aria-labelledby="wsEarlierTitle">
        <div className="ws-section-head">
          <h2 className="ws-section-title" id="wsEarlierTitle">The earlier application</h2>
          <p className="ws-section-text">What it saved in this browser. Counted here, never read or sent.</p>
        </div>
        <div className="ws-section-body">
          {held === null ? <p className="ws-text ws-status" role="status">Counting what this browser keeps…</p> : null}
          {held && !notice ? <p className="ws-text">It left nothing in this browser.</p> : null}
          {notice ? (
            <>
              <p className="ws-text">{notice}</p>
              <div className="ws-actions"><button type="button" className="ws-btn ws-btn-danger" onClick={() => setAsking(true)}>Remove it from this browser…</button></div>
            </>
          ) : null}
        </div>
      </section>
      <section className="ws-section" aria-labelledby="wsKeptTitle">
        <div className="ws-section-head">
          <h2 className="ws-section-title" id="wsKeptTitle">This workspace</h2>
          <p className="ws-section-text">What the workspace keeps in this browser for you.</p>
        </div>
        <div className="ws-section-body">
          <p className="ws-text">Your theme, your motion choice, whether the sidebar is narrowed, and how you laid out Neural last (as a map, a list or a timeline, and how wide its details are), under {PREFERENCE_KEYS.map((key, at) => <span key={key}>{at ? ', ' : ''}<code className="ws-mono">{key}</code></span>)}. When this browser last signed you in to the workspace, the tab that did it and that sign-in's Clerk session id (no token), under <code className="ws-mono">{MINT_CLOCK_KEY}</code>, so your other tabs can share that sign-in; it stays after you sign out. Nothing from your repositories or findings is kept in this browser.</p>
          <div className="ws-actions"><button type="button" className="ws-btn ws-btn-secondary" onClick={() => { onForgetPreferences(); setSaid('Your preferences were reset: the theme and motion follow your device again.'); }}>Reset preferences</button></div>
        </div>
      </section>
      <dialog ref={dialog} className="ws-dialog" aria-labelledby="wsForgetTitle" aria-describedby="wsForgetBody" onCancel={event => { event.preventDefault(); if (!busy) setAsking(false); }}>
        <h2 className="ws-card-title" id="wsForgetTitle">Remove what the earlier application left?</h2>
        <div className="ws-dialog-body" id="wsForgetBody">
          <p className="ws-text">{notice}</p>
          <p className="ws-text">Unsent commits and drafts are deleted from this browser for good: they were never sent anywhere, so no copy is kept. Nothing in your repositories or in this workspace changes.</p>
        </div>
        <div className="ws-actions">
          <button ref={keep} type="button" className="ws-btn ws-btn-secondary" disabled={busy} onClick={() => setAsking(false)}>Keep it</button>
          <button type="button" className="ws-btn ws-btn-danger" disabled={busy} onClick={() => { void remove(); }}>{busy ? 'Removing…' : 'Remove'}</button>
        </div>
      </dialog>
    </div>
  );
}

const formatDay = (value: string): string => {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleDateString(undefined, { year: 'numeric', month: 'long', day: 'numeric' });
};

/* Management -> Workspace administration: what the workspace is, who is in it, and what it can use, with its identifiers to copy. */
export function WorkspaceAdminPage({ contract, link }: { readonly contract: WorkspaceContract; readonly link: PageLinkOf }): ReactElement {
  const { workspace } = contract;
  const personal = workspace.kind === 'personal';
  const { available, total } = coverage(contract);
  const areas = WORKSPACE_PAGES.filter(one => one.group !== 'personal' && !one.part && one.path !== '/workspace/management/workspace');
  return (
    <div className="ws-sections">
      <section className="ws-section" aria-labelledby="wsAdminTitle">
        <div className="ws-section-head">
          <h2 className="ws-section-title" id="wsAdminTitle">{personal ? 'Personal workspace' : 'Workspace'}</h2>
          <p className="ws-section-text">Created with your account. Its findings, scans and decisions are readable by its members only.</p>
        </div>
        <div className="ws-section-body">
          <dl className="ws-facts">
            <Row label="Your role">{workspace.role === 'owner' ? 'Owner' : workspace.role}</Row>
            <Row label="Members">{personal ? 'You alone' : 'Not listed here'}</Row>
            <Row label="Created">{formatDay(workspace.createdAt)}</Row>
            <Row label="Workspace id"><Copyable value={workspace.id} label="the workspace id" /></Row>
          </dl>
          {personal ? <p className="ws-text ws-muted">A personal workspace has one member. Inviting others needs a shared workspace, which this deployment does not create.</p> : null}
        </div>
      </section>
      <section className="ws-section" aria-labelledby="wsAreasTitle">
        <div className="ws-section-head">
          <h2 className="ws-section-title" id="wsAreasTitle">What it can use</h2>
          <p className="ws-section-text">{available} of {total} areas of the workspace contract are open here. The rest have checked nothing, so none of them has a result.</p>
        </div>
        <div className="ws-section-body">
          <table className="ws-table">
            <caption className="ws-sr">Each area of the workspace, whether it is open here, and what it needs</caption>
            <thead><tr><th scope="col">Area</th><th scope="col">Here</th></tr></thead>
            <tbody>
              {areas.map(one => {
                const capability = capabilityOf(contract, one.capability);
                const said = capability ? stateLabel(capability) : 'Unconfirmed';
                return (
                  <tr key={one.path}>
                    <th scope="row">
                      <span className="ws-cell-stack">
                        <span className="ws-area"><PageMark icon={one.icon} className="ws-area-icon" />{said === null ? link(one.path, one.label) : one.label}</span>
                        {said === null ? null : <span className="ws-row-meta">{one.needs}</span>}
                      </span>
                    </th>
                    <td>{said === null ? <StatusChip look={{ tone: 'good', glyph: 'check' }}>Open</StatusChip> : <StatusChip look={{ tone: 'neutral', glyph: 'dash' }}>{said}</StatusChip>}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
