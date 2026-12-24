/*
 * The account menu (NX-6): the person, not the workspace. Its button shows the account's initial and email; it opens a
 * short list of the person's own pages -- profile and security, sessions, appearance, privacy -- and signing out.
 * Workspace management is not here: it is the navigation's.
 *
 * It is a disclosure, not an application menu: the list holds links and one button, reached with Tab like any other,
 * and the arrow keys move between them too. Escape, a press outside it, focus moving on past it, or choosing an item
 * closes it, and Escape gives focus back to its button.
 */
import { useEffect, useId, useRef, useState } from 'react';
import type { KeyboardEvent as ReactKeyboardEvent, MouseEvent as ReactMouseEvent, ReactElement } from 'react';

import { pagesOf } from '../../account/workspace-routes.ts';
import { PageMark } from './WorkspaceRail.tsx';

/* The initial an account is drawn with: the first letter of its email, or a mark when there is none. */
export function initialOf(email: string): string {
  const first = email.trim().charAt(0);
  return first ? first.toUpperCase() : '•';
}

const ARROWS: Readonly<Record<string, number>> = Object.freeze({ ArrowDown: 1, ArrowUp: -1 });

export function AccountMenu({ email, current, onGo, onSignOut }: {
  readonly email: string; readonly current: string | null; readonly onGo: (to: string) => void; readonly onSignOut: () => void;
}): ReactElement {
  const [open, setOpen] = useState(false);
  const button = useRef<HTMLButtonElement>(null);
  const panel = useRef<HTMLDivElement>(null);
  const panelId = useId();
  const shown = email || 'Your account';

  useEffect(() => {
    if (!open) return undefined;
    panel.current?.querySelector<HTMLElement>('a,button')?.focus();
    const outside = (event: PointerEvent): void => {
      const target = event.target as Node | null;
      if (target && !panel.current?.contains(target) && !button.current?.contains(target)) setOpen(false);
    };
    document.addEventListener('pointerdown', outside);
    return () => document.removeEventListener('pointerdown', outside);
  }, [open]);

  const close = (refocus: boolean): void => {
    setOpen(false);
    if (refocus) button.current?.focus();
  };
  const key = (event: ReactKeyboardEvent<HTMLDivElement>): void => {
    if (event.key === 'Escape') { event.stopPropagation(); close(true); return; }
    const step = ARROWS[event.key];
    if (!step) return;
    event.preventDefault();
    const items = [...(panel.current?.querySelectorAll<HTMLElement>('a,button') ?? [])];
    const at = items.indexOf(document.activeElement as HTMLElement);
    items[(at + step + items.length) % items.length]?.focus();
  };
  const follow = (to: string) => (event: ReactMouseEvent<HTMLAnchorElement>): void => {
    if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    close(false);
    onGo(to);
  };

  return (
    /* Focus gone on to something outside the menu and its button: the panel would only cover it. */
    <div className="ws-account" onBlur={event => { if (event.relatedTarget && !event.currentTarget.contains(event.relatedTarget)) setOpen(false); }}>
      <button ref={button} type="button" className="ws-account-button" aria-expanded={open} aria-controls={panelId} onClick={() => setOpen(now => !now)}
        aria-label={`Account: ${shown}`}>
        <span className="ws-avatar" aria-hidden="true">{initialOf(email)}</span>
        <span className="ws-account-email" aria-hidden="true">{shown}</span>
        <svg className="ws-account-chev" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="M6 9l6 6 6-6" /></svg>
      </button>
      {open ? (
        <div ref={panel} id={panelId} className="ws-account-panel" onKeyDown={key}>
          <div className="ws-account-who">
            <span className="ws-avatar ws-avatar-large" aria-hidden="true">{initialOf(email)}</span>
            <span className="ws-account-who-text">
              <span className="ws-account-name">{shown}</span>
              <span className="ws-account-sub">Personal account · signed in with Clerk</span>
            </span>
          </div>
          <ul className="ws-account-list">
            {pagesOf('personal').map(one => (
              <li key={one.path}>
                <a className="ws-account-item" href={one.path} aria-current={one.path === current ? 'page' : undefined} onClick={follow(one.path)}>
                  <PageMark icon={one.icon} className="ws-account-icon" />{one.label}
                </a>
              </li>
            ))}
          </ul>
          <div className="ws-account-end">
            <button type="button" className="ws-account-item ws-account-out" onClick={() => { close(false); onSignOut(); }}>
              <svg className="ws-account-icon" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="M14 4h5v16h-5M10 8l-4 4 4 4M6 12h10" /></svg>
              Sign out
            </button>
          </div>
        </div>
      ) : null}
    </div>
  );
}
