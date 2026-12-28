/*
 * The workspace's rail (NX-6).
 *
 * Each entry is its mark and its name on one line; the page in view stands on graphite with an edge of ink. Groups past
 * the first fold like a menu, and folded say how many pages they hold. What is not open here is one fold at the end,
 * each page with why. The brand is at the head, the workspace, its state and whose account it is at the foot.
 *
 * Wide, the rail stands beside the page and may be narrowed to its marks (56px); the choice is kept in this browser
 * under the key that the earlier product's rail had. Narrowed, every name is still the entry's name for a screen
 * reader, and its title for a pointer. Narrow, it is a modal drawer: the shell makes the page behind it inert, and the
 * drawer closes with its close control, Escape, the scrim, or a swipe to the left (features/shell/rail.ts decides a drag).
 */
import { useRef, useState } from 'react';
import type { CSSProperties, MouseEvent as ReactMouseEvent, PointerEvent as ReactPointerEvent, ReactElement, RefObject } from 'react';

import { PRODUCT_NAME } from '../../../../../packages/contracts/src/product.ts';
import type { NavGroup, NavigationView, PageIcon, WorkspacePage } from '../../account/workspace-routes.ts';
import { ToneIcon } from '../assets/AssetPages.tsx';
import type { Look } from '../assets/assets-model.ts';
import { dragAxis, dragCloses, dragOffset, entryTitle } from './rail.ts';

/* Each mark on a 24-unit square, stroked; all of them this product's own. */
const ICONS: Readonly<Record<PageIcon, string>> = Object.freeze({
  overview: 'M4.6 3h4.8A1.6 1.6 0 0 1 11 4.6v4.8A1.6 1.6 0 0 1 9.4 11H4.6A1.6 1.6 0 0 1 3 9.4V4.6A1.6 1.6 0 0 1 4.6 3zM14.6 3h4.8A1.6 1.6 0 0 1 21 4.6v4.8a1.6 1.6 0 0 1-1.6 1.6h-4.8A1.6 1.6 0 0 1 13 9.4V4.6A1.6 1.6 0 0 1 14.6 3zM4.6 13h4.8a1.6 1.6 0 0 1 1.6 1.6v4.8A1.6 1.6 0 0 1 9.4 21H4.6A1.6 1.6 0 0 1 3 19.4v-4.8A1.6 1.6 0 0 1 4.6 13zM14.6 13h4.8a1.6 1.6 0 0 1 1.6 1.6v4.8a1.6 1.6 0 0 1-1.6 1.6h-4.8a1.6 1.6 0 0 1-1.6-1.6v-4.8a1.6 1.6 0 0 1 1.6-1.6z',
  assets: 'M12 8.8a3.2 3.2 0 1 0 0 6.4 3.2 3.2 0 0 0 0-6.4zM3.7 16.4c-1.2-2.4 2.3-6.5 7.7-9.2s10.6-3.1 11.8-.7-2.3 6.5-7.7 9.2-10.6 3.1-11.8.7z',
  sites: 'M4.6 4h14.8A1.6 1.6 0 0 1 21 5.6v12.8a1.6 1.6 0 0 1-1.6 1.6H4.6A1.6 1.6 0 0 1 3 18.4V5.6A1.6 1.6 0 0 1 4.6 4zM3 8.5h18M6.5 6.25h.01M9 6.25h.01',
  findings: 'M4 5.5h16M4 12h16M4 18.5h10M19 16.9a1.6 1.6 0 1 0 0 3.2 1.6 1.6 0 0 0 0-3.2z',
  activity: 'M12 3.5a8.5 8.5 0 1 0 0 17 8.5 8.5 0 0 0 0-17zM12 7.5V12l3 2',
  reports: 'M7 3h7l4 4v14H7zM14 3v4h4M10 12h5M10 16h5',
  neural: 'M2 12h3.4l2.3-7 3.4 14 2.6-9.4 1.8 5 1.6-2.6H22',
  code: 'M12 6.8a5.2 5.2 0 1 0 0 10.4 5.2 5.2 0 0 0 0-10.4zM7.4 10.4c3 1.2 6.2 1.2 9.2 0M14.5 2c-2 .2-5.6 8.2-5.6 10s.8 9.8 2.6 10',
  secrets: 'M11 4.2a6.8 6.8 0 1 0 0 13.6 6.8 6.8 0 0 0 0-13.6zM15.9 15.9l4.4 4.4M11 8.1v3.2M11 13.8v.1',
  dependencies: 'M12 3l8 4.5v9L12 21l-8-4.5v-9zM12 12l8-4.5M12 12v9M12 12L4 7.5',
  history: 'M3.5 12a8.5 8.5 0 1 0 2.5-6M3.5 4v4h4M12 8v4l2.5 2.5',
  assurance: 'M20.4 11.2A8.5 8.5 0 1 1 15 4.1M8.4 11.4l3.1 3.1 8.8-9',
  assessments: 'M12 3.5a8.5 8.5 0 1 0 0 17 8.5 8.5 0 0 0 0-17zM3.5 12h17M12 3.5c2.6 2.4 3.8 5.3 3.8 8.5s-1.2 6.1-3.8 8.5c-2.6-2.4-3.8-5.3-3.8-8.5S9.4 5.9 12 3.5z',
  defense: 'M7.4 10.5h9.2a2.4 2.4 0 0 1 2.4 2.4v5.2a2.4 2.4 0 0 1-2.4 2.4H7.4A2.4 2.4 0 0 1 5 18.1v-5.2a2.4 2.4 0 0 1 2.4-2.4zM8.2 10.5V7.8a3.8 3.8 0 0 1 7.6 0v2.7M12 14.4v2.4',
  agents: 'M12 3v3M8 6h8a3 3 0 0 1 3 3v6a3 3 0 0 1-3 3H8a3 3 0 0 1-3-3V9a3 3 0 0 1 3-3zM9.5 11.5h.01M14.5 11.5h.01M9 15h6',
  providers: 'M12 2.5l2.2 6.3 6.3 2.2-6.3 2.2L12 19.5l-2.2-6.3L3.5 11l6.3-2.2z',
  tools: 'M14.7 6.3a4 4 0 0 0-5.4 5.4L3.5 17.5l3 3 5.8-5.8a4 4 0 0 0 5.4-5.4l-2.5 2.5-2.5-.5-.5-2.5z',
  integrations: 'M9 7V3M15 7V3M7 7h10v4a5 5 0 0 1-10 0zM12 16v5',
  policies: 'M12 3.2l7.4 3.1v5.4c0 4.4-3.1 8-7.4 9.6-4.3-1.6-7.4-5.2-7.4-9.6V6.3zM9.2 12.1l2 2.1 3.6-3.9',
  audit: 'M9 4h6M9 4a2 2 0 0 0-2 2H5v15h14V6h-2a2 2 0 0 0-2-2M9 12l2 2 4-4',
  workspace: 'M4 6h9M17 6h3M4 12h3M11 12h9M4 18h11M19 18h1M15 4v4M9 10v4M17 16v4',
  profile: 'M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM4 21a8 8 0 0 1 16 0',
  sessions: 'M4 5h16v11H4zM8 20h8M12 16v4',
  appearance: 'M12 3.5a8.5 8.5 0 1 0 0 17zM12 3.5a8.5 8.5 0 0 1 0 17',
  privacy: 'M12 3.2l7.4 3.1v5.4c0 4.4-3.1 8-7.4 9.6-4.3-1.6-7.4-5.2-7.4-9.6V6.3zM12 9.5v4M12 16v.1'
});

export function PageMark({ icon, className = 'ws-rail-icon' }: { readonly icon: PageIcon; readonly className?: string }): ReactElement {
  return <svg className={className} viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d={ICONS[icon]} /></svg>;
}

function Chevron(): ReactElement {
  return <svg className="ws-rail-chev" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="M6 9l6 6 6-6" /></svg>;
}

/* An entry: a link that the shell follows itself on a plain click, and the browser on a modified one. `said` is why one is not open here. */
function Entry({ target, label = target.label, said, current, collapsed, index, onGo }: {
  readonly target: WorkspacePage; readonly label?: string; readonly said?: string; readonly current: boolean; readonly collapsed: boolean;
  readonly index: number; readonly onGo: (to: string) => void;
}): ReactElement {
  const follow = (event: ReactMouseEvent<HTMLAnchorElement>): void => {
    if (event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    onGo(target.path);
  };
  return (
    <li className="ws-rail-li" style={order(index)}>
      <a href={target.path} className="ws-rail-item" aria-current={current ? 'page' : undefined} title={entryTitle(label, target.descriptor, collapsed) ?? undefined} onClick={follow}>
        <PageMark icon={target.icon} />
        <span className="ws-rail-t">{label}</span>
        {said ? <span className="ws-rail-d">{said}</span> : null}
      </a>
    </li>
  );
}

/* A block's place in the drawer's arrival, as the stylesheet reads it (--ws-i). */
const order = (at: number): CSSProperties => ({ '--ws-i': String(at) }) as CSSProperties;

/* The head arrives first (0); the groups start after it. */
const FIRST_GROUP_AT = 1;

export interface RailFoot {
  readonly workspace: string;
  readonly role: string;
  readonly email: string;
  /* Where the contract stands: read and current, being read, or not read. */
  readonly state: 'ready' | 'reading' | 'failed';
}
const FOOT_WORDS: Readonly<Record<RailFoot['state'], string>> = Object.freeze({
  ready: 'Workspace open', reading: 'Loading the workspace…', failed: 'Workspace unavailable'
});
const FOOT_LOOKS: Readonly<Record<RailFoot['state'], Look>> = Object.freeze({
  ready: { tone: 'good', glyph: 'check' }, reading: { tone: 'pending', glyph: 'ring' }, failed: { tone: 'serious', glyph: 'alert' }
});

export interface RailProps {
  readonly view: NavigationView;
  readonly current: string | null;
  readonly collapsed: boolean;
  readonly onCollapse: () => void;
  /* Whether the rail is the narrow screen's drawer, open. */
  readonly drawer: boolean;
  readonly onClose: () => void;
  readonly onGo: (to: string) => void;
  readonly foot: RailFoot;
  readonly navRef: RefObject<HTMLElement | null>;
}

/* One name for the narrowing switch; whether it is on is its pressed state, so the two never say opposite things. */
const NARROW_LABEL = 'Narrow the sidebar to its marks';

export function WorkspaceRail({ view, current, collapsed, onCollapse, drawer, onClose, onGo, foot, navRef }: RailProps): ReactElement {
  const [folded, setFolded] = useState<ReadonlySet<NavGroup>>(() => new Set());
  const [closedOpen, setClosedOpen] = useState(false);
  const [drag, setDrag] = useState<number | null>(null);
  const start = useRef<{ readonly x: number; readonly y: number; readonly t: number; decided: boolean | null } | null>(null);
  const toggle = (group: NavGroup): void => setFolded(now => {
    const next = new Set(now);
    if (next.has(group)) next.delete(group); else next.add(group);
    return next;
  });
  /* Each block's place in the drawer's arrival, top to bottom: the head is the first, the groups follow it. */
  let index = FIRST_GROUP_AT;

  /* A finger dragging the drawer to the left moves it with the finger; let go far or fast enough and it closes. */
  const down = (event: ReactPointerEvent<HTMLElement>): void => {
    if (!drawer || event.pointerType !== 'touch') return;
    start.current = { x: event.clientX, y: event.clientY, t: event.timeStamp, decided: null };
  };
  const move = (event: ReactPointerEvent<HTMLElement>): void => {
    const from = start.current;
    if (!from) return;
    from.decided = dragAxis(event.clientX - from.x, event.clientY - from.y, from.decided);
    if (from.decided) setDrag(dragOffset(event.clientX - from.x));
  };
  const up = (event: ReactPointerEvent<HTMLElement>): void => {
    const from = start.current;
    start.current = null;
    if (!from || !from.decided) { setDrag(null); return; }
    const width = navRef.current?.getBoundingClientRect().width ?? 0;
    setDrag(null);
    if (dragCloses(event.clientX - from.x, event.timeStamp - from.t, width)) onClose();
  };

  /* Narrowed to its marks (a drawer never is), a group's heading is a rule: nothing to press, so nothing in the tab order. */
  const marksOnly = collapsed && !drawer;
  const sections = view.sections.map((section, at) => {
    const foldable = at > 0 && !marksOnly;
    const isFolded = foldable && folded.has(section.group) && !section.entries.some(one => one.page.path === current);
    const headIndex = index;
    index += 1;
    const entries = section.entries.map(({ page }) => {
      const mine = index;
      index += 1;
      return <Entry key={page.path} target={page} current={page.path === current} collapsed={collapsed} index={mine} onGo={onGo} />;
    });
    const listId = `wsRailGroup-${section.group}`;
    return (
      <div className="ws-rail-group" key={section.group} data-folded={isFolded ? 'true' : 'false'}>
        {foldable ? (
          <button type="button" className="ws-rail-head-button" aria-expanded={!isFolded} aria-controls={listId} style={order(headIndex)}
            onClick={() => toggle(section.group)}>
            <span className="ws-rail-group-t">{section.label}</span>
            <span className="ws-rail-count" aria-hidden="true">{section.entries.length}</span>
            <Chevron />
          </button>
        ) : <p className="ws-rail-group-label" style={order(headIndex)}><span className="ws-rail-group-t">{section.label}</span></p>}
        <div className="ws-rail-fold" id={listId} data-open={isFolded ? 'false' : 'true'} inert={isFolded && !collapsed ? true : undefined}>
          <ul className="ws-rail-list" aria-label={section.label}>{entries}</ul>
        </div>
      </div>
    );
  });

  const closedId = 'wsRailClosed';
  const footAt = index + 1;
  const style = drag === null ? undefined : { transform: `translateX(${drag}px)` };
  return (
    <nav ref={navRef} id="wsNav" className="ws-rail" aria-label="Workspace" data-dragging={drag === null ? undefined : 'true'} style={style}
      onPointerDown={down} onPointerMove={move} onPointerUp={up} onPointerCancel={() => { start.current = null; setDrag(null); }}>
      <div className="ws-rail-top" style={order(0)}>
        <a className="ws-rail-brand" href="/workspace" onClick={event => { if (event.button === 0 && !event.metaKey && !event.ctrlKey) { event.preventDefault(); onGo('/workspace'); } }}>
          <svg className="ws-mark" aria-hidden="true" focusable="false"><use href="#nvMark" /></svg>
          <span className="ws-rail-word">{PRODUCT_NAME}</span>
        </a>
        <button type="button" className="ws-rail-collapse" onClick={onCollapse} aria-pressed={collapsed} aria-label={NARROW_LABEL}
          title={NARROW_LABEL}>
          <svg viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="M13.5 7l-5 5 5 5M19 7l-5 5 5 5" /></svg>
        </button>
        <button type="button" className="ws-rail-close" onClick={onClose} aria-label="Close navigation">
          <svg viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="M6 6l12 12M18 6L6 18" /></svg>
        </button>
      </div>
      <div className="ws-rail-body">
        {sections}
        {view.closed.length ? (
          <div className="ws-rail-group ws-rail-closed" data-folded={closedOpen ? 'false' : 'true'}>
            <button type="button" className="ws-rail-head-button" aria-expanded={closedOpen} aria-controls={closedId} style={order(index)}
              onClick={() => setClosedOpen(open => !open)}>
              <span className="ws-rail-group-t">Not in this workspace</span>
              <span className="ws-rail-count" aria-hidden="true">{view.closed.length}</span>
              <Chevron />
            </button>
            <div className="ws-rail-fold" id={closedId} data-open={closedOpen ? 'true' : 'false'} inert={!closedOpen && !collapsed ? true : undefined}>
              <ul className="ws-rail-list" aria-label="Not in this workspace">
                {view.closed.map(({ page, label, said }) => (
                  <Entry key={page.path} target={page} label={label} said={said} current={page.path === current} collapsed={collapsed} index={index} onGo={onGo} />
                ))}
              </ul>
            </div>
          </div>
        ) : null}
      </div>
      <div className="ws-rail-foot" style={order(footAt)}>
        <p className="ws-rail-state" data-tone={FOOT_LOOKS[foot.state].tone}>
          <ToneIcon glyph={FOOT_LOOKS[foot.state].glyph} />
          <span className="ws-rail-foot-text">
            <span className="ws-rail-t">{foot.workspace}</span>
            {/* The state is in words where there is something to say, and read out where all is as it should be. */}
            <span className="ws-rail-d">{foot.state === 'ready' ? <><span className="ws-sr">{FOOT_WORDS.ready}. </span>{foot.role} · {foot.email}</> : FOOT_WORDS[foot.state]}</span>
          </span>
        </p>
      </div>
    </nav>
  );
}
