/*
 * The bell in the top bar, its unread marker, and the dialog it opens.
 *
 * The marker reports what this session loaded, and nothing when it has loaded
 * nothing. The count comes from the same list the dialog renders -- there is
 * no separate unread endpoint to consult, so asking for one would be inventing
 * a second source that could disagree with what the reader then sees. A
 * refusal leaves the marker exactly as it was rather than clearing it,
 * because "we could not ask" is not "there is nothing".
 *
 * An answer belongs to the reader and the screen it was asked for: one that
 * arrives after the reader changed, or after the page moved on, lands on
 * nothing, and an earlier request never repaints over a later one.
 */

/* One notification, as the server lists it. */
export interface Notice {
  readonly unread?: boolean;
  readonly repo?: string;
  readonly reason?: string;
  readonly updated_at?: string;
  readonly type?: string;
  readonly title?: string;
  readonly web?: string;
}

export interface NotificationsDeps {
  /* An element of the page, by selector. */
  readonly find: (selector: string) => HTMLElement | null;
  /* Who is signed in (the same value while it is the same reader), and the epoch of what is shown. */
  readonly identity: () => unknown;
  readonly epoch: () => number;
  readonly api: (path: string) => Promise<unknown>;
  /* Whether the deployment refuses notifications. */
  readonly blocked: () => boolean;
  readonly modal: (request: { readonly title: string; readonly okText: string; readonly bodyHTML: string }) => unknown;
  /* Whether the dialog opened last is still the one showing, asked once it was opened. */
  readonly modalOwner: () => () => boolean;
  readonly create: (tag: string) => HTMLElement;
  readonly escape: (text: unknown) => string;
  readonly ago: (iso: string | undefined) => string;
  /* A notification's own page, in a new tab. */
  readonly open: (url: string) => void;
}

export interface Notifications {
  /* The marker painted from a list: hidden for none, a dot for one, the count up to nine, then 9+. */
  paint(list: unknown): void;
  /* The reader's notifications, painted on the marker when they still belong; null when they no longer do. */
  load(): Promise<readonly Notice[] | null>;
  /* The marker brought up to date: cleared with nobody signed in, left alone where the deployment refuses. */
  refresh(): Promise<void>;
  /* The dialog the bell opens. */
  show(): Promise<void>;
}

const entries = (list: unknown): readonly Notice[] => (Array.isArray(list) ? list.filter(Boolean) as Notice[] : []);
const said = (error: unknown): string => (error instanceof Error ? error.message : String(error));

export function createNotifications(deps: NotificationsDeps): Notifications {
  let latest = 0;

  function paint(list: unknown): void {
    const marker = deps.find('#notifUnread');
    if (!marker) return;
    const unread = entries(list).filter(entry => entry.unread).length;
    marker.hidden = unread === 0;
    marker.textContent = unread > 9 ? '9+' : (unread > 1 ? String(unread) : '');
    const bell = deps.find('#notifBtn');
    if (bell) bell.setAttribute('aria-label', unread ? `Notifications, ${unread} unread` : 'Notifications');
  }

  async function load(): Promise<readonly Notice[] | null> {
    const identity = deps.identity();
    const epoch = deps.epoch();
    const request = ++latest;
    const list = await deps.api('/api/notifications');
    if (!identity || identity !== deps.identity() || epoch !== deps.epoch()) return null;
    /* A background refresh must not replace a more recently requested inbox. */
    if (request === latest) paint(list);
    return entries(list);
  }

  async function refresh(): Promise<void> {
    /* Both directions through one door. Returning early on a session with no
       identity left whatever the last session lit still lit, so a reader who
       signed out kept someone else's count over a bell they could not open. */
    if (!deps.identity()) { paint([]); return; }
    /* Asking through a capability the deployment has refused would spend a
       request to be told no, and would light nothing either way. */
    if (deps.blocked()) return;
    try { await load(); } catch { /* left as it was */ }
  }

  async function show(): Promise<void> {
    deps.modal({ title: 'Notifications', okText: 'Close', bodyHTML: '<div class="skeleton" style="height:80px"></div>' });
    const ownsModal = deps.modalOwner();
    try {
      const list = await load();
      if (!list || !ownsModal()) return;
      const body = deps.find('#modalBody');
      if (!body) return;
      body.innerHTML = list.length ? '' : '<p class="hint">Inbox zero. \u2726</p>';
      for (const notice of list) {
        const row = deps.create('div');
        row.className = 'comment';
        row.style.cursor = 'pointer';
        row.innerHTML = `<div class="comment-head">${notice.unread ? '<span class="notif-unread"></span>' : ''}
          <span class="mono">${deps.escape(notice.repo || '')}</span><span>${deps.escape(notice.reason)}</span><span>${deps.escape(deps.ago(notice.updated_at))}</span></div>
        <div class="comment-body"></div>`;
        const text = row.querySelector('.comment-body');
        if (text) text.textContent = `${notice.type || ''}: ${notice.title || ''}`;
        const web = notice.web;
        if (web) row.addEventListener('click', () => deps.open(web));
        body.appendChild(row);
      }
    } catch (error) {
      const body = deps.find('#modalBody');
      if (body && ownsModal()) body.innerHTML = `<p class="hint">\u26a0 ${deps.escape(said(error))}</p>`;
    }
  }

  return { paint, load, refresh, show };
}
