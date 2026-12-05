/*
 * What the neural map reads of the repository it shows, and how it stays
 * current: the twelve readings asked together, the persisted event history
 * caught up from its cursor a page at a time, and the verified live stream
 * that says when there is more.
 *
 * A reading belongs to the repository and branch it was asked for. Opening
 * another, or leaving the map, cancels what is on its way; an answer that
 * arrives after that lands on nothing, so one repository's map is never
 * drawn under another's name. Every reading and catch-up counts against a
 * generation that a cancellation moves.
 *
 * The event history is caught up from the cursor the server gave, at most
 * five pages at a time; the cursor is accepted only with the events it
 * acknowledges. A failed catch-up is retried with growing pauses, three
 * times; a Refresh pressed meanwhile reads the whole map again as soon as the
 * attempt in flight fails. A stream event says only that there is more to
 * read: what it carries is never drawn until the history confirms it.
 */

export interface NeuralWork { readonly owner: string; readonly repo: string; readonly branch?: string }
/* Whether `value` is a repository the map can read: its owner and name, and its branch when it has one. */
export function isNeuralWork(value: unknown): value is NeuralWork {
  if (typeof value !== 'object' || value === null) return false;
  const branch: unknown = Reflect.get(value, 'branch');
  return typeof Reflect.get(value, 'owner') === 'string' && typeof Reflect.get(value, 'repo') === 'string' && (branch === undefined || typeof branch === 'string');
}

/* An event of the persisted history: its id orders and deduplicates it. */
interface HistoryEvent { readonly id?: unknown; readonly createdAt?: string }

export interface NeuralHistory {
  readonly available?: boolean;
  readonly events?: readonly HistoryEvent[];
  readonly cursor?: string;
  readonly hasMore?: boolean;
  readonly truncatedBefore?: boolean;
}

/* What the map read: each reading, its failures, and which sources could not be read. */
export interface MapData {
  safety: unknown; refs: unknown; activity: unknown; deps: unknown; actions: unknown; sessions: unknown;
  live: { readonly available?: boolean; readonly connected?: boolean; readonly reason?: string } | null;
  intelligence: NeuralHistory; signedSnapshots: unknown; access: unknown; scanner: unknown; exposure: unknown;
  storedSnapshot: unknown; errors: string[]; unavailable?: string[];
}

/* A verified live stream as the browser's EventSource offers one. */
export interface LiveStream {
  addEventListener(name: string, listener: (event: { data?: string }) => void): void;
  onerror: (() => void) | null;
  close(): void;
}

/* The map's state, as far as its reading keeps it. The map shares the same object. */
export interface ReadingState {
  active: boolean;
  paused: boolean;
  userCamera: boolean;
  loadedKey: string;
  loading: boolean;
  loadingKey: string;
  data: MapData | null;
  nodes: readonly unknown[];
  intelligenceCursor: string;
  catchUpBusy: boolean;
  catchUpPending: boolean;
  reloadPending: boolean;
  catchUpError: string;
  catchUpRetries: number;
  loadController: AbortController | null;
  catchUpController: AbortController | null;
  eventSource: LiveStream | null;
  eventSourceKey: string;
  liveStatus: string;
  liveReloadTimer: unknown;
}

/* What the map draws, said to it at each turn of a reading. */
export interface ReadingView {
  /* The last repository's map, its figures, card, search and timeline let go of. */
  forget(): void;
  /* A reading begins: the cover over a first map, or the map kept up while it is refreshed. */
  reading(refreshing: boolean): void;
  /* The map kept from before, shown again as it was; and how many of its nodes are in view, said. */
  resumed(): void;
  recount(): void;
  /* The readings made into the graph; then drawn, a first map framed and a refreshed one left where the reader put it. */
  built(): void;
  drawn(refreshing: boolean): void;
  /* A reading has ended, drawn or not. */
  settled(): void;
  /* The history caught up, or behind and saying so. */
  caughtUp(): void;
  behind(): void;
  /* The map's status line, and the label it would say for the stream as it stands. `live` is whether the
   * map stands whole and current; a pause is the view's to show, not the reading's to fold in. */
  setStream(label: string, live: boolean): void;
  streamLabel(): string;
  /* Which readings came back incomplete. */
  gaps(data: MapData): readonly unknown[];
  /* When the map was last read, as a reader's clock says it. */
  synced(text: string): void;
}

export interface NeuralReadingDeps {
  readonly map: ReadingState;
  readonly state: { readonly work: NeuralWork | null };
  readonly api: (path: string, init?: { signal?: AbortSignal }) => Promise<unknown>;
  /* A live stream of a path, or nothing where the browser offers none. */
  readonly stream: (path: string) => LiveStream | null;
  readonly later: (run: () => void, ms: number) => unknown;
  readonly cancelLater: (handle: unknown) => void;
  readonly storage: () => { getItem(key: string): string | null };
  readonly purge: (full: boolean) => Promise<unknown>;
  readonly reload: () => void;
  readonly toast: (message: string, kind?: string) => void;
  readonly log: { error(...args: unknown[]): void; warn(...args: unknown[]): void };
  /* The time now, as a reader's clock says it. */
  readonly clock: () => string;
  readonly view: ReadingView;
}

export interface NeuralReading {
  load(force?: boolean): Promise<void>;
  reset(): void;
  cancel(): void;
  closeStream(): void;
  ensureStream(): void;
  catchUp(): Promise<void>;
  storedSnapshot(): unknown;
}

const SOURCES = ['Safety', 'References', 'Activity', 'Dependencies', 'Workflows', 'Sessions', 'Live events', 'Event history', 'Recovery', 'Access', 'Upload scanner', 'Exposure'];

function settled<T>(result: PromiseSettledResult<unknown> | undefined, fallback: T): T {
  return result && result.status === 'fulfilled' ? result.value as T : fallback;
}

/* What went wrong, in the words the error carries. */
function said(error: unknown): string {
  return (error && (error as { message?: string }).message) as string;
}

export function createNeuralReading(deps: NeuralReadingDeps): NeuralReading {
  const { map: NVN, state, view } = deps;
  /*
   * Which repository the reading belongs to. Opening another moves it (see
   * reset), and a load or a catch-up in flight for the last one lands on
   * nothing.
   */
  let generation = 0;

  function workPath(): string {
    const w = state.work;
    return w ? `${encodeURIComponent(w.owner)}/${encodeURIComponent(w.repo)}` : '';
  }
  function repoKey(): string {
    const w = state.work;
    return w ? `${w.owner}/${w.repo}@${w.branch || ''}` : '';
  }

  function storedSnapshot(): unknown {
    try {
      const key = state.work ? `nv_snap_${state.work.owner}/${state.work.repo}` : '';
      return key ? JSON.parse(deps.storage().getItem(key) || 'null') : null;
    } catch { return null; }
  }

  async function load(force = false): Promise<void> {
    const work = state.work;
    if (!work) return;
    const key = repoKey();
    /*
     * Another repository, or another branch: the last map goes before this
     * one is drawn, and so does a reading of the last one still on its way --
     * waited for, it would be dropped on arrival and this one never read.
     */
    if ((NVN.loadedKey && NVN.loadedKey !== key) || (NVN.loading && NVN.loadingKey !== key)) reset();
    if (NVN.loading) return;
    /* Catching up defers a reload; a catch-up that has failed does not, so Refresh still reads the map again. */
    if (NVN.catchUpBusy || (NVN.active && !NVN.catchUpError && NVN.data && NVN.data.intelligence && NVN.data.intelligence.hasMore)) {
      NVN.reloadPending = true;
      if (!NVN.catchUpBusy) void catchUp();
      return;
    }
    if (!force && NVN.loadedKey === key && NVN.nodes.length) {
      view.resumed(); ensureStream();
      void catchUp(); view.recount(); return;
    }
    const mine = generation;
    const controller = new AbortController();
    NVN.loadController = controller;
    const read = (path: string): Promise<unknown> => deps.api(path, { signal: controller.signal });
    NVN.loading = true;
    NVN.loadingKey = key;
    /* A refresh keeps the map up and says it is syncing; only a first reading is covered. */
    const refreshing = NVN.nodes.length > 0;
    view.reading(refreshing);
    view.setStream('SYNCING', false);
    try {
      const base = `/api/repo/${workPath()}`;
      const branch = encodeURIComponent(work.branch || '');
      /* Without a selected branch, every read asks for the default branch rather than an empty name. */
      const requests = await Promise.allSettled([
        read('/api/safety'),
        read(`${base}/refs-snapshot`),
        read(`${base}/activity?days=30${branch ? `&ref=${branch}` : ''}`),
        read(`${base}/audit-deps${branch ? `?ref=${branch}` : ''}`),
        read(`${base}/actions${branch ? `?branch=${branch}` : ''}`),
        read('/api/security/sessions'),
        read(`${base}/live-events/status`),
        read(`${base}/intelligence/events?limit=500`),
        read(`${base}/signed-snapshots`),
        read(`${base}/access-surface`),
        read('/api/security/scanner-status'),
        /* What the Exposure scans found -- in the tree and in history -- already
         * masked by the server: never the secret, and a path only as a screen may show it. */
        read(`${base}/exposure/findings?limit=60`)
      ]);
      if (mine !== generation || repoKey() !== key) return;
      const intelligence = settled<NeuralHistory>(requests[7], { available: false, events: [] });
      const data: MapData = {
        safety: settled(requests[0], { readOnly: false, freezeSync: false, protected: {} }),
        refs: settled(requests[1], { refs: [], tags: [], defaultBranch: work.branch }),
        activity: settled(requests[2], { commits: [], pulls: [], issues: [], releases: [] }),
        deps: settled(requests[3], { scanned: 0, sources: [], vulnerable: [], details: {}, osv: { available: false, error: 'Dependency scan unavailable' }, dependabot: { available: false, alerts: [] } }),
        actions: settled(requests[4], []),
        sessions: settled(requests[5], { available: false, sessions: [] }),
        live: settled(requests[6], { available: false, connected: false }),
        intelligence,
        signedSnapshots: settled(requests[8], { available: false, snapshots: [] }),
        access: settled(requests[9], { available: false, partial: true, collaborators: [], deployKeys: [], webhooks: [], risk: { score: 0, severity: 'normal', reasons: [] } }),
        scanner: settled(requests[10], { builtin: { available: false }, yara: { configured: false, required: false } }),
        exposure: settled(requests[11], { findings: [], verifications: {} }),
        storedSnapshot: storedSnapshot(),
        errors: requests.map(r => r.status === 'rejected' ? said(r.reason) : '').filter(Boolean)
      };
      NVN.data = data;
      data.unavailable = requests.flatMap((result, index) => result.status === 'rejected' ? [SOURCES[index] as string] : []);
      NVN.catchUpError = '';
      NVN.intelligenceCursor = intelligence && intelligence.cursor ? intelligence.cursor : '';
      view.built();
      NVN.loadedKey = key;
      view.drawn(refreshing);
      ensureStream();
      view.setStream(view.streamLabel(), !(data.unavailable as string[]).length);
      view.synced(`${view.gaps(data).length ? 'Partial read' : 'Polled'} \u00b7 ${deps.clock()}`);
    } catch (error) {
      if (mine !== generation) return;
      deps.log.error('Neural graph load failed', error);
      deps.toast(`Neural map: ${said(error)}`, 'err');
      view.setStream('MAP UNAVAILABLE', false);
    } finally {
      if (mine === generation) {
        NVN.loading = false;
        NVN.loadController = null;
        view.settled();
        if (NVN.catchUpPending) { NVN.catchUpPending = false; void catchUp(); }
      }
    }
  }

  /*
   * Another repository was opened. The reading on its way, the stream and the
   * catch-up go at once, and the map lets go of the last repository's figures;
   * the next activation maps the new one from nothing, behind the cover.
   */
  function reset(): void {
    cancel();
    closeStream();
    deps.cancelLater(NVN.liveReloadTimer);
    NVN.loading = false;
    NVN.catchUpBusy = false;
    NVN.loadedKey = '';
    NVN.data = null;
    NVN.intelligenceCursor = '';
    view.forget();
  }

  function closeStream(): void {
    if (NVN.eventSource) { try { NVN.eventSource.close(); } catch { /* already closed */ } }
    NVN.eventSource = null; NVN.eventSourceKey = '';
    NVN.liveStatus = 'disconnected';
  }

  function cancel(): void {
    generation += 1;
    if (NVN.loadController) NVN.loadController.abort();
    if (NVN.catchUpController) NVN.catchUpController.abort();
    NVN.loadController = null; NVN.catchUpController = null;
    NVN.loading = false; NVN.catchUpBusy = false;
    NVN.catchUpPending = false; NVN.reloadPending = false;
    NVN.catchUpError = ''; NVN.catchUpRetries = 0;
    deps.cancelLater(NVN.liveReloadTimer);
  }

  function scheduleCatchUp(delay = 250): void {
    deps.cancelLater(NVN.liveReloadTimer);
    if (!NVN.active) return;
    NVN.liveReloadTimer = deps.later(() => { void catchUp(); }, delay);
  }

  async function catchUp(): Promise<void> {
    if (!NVN.active || !state.work || !NVN.data) return;
    if (NVN.loading || NVN.catchUpBusy) { NVN.catchUpPending = true; return; }
    const mine = generation;
    const key = repoKey();
    const base = workPath();
    const controller = new AbortController();
    NVN.catchUpController = controller;
    NVN.catchUpBusy = true;
    NVN.catchUpPending = false;
    let hasMore = false;
    try {
      const known = NVN.data.intelligence || {};
      const merged = new Map((known.events || []).filter(event => event && event.id).map(event => [event.id, event]));
      let after = NVN.intelligenceCursor || known.cursor || '';
      let truncatedBefore = !!known.truncatedBefore;
      let pages = 0;
      while (pages < 5) {
        const query = after ? `&after=${encodeURIComponent(after)}` : '';
        const page = await deps.api(`/api/repo/${base}/intelligence/events?limit=500${query}`, { signal: controller.signal }) as NeuralHistory;
        if (mine !== generation || key !== repoKey()) return;
        if (page.available === false) throw new Error('Persisted event history is unavailable');
        truncatedBefore = truncatedBefore || !!page.truncatedBefore;
        for (const event of page.events || []) if (event && event.id) merged.set(event.id, event);
        const next = String(page.cursor || '');
        hasMore = !!page.hasMore;
        if (hasMore && (!next || next === after)) throw new Error('Event history cursor did not advance');
        if (next) after = next;
        pages += 1;
        if (!hasMore) break;
      }
      if (mine !== generation || key !== repoKey() || !NVN.data) return;
      const events = [...merged.values()]
        .sort((a, b) => (new Date(a.createdAt || 0).getTime() - new Date(b.createdAt || 0).getTime()) || String(a.id).localeCompare(String(b.id)))
        .slice(-1500);
      /* The cursor and the events it acknowledges are accepted together. */
      NVN.intelligenceCursor = after;
      NVN.data.intelligence = { available: true, events, cursor: after, hasMore, truncatedBefore: truncatedBefore || merged.size > events.length };
      NVN.catchUpError = ''; NVN.catchUpRetries = 0;
      view.caughtUp();
    } catch (error) {
      if (mine !== generation || controller.signal.aborted) return;
      NVN.catchUpError = said(error) || 'Event history unavailable';
      NVN.catchUpRetries += 1;
      deps.log.warn('Neural intelligence catch-up failed', said(error));
      view.behind();
    } finally {
      if (mine === generation) {
        NVN.catchUpBusy = false; NVN.catchUpController = null;
        /* A Refresh pressed while an attempt was in flight is read as soon as
         * the attempt fails, not after every retry: the reload reads the
         * history afresh. One that succeeds still finishes catching up first. */
        if (NVN.catchUpError && NVN.reloadPending) { NVN.reloadPending = false; void load(true); }
        else if (NVN.catchUpError) {
          if (NVN.catchUpRetries <= 3) scheduleCatchUp(Math.min(30000, 1000 * 2 ** NVN.catchUpRetries));
        } else if (hasMore || NVN.catchUpPending) scheduleCatchUp();
        else if (NVN.reloadPending) { NVN.reloadPending = false; void load(true); }
      }
    }
  }

  function ensureStream(): void {
    const connected = !!(NVN.data && NVN.data.live && NVN.data.live.connected);
    const key = `${workPath()}:${connected}`;
    if (!NVN.active || !connected) { closeStream(); return; }
    if (NVN.eventSource && NVN.eventSourceKey === key) return;
    closeStream();
    const source = deps.stream(`/api/repo/${workPath()}/live-events/stream`);
    if (!source) return;
    NVN.eventSource = source; NVN.eventSourceKey = key;
    NVN.liveStatus = 'connecting';
    source.addEventListener('ready', () => {
      if (NVN.eventSource !== source || !NVN.active) return;
      NVN.liveStatus = 'live'; view.setStream(view.streamLabel(), true); void catchUp();
    });
    source.addEventListener('session-revoked', async () => {
      if (NVN.eventSource !== source || !NVN.active) return;
      try { await deps.purge(true); } catch { /* reloaded below either way */ }
      closeStream();
      deps.reload();
    });
    source.addEventListener('intelligence', event => {
      if (NVN.eventSource !== source || !NVN.active) return;
      let parsed: { severity?: string; summary?: string } | null = null;
      try { parsed = JSON.parse(String(event.data)); } catch { /* not one of ours */ }
      if (parsed && parsed.severity === 'critical') deps.toast(`Critical verified event: ${parsed.summary}`, 'err');
      scheduleCatchUp();
    });
    source.onerror = () => {
      if (NVN.eventSource !== source || !NVN.active) return;
      NVN.liveStatus = 'reconnecting';
      view.setStream('LIVE RECONNECTING', false);
      scheduleCatchUp(1200);
    };
  }

  return { load, reset, cancel, closeStream, ensureStream, catchUp, storedSnapshot };
}
