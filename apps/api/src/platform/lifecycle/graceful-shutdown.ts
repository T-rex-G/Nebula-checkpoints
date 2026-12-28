/*
 * Stopping, once, on the first signal.
 *
 * In order: the stop is logged; the live streams are told why they end; the
 * server stops accepting connections and, once the open ones have closed, the
 * pool is closed and the process exits cleanly. A pool that fails to close
 * does not hold the exit.
 *
 * A timer bounds the whole of it -- after ten seconds the process exits with a
 * failure regardless -- and does not itself keep the process alive.
 */

export interface GracefulShutdownDeps {
  /* The live streams, told why they end. */
  readonly closeStreams: (signal: string) => void;
  readonly server: () => { close(callback: () => void): unknown };
  readonly closeDatabase: () => Promise<unknown>;
  readonly exit: (code: number) => void;
  readonly forceAfterMs?: number;
}

const FORCE_AFTER_MS = 10000;

export function createGracefulShutdown(deps: GracefulShutdownDeps) {
  let stopping = false;

  async function shutdown(signal: string): Promise<void> {
    if (stopping) return;
    stopping = true;
    console.log(JSON.stringify({ t: new Date().toISOString(), event: 'shutdown', signal }));
    deps.closeStreams(signal);
    const force = setTimeout(() => deps.exit(1), deps.forceAfterMs ?? FORCE_AFTER_MS);
    if (typeof force.unref === 'function') force.unref();
    deps.server().close(async () => {
      try { await deps.closeDatabase(); } catch {}
      clearTimeout(force);
      deps.exit(0);
    });
  }

  return { shutdown, shuttingDown: () => stopping };
}

export type GracefulShutdown = ReturnType<typeof createGracefulShutdown>;
