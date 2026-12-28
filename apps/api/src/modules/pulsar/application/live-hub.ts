/*
 * The live streams open on this instance, by the account that follows them.
 *
 * Every page that follows a workspace's activity holds one entry here, and
 * three things act on them: a stream is admitted only under the limits for its
 * key and for the instance; one its reader closed is forgotten; and a shutdown
 * tells every reader before it goes. They share one registry, so a stream
 * closed by any of them is gone for all of them.
 */
import { canAcceptLiveClient } from './live-stream.ts';

/* An open event stream: the response it is written to. */
export interface LiveClient {
  write(chunk: string): unknown;
  end(): unknown;
}

export interface LiveHubLimits {
  /* Streams open on the instance at most. */
  readonly maxTotal: number;
  /* Streams open under one key at most. */
  readonly maxPerKey: number;
}

export interface LiveHub {
  /* How many streams are open. */
  count(): number;
  /* Whether one more stream may open for `key`. */
  admits(key: string): boolean;
  /* Registers an open stream. */
  add(key: string, client: LiveClient): void;
  /* Forgets a stream its reader closed. */
  remove(key: string, client: LiveClient): void;
  /* Tells every reader the instance is going, closes them, forgets them all, and admits no more. */
  shutdown(signal: string): void;
}

export function createLiveHub({ maxTotal, maxPerKey }: LiveHubLimits): LiveHub {
  const streams = new Map<string, Set<LiveClient>>();
  /* A stream still being opened when the instance goes would keep it from going. */
  let stopping = false;

  const count = (): number => {
    let total = 0;
    for (const clients of streams.values()) total += clients.size;
    return total;
  };

  return Object.freeze({
    count,
    admits(key: string): boolean {
      const scoped = streams.get(key);
      return !stopping && canAcceptLiveClient(count(), scoped ? scoped.size : 0, maxTotal, maxPerKey);
    },
    add(key: string, client: LiveClient): void {
      let clients = streams.get(key);
      if (!clients) {
        clients = new Set();
        streams.set(key, clients);
      }
      clients.add(client);
    },
    remove(key: string, client: LiveClient): void {
      const clients = streams.get(key);
      if (!clients) return;
      clients.delete(client);
      if (!clients.size) streams.delete(key);
    },
    shutdown(signal: string): void {
      stopping = true;
      for (const clients of streams.values()) {
        for (const client of clients) {
          try { client.write(`event: shutdown\ndata: ${JSON.stringify({ signal, at: new Date().toISOString() })}\n\n`); } catch { /* the reader is gone */ }
          try { client.end(); } catch { /* the reader is gone */ }
        }
      }
      streams.clear();
    }
  });
}
