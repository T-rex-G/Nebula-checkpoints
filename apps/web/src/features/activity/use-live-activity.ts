/*
 * Following what the workspace records, while the page is in view (NX-7,
 * ADR-124). Each message says where it leaves off, and a stream opened anew
 * goes on from the last one, so nothing recorded meanwhile is missed; a page
 * hidden holds no stream.
 *
 * The stream only adds to what a page has read. What a page shows is read
 * from the service as before, and a page that cannot follow says so and works
 * by reading again.
 */
import { useCallback, useEffect, useRef, useState } from 'react';

import { useVisible } from '../assets/AssetPages.tsx';
import { activityStream, readFollowed } from './activity-model.ts';
import type { ActivityEvent, Following } from './activity-model.ts';

export interface Follower {
  /* The stream is open, or the service is heard on it again: a page that follows from now on reads what it shows once more, for what came before that. */
  readonly onOpen?: () => void;
  readonly onEvents: (events: readonly ActivityEvent[]) => void;
  /* Too much was missed to be told of one by one, what came could not be read, or the session has ended: what is shown has to be read again. */
  readonly onStale: () => void;
}

/* Some time from `ms` to twice as long. What changes for many workspaces at once is told to all of their pages at once, and these are not all to ask in the same moment. */
export const spread = (ms: number): number => Math.round(ms * (1 + Math.random()));
/* What is recorded comes in bursts, as a scan's steps do: one read, a moment after the first of them, is of them all. It is told of which stages they were. */
const SOON_MS = 1_500;
export function useSoon(run: (stages: ReadonlySet<string>) => void): (stages: readonly string[]) => void {
  const timer = useRef<number | null>(null);
  const heard = useRef(new Set<string>());
  const latest = useRef(run);
  useEffect(() => { latest.current = run; });
  useEffect(() => () => { if (timer.current !== null) window.clearTimeout(timer.current); }, []);
  return useCallback(stages => {
    stages.forEach(stage => heard.current.add(stage));
    timer.current ??= window.setTimeout(() => {
      const all = heard.current;
      timer.current = null;
      heard.current = new Set();
      latest.current(all);
    }, spread(SOON_MS));
  }, []);
}

/* A stream refused is asked for again after this long; one that was only cut off, the browser connects again itself. */
const AGAIN_MS = 60_000;
/* The server speaks every quarter of a minute. A connection it has not been heard on for three of them may be dead with nobody told, and is opened anew. */
const SILENT_MS = 45_000;

/* Follows the activity of the workspace, or of none for null, after a cursor or from now on, and says whether the page is being told. */
export function useLiveActivity(workspaceId: string | null, after: string | null, follower: Follower): Following {
  const visible = useVisible();
  const [state, setState] = useState<Following>('off');
  const [attempt, setAttempt] = useState(0);
  const told = useRef(follower);
  /* How far the page has been told, since it began at `after`. */
  const place = useRef({ after, at: after });
  /* After a message it cannot read a page waits before it follows again, wherever from: the same one may still be ahead. */
  const resting = useRef(false);
  useEffect(() => { told.current = follower; });
  useEffect(() => {
    if (!workspaceId || typeof EventSource === 'undefined') {
      setState('off');
      return undefined;
    }
    setState('connecting');
    if (!visible) return undefined;
    if (place.current.after !== after) place.current = { after, at: after };
    let timer: number | undefined;
    const anew = (ms: number): void => {
      window.clearTimeout(timer);
      timer = window.setTimeout(() => { resting.current = false; setAttempt(n => n + 1); }, ms);
    };
    if (resting.current) {
      anew(AGAIN_MS);
      return () => window.clearTimeout(timer);
    }
    const source = new EventSource(activityStream(workspaceId, place.current.at));
    const stop = (now: Following, ms = AGAIN_MS): void => {
      source.close();
      setState(now);
      anew(ms);
    };
    const on = (name: string, hear: (data: unknown) => void): void => source.addEventListener(name, message => {
      const { data, lastEventId } = message as MessageEvent<unknown>;
      if (lastEventId) place.current = { after, at: lastEventId };
      anew(SILENT_MS);
      hear(data);
    });
    anew(SILENT_MS);
    source.addEventListener('open', () => {
      anew(SILENT_MS);
      setState('live');
      told.current.onOpen?.();
    });
    on('quiet', () => {});
    on('waiting', () => setState('connecting'));
    /* The service is back, as when a stream opens: what failed while it was away is read once more. */
    on('resumed', () => {
      setState('live');
      told.current.onOpen?.();
    });
    on('activity', data => {
      const events = readFollowed(data);
      if (events) { told.current.onEvents(events); return; }
      resting.current = true;
      stop('connecting');
      told.current.onStale();
    });
    /* A page that follows from now on begins there again; one that began at a cursor is given another by what it reads. */
    on('reset', () => {
      place.current = { after, at: after };
      stop('connecting', after === null ? 0 : AGAIN_MS);
      told.current.onStale();
    });
    on('ended', () => {
      stop('off');
      told.current.onStale();
    });
    source.addEventListener('error', () => {
      if (source.readyState === EventSource.CLOSED) stop('off');
      else setState('connecting');
    });
    return () => {
      window.clearTimeout(timer);
      source.close();
    };
  }, [workspaceId, after, visible, attempt]);
  return state;
}
