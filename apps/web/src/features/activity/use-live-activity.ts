/*
 * Following what the workspace records, while the page is in view (NX-7,
 * ADR-124). The browser keeps the stream's cursor and gives it back each time
 * it connects again, so nothing recorded meanwhile is missed; a page hidden
 * holds no stream, and one seen again follows from where it first began.
 *
 * The stream only adds to what a page has read. What a page shows is read
 * from the service as before, and a page that cannot follow says so and works
 * by reading again.
 */
import { useEffect, useRef, useState } from 'react';

import { useVisible } from '../assets/AssetPages.tsx';
import { readFollowed } from './activity-model.ts';
import type { ActivityEvent, Following } from './activity-model.ts';

export interface Follower {
  /* The stream is open: a page that follows from now on reads what it shows once more, for what came before that. */
  readonly onOpen?: () => void;
  readonly onEvents: (events: readonly ActivityEvent[]) => void;
  /* Too much was missed to be told of one by one, or the session has ended: what is shown has to be read again. */
  readonly onStale: () => void;
}

/* A stream refused is asked for again after this long; one that was only cut off, the browser connects again itself. */
const AGAIN_MS = 60_000;

/* Follows the stream at `path`, or nothing for null, and says whether the page is being told. */
export function useLiveActivity(path: string | null, follower: Follower): Following {
  const visible = useVisible();
  const [state, setState] = useState<Following>('off');
  const [attempt, setAttempt] = useState(0);
  const told = useRef(follower);
  useEffect(() => { told.current = follower; });
  useEffect(() => {
    if (!path || !visible || typeof EventSource === 'undefined') {
      setState('off');
      return undefined;
    }
    const source = new EventSource(path);
    let timer: number | undefined;
    const stop = (): void => {
      source.close();
      setState('off');
      timer = window.setTimeout(() => setAttempt(n => n + 1), AGAIN_MS);
    };
    const stale = (): void => {
      stop();
      told.current.onStale();
    };
    setState('connecting');
    source.addEventListener('open', () => {
      setState('live');
      told.current.onOpen?.();
    });
    source.addEventListener('waiting', () => setState('connecting'));
    source.addEventListener('resumed', () => setState('live'));
    source.addEventListener('activity', message => {
      const events = readFollowed((message as MessageEvent<unknown>).data);
      if (events?.length) told.current.onEvents(events);
    });
    source.addEventListener('reset', stale);
    source.addEventListener('ended', stale);
    source.addEventListener('error', () => {
      if (source.readyState === EventSource.CLOSED) stop();
      else setState('connecting');
    });
    return () => {
      window.clearTimeout(timer);
      source.close();
    };
  }, [path, visible, attempt]);
  return state;
}
