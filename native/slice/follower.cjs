'use strict';

/*
 * A page that follows the activity through the running server for as long as
 * the slice goes on (ADR-124): run by vertical-slice.cjs, which compares what
 * it was told with what the database holds. It does what a browser does with
 * a stream. It keeps the id of the last message, connects again when it is cut
 * off and gives that id back; told that its session has ended, it stops.
 */
const RETRY_MS = 3000;

function follow({ origin, cookie, workspace }) {
  /* Each record told of, by its id, with when it first came. */
  const told = new Map();
  const seen = { cookie, told, repeated: 0, opened: 0, ended: false, last: null };
  let stopped = false;
  let abort = null;
  let wake = () => {};
  const hear = block => {
    const field = name => block.split('\n').find(line => line.startsWith(`${name}: `))?.slice(name.length + 2);
    if (field('id') !== undefined) seen.last = field('id');
    if (field('event') === 'ended') seen.ended = true;
    if (field('event') !== 'activity') return;
    for (const { eventId } of JSON.parse(field('data')).events) {
      if (told.has(eventId)) seen.repeated += 1;
      else told.set(eventId, Date.now());
    }
  };
  const listen = async () => {
    abort = new AbortController();
    const response = await fetch(`${origin}/api/assets/v1/activity/stream?workspace=${workspace}`, { headers: { cookie: seen.cookie, ...(seen.last ? { 'last-event-id': seen.last } : {}) }, signal: abort.signal });
    if (response.status !== 200) {
      seen.ended = response.status === 401;
      return;
    }
    seen.opened += 1;
    const decoder = new TextDecoder();
    let held = '';
    for await (const chunk of response.body) {
      const blocks = `${held}${decoder.decode(chunk, { stream: true })}`.split('\n\n');
      held = blocks.pop();
      blocks.forEach(hear);
    }
  };
  const done = (async () => {
    while (!stopped && !seen.ended) {
      /* Cut off or not answered: connected again, from the last message. */
      await listen().catch(() => {});
      if (!stopped && !seen.ended) await new Promise(resolve => { wake = resolve; setTimeout(resolve, RETRY_MS); });
    }
  })();
  return Object.assign(seen, { stop: async () => { stopped = true; abort?.abort(); wake(); await done; } });
}

module.exports = { follow };
