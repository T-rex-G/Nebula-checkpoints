'use strict';

/*
 * What a page does when the service says that it was asked too often (apps/web/src/features/assets/asked-too-often.ts):
 * how long it waits, from what the service asks for, how many times it was refused and a random number; and the gate that
 * all its reads go through. By a clock and a service of its own: the service answers with 429 for as long as it is told to,
 * each question is written down with when it came, and time passes only when a timer is due.
 */
const assert = require('node:assert/strict');
const { MOST_AGAIN, askedToWait, createGate, waitBefore, waitingText } = require('../apps/web/src/features/assets/asked-too-often.ts');

const NOON = Date.parse('2026-12-28T12:00:00Z');
const HOUR = 3_600_000;

/* ---- What the header asks for ---- */

for (const [header, said] of [
  ['30', 30_000], [' 7 ', 7_000], ['0', 0], ['Mon, 28 Dec 2026 12:01:30 GMT', 90_000], ['Mon, 28 Dec 2026 11:00:00 GMT', 0],
  ['-1', null], ['1.5', null], ['1e3', null], ['soon', null], ['', null], ['2026-12-28', null], ['Mon, soon', null], ['9'.repeat(400), 999_999_999_000], [null, null], [undefined, null]
]) assert.equal(askedToWait(header, NOON), said, `Retry-After: ${header}`);

/* ---- How long to wait ---- */

const longest = 125_000;
for (let nth = 1; nth <= MOST_AGAIN; nth += 1) {
  const [least, most] = [0, 0.999999].map(random => waitBefore(nth, null, random));
  assert.equal(least, 2_000 * 2 ** (nth - 1), 'with no word of the service each wait is twice the one before');
  assert.ok(most > least * 1.99 && most < least * 2, 'and up to twice as long, by chance');
  for (const asked of [0, 1_000, 40_000, 120_000]) for (const random of [0, 0.3, 0.999999]) {
    const wait = waitBefore(nth, asked, random);
    assert.ok(wait >= asked && wait >= least && wait <= longest, `never sooner than asked, nor later than there is a bound: ${asked} ${random} ${wait}`);
  }
}
assert.notEqual(waitBefore(1, 40_000, 0.1), waitBefore(1, 40_000, 0.9), 'two that were refused together do not come back together');
assert.equal(waitBefore(MOST_AGAIN + 1, null, 0), null, 'after so many times it is the reader\'s to ask');
assert.equal(waitBefore(1, 121_000, 0), null, 'and so it is where the service asks for longer than the page waits by itself');

/* ---- What is said of it ---- */

const at = moment => moment.slice(11, 19);
assert.equal(waitingText(null, at), '');
assert.equal(waitingText({ kind: 'waiting', until: NOON + 30_000 }, at), 'The service was asked too often, so this page waits. It asks again by itself at 12:00:30.');
const stopped = 'The service still says that it was asked too often, so this page has stopped asking by itself.';
assert.equal(waitingText({ kind: 'stopped', until: null }, at), stopped);
assert.equal(waitingText({ kind: 'stopped', until: NOON + HOUR }, at), `${stopped} The service said to try again at 13:00:00.`);

/* ---- The gate ---- */

/* A service that refuses the first `refuses` questions, or all of them, with this header; and a page's gate to it, by a clock that a test moves. */
function world({ refuses = Infinity, retryAfter = '30', random = () => 0.5 } = {}) {
  let now = NOON;
  /* How far the clock that the page reads was put back: its timers do not go by that. */
  let behind = 0;
  let turn = 0;
  const [asked, timers, said] = [[], new Map(), []];
  const service = { refuses, retryAfter };
  const settle = async () => { for (let i = 0; i < 20; i += 1) await Promise.resolve(); };
  const gate = createGate({
    now: () => now - behind, random,
    api: async (method, path) => {
      asked.push({ method, path, at: now });
      await Promise.resolve();
      if (path === '/broken') throw new TypeError('Failed to fetch');
      if (service.refuses > 0) { service.refuses -= 1; return { status: 429, body: { error: 'Rate limit: slow down a little' }, retryAfter: service.retryAfter }; }
      return { status: 200, body: { path } };
    },
    setTimer: (run, ms) => { turn += 1; timers.set(turn, { run, at: now + ms }); return turn; },
    clearTimer: id => { timers.delete(id); }
  });
  gate.subscribe(() => said.push(gate.waiting()));
  /* Time passes, each timer at its moment. */
  const pass = async ms => {
    const end = now + ms;
    await settle();
    for (;;) {
      const [id, next] = [...timers].sort(([, a], [, b]) => a.at - b.at)[0] ?? [];
      if (!next || next.at > end) break;
      timers.delete(id);
      now = Math.max(now, next.at);
      next.run();
      await settle();
    }
    now = end;
  };
  return { gate, service, asked, timers, said, pass, settle, putBack: ms => { behind += ms; }, now: () => now, reads: () => asked.filter(one => one.method === 'GET').length };
}
const statusOf = async promise => (await promise).status;

async function main() {
  /* However long a service goes on refusing, one read is asked once and so many times again, and then no more. */
  {
    const { gate, asked, timers, said, pass, reads, now } = world();
    const answer = gate.api('GET', '/a');
    await pass(24 * HOUR);
    assert.equal(await statusOf(answer), 429, 'the read is answered with the refusal in the end');
    assert.equal(reads(), 1 + MOST_AGAIN, 'a day of refusals');
    assert.equal(timers.size, 0, 'and nothing waits any more');
    asked.slice(1).forEach((one, nth) => assert.ok(one.at - asked[nth].at >= 30_000, 'never sooner than the service asks for'));
    assert.deepEqual(said.map(one => one.kind), [...Array(MOST_AGAIN).fill('waiting'), 'stopped'], 'each wait is said, and that it asks no more by itself');
    said.slice(0, MOST_AGAIN).forEach((one, nth) => assert.equal(one.until, asked[nth + 1].at, 'with when it asks again'));
    assert.ok(now() > gate.waiting().until, 'and what moment the service named last');
  }

  /* Ten parts have one budget: a refusal for each that was under way, and one question more a time for all of them. */
  {
    const { gate, asked, pass, reads } = world();
    const answers = Array.from({ length: 10 }, (_, n) => gate.api('GET', `/part/${n}`));
    await pass(24 * HOUR);
    assert.deepEqual(await Promise.all(answers.map(statusOf)), Array(10).fill(429));
    assert.equal(reads(), 10 + MOST_AGAIN, 'ten parts are no ten storms');
    /* What asks by itself after that is answered with the refusal, and nothing is sent for it. */
    for (let n = 0; n < 100; n += 1) assert.equal(await statusOf(gate.api('GET', '/part/1')), 429);
    assert.equal(reads(), 10 + MOST_AGAIN, 'a page that goes on asking by itself asks nobody');
    assert.ok(asked.every(one => one.method === 'GET'));
  }

  /* Of two that were under way at once each was told another wait: the longer one holds, whichever comes last. */
  for (const waits of [['100', '5'], ['5', '100']]) {
    const { gate, service, pass, reads } = world();
    Object.defineProperty(service, 'retryAfter', { get: () => waits.shift() ?? '5' });
    ['/a', '/b'].forEach(path => { void gate.api('GET', path); });
    await pass(99_000);
    assert.equal(reads(), 2, 'nothing is asked before the longer one is past');
    assert.ok(gate.waiting().until >= NOON + 100_000);
    await pass(30_000);
    assert.ok(reads() > 2, 'and then it is');
  }

  /* Once it has stopped, each time that the reader presses something is one question, and what asks by itself meanwhile is none. */
  {
    const { gate, pass, reads } = world();
    const byItself = async () => { for (let n = 0; n < 20; n += 1) { void gate.api('GET', '/b'); await pass(2_000); } };
    /* Pressed before, it is no question more. */
    gate.pressed();
    void gate.api('GET', '/a');
    await pass(24 * HOUR);
    await byItself();
    assert.equal(reads(), 1 + MOST_AGAIN);
    for (let n = 1; n <= 3; n += 1) {
      gate.pressed();
      const asked = [gate.api('GET', '/a'), gate.api('GET', '/c')];
      await pass(HOUR);
      await byItself();
      assert.deepEqual([reads(), ...await Promise.all(asked.map(statusOf))], [1 + MOST_AGAIN + n, 429, 429], 'one question for each time that it is pressed');
    }
  }

  /* Once it is answered, one read has asked for all, and the others follow one after another, each once. */
  {
    const { gate, asked, pass, said, timers } = world({ refuses: 4 });
    const answers = ['/a', '/b', '/c'].map(path => gate.api('GET', path));
    /* Asked for while the gate is shut: it waits with the others. And the same address again is not asked twice. */
    await pass(1_000);
    const later = [gate.api('GET', '/d'), gate.api('GET', '/a')];
    await pass(HOUR);
    assert.deepEqual((await Promise.all([...answers, ...later])).map(one => one.body.path), ['/a', '/b', '/c', '/d', '/a']);
    assert.deepEqual(asked.map(one => one.path), ['/a', '/b', '/c', '/a', '/a', '/b', '/c', '/d'], 'refused: three, then one for all; answered: one, and the rest after it');
    assert.equal(gate.waiting(), null, 'nothing is said any more');
    assert.deepEqual(said.map(one => one?.kind ?? null), ['waiting', 'waiting', null]);
    assert.equal(timers.size, 0);
  }
  /* And the count begins anew. */
  {
    const { gate, service, pass, reads } = world({ refuses: 3 });
    void gate.api('GET', '/a');
    await pass(HOUR);
    assert.equal(reads(), 4);
    service.refuses = Infinity;
    void gate.api('GET', '/a');
    await pass(24 * HOUR);
    assert.equal(reads(), 4 + 1 + MOST_AGAIN, 'after an answer it is asked again as often as at first');
  }

  /* What changes something is sent at once, while the gate is shut too, and never again. */
  {
    const { gate, asked, pass } = world();
    void gate.api('GET', '/a');
    await pass(1_000);
    for (const method of ['POST', 'DELETE']) assert.equal(await statusOf(gate.api(method, '/a', { some: 'thing' })), 429);
    await pass(24 * HOUR);
    assert.deepEqual(asked.filter(one => one.method !== 'GET').map(one => [one.method, one.at - NOON]), [['POST', 1_000], ['DELETE', 1_000]]);
  }

  /* A page that is not looked at holds no timer and asks nothing; looked at again it asks when it is time, or at once where that is past. */
  {
    const { gate, asked, timers, pass, reads } = world({ refuses: 2 });
    const answer = gate.api('GET', '/a');
    await pass(1_000);
    gate.seen(false);
    assert.equal(timers.size, 0, 'hidden, nothing waits');
    await pass(10_000);
    gate.seen(true);
    assert.equal(timers.size, 1);
    await pass(5_000);
    assert.equal(reads(), 1, 'not sooner for having been looked at');
    gate.seen(false);
    await pass(HOUR);
    assert.equal(reads(), 1);
    gate.seen(true);
    await pass(0);
    assert.equal(reads(), 2, 'its time is past');
    assert.equal(asked[1].at, NOON + 16_000 + HOUR);
    await pass(HOUR);
    assert.equal(await statusOf(answer), 200);
  }
  /* Hidden while the others follow: the rest wait until it is looked at. */
  {
    const { gate, asked, pass, reads } = world({ refuses: 3 });
    const answers = ['/a', '/b', '/c'].map(path => gate.api('GET', path));
    await pass(29_000);
    void answers[0].then(() => gate.seen(false));
    await pass(HOUR);
    assert.ok(reads() < 6, `the last of them waits: ${asked.map(one => one.path).join(' ')}`);
    gate.seen(true);
    await pass(0);
    assert.deepEqual(await Promise.all(answers.map(statusOf)), [200, 200, 200]);
    assert.equal(reads(), 6);
  }

  /* A page that is left takes its reads with it, but for what is kept; the next page waits out the same time, and one read asks for all of it. */
  {
    const { gate, timers, pass, reads, service } = world();
    const [left, kept] = [gate.api('GET', '/left'), gate.api('GET', '/kept')];
    await pass(1_000);
    gate.leave(path => path === '/kept');
    assert.equal(await statusOf(left), 429);
    assert.equal(timers.size, 1, 'what is kept waits on');
    const next = ['/x', '/y', '/z'].map(path => gate.api('GET', path));
    await pass(10_000);
    assert.equal(reads(), 2, 'the next page asks nothing before its time');
    service.refuses = 0;
    await pass(HOUR);
    assert.deepEqual(await Promise.all([kept, ...next].map(statusOf)), [200, 200, 200, 200]);
    assert.equal(reads(), 6);
  }
  {
    const { gate, timers, pass, reads } = world();
    void gate.api('GET', '/a');
    await pass(1_000);
    gate.leave();
    assert.deepEqual([timers.size, gate.waiting()], [0, null], 'signed out: no timer, and nothing is said');
    await pass(24 * HOUR);
    assert.equal(reads(), 1);
  }
  /* Left while one read is out for all: its answer is nobody's, and starts nothing. */
  {
    const { gate, timers, pass, settle, reads } = world();
    void gate.api('GET', '/a');
    await pass(1_000);
    gate.askNow();
    timers.forEach(one => one.run());
    timers.clear();
    gate.leave();
    await settle();
    await pass(24 * HOUR);
    assert.deepEqual([reads(), timers.size, gate.waiting()], [2, 0, null]);
  }
  /* What is under way when its page is left, and is refused after that, waits for nobody; what is kept does. */
  {
    const { gate, timers, pass, reads } = world();
    const [over, kept] = [gate.api('GET', '/over'), gate.api('GET', '/kept')];
    gate.leave(path => path === '/kept');
    await pass(0);
    assert.equal(await statusOf(over), 429);
    assert.deepEqual([reads(), timers.size, gate.waiting().kind], [2, 1, 'waiting']);
    gate.leave();
    assert.equal(await statusOf(kept), 429);
  }
  {
    const { gate, timers, pass, reads } = world();
    const answer = gate.api('GET', '/a');
    gate.leave();
    await pass(24 * HOUR);
    assert.deepEqual([await statusOf(answer), reads(), timers.size, gate.waiting()], [429, 1, 0, null], 'signed out while it was under way');
    /* What the next page asks for waits as any does. */
    void gate.api('GET', '/b');
    await pass(24 * HOUR);
    assert.equal(reads(), 1 + MOST_AGAIN, 'one was asked before, and what is left of the five times');
  }
  {
    const { gate, service, pass } = world({ refuses: 0 });
    gate.leave();
    service.refuses = 1;
    const answer = gate.api('GET', '/b');
    await pass(HOUR);
    assert.equal(await statusOf(answer), 200, 'and one that is refused after a page was left waits too');
  }
  /* A page that is opened long after the time to wait is past asks at once, and says nothing of a wait. */
  {
    const { gate, service, said, pass } = world();
    void gate.api('GET', '/a');
    await pass(1_000);
    gate.leave();
    await pass(HOUR);
    service.refuses = 0;
    const answers = ['/x', '/y'].map(path => gate.api('GET', path));
    await pass(0);
    assert.deepEqual(await Promise.all(answers.map(statusOf)), [200, 200]);
    assert.deepEqual(said.map(one => one?.kind ?? null), ['waiting', null]);
  }
  /* After it stopped, each page that is opened, and each time it is looked at again, asks one question for all of its reads. */
  {
    const { gate, pass, reads } = world();
    void gate.api('GET', '/a');
    await pass(24 * HOUR);
    let count = 1 + MOST_AGAIN;
    for (const again of [() => gate.leave(), () => { gate.seen(false); gate.seen(true); }]) {
      again();
      assert.equal(gate.waiting(), null);
      const answers = ['/x', '/y', '/z'].map(path => gate.api('GET', path));
      await pass(24 * HOUR);
      count += 1;
      assert.deepEqual([reads(), ...await Promise.all(answers.map(statusOf))], [count, 429, 429, 429]);
      assert.equal(gate.waiting().kind, 'stopped');
    }
  }

  /* The reader asks at once: one question, which counts as one of those that there are. */
  {
    const { gate, pass, reads, asked } = world();
    void gate.api('GET', '/a');
    await pass(1_000);
    gate.askNow();
    assert.equal(gate.waiting().kind, 'waiting', 'what they pressed stays while it is asked');
    for (let n = 0; n < 50; n += 1) { gate.askNow(); await pass(10); }
    assert.equal(reads(), 1 + MOST_AGAIN, 'however often it is pressed');
    assert.ok(asked.at(-1).at - NOON < 2_000);
    assert.equal(gate.waiting().kind, 'stopped');
  }

  /* No answer at all is no refusal: it is given to whoever waits, and the others go on. */
  {
    const { gate, pass, service } = world({ refuses: 2 });
    const [broken, fine] = [gate.api('GET', '/a'), gate.api('GET', '/b')];
    await pass(1_000);
    const lost = gate.api('GET', '/broken');
    /* Listened to before it fails: a promise that fails unheard ends the program. */
    const heard = assert.rejects(lost, /Failed to fetch/);
    await pass(HOUR);
    await heard;
    assert.deepEqual([await statusOf(broken), await statusOf(fine), service.refuses], [200, 200, 0]);
    await assert.rejects(gate.api('GET', '/broken'), /Failed to fetch/, 'nor where the gate is open');
  }

  /* A service that asks for a day is left alone for as long as nobody presses anything. */
  {
    const { gate, pass, reads, timers } = world({ retryAfter: '86400' });
    const answer = gate.api('GET', '/a');
    await pass(48 * HOUR);
    assert.deepEqual([await statusOf(answer), reads(), timers.size, gate.waiting()], [429, 1, 0, { kind: 'stopped', until: NOON + 24 * HOUR }]);
  }

  /* A clock that is put back while the page waits makes no wait longer than the longest there is, whatever else is asked for meanwhile. */
  {
    const { gate, asked, pass, putBack } = world({ refuses: 1 });
    void gate.api('GET', '/a');
    await pass(5_000);
    putBack(HOUR);
    void gate.api('GET', '/b');
    await pass(HOUR);
    assert.deepEqual(asked.map(one => one.path), ['/a', '/a', '/b']);
    assert.ok(asked[1].at - asked[0].at <= 5_000 + longest, `asked again after ${asked[1].at - asked[0].at} ms`);
  }

  /* Twenty tabs that were refused in one moment come back at twenty moments. */
  {
    const moments = await Promise.all(Array.from({ length: 20 }, async (_, n) => {
      const { gate, asked, pass } = world({ refuses: 1, random: () => (n * 0.618) % 1 });
      void gate.api('GET', '/a');
      await pass(HOUR);
      return asked[1].at - NOON;
    }));
    assert.equal(new Set(moments).size, 20);
    assert.ok(moments.every(one => one >= 30_000 && one <= 35_000));
  }
}

/* A read that nobody ever answers ends this program early, and that is no pass. */
process.exitCode = 1;
main().then(() => { process.exitCode = 0; console.log('asked too often: ok'); }, error => { console.error(error); });
