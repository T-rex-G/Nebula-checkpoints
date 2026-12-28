// @ts-check
'use strict';

/*
 * How long Neural takes, in a real browser over the built page (NX-9, ADR-129): from an answer to the map that is drawn
 * from it, a frame while the map is dragged and zoomed, a group opened and folded, the list, and what is held in memory
 * after 50 of those. For generated answers of about 100, 500 and 2,000 records, as the machine is and four times slower.
 *
 *   node scripts/build-web.js && node node_modules/vite/bin/vite.js preview apps/web --host 127.0.0.1 --port 21852 --strictPort &
 *   node test/e2e/neural-measure.js [http://127.0.0.1:21852]
 *
 * `cpu` is what the page's main thread worked from the answer on, by its own clock: what else the machine does is not in it.
 *
 * It is run by hand and is no gate: a time depends on the machine and on what else it does. It ends with 1 where a budget
 * is not kept at the machine's own speed. The budgets were set before the first measurement.
 */
const os = require('node:os');
const { chromium } = require('@playwright/test');
const made = require('./neural-fixtures.js');
const { INVESTIGATION, openNeural } = require('./neural-page.js');

/* In milliseconds; what is held in memory after 50 more interactions, as a share of what was held before them. */
const BUDGET = { first: { 500: 300 }, drag: { 2000: 33 }, zoom: { 2000: 33 }, turn: { 2000: 200 }, list: { 500: 300 }, grown: { 500: 1.05 } };
const TIMES = 5, MOVES = 120;
const at = (all, share) => [...all].sort((a, b) => a - b)[Math.min(all.length - 1, Math.floor(all.length * share))];
const ms = value => Math.round(value * 10) / 10;

/* When the answer was read, and when a frame was shown that has what was waited for. */
const watch = () => {
  window.__read = 0;
  const { json } = Response.prototype;
  Response.prototype.json = async function read() { const body = await json.call(this); if (this.url.includes('/investigation')) window.__read = performance.now(); return body; };
  /* The first frame is the one that draws it, and what is posted from it runs once that has been drawn. */
  window.__shown = has => new Promise(resolve => { const look = () => (has() ? requestAnimationFrame(() => { const { port1, port2 } = new MessageChannel(); port1.onmessage = () => resolve(performance.now()); port2.postMessage(0); }) : requestAnimationFrame(look)); look(); });
};
const framesOf = async (page, act) => {
  await page.evaluate(() => {
    const frames = window.__frames = [];
    let last = performance.now();
    const next = now => { frames.push(now - last); last = now; if (window.__frames === frames) requestAnimationFrame(next); };
    requestAnimationFrame(next);
  });
  await act();
  const frames = await page.evaluate(() => { const all = window.__frames; window.__frames = null; return all.slice(1); });
  return { half: ms(at(frames, 0.5)), p95: ms(at(frames, 0.95)), most: ms(Math.max(...frames)), count: frames.length };
};

async function measured(browser, base, records, slower) {
  const context = await browser.newContext({ baseURL: base, viewport: { width: 1440, height: 900 }, colorScheme: 'dark', serviceWorkers: 'block' });
  const page = await context.newPage(), client = await context.newCDPSession(page), story = made.sized(records);
  await page.addInitScript(watch);
  await client.send('Emulation.setCPUThrottlingRate', { rate: slower });
  const address = rest => `/workspace/neural?investigate=${encodeURIComponent(`advisory:${made.ADVISORY}`)}${rest}`;
  await client.send('Performance.enable', { timeDomain: 'threadTicks' });
  const worked = async () => (await client.send('Performance.getMetrics')).metrics.find(one => one.name === 'TaskDuration').value * 1000;
  let begun = 0;
  await openNeural(page, address(''), async where => { if (where.pathname !== INVESTIGATION) return undefined; begun = await worked(); return story; });
  const drawn = async rest => {
    const all = [], cpu = [];
    for (let time = 0; time <= TIMES; time += 1) {
      await page.goto(address(rest));
      all.push(await page.evaluate(async () => (await window.__shown(() => document.querySelector('.ws-map-card,.ws-neural-row'))) - window.__read));
      cpu.push(await worked() - begun);
    }
    /* The first is the one that loads the code. */
    return { half: ms(at(all.slice(1), 0.5)), most: ms(Math.max(...all.slice(1))), cpu: ms(at(cpu.slice(1), 0.5)) };
  };
  const list = await drawn('&view=list'), first = await drawn('');
  const box = await page.locator('.ws-neural-stage').boundingBox();
  const drag = await framesOf(page, async () => {
    await page.mouse.move(box.x + 500, box.y + 500);
    await page.mouse.down();
    for (let nth = 1; nth <= MOVES; nth += 1) await page.mouse.move(box.x + 500 + Math.sin(nth / 9) * 300, box.y + 500 - Math.abs(Math.sin(nth / 14)) * 400);
    await page.mouse.up();
  });
  await page.keyboard.down('Control');
  const zoom = await framesOf(page, async () => { for (let nth = 0; nth < MOVES; nth += 1) await page.mouse.wheel(0, nth % 40 < 20 ? 40 : -40); });
  await page.keyboard.up('Control');
  /* A group opened and folded: the last repository that is folded, and then the same again. */
  await page.goto(address(''));
  await page.locator('[data-group^="asset:"]').first().waitFor({ state: 'attached' });
  const turn = () => page.evaluate(async () => {
    const folded = [...document.querySelectorAll('.ws-map-folded[data-group^="asset:"]')].length, open = document.querySelectorAll('.ws-map-fold');
    /* By turns: the last that is folded is opened, or, where one was opened so, it is folded again. */
    const isOpened = window.__open === true, one = isOpened ? open[open.length - 1] : [...document.querySelectorAll('.ws-map-folded[data-group^="asset:"]')].at(-1);
    window.__open = !isOpened;
    const begun = performance.now();
    one.click();
    return (await window.__shown(() => document.querySelectorAll('.ws-map-folded[data-group^="asset:"]').length !== folded)) - begun;
  });
  const turns = [];
  for (let time = 0; time < TIMES * 2; time += 1) turns.push(await turn());
  const held = async () => { await client.send('HeapProfiler.collectGarbage'); await client.send('HeapProfiler.collectGarbage'); return (await client.send('Runtime.getHeapUsage')).usedSize; };
  const some = async times => {
    for (let time = 0; time < times; time += 1) {
      await turn();
      await page.evaluate(async nth => {
        const cards = document.querySelectorAll('.ws-map-card[data-node]'), card = cards[nth % cards.length], was = card.getAttribute('aria-pressed');
        card.click();
        await window.__shown(() => card.getAttribute('aria-pressed') !== was);
      }, time);
    }
  };
  await some(10);
  const before = await held();
  await some(25);
  const after = await held();
  const cards = await page.locator('.ws-map-card').count();
  await context.close();
  return { records: story.nodes.length, relations: story.edges.length, cards, slower, first, list, drag, zoom, turn: { half: ms(at(turns, 0.5)), most: ms(Math.max(...turns)) }, heap: { before: ms(before / 1e6), after: ms(after / 1e6), share: Math.round(after / before * 1000) / 1000 } };
}

(async () => {
  const [, , base = 'http://127.0.0.1:21852'] = process.argv;
  const browser = await chromium.launch({ executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH || undefined, args: ['--no-sandbox'] });
  console.log(JSON.stringify({ browser: browser.version(), cpu: os.cpus()[0]?.model, cores: os.cpus().length, load: os.loadavg().map(ms), budget: BUDGET }));
  const over = [];
  try {
    for (const slower of [1, 4]) for (const records of [100, 500, 2000]) {
      const one = await measured(browser, base, records, slower);
      console.log(JSON.stringify(one));
      if (slower !== 1) continue;
      for (const [what, took] of Object.entries({ first: one.first.half, list: one.list.half, drag: one.drag.p95, zoom: one.zoom.p95, turn: one.turn.half, grown: one.heap.share })) {
        const most = BUDGET[what][records];
        if (most !== undefined && took > most) over.push(`${what} with ${records}: ${took}, over ${most}`);
      }
    }
  } finally { await browser.close(); }
  console.log(over.length ? over.join('\n') : 'every budget is kept at the machine\'s own speed');
  process.exitCode = over.length ? 1 : 0;
})().catch(error => { console.error(error); process.exitCode = 1; });
