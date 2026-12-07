/*!
 * The striped waves of the ground. Wave geometry adapted from Striped Waves by
 * Sabo Sugi, https://codepen.io/editor/sabosugi/pen/01a08b9f-ebd8-701d-bfaf-7b84426036b1
 *
 * The MIT License (MIT)
 * Copyright (c) 2026 Sabo Sugi
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 *
 * This adaptation draws paths, not a full-screen fragment shader. Its bounded
 * draw cost needs neither a new dependency nor a GPU context. Motion has one
 * owner: the existing data-motion setting, plus the OS accessibility preference.
 */
import { field } from '../platform/values.ts';

/* The parts of a browser the waves use: the page they draw on, the clock, the observers and the motion settings. */
export interface WavesEnv {
  readonly document: Document;
  readonly navigator?: unknown;
  readonly devicePixelRatio?: number;
  matchMedia(query: string): MediaQueryList;
  requestAnimationFrame(callback: FrameRequestCallback): number;
  cancelAnimationFrame(handle: number): void;
  readonly MutationObserver: typeof MutationObserver;
  readonly ResizeObserver?: typeof ResizeObserver;
  readonly performance?: { now(): number };
  addEventListener(type: string, listener: () => void, options?: AddEventListenerOptions): void;
  removeEventListener(type: string, listener: () => void, options?: EventListenerOptions): void;
}

/*
 * How often the ribbon is redrawn, and how long it holds still after the
 * reader moves the page.
 *
 * The ribbon drifts ten pixels a second at its fastest, so at fifteen draws a
 * second no strand moves a whole pixel between two of them: thirty looked the
 * same and cost twice as much. A draw is thirty long strokes across the whole
 * viewport, on the thread that also scrolls the page and answers a key. On a
 * slow phone that draws its canvas in software, scrolling ran at a third of
 * its frames while the ribbon moved. So the ribbon holds still while the page
 * is scrolled, wheeled, touched or typed in, and goes on a moment after.
 */
export const DRAWS_A_SECOND = 15;
export const HOLD_MS = 240;
/* A screen's frames do not arrive to the microsecond: one a few milliseconds early is still the frame the draw was due on. */
const DUE_MS = 1000 / DRAWS_A_SECOND - 4;
/*
 * A screen the ribbon is too much for.
 *
 * Where the page is composed without a graphics processor, a change behind
 * everything repaints everything in front of it: each draw of the ribbon then
 * costs a whole repaint, and on a slow device the frame after it comes late
 * every time, with nothing else happening. The waves watch for that. Over
 * thirty draws, where two frames in three that follow a draw come late while
 * the frames between draws come on time, the ribbon is what the device cannot
 * afford: it stops and stands as a still, until the page is next shown or
 * the reader changes the appearance or a motion setting. A page that is late
 * on every frame is busy with something else, or shows thirty frames a
 * second by choice, and the ribbon is not blamed for it.
 *
 * So that there is always a frame between draws to compare with, the ribbon
 * is never drawn in two frames running: where a draw takes longer than the
 * time between two draws, every frame would otherwise be a draw, and nothing
 * would say whose the lateness was.
 *
 * On time is within twenty-five milliseconds: a frame of a sixty-frame screen
 * with room to spare, and less than two.
 */
export const WATCHED_DRAWS = 30;
const ON_TIME_MS = 25;
const middle = (values: readonly number[]): number => [...values].sort((a, b) => a - b)[Math.floor(values.length / 2)] ?? 0;
const MOVES = ['scroll', 'wheel', 'touchmove', 'keydown'] as const;

/* What a test may ask of the waves. */
export interface WavesState {
  readonly available: boolean;
  readonly phase?: number;
  readonly running?: boolean;
  readonly width?: number;
  readonly height?: number;
  readonly portrait?: boolean;
  /* How many times the ribbon has been drawn. */
  readonly draws?: number;
  /* Whether drawing it made this screen's frames late, so that it stands still. */
  readonly tooMuch?: boolean;
}

export interface LightWaves {
  destroy(): void;
  state(): WavesState;
}

/* A connection that says whether the reader saves data, and says when that changes; not every browser has one. */
interface Connection {
  readonly saveData: boolean;
  readonly listen: (listener: () => void) => void;
  readonly unlisten: (listener: () => void) => void;
}
function connectionOf(navigator: unknown): Connection | null {
  const connection = field(navigator, 'connection');
  if (!connection || typeof connection !== 'object') return null;
  const add = field(connection, 'addEventListener');
  const remove = field(connection, 'removeEventListener');
  return {
    get saveData() { return field(connection, 'saveData') === true; },
    listen: listener => { if (typeof add === 'function') add.call(connection, 'change', listener); },
    unlisten: listener => { if (typeof remove === 'function') remove.call(connection, 'change', listener); }
  };
}

type Stops = readonly (readonly [number, string])[];
/* The ribbon in each appearance: graphite silk on the light ground, platinum on the dark. */
const GRAPHITE: Stops = [[0, 'rgba(10,10,10,0)'], [0.20, 'rgba(10,10,10,0.07)'], [0.48, 'rgba(10,10,10,0.11)'],
  [0.72, 'rgba(10,10,10,0.08)'], [1, 'rgba(10,10,10,0)']];
const PLATINUM: Stops = [[0, 'rgba(255,255,255,0)'], [0.20, 'rgba(255,255,255,0.055)'], [0.48, 'rgba(255,255,255,0.1)'],
  [0.72, 'rgba(255,255,255,0.065)'], [1, 'rgba(255,255,255,0)']];

export function createLightWaves(canvas: HTMLCanvasElement | null, env: WavesEnv): LightWaves {
  const doc = env.document;
  let ctx: CanvasRenderingContext2D | null = null;
  try { ctx = canvas ? canvas.getContext('2d') : null; } catch { /* decoration is optional */ }
  if (!canvas || !ctx) return { destroy() {}, state: () => ({ available: false }) };
  const pen: CanvasRenderingContext2D = ctx;
  const surface: HTMLCanvasElement = canvas;

  const reduced = env.matchMedia('(prefers-reduced-motion: reduce)');
  const connection = connectionOf(env.navigator);
  let width = 0;
  let height = 0;
  let ratio = 1;
  let phase = 24.79;
  let frame: number | null = null;
  let previous: number | null = null;
  let destroyed = false;
  let portrait = false;
  let needsPaint = true;
  /* Until when the ribbon holds still, by the clock the frames are timed on. */
  let heldUntil = 0;
  let draws = 0;
  /* The frame before this one, whether the ribbon was drawn in it, and how long the frames after a draw and between draws took. */
  let lastFrame: number | null = null;
  let drewLast = false;
  let afterDraw: number[] = [];
  let between: number[] = [];
  let tooMuch = false;
  const clock = (): number => (env.performance ? env.performance.now() : 0);
  const hold = (): void => { heldUntil = clock() + HOLD_MS; };

  const light = (): boolean => doc.documentElement.dataset.theme === 'light';
  const suppressed = (): boolean => tooMuch || doc.documentElement.dataset.motion === 'off' || reduced.matches || Boolean(connection?.saveData);
  const active = (): boolean => !destroyed && !doc.hidden && width > 0 && height > 0;

  function draw(): void {
    pen.setTransform(ratio, 0, 0, ratio, 0, 0);
    pen.clearRect(0, 0, width, height);
    const alongSize = portrait ? height : width;
    const acrossSize = portrait ? width : height;
    const count = portrait ? 30 : 42;
    const segments = portrait ? 110 : 150;
    // Keep the ribbon off the main reading axis; the middle remains airy.
    const centre = acrossSize * (portrait ? 0.77 : 0.72);
    const scale = Math.min(acrossSize, 850) * 0.72;
    const gradient = portrait
      ? pen.createLinearGradient(0, 0, 0, height)
      : pen.createLinearGradient(0, 0, width, 0);
    const stops = light() ? GRAPHITE : PLATINUM;
    stops.forEach(([at, colour]) => gradient.addColorStop(at, colour));
    pen.strokeStyle = gradient;
    pen.lineCap = 'round';
    pen.lineJoin = 'round';
    for (let index = 0; index < count; index++) {
      const distribution = index / (count - 1) - 0.5;
      pen.lineWidth = (portrait ? 1.5 : 2) + 0.4 * Math.cos(index * 0.17 + phase * 0.12);
      pen.beginPath();
      for (let step = 0; step <= segments; step++) {
        const progress = step / segments;
        const y = (progress - 0.5) * 3.4;
        const shift = distribution * 1.35;
        const twist = y * 7.5 + phase * 0.12 + index * 0.17;
        const wave = Math.sin(y * 1.18 * 2.48 + phase * 0.46 + shift) * 0.153 +
          Math.sin(y * 2.31 * 2.48 - phase * 0.18 + shift * 0.63) * 0.153 * 0.19 +
          Math.cos(y * 0.54 * 2.48 + phase * 0.11 + shift * 0.31) * 0.153 * 0.08;
        const across = centre + scale * (distribution * 0.38 - 0.55 * 0.035 * y * y +
          wave + Math.sin(twist) * 0.0275 + Math.sin(twist * 2 + 0.8) * 0.0033);
        const along = progress * alongSize;
        const xPos = portrait ? across : along;
        const yPos = portrait ? along : across;
        if (step === 0) pen.moveTo(xPos, yPos);
        else pen.lineTo(xPos, yPos);
      }
      pen.stroke();
    }
    needsPaint = false;
    draws += 1;
  }

  function stop(): void {
    if (frame !== null) env.cancelAnimationFrame(frame);
    frame = null;
    previous = null;
    forget();
  }
  function forget(): void {
    lastFrame = null;
    drewLast = false;
    afterDraw = [];
    between = [];
  }
  /* What the last frame cost, kept by whether the ribbon was drawn in it; after enough draws, the verdict. */
  function watch(now: number): void {
    if (lastFrame !== null) (drewLast ? afterDraw : between).push(now - lastFrame);
    lastFrame = now;
    drewLast = false;
    if (afterDraw.length < WATCHED_DRAWS) return;
    const late = afterDraw.filter(interval => interval > ON_TIME_MS).length;
    tooMuch = late * 3 >= WATCHED_DRAWS * 2 && between.length >= WATCHED_DRAWS && middle(between) <= ON_TIME_MS;
    afterDraw = [];
    between = [];
  }
  function tick(now: number): void {
    frame = null;
    const rested = !drewLast;
    if (now < heldUntil) forget();
    else watch(now);
    if (!active() || suppressed()) { sync(); return; }
    // A background needs gentle movement, not 120 full redraws per second.
    if (previous === null) previous = now;
    const elapsed = now - previous;
    /* Held, the picture stands as it is and the loop waits a frame at no cost; the drift goes on from where it stood. */
    if (now >= heldUntil && elapsed >= DUE_MS && rested) {
      phase += Math.min(elapsed, 100) * 0.00024;
      previous = now;
      draw();
      drewLast = true;
    }
    frame = env.requestAnimationFrame(tick);
  }
  /* Shown again -- a tab returned to, a page restored -- or asked for again by a setting, the ribbon is given another go. */
  function shown(): void {
    if (!doc.hidden) tooMuch = false;
    sync();
  }
  function restored(): void {
    tooMuch = false;
    resize();
  }
  function asked(): void {
    tooMuch = false;
    sync();
  }
  function sync(): void {
    if (destroyed) return;
    if (!active()) {
      stop();
      surface.dataset.waveState = 'hidden';
      return;
    }
    if (needsPaint) draw();
    if (suppressed()) {
      stop();
      surface.dataset.waveState = 'still';
    } else {
      surface.dataset.waveState = 'running';
      if (frame === null) frame = env.requestAnimationFrame(tick);
    }
  }
  function resize(): void {
    if (destroyed) return;
    const rect = surface.getBoundingClientRect();
    const nextWidth = Math.round(rect.width);
    const nextHeight = Math.round(rect.height);
    const nextRatio = Math.min(Number(env.devicePixelRatio) || 1, 1.5);
    if (nextWidth !== width || nextHeight !== height || nextRatio !== ratio) {
      width = nextWidth;
      height = nextHeight;
      ratio = nextRatio;
      portrait = width < 900 && height > width;
      surface.width = Math.round(width * ratio);
      surface.height = Math.round(height * ratio);
      surface.dataset.orientation = portrait ? 'vertical' : 'horizontal';
      needsPaint = true;
    }
    sync();
  }
  /* A change of appearance repaints even a still ribbon: its colours are the appearance's. */
  const observer = new env.MutationObserver(() => { tooMuch = false; needsPaint = true; resize(); });
  observer.observe(doc.documentElement, { attributes: true, attributeFilter: ['data-theme', 'data-motion'] });
  const sizeObserver = env.ResizeObserver ? new env.ResizeObserver(resize) : null;
  if (sizeObserver) sizeObserver.observe(surface);
  env.addEventListener('resize', resize);
  doc.addEventListener('visibilitychange', shown);
  reduced.addEventListener('change', asked);
  connection?.listen(asked);
  env.addEventListener('pagehide', stop);
  env.addEventListener('pageshow', restored);
  /* Captured, because a scroll inside a pane does not bubble; passive, because nothing here stops it. */
  for (const move of MOVES) env.addEventListener(move, hold, { capture: true, passive: true });
  resize();

  function destroy(): void {
    if (destroyed) return;
    destroyed = true;
    stop();
    observer.disconnect();
    if (sizeObserver) sizeObserver.disconnect();
    env.removeEventListener('resize', resize);
    doc.removeEventListener('visibilitychange', shown);
    reduced.removeEventListener('change', asked);
    connection?.unlisten(asked);
    env.removeEventListener('pagehide', stop);
    env.removeEventListener('pageshow', restored);
    for (const move of MOVES) env.removeEventListener(move, hold, { capture: true });
  }
  return { destroy, state: () => ({ available: true, phase, running: frame !== null, width, height, portrait, draws, tooMuch }) };
}

/* The page's own waves, behind the light theme. */
if (typeof window !== 'undefined') {
  const canvas = document.getElementById('lightWaves');
  if (canvas instanceof HTMLCanvasElement) createLightWaves(canvas, window);
}
