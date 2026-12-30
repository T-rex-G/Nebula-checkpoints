'use strict';

/*
 * Where the marks of a chart go (apps/web/src/components/charts/scale.ts). Each is a claim that a reader takes at face
 * value: one step for both sides of the line of nought, so that a finding is as tall below it as above; a part of
 * nothing that is not drawn; a reading that is not known that leaves a gap; and a bucket under every place of the plot.
 */
const assert = require('node:assert/strict');
const { axisFor, axisOf, bucketAt, columnsPlan, linePlan, namedOf, smallColumns, stepOf } = require('../apps/web/src/components/charts/scale.ts');

const SIZE = { width: 600, height: 240 };
const figures = path => path.match(/-?\d+(?:\.\d+)?/g).map(Number);
/* How tall a part is: from its foot to its far end, as its path has them. */
const tall = path => { const [, base, , , end] = figures(path); return Math.abs(base - end); };

/* ---- An axis ---------------------------------------------------------------------------------------- */
assert.deepEqual([0, 1, 3, 13, 40, 90, 230, 900].map(most => stepOf(most)), [1, 1, 1, 2, 10, 20, 50, 200]);
for (const [up, down] of [[0, 0], [5, 8], [1, 0], [0, 7], [18, 20], [85, 0], [999, 3]]) {
  const axis = axisOf(up, down, true);
  assert.ok(axis.up >= Math.max(1, up) && axis.down >= Math.max(1, down), `${up}/${down}: nothing stands past the axis, and each side has room`);
  assert.ok(axis.ticks.includes(0) && axis.ticks.every(Number.isInteger) && axis.ticks[0] === -axis.down && axis.ticks.at(-1) === axis.up);
  const steps = axis.ticks.slice(1).map((tick, at) => tick - axis.ticks[at]);
  assert.equal(new Set(steps).size, 1, 'one step for both sides');
  assert.ok(axis.ticks.length <= 10, `${up}/${down}: ${axis.ticks.length} lines`);
}
assert.equal(axisOf(4, 0, false).down, 0, 'a chart of one side has no other');

/* ---- Columns ------------------------------------------------------------------------------------------ */
{
  const stacks = [{ up: [4, 1], down: [3] }, { up: [0, 2], down: [0] }, { up: [0, 0], down: [8] }, { up: [0, 0], down: [0] }];
  const plan = columnsPlan(stacks, SIZE, axisFor(stacks, true));
  assert.deepEqual(plan.buckets.map(one => [...one.up, ...one.down].map(part => part !== null)), [[true, true, true], [false, true, false], [false, false, true], [false, false, false]], 'nothing is not drawn as something');
  const unit = (plan.bottom - plan.top) / (plan.ticks.at(-1).value - plan.ticks[0].value);
  assert.ok(Math.abs(tall(plan.buckets[0].up[0]) - 4 * unit) < 0.2 && Math.abs(tall(plan.buckets[2].down[0]) - 8 * unit) < 0.2, 'a finding is as tall below the line as above it');
  assert.equal(figures(plan.buckets[0].up[0])[1], plan.zero, 'a stack begins on nought');
  /* The buckets stand side by side to the end of the plot, and every place along it is in one of them. */
  plan.buckets.slice(1).forEach((one, at) => assert.ok(Math.abs(plan.buckets[at].x + plan.buckets[at].width - one.x) < 0.11));
  assert.deepEqual([-50, plan.left + 1, plan.right - 1, 9999].map(x => bucketAt(plan, x)), [0, 0, 3, 3]);
  plan.buckets.forEach((one, at) => assert.equal(bucketAt(plan, one.middle), at));
  /* With a part put out of sight the axis is of all there is, so what is left stays as tall as it was. */
  const shown = columnsPlan(stacks.map(one => ({ up: [one.up[0]], down: one.down })), SIZE, axisFor(stacks, true));
  assert.equal(shown.buckets[0].up[0].split('V')[0], plan.buckets[0].up[0].split('V')[0]);
  assert.equal(shown.zero, plan.zero);
}
/* However little it is of however much, it is seen. */
{
  const stacks = [{ up: [1], down: [] }, { up: [5000], down: [] }];
  assert.ok(tall(columnsPlan(stacks, SIZE, axisFor(stacks, false)).buckets[0].up[0]) >= 1);
}
/* The last is always named, and as many before it as their words have room for. */
for (const [count, width] of [[30, 740], [7, 740], [13, 330], [31, 330], [1, 330]]) {
  const named = [...namedOf(count, width)];
  assert.ok(named.includes(count - 1) && named.length <= Math.max(1, Math.floor(width / 58)), `${count} in ${width}px: ${named}`);
}

/* ---- Small charts ------------------------------------------------------------------------------------------ */
{
  const drawn = smallColumns([0, null, 4, 2], { width: 84, height: 26 });
  assert.deepEqual(drawn.map(one => one && one.height), [1, null, 26, 13], 'one of nothing is a hair, and one that is not known is no mark');
  assert.ok(drawn.at(-1).x + drawn.at(-1).width <= 84);
  const { path, end } = linePlan([3, 5, null, 4, 6], { width: 84, height: 26 });
  assert.equal(path.match(/M/g).length, 2, 'a reading that is not known is a gap, and no line goes over it');
  assert.ok(figures(path).every((value, at) => value >= 0 && value <= (at % 2 ? 26 : 84)));
  assert.deepEqual(end, { x: 81, y: 3 }, 'the dot is on the last reading');
  assert.equal(linePlan([null, null], { width: 84, height: 26 }).end, null);
  assert.equal(linePlan([2, 2, 2], { width: 84, height: 26 }).end.y, 13, 'what did not change is a level line');
}
console.log('charts.test.js passed');
