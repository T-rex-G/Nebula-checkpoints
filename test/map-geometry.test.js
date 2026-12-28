'use strict';

/*
 * The map's arithmetic (apps/web/src/features/neural/map-geometry.ts): a name is cut to its room and says so, a zoom
 * keeps what is under the hand where it is and stops at its limits, and two records are joined by the fewest relations,
 * each walked either way and never changed.
 */
const assert = require('node:assert/strict');
const { FIT_MAX, ZOOM, clamp, short, shortestPath, zoomAround, zoomStep } = require('../apps/web/src/features/neural/map-geometry.ts');

const close = (a, b, what) => assert.ok(Math.abs(a - b) <= 1e-9 * Math.max(1, Math.abs(b)), `${what}: ${a} is not ${b}`);

/* ---- A name, and a value within bounds ------------------------------------------------------- */
assert.equal(short('nebula', 6), 'nebula', 'what fits is left whole');
assert.equal(short('nebulavisory', 6), 'nebul…', 'what does not is cut to the room, its last character saying so');
assert.equal(short('', 6), '');
assert.deepEqual([clamp(5, 1, 3), clamp(-5, 1, 3), clamp(2, 1, 3)], [3, 1, 2]);

/* ---- Zooming ------------------------------------------------------------------------------------ */
{
  const camera = (over = {}) => ({ width: 1000, height: 600, zoom: 1, panX: 0, panY: 0, ...over });
  /* Where a point of the stage falls on the map, as a camera has it. */
  const onMap = (view, x, y) => ({ x: (x - view.width / 2 - view.panX) / view.zoom, y: (y - view.height / 2 - view.panY) / view.zoom });

  assert.deepEqual(zoomAround(camera(), 700, 200, 2), { zoom: 2, panX: -200, panY: 100 });
  for (const [x, y, zoom, from] of [
    [0, 0, 1.7, camera({ zoom: 0.5, panX: 40, panY: -30 })],
    [999, 599, 0.4, camera({ zoom: 2.2, panX: -300, panY: 120 })],
    [313.5, 17.25, 2.6, camera({ zoom: 1.13 })],
    [800, 100, 9, camera({ panX: 30 })]
  ]) {
    const before = onMap(from, x, y);
    const after = onMap({ ...from, ...zoomAround(from, x, y, zoom) }, x, y);
    close(after.x, before.x, 'what is under the hand stays under it, across');
    close(after.y, before.y, 'and down');
  }
  assert.deepEqual([ZOOM.min, ZOOM.max], [0.35, 2.6]);
  assert.equal(zoomAround(camera(), 500, 300, 10).zoom, ZOOM.max, 'no closer than the closest');
  assert.equal(zoomAround(camera(), 500, 300, 0.01).zoom, ZOOM.min, 'no further than the furthest');
  assert.ok(FIT_MAX > 1 && FIT_MAX < ZOOM.max, 'a map fitted to the stage can still be zoomed into');

  assert.deepEqual(zoomStep({ zoom: 1, panX: 100, panY: -50 }, 2), { zoom: 2, panX: 200, panY: -100 }, 'a step scales about the middle of the stage');
  const near = zoomStep({ zoom: 2.5, panX: 100, panY: -50 }, 1.25);
  assert.equal(near.zoom, ZOOM.max, 'stopped at the limit');
  close(near.panX, 104, 'the pan is scaled only as far as the zoom went');
  close(near.panY, -52, 'down too');
  assert.deepEqual(zoomStep({ zoom: 2.6, panX: 100, panY: -50 }, 1.25), { zoom: 2.6, panX: 100, panY: -50 }, 'at the limit a step in moves nothing');
  assert.equal(zoomStep({ zoom: 0.4, panX: 0, panY: 0 }, 1 / 1.25).zoom, ZOOM.min);
}

/* ---- How two records are joined ----------------------------------------------------------------- */
{
  const nodes = ['a', 'b', 'c', 'd', 'lone'].map(id => ({ id }));
  const edges = [
    { id: 'ab', source: 'a', target: 'b' },
    { id: 'cb', source: 'c', target: 'b', severity: 'critical' },
    { id: 'ad', source: 'a', target: 'd' },
    { id: 'dc', source: 'd', target: 'c' },
    { id: 'gone', source: 'a', target: 'ghost' },
    { id: 'self', source: 'a', target: 'a' }
  ];
  const path = shortestPath(nodes, edges, 'a', 'c');
  assert.deepEqual(path.nodeIds, ['a', 'b', 'c'], 'the fewest steps; of two as short, the one whose relations come first');
  assert.equal(path.edges[0], edges[0], 'a relation walked its own way is the relation itself');
  assert.deepEqual(path.edges[1], { ...edges[1], reversed: true }, 'one walked against its direction is the same relation, marked');
  assert.equal(edges[1].reversed, undefined, 'and the graph\'s own is left as it was');
  assert.deepEqual(shortestPath(nodes, edges, 'c', 'a').nodeIds, ['c', 'b', 'a'], 'either way round');
  assert.deepEqual(shortestPath(nodes, edges, 'a', 'd').edges.map(edge => edge.id), ['ad'], 'one step');
  assert.equal(shortestPath(nodes, edges, 'a', 'lone'), null, 'nothing joins them');
  assert.equal(shortestPath(nodes, edges, 'a', 'ghost'), null, 'a record the graph does not hold');
  assert.equal(shortestPath(nodes, edges, 'nowhere', 'a'), null);
  assert.equal(shortestPath(nodes, edges, 'a', 'a'), null, 'a record is not joined to itself');

  const LONG = 400;
  const chain = Array.from({ length: LONG }, (_, at) => ({ id: String(at) }));
  const links = chain.slice(1).map((node, at) => ({ source: String(at), target: node.id }));
  assert.equal(shortestPath(chain, links, '0', String(LONG - 1)).edges.length, LONG - 1, 'a long chain is followed to its end');
}

console.log('map geometry tests passed');
