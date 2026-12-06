'use strict';

/*
 * The neural map's groups, asked directly (features/neural/neural-groups.ts):
 * a group hidden is remembered in this browser and shown again by "Show all",
 * and the hub's group is never hidden; a group's rows folded again forget the
 * page they were on; pages step within their group and are announced; a
 * group's name pressed lights and frames it, and pressed again lets it go; and
 * where the reader puts a panel is remembered for the repository, mode and
 * shape of stage it was put in.
 */

const assert = require('assert');
const { createNeuralGroups } = require('../apps/web/src/features/neural/neural-groups.ts');
const { HIDDEN_KEY } = require('../apps/web/src/features/neural/graph-memory.ts');
const { MAX_ROWS, PAGE_ROWS } = require('../apps/web/src/features/neural/graph-layout.ts');

const checks = [];
const check = (name, run) => checks.push([name, run]);

/*
 * The groups over a stand-in map: the state they share, the parts they call
 * (each call recorded), and a browser's storage. The stand-in layout pages a
 * group as the real one does: folded past MAX_ROWS rows until opened, then
 * PAGE_ROWS rows a page, its page kept within the pages it has.
 */
function groups({ sizes = { branch: 25, user: 3 }, state = {} } = {}) {
  const store = new Map();
  const storage = {
    getItem: key => (store.has(key) ? store.get(key) : null),
    setItem: (key, value) => store.set(key, String(value)),
    removeItem: key => store.delete(key)
  };
  const live = { textContent: '' };
  globalThis.document = { getElementById: id => (id === 'neuralLive' ? live : null) };
  const calls = [];
  const map = {
    mode: 'security', layoutMode: 'wide', hiddenGroups: new Set(), expandedGroups: new Set(), groupPages: new Map(),
    panels: [], panelByType: new Map(), focusGroup: null, selected: null, dragPlacement: null, userCamera: false, ...state
  };
  const members = Object.fromEntries(Object.entries(sizes).map(([type, count]) =>
    [type, Array.from({ length: count }, (_, i) => ({ id: `${type}:${i}`, type, tx: i, ty: -i, x: 0, y: 0, appear: 0 }))]));
  function layout() {
    map.panels = Object.entries(members).map(([type, rows]) => {
      const open = map.expandedGroups.has(type);
      const pages = open ? Math.max(1, Math.ceil(rows.length / PAGE_ROWS)) : 1;
      const page = Math.min(Math.max(map.groupPages.get(type) || 0, 0), pages - 1);
      const footer = rows.length > MAX_ROWS ? (open ? 'less' : 'more') : null;
      const shown = open ? rows.slice(page * PAGE_ROWS, (page + 1) * PAGE_ROWS) : rows.slice(0, MAX_ROWS - 1);
      for (const row of rows) row.folded = !shown.includes(row);
      return { type, x: 100, y: 200, w: 300, h: 400, members: rows, shown, page, pages, footer };
    });
    map.panelByType = new Map(map.panels.map(panel => [panel.type, panel]));
  }
  layout();
  const ctx = {
    map,
    page: { state: { work: { owner: 'acme', repo: 'demo', branch: 'main' } } },
    graph: { applyMode: () => calls.push('applyMode') },
    stage: {
      layoutGraph: () => { calls.push('layout'); layout(); },
      fitGraph: animate => calls.push(['fitGraph', animate]),
      fitRect: (box, animate, max) => calls.push(['fitRect', max])
    },
    view: {
      renderLegend: () => calls.push('legend'),
      selectNode: node => { calls.push(['select', node && node.id]); map.selected = node; }
    }
  };
  const api = createNeuralGroups(ctx, () => storage);
  ctx.groups = api;
  return { api, map, calls, store, live, members };
}

check('a group hidden is remembered, its light let go; "Show all" brings every group back and forgets', () => {
  const g = groups({ state: { focusGroup: 'branch' } });
  g.api.setGroupHidden('branch', true);
  assert.deepStrictEqual([...g.map.hiddenGroups], ['branch']);
  assert.strictEqual(g.map.focusGroup, null, 'a lit group hidden is let go');
  assert.strictEqual(g.store.get(HIDDEN_KEY), '["branch"]');
  assert.deepStrictEqual(g.calls, ['applyMode', ['fitGraph', true]]);
  g.api.setGroupHidden('user', true);
  g.api.setGroupHidden('user', false);
  assert.strictEqual(g.store.get(HIDDEN_KEY), '["branch"]', 'shown again, a group is no longer remembered hidden');
  g.calls.length = 0;
  g.api.showAllGroups();
  assert.strictEqual(g.map.hiddenGroups.size, 0);
  assert.strictEqual(g.store.has(HIDDEN_KEY), false, '"Show all" forgets the choice');
  assert.deepStrictEqual(g.calls, ['applyMode', ['fitGraph', true]]);
  /* What was remembered is read back in this browser. */
  g.store.set(HIDDEN_KEY, '["user","repo","nonsense"]');
  g.api.loadHiddenGroups();
  assert.deepStrictEqual([...g.map.hiddenGroups], ['user']);
});

check('the hub\'s group, and a name that is no group, are never hidden', () => {
  const g = groups();
  g.api.setGroupHidden('repo', true);
  g.api.setGroupHidden('nonsense', true);
  assert.strictEqual(g.map.hiddenGroups.size, 0);
  assert.strictEqual(g.store.has(HIDDEN_KEY), false);
  assert.deepStrictEqual(g.calls, [], 'nothing is laid out again for a refused name');
});

check('a group opened pages its rows; folded again, it forgets its page and lets go of a node it folds away', () => {
  const g = groups();
  g.api.toggleGroupRows('branch');
  assert(g.map.expandedGroups.has('branch'), 'pressed without a direction, "+ n more" opens');
  assert(g.api.pageGroup('branch', 1));
  assert.strictEqual(g.map.groupPages.get('branch'), 1);
  const folded = g.members.branch[12];
  g.map.selected = folded;
  g.api.toggleGroupRows('branch', false);
  assert(!g.map.expandedGroups.has('branch'));
  assert(!g.map.groupPages.has('branch'), 'folded again, the group forgets the page it was on');
  assert.deepStrictEqual(g.calls.filter(call => Array.isArray(call) && call[0] === 'select'), [['select', null]], 'the node it folds away is let go');
  g.api.toggleGroupRows('branch', true);
  assert.strictEqual(g.map.panelByType.get('branch').page, 0, 'opened again, the group starts at its first page');
  assert.deepStrictEqual(g.calls.at(-1), ['fitRect', 1.25], 'and is framed');
});

check('pages step within their group and are announced', () => {
  const g = groups();
  assert.strictEqual(g.api.pageGroup('branch', 1), false, 'a folded group has one page');
  g.api.toggleGroupRows('branch', true);
  assert.strictEqual(g.api.pageGroup('branch', 1), true);
  assert.strictEqual(g.live.textContent, 'Branches: 11 to 20 of 25.');
  assert.strictEqual(g.api.pageGroup('branch', 1), true);
  assert.strictEqual(g.live.textContent, 'Branches: 21 to 25 of 25.');
  assert.strictEqual(g.api.pageGroup('branch', 1), false, 'past the last page is no page');
  assert.strictEqual(g.api.pageGroup('branch', -1), true);
  assert.strictEqual(g.map.groupPages.get('branch'), 1);
  assert.strictEqual(g.api.pageGroup('user', 1), false, 'a group that fits has no pages');
});

check('every group that folds opens at once, and folds again forgetting its page', () => {
  const g = groups({ sizes: { branch: 25, commit: 9, user: 3 } });
  g.api.setAllGroupsOpen(true);
  assert.deepStrictEqual([...g.map.expandedGroups].sort(), ['branch', 'commit'], 'a group that fits is not opened');
  g.map.groupPages.set('branch', 2);
  g.api.setAllGroupsOpen(false);
  assert.strictEqual(g.map.expandedGroups.size, 0);
  assert.strictEqual(g.map.groupPages.size, 0);
  assert.deepStrictEqual(g.calls.at(-1), ['fitGraph', true]);
});

check('a group\'s name pressed lights and frames it; pressed again, it is let go and the whole graph framed', () => {
  const g = groups({ state: { selected: { id: 'user:1' } } });
  g.api.focusGroup('branch');
  assert.strictEqual(g.map.focusGroup, 'branch');
  assert.strictEqual(g.map.selected, null, 'lighting a group lets go of the node chosen');
  assert.strictEqual(g.map.userCamera, true, 'a framed group stays framed through a resize');
  assert.deepStrictEqual(g.calls.at(-1), ['fitRect', 1.2]);
  g.api.focusGroup('branch');
  assert.strictEqual(g.map.focusGroup, null);
  assert.deepStrictEqual(g.calls.at(-1), ['fitGraph', true]);
});

check('a panel moved is remembered for the repository, mode and shape of stage it was put in', () => {
  const g = groups();
  assert.strictEqual(g.api.hasPlacements(), false);
  g.api.movePanel('branch', 40, 50);
  assert.deepStrictEqual(g.map.dragPlacement, { type: 'branch', x: 40, y: 50 });
  assert(g.members.branch.every(row => row.x === row.tx && row.y === row.ty && row.appear === 1), 'its rows follow at once');
  g.api.commitPlacement('branch', 40, 50);
  assert.strictEqual(g.api.hasPlacements(), true);
  g.map.dragPlacement = null;
  assert.deepStrictEqual(JSON.parse(JSON.stringify(g.api.savedPlacements())), { branch: { x: 40, y: 50 } });
  g.map.mode = 'recovery';
  assert.strictEqual(g.api.hasPlacements(), false, 'another mode keeps its own arrangement');
  g.map.mode = 'security';
  g.map.layoutMode = 'tall';
  assert.strictEqual(g.api.hasPlacements(), false, 'and so does another shape of stage');
  g.map.layoutMode = 'wide';
  g.calls.length = 0;
  g.api.resetPlacements();
  assert.strictEqual(g.api.hasPlacements(), false);
  assert.deepStrictEqual(g.calls, ['layout', 'legend', ['fitGraph', true]]);
});

/* A check left waiting forever ends the process with nothing failed: it fails unless every check has finished. */
process.exitCode = 1;
(async () => {
  for (const [name, run] of checks) {
    await run();
    console.log(`ok - ${name}`);
  }
  console.log(`page neural groups: ${checks.length} checks passed`);
  process.exitCode = 0;
})().catch(error => { console.error(error); process.exit(1); });
