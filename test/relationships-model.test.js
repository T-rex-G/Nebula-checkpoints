'use strict';

/*
 * The code-security relationship read as the web reads it
 * (apps/web/src/features/neural/relationships-model.ts, ADR-116): a document
 * of the plane's own shape is taken whole; anything else, even one part, is
 * refused, so a graph is never drawn from half a document; relations, unknown
 * parts and bounds are said in plain words.
 */
const assert = require('node:assert/strict');
const model = require('../apps/web/src/features/neural/relationships-model.ts');
const fixture = require('./fixtures/neural/relationships.json');

/* The fixture as the plane wrote it: 21 nodes and 22 edges of one repository. */
const NODES = 21;
const EDGES = 22;
const clone = () => JSON.parse(JSON.stringify(fixture));
const changed = change => {
  const document = clone();
  change(document);
  return model.readRelationships(document);
};

const read = model.readRelationships(clone());
assert.ok(read, 'the plane\'s document is read');
assert.equal(read.nodes.length, NODES);
assert.equal(read.edges.length, EDGES);
assert.equal(model.SCHEMA, 'nv.relationships/1');
assert.equal(model.VIEW, 'code_security');
assert.equal(model.relationshipsPath('a/b'), '/api/code-security/v1/assets/a%2Fb/relationships', 'the asset id is one path segment');

const firstEdgeWith = (document, basis) => document.edges.find(edge => edge.basis === basis);
const refusals = {
  'another schema': document => { document.schema = 'nv.relationships/2'; },
  'another view': document => { document.view = 'assessment'; },
  'no time': document => { delete document.asOf; },
  'a node of no known kind': document => { document.nodes[0].kind = 'galaxy'; },
  'a node twice': document => { document.nodes.push({ ...document.nodes[0] }); },
  'an edge to no node': document => { document.edges[0].target = 'finding:nowhere/f-0'; },
  'an inferred edge without its rule': document => { firstEdgeWith(document, 'inferred').rule = null; },
  'an observed edge with a rule': document => { firstEdgeWith(document, 'observed').rule = 'same day'; },
  'evidence that is not a path of this service': document => { document.edges[0].evidence.path = 'https://x'; },
  'a bound read below zero': document => { document.limits[0].read = -1; },
  'a body that is not an object': document => { document.nodes = 'none'; }
};
for (const [what, change] of Object.entries(refusals)) assert.equal(changed(change), null, `refused: ${what}`);
assert.equal(model.readRelationships(null), null);
assert.equal(model.readRelationships([]), null);

assert.equal(model.relationWords('scanned_by'), 'was scanned by');
assert.equal(model.relationWords('built_from'), 'built from', 'a relation the page does not know is said in plain words');
assert.match(model.unknownText({ part: 'authority', reason: 'no_verified_authority' }), /^No verified access covers this repository now/);
assert.equal(model.unknownText({ part: 'x', reason: 'y' }), 'The service did not record x (y).', 'an unknown pair still says what is missing');
assert.equal(model.boundText({ part: 'scans', read: 20, cap: 20, truncated: true }), 'the newest 20 scans');

console.log(`relationships model tests passed (${Object.keys(refusals).length} malformed documents refused)`);
