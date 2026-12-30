'use strict';

/*
 * The official JSON schemas of the formats that this product writes, from their copies in test/schemas/. A copy is known by
 * its digest in config/standards.json, which is compared before the file is read, and nothing is fetched.
 */
const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const Ajv = require('ajv');

const ROOT = path.join(__dirname, '..', '..');
const { standards } = JSON.parse(fs.readFileSync(path.join(ROOT, 'config', 'standards.json'), 'utf8'));
/* ajv tells of a keyword beside "$ref" that it leaves it out, as draft 7 asks. That is no fault of a document, so it is not printed. */
const OPTIONS = Object.freeze({ allErrors: true, logger: false });

function schemasOf(id) {
  return standards.find(one => one.id === id).files.map(({ path: file, sha256 }) => {
    const bytes = fs.readFileSync(path.join(ROOT, file));
    assert.equal(createHash('sha256').update(bytes).digest('hex'), sha256, `${file} is the copy that config/standards.json names`);
    return JSON.parse(bytes.toString('utf8'));
  });
}

function cyclonedx() {
  const [bom, ...others] = schemasOf('cyclonedx');
  /* Two formats of draft 7 that ajv 6 has no check for. */
  const ajv = new Ajv({ ...OPTIONS, unknownFormats: ['iri-reference', 'idn-email'] });
  others.forEach(one => ajv.addSchema(one));
  return ajv.compile(bom);
}

function sarif() {
  const [schema] = schemasOf('sarif');
  /* Draft 4, which ajv 6 reads where neither the draft nor the schema's own name is given. */
  delete schema.$schema;
  delete schema.id;
  return new Ajv(OPTIONS).compile(schema);
}

const COMPILED = { cyclonedx: cyclonedx(), sarif: sarif() };

/* What the official schema refuses of a document, in its own words; nothing where it takes it. */
function refusals(standard, document) {
  const validate = COMPILED[standard];
  return validate(document) ? [] : validate.errors.map(({ dataPath, message }) => `${dataPath || 'the document'} ${message}`);
}

module.exports = { refusals };
