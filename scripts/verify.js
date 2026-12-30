'use strict';
/*
 * What the sources are held to before anything is run, and no test program
 * holds: it stands in front of the unit gate and of the foundation gate.
 */
const fs = require('fs');
const path = require('path');
const { PRODUCT_NAME } = require('../apps/api/src/platform/release/version.ts');

const root = path.resolve(__dirname, '..');
const read = file => fs.readFileSync(path.join(root, file), 'utf8');
const must = (condition, message) => { if (!condition) throw new Error(message); };

/*
 * The numbered runner keeps the migration record. What a migration says of it
 * is who may change it (035, ADR-101): these two rules, once each, word for
 * word, and nothing else -- in the files a database that 001 began has, and in
 * the one a new database is made by (ADR-126).
 */
const RECORD_RULES = [
  'CREATE TRIGGER nv_schema_migrations_owner_only BEFORE INSERT OR UPDATE OR DELETE ON nv_schema_migrations\n  FOR EACH ROW EXECUTE FUNCTION nv_owner_only();\n',
  'CREATE TRIGGER nv_schema_migrations_owner_only_truncate BEFORE TRUNCATE ON nv_schema_migrations\n  FOR EACH STATEMENT EXECUTE FUNCTION nv_owner_only();\n'
];
for (const lineage of ['db/migrations', 'db/migrations/baseline']) {
  const sql = fs.readdirSync(path.join(root, lineage)).filter(name => name.endsWith('.sql')).sort().map(name => read(`${lineage}/${name}`)).join('\n');
  must(RECORD_RULES.every(rule => sql.split(rule).length === 2), `${lineage}: the migration record is changed by the role that owns it: both of its rules, once each`);
  must(!RECORD_RULES.reduce((rest, rule) => rest.replace(rule, ''), sql).includes('nv_schema_migrations'), `${lineage}: the migration runner keeps the migration record; no migration may`);
}

/* An id names one element: a script or a label that asks for a second gets the first. */
const ids = [...read('apps/web/account.html').matchAll(/\bid="([^"]+)"/g)].map(match => match[1]);
const twice = ids.filter((id, at) => ids.indexOf(id) !== at);
must(!twice.length, `apps/web/account.html: ids used twice: ${twice.join(', ')}`);

console.log(`${PRODUCT_NAME} build verification passed.`);
