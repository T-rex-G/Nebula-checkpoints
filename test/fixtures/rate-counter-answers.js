'use strict';

/*
 * A synthetic fault for the rate limit's shared counter, for the test servers
 * that load it with -r and no others. While the file NV_FIXTURE_RATE_COUNTER_FILE
 * names holds a mode, a statement that counts into nv_rate_limit_buckets is
 * answered the way a misbehaving driver, proxy or pooler could answer it --
 * no row, a null count, a count that is not a number, zero, a fraction --
 * instead of reaching the database. An empty file, or none, lets every
 * statement through.
 */
const fs = require('node:fs');
const pg = require('pg');

const control = process.env.NV_FIXTURE_RATE_COUNTER_FILE;
const ANSWERS = Object.freeze({
  'no-row': () => ({ rows: [], rowCount: 0 }),
  'null-count': () => ({ rows: [{ request_count: null, identity_count: null, network_count: null }], rowCount: 1 }),
  'not-a-number': () => ({ rows: [{ request_count: 'many', identity_count: 'many', network_count: 'many' }], rowCount: 1 }),
  zero: () => ({ rows: [{ request_count: 0, identity_count: 0, network_count: 0 }], rowCount: 1 }),
  fraction: () => ({ rows: [{ request_count: 1.5, identity_count: 1.5, network_count: 1.5 }], rowCount: 1 })
});

function mode() {
  try { return fs.readFileSync(control, 'utf8').trim(); } catch { return ''; }
}

if (control) {
  const query = pg.Pool.prototype.query;
  pg.Pool.prototype.query = function answered(text, ...rest) {
    const sql = typeof text === 'string' ? text : text && text.text;
    const answer = ANSWERS[mode()];
    if (answer && typeof sql === 'string' && /nv_rate_limit_buckets/.test(sql) && /^\s*(?:INSERT|WITH)\b/i.test(sql)) {
      return Promise.resolve(answer());
    }
    return query.call(this, text, ...rest);
  };
}
