'use strict';

/*
 * The event feed's page, on a real server.
 *
 * Three things a fake cannot say. That walking the pages gives every event
 * of the repository once, in the order they were stored, when many share a
 * millisecond and some a microsecond. That a cursor issued before pages were
 * ordered by the stored time still continues as it would have. And that the
 * statement is one an index can serve: given an index on the identity, the
 * lowered names and the stored time, a page reads the rows it returns and no
 * others -- which the statement it replaces could not do under the same
 * index, because it ordered by an expression the index does not hold.
 *
 * That index is not in the schema. Adding it is a later, separate step; it
 * is built here, in this test's own database, to show what the statement
 * allows.
 */

const assert = require('assert');
const crypto = require('crypto');
const path = require('path');
const { Client } = require('pg');
const { runMigrations } = require('../apps/api/src/platform/persistence/migrations.ts');
const { eventPageStatement, encodeEventCursor, decodeEventCursor } = require('../apps/api/src/modules/pulsar/index.ts');

const DIRECTORY = path.join(__dirname, '..', 'db', 'migrations');
const ADMIN_URL = String(process.env.NV_TEST_DATABASE_URL || '').trim();
if (!ADMIN_URL) throw new Error('NV_TEST_DATABASE_URL is required: this gate reads the event feed from a real PostgreSQL database');

const identity = n => crypto.createHash('sha256').update(`feed-identity-${n}`).digest('hex');
const KEY = identity(1);
const SCOPE = { provider: 'github', owner: 'acme', repo: 'api', identityKey: KEY };

/* The statement the feed used to send, kept here as the measure of what a cursor to the millisecond meant, and of what an index could not do for it. */
const AT = `date_trunc('milliseconds', created_at)`;
const BEFORE = {
  after: `SELECT event_id FROM nv_intelligence_events WHERE provider=$1 AND lower(owner)=lower($2) AND lower(repo)=lower($3) AND identity_key=$4
    AND (${AT} > $6 OR (${AT} = $6 AND event_id > $7)) ORDER BY ${AT} ASC, event_id ASC LIMIT $5`
};

async function withClient(connectionString, run) {
  const client = new Client({ connectionString });
  await client.connect();
  try { return await run(client); } finally { await client.end(); }
}

/* Every node of a plan, outermost first. */
function nodes(plan) {
  return [plan, ...(plan.Plans || []).flatMap(nodes)];
}
async function planOf(client, text, values) {
  const answer = await client.query(`EXPLAIN (ANALYZE, FORMAT JSON) ${text}`, values);
  return nodes(answer.rows[0]['QUERY PLAN'][0].Plan);
}

async function main() {
  const name = `nvx_feed_${crypto.randomBytes(6).toString('hex')}`;
  await withClient(ADMIN_URL, client => client.query(`CREATE DATABASE ${name}`));
  const url = new URL(ADMIN_URL);
  url.pathname = `/${name}`;
  try {
    await withClient(url.toString(), async client => {
      await runMigrations(client, { directory: DIRECTORY, logger: { info() {} } });
      /*
       * One tenant with forty repositories of five hundred events, and the
       * one read here with twelve hundred, stored under the spelling the
       * provider gave it. Its events are 137 microseconds apart, so seven or
       * eight share each millisecond, and every fortieth shares its
       * microsecond with the one before. A second tenant holds a repository
       * of the same name.
       */
      await client.query(`INSERT INTO nv_intelligence_events (event_id, provider, owner, repo, identity_key, event_type, created_at)
        SELECT 'other-' || r || '-' || n, 'github', 'acme', 'svc-' || r, $1, 'push', timestamptz '2026-10-01 09:00:00+00' + (n * interval '1 second')
        FROM generate_series(1, 40) AS r, generate_series(1, 500) AS n`, [KEY]);
      await client.query(`INSERT INTO nv_intelligence_events (event_id, provider, owner, repo, identity_key, event_type, created_at)
        SELECT 'evt-' || lpad((n * 7919 % 100000)::text, 5, '0') || '-' || n, 'github', 'Acme', 'API', $1, 'push',
          timestamptz '2026-10-01 09:00:00+00' + ((n - (CASE WHEN n % 40 = 0 THEN 1 ELSE 0 END)) * interval '137 microseconds')
        FROM generate_series(1, 1200) AS n`, [KEY]);
      await client.query(`INSERT INTO nv_intelligence_events (event_id, provider, owner, repo, identity_key, event_type, created_at)
        SELECT 'theirs-' || n, 'github', 'acme', 'api', $1, 'push', timestamptz '2026-10-01 09:00:00+00' + (n * interval '100 microseconds')
        FROM generate_series(1, 500) AS n`, [identity(2)]);
      await client.query('ANALYZE nv_intelligence_events');

      const stored = (await client.query(`SELECT event_id, to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS at FROM nv_intelligence_events
        WHERE identity_key=$1 AND lower(owner)='acme' AND lower(repo)='api' ORDER BY created_at, event_id`, [KEY])).rows;
      assert.strictEqual(stored.length, 1200);
      const shared = stored.filter((row, index) => index > 0 && row.at === stored[index - 1].at).length;
      assert(shared >= 25, `only ${shared} events share their microsecond with another, so a tie is hardly tried`);

      const page = async (limit, after) => {
        const statement = eventPageStatement({ ...SCOPE, limit, after });
        return (await client.query(statement.text, [...statement.values])).rows;
      };

      /* Every event once, in the order it was stored, whatever the page's size; each cursor is the last row's stored time and id. */
      for (const limit of [1, 7, 200, 500]) {
        const seen = [];
        let after = decodeEventCursor('2026-01-01T00:00:00.000Z');
        for (let pages = 0; pages < 1300; pages += 1) {
          const rows = await page(limit, after);
          const kept = rows.slice(0, limit);
          seen.push(...kept.map(row => row.event_id));
          if (rows.length <= limit) break;
          const last = kept.at(-1);
          after = decodeEventCursor(encodeEventCursor(last.stored_at, last.event_id));
          assert.strictEqual(after.exact, true);
          if (limit === 1 && pages > 120) break;
        }
        const expected = stored.map(row => row.event_id).slice(0, seen.length);
        assert.deepStrictEqual(seen, expected, `pages of ${limit}: an event was skipped, repeated or out of order`);
        if (limit !== 1) assert.strictEqual(seen.length, 1200);
      }

      /* Without a cursor: the newest, newest first, and never another tenant's or another repository's. */
      const newest = await page(5, null);
      assert.deepStrictEqual(newest.map(row => row.event_id), stored.slice(-6).reverse().map(row => row.event_id));
      assert(newest.every(row => /^evt-/.test(row.event_id)));

      /*
       * A cursor to the millisecond, as they were issued before: for each of
       * a spread of events, the page after its old cursor holds exactly the
       * events the old statement would have gone on to give.
       */
      for (const index of [0, 3, 39, 40, 41, 600, 1198, 1199]) {
        const event = stored[index];
        const millisecond = `${event.at.slice(0, 23)}Z`;
        const old = decodeEventCursor(Buffer.from(JSON.stringify({ t: millisecond, id: event.event_id }), 'utf8').toString('base64url'));
        assert.deepStrictEqual(old, { createdAt: millisecond, eventId: event.event_id, exact: false });
        const meant = (await client.query(BEFORE.after, ['github', 'acme', 'api', KEY, 5000, millisecond, event.event_id])).rows.map(row => row.event_id).sort();
        const given = (await page(5000, old)).map(row => row.event_id).sort();
        assert.deepStrictEqual(given, meant, `the page after an old cursor at event ${index} is not what that cursor meant`);
      }

      /*
       * The index a later step will add, built here. Under it, a page from a
       * cursor in the middle of the history is a walk along the index: no
       * sort, nothing read and discarded, and as many rows read as returned.
       */
      await client.query('CREATE INDEX nvx_feed_order ON nv_intelligence_events (identity_key, provider, lower(owner), lower(repo), created_at, event_id)');
      await client.query('ANALYZE nv_intelligence_events');
      const middle = decodeEventCursor(encodeEventCursor(stored[600].at, stored[600].event_id));
      for (const [label, after, returned] of [['from a cursor', middle, 201], ['the newest', null, 201]]) {
        const statement = eventPageStatement({ ...SCOPE, limit: 200, after });
        const plan = await planOf(client, statement.text, [...statement.values]);
        const scan = plan.find(node => /Index/.test(node['Node Type']));
        assert(scan && scan['Index Name'] === 'nvx_feed_order', `${label}: the page does not use the index (${plan.map(node => node['Node Type']).join(' > ')})`);
        assert(!plan.some(node => /Sort/.test(node['Node Type'])), `${label}: the page sorts`);
        assert.strictEqual(scan['Actual Rows'], returned, `${label}: the page read ${scan['Actual Rows']} rows to return ${returned}`);
        assert.strictEqual(scan['Rows Removed by Filter'] || 0, 0, `${label}: the page read rows it did not return`);
      }
      /* The statement it replaces, under the same index: it reads every later event of the repository and sorts them to return the same page. */
      const before = await planOf(client, BEFORE.after, ['github', 'acme', 'api', KEY, 201, `${stored[600].at.slice(0, 23)}Z`, stored[600].event_id]);
      const read = Math.max(...before.filter(node => /Scan/.test(node['Node Type'])).map(node => (node['Actual Rows'] || 0) + (node['Rows Removed by Filter'] || 0)));
      assert(before.some(node => /Sort/.test(node['Node Type'])) && read >= 590,
        'the statement this replaces also reads only its rows under the index, so the comparison proves nothing');
    });
    console.log('event feed tests passed (every event once in stored order, a cursor to the millisecond still continues, and under an index a page reads only its rows)');
  } finally {
    await withClient(ADMIN_URL, client => client.query(`DROP DATABASE IF EXISTS ${name} WITH (FORCE)`));
  }
}

main().catch(error => {
  console.error(error && error.stack ? error.stack : error);
  process.exit(1);
});
