'use strict';
/*
 * What the current schema is, by PostgreSQL's own catalogs: a list of rows
 * for each kind of thing, in name order, so that two databases made in two
 * ways can be held to one another. Names are written, never oids, for those
 * tell only in what order things were made; where that order does something
 * (key_order), it is written as names in that order.
 *
 * Column options that begin with pg_ are left out. They are the server's own
 * bookkeeping, which no statement sets (pg_attver, a number it gives each
 * version of a column since the minor releases of November 2026:
 * postgresql.org/docs/current/catalog-pg-attribute.html).
 */
const HERE = 'current_schema()::regnamespace';
const SECTIONS = Object.freeze({
  relations: `SELECT c.relname, c.relkind, c.relpersistence, c.relreplident, c.relrowsecurity, c.relforcerowsecurity, c.reloptions,
      c.relowner::regrole::text AS owner, c.relacl::text AS given, obj_description(c.oid, 'pg_class') AS said
    FROM pg_class c WHERE c.relnamespace = ${HERE} ORDER BY 1`,
  columns: `SELECT c.relname, a.attnum, a.attname, format_type(a.atttypid, a.atttypmod) AS type, a.attnotnull, a.attidentity, a.attgenerated,
      a.attstorage, a.attcollation::regcollation::text AS collation, a.attisdropped, a.attacl::text AS given,
      ARRAY(SELECT option FROM unnest(a.attoptions) option WHERE option !~ '^pg_' ORDER BY 1) AS options,
      pg_get_expr(d.adbin, d.adrelid) AS value, col_description(c.oid, a.attnum) AS said
    FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid LEFT JOIN pg_attrdef d ON d.adrelid = c.oid AND d.adnum = a.attnum
    WHERE c.relnamespace = ${HERE} AND a.attnum > 0 ORDER BY 1, 2`,
  constraints: `SELECT coalesce(nullif(c.conrelid, 0)::regclass::text, c.contypid::regtype::text) AS of, c.conname, c.contype, c.condeferrable, c.condeferred,
      c.convalidated, c.connoinherit, c.conkey, c.confkey, nullif(c.confrelid, 0)::regclass::text AS theirs, nullif(c.conindid, 0)::regclass::text AS index,
      pg_get_constraintdef(c.oid) AS means
    FROM pg_constraint c WHERE c.connamespace = ${HERE} ORDER BY 1, 2`,
  indexes: `SELECT i.indexrelid::regclass::text AS name, i.indrelid::regclass::text AS of, i.indisunique, i.indisprimary, i.indisexclusion, i.indimmediate,
      i.indisvalid, i.indisready, i.indnullsnotdistinct, i.indisclustered, i.indisreplident, pg_get_indexdef(i.indexrelid) AS means
    FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid WHERE c.relnamespace = ${HERE} ORDER BY 1`,
  /* The order each table's unique and foreign keys were made in, by name: PostgreSQL asks them in it, and names the first that a row breaks. */
  key_order: `SELECT c.relname AS of, ARRAY(SELECT i.indexrelid::regclass::text FROM pg_index i WHERE i.indrelid = c.oid AND i.indisunique ORDER BY i.indexrelid) AS unique_keys,
      ARRAY(SELECT k.conname::text FROM pg_constraint k WHERE k.conrelid = c.oid AND k.contype = 'f' ORDER BY k.oid) AS foreign_keys
    FROM pg_class c WHERE c.relnamespace = ${HERE} AND c.relkind = 'r' ORDER BY 1`,
  sequences: `SELECT s.seqrelid::regclass::text AS name, s.seqtypid::regtype::text AS type, s.seqstart, s.seqincrement, s.seqmax, s.seqmin, s.seqcache, s.seqcycle,
      d.deptype, d.refobjid::regclass::text AS of, d.refobjsubid AS of_column
    FROM pg_sequence s JOIN pg_class c ON c.oid = s.seqrelid
    LEFT JOIN pg_depend d ON d.classid = 'pg_class'::regclass AND d.objid = s.seqrelid AND d.refclassid = 'pg_class'::regclass
    WHERE c.relnamespace = ${HERE} ORDER BY 1`,
  functions: `SELECT p.oid::regprocedure::text AS name, p.prokind, l.lanname, p.prosecdef, p.proleakproof, p.proisstrict, p.proretset, p.provolatile, p.proparallel,
      p.procost, p.prorows, p.proconfig, p.prosrc, p.proowner::regrole::text AS owner, p.proacl::text AS given, pg_get_function_arguments(p.oid) AS arguments,
      pg_get_function_result(p.oid) AS result, obj_description(p.oid, 'pg_proc') AS said
    FROM pg_proc p JOIN pg_language l ON l.oid = p.prolang WHERE p.pronamespace = ${HERE} ORDER BY 1`,
  triggers: `SELECT t.tgrelid::regclass::text AS of, t.tgname, t.tgenabled, t.tgdeferrable, t.tginitdeferred, pg_get_triggerdef(t.oid) AS means
    FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid WHERE c.relnamespace = ${HERE} AND NOT t.tgisinternal ORDER BY 1, 2`,
  policies: `SELECT p.polrelid::regclass::text AS of, p.polname, p.polcmd, p.polpermissive, p.polroles::regrole[]::text AS roles,
      pg_get_expr(p.polqual, p.polrelid) AS sees, pg_get_expr(p.polwithcheck, p.polrelid) AS writes
    FROM pg_policy p JOIN pg_class c ON c.oid = p.polrelid WHERE c.relnamespace = ${HERE} ORDER BY 1, 2`,
  views: `SELECT c.relname, pg_get_viewdef(c.oid) AS means FROM pg_class c WHERE c.relnamespace = ${HERE} AND c.relkind IN ('v', 'm') ORDER BY 1`,
  types: `SELECT t.typname, t.typtype, format_type(t.typbasetype, t.typtypmod) AS base, t.typnotnull, t.typdefault,
      ARRAY(SELECT e.enumlabel::text FROM pg_enum e WHERE e.enumtypid = t.oid ORDER BY e.enumsortorder) AS labels
    FROM pg_type t WHERE t.typnamespace = ${HERE} ORDER BY 1`,
  rules: `SELECT r.ev_class::regclass::text AS of, r.rulename, r.ev_enabled, pg_get_ruledef(r.oid) AS means
    FROM pg_rewrite r JOIN pg_class c ON c.oid = r.ev_class WHERE c.relnamespace = ${HERE} ORDER BY 1, 2`,
  /* Of the database, and not of the schema: what is installed, what is given on what is made later, and what a role's sessions are set to. */
  database: `SELECT 'extension' AS kind, e.extname || ' ' || e.extversion || ' in ' || e.extnamespace::regnamespace AS name FROM pg_extension e
    UNION ALL SELECT 'event trigger', evtname::text FROM pg_event_trigger
    UNION ALL SELECT 'publication', pubname::text FROM pg_publication
    UNION ALL SELECT 'statistics', stxname::text FROM pg_statistic_ext
    UNION ALL SELECT 'schema', nspname || ' ' || coalesce(nspacl::text, '') FROM pg_namespace WHERE nspname !~ '^pg_(toast|temp)'
    UNION ALL SELECT 'default privileges', d.defaclrole::regrole || ' ' || d.defaclobjtype::text || ' ' || d.defaclacl::text FROM pg_default_acl d
    UNION ALL SELECT 'setting', coalesce(nullif(s.setrole, 0)::regrole::text, 'every role') || ' ' || s.setconfig::text FROM pg_db_role_setting s
      WHERE s.setdatabase IN (0, (SELECT oid FROM pg_database WHERE datname = current_database()))
    ORDER BY 1, 2`
});

async function catalogOf(client) {
  const catalog = {};
  for (const [section, sql] of Object.entries(SECTIONS)) catalog[section] = (await client.query(sql)).rows.map(row => JSON.stringify(row));
  return catalog;
}

/* What each has and the other has not, a line for each thing: none, and the two are one schema. */
function catalogDifferences(one, other) {
  return Object.keys(SECTIONS).flatMap(section => {
    const lines = (rows, others, mark) => rows.filter(row => !others.includes(row)).map(row => `${mark} ${section} ${row}`);
    return [...lines(one[section], other[section], '-'), ...lines(other[section], one[section], '+')];
  });
}

module.exports = { SECTIONS, catalogDifferences, catalogOf };
