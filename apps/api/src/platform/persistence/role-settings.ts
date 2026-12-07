/*
 * What the role the server runs as is set to, in the database itself.
 *
 * The server asks for its limits as it connects (database-pool.ts), and that
 * is where they have lived. Two things are wrong with only that. A pooler
 * that hands one server connection to many clients may drop what a client
 * asked for at connection, and then no statement has a limit. And the
 * planner's compiler is not something a connection asks about at all: once
 * the database is large it compiles every execution of the Overview's reads
 * and the findings inbox, which costs several times what the reads do.
 *
 * Set on the role, both hold for every session of that role, through any
 * pooler, whatever the client asked for. Setting them is the operator's act,
 * with a credential that may alter the role (scripts/db-role-settings.js
 * writes the statements out); the server only reads back what its session
 * was given and says where that differs.
 */
import { DATABASE_BUDGETS } from './database-pool.ts';
import type { Queryable } from './queryable.ts';

/* Each setting as pg_settings reports it: durations in milliseconds. */
export const RUNTIME_ROLE_SETTINGS: Readonly<Record<string, string>> = Object.freeze({
  jit: 'off',
  statement_timeout: String(DATABASE_BUDGETS.statement_timeout),
  lock_timeout: String(DATABASE_BUDGETS.lock_timeout),
  idle_in_transaction_session_timeout: String(DATABASE_BUDGETS.idle_in_transaction_session_timeout)
});

/* A role's name as PostgreSQL would accept it unquoted or quoted, and nothing that could end the quoting. */
const ROLE_NAME = /^[A-Za-z_][A-Za-z0-9_$-]{0,62}$/;

/* The statements that set the role, one a setting. They change the role's defaults and no row. */
export function roleSettingStatements(role: unknown): readonly string[] {
  if (typeof role !== 'string' || !ROLE_NAME.test(role)) throw new TypeError('A role is named by letters, digits, underscores, dollars and hyphens, at most 63');
  return Object.freeze(Object.entries(RUNTIME_ROLE_SETTINGS).map(([name, value]) => `ALTER ROLE "${role}" SET ${name} = ${value === 'off' ? 'off' : Number(value)}`));
}

export interface SettingDifference {
  readonly name: string;
  readonly expected: string;
  /* What the session has, or null when the server did not report the setting. */
  readonly actual: string | null;
}

/* The settings a session has, by name, as pg_settings reports them. */
export async function readSessionSettings(db: Queryable): Promise<Readonly<Record<string, string>>> {
  const answer = await db.query('SELECT name, setting FROM pg_settings WHERE name = ANY($1::text[])', [Object.keys(RUNTIME_ROLE_SETTINGS)]);
  return Object.freeze(Object.fromEntries((answer.rows || []).map(row => [String(row.name), String(row.setting)])));
}

/* Where a session's settings are not the role's: none when they all are. */
export function settingDifferences(read: Readonly<Record<string, unknown>>): readonly SettingDifference[] {
  return Object.freeze(Object.entries(RUNTIME_ROLE_SETTINGS)
    .filter(([name, expected]) => read[name] !== expected)
    .map(([name, expected]) => Object.freeze({ name, expected, actual: typeof read[name] === 'string' ? String(read[name]) : null })));
}
