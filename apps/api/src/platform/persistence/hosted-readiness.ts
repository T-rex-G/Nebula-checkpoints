/*
 * property, environment key, hosted default, absolute maximum.
 *
 * The default and the maximum used to be one number, so a hosted deployment
 * could only ever lower a limit. Raising one -- the ordinary reason to touch
 * these at all -- killed the process at boot, and it did so on the next deploy
 * rather than when the value was set, so five consecutive deploys of unrelated
 * commits died on a setting nobody had touched that day.
 *
 * The maximum is now the same absolute bound a local server clamps to. The
 * hosted default stays conservative. An operator can raise a limit to the
 * bound the code can actually honour, and is refused above it -- rather than
 * being refused above a default they never chose.
 *
 * The minimum stays 1 for every entry. Raising it to the local minimum would
 * refuse settings that are legal today, which is a different change and not
 * one anybody asked for.
 */
const HOSTED_ALPHA_LIMITS = Object.freeze([
  ['eventRetentionDays', 'NV_EVENT_RETENTION_DAYS', 30, 730],
  ['sessionRetentionDays', 'NV_SESSION_RETENTION_DAYS', 7, 365],
  ['liveClientsPerRepo', 'NV_LIVE_CLIENTS_PER_REPO', 2, 20],
  ['liveClientsTotal', 'NV_LIVE_CLIENTS_TOTAL', 10, 500]
] as const);

export type HostedAlphaLimitProperty = (typeof HOSTED_ALPHA_LIMITS)[number][0];
export type HostedAlphaLimits = Readonly<Record<HostedAlphaLimitProperty, number>>;

type Environment = Readonly<Record<string, string | undefined>>;

export function boundedInteger(env: Environment, key: string, fallback: number, minimum: number, maximum: number): number {
  const raw = String(env[key] == null ? fallback : env[key]).trim();
  if (!/^\d+$/.test(raw)) throw new TypeError(`${key} must be an integer`);
  const value = Number(raw);
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) {
    throw new RangeError(`${key} must be between ${minimum} and ${maximum}`);
  }
  return value;
}

export function loadHostedAlphaLimits(env: Environment = process.env): HostedAlphaLimits {
  const limits = {} as Record<HostedAlphaLimitProperty, number>;
  for (const [property, key, fallback, maximum] of HOSTED_ALPHA_LIMITS) {
    limits[property] = boundedInteger(env, key, fallback, 1, maximum);
  }
  return Object.freeze(limits);
}

/*
 * The bounds themselves, so documentation and its guard can be derived from
 * this table rather than restating it. Returned as plain data because a caller
 * that had to parse the source would be the second source of truth again.
 */
export interface HostedAlphaLimitBound {
  readonly property: HostedAlphaLimitProperty;
  readonly key: string;
  readonly fallback: number;
  readonly minimum: number;
  readonly maximum: number;
}

export function hostedAlphaLimitBounds(): readonly HostedAlphaLimitBound[] {
  return Object.freeze(HOSTED_ALPHA_LIMITS.map(([property, key, fallback, maximum]) =>
    Object.freeze({ property, key, fallback, minimum: 1, maximum })));
}

export type DatabaseState = 'connected' | 'waking' | 'quota-warning' | 'unavailable' | 'migration-mismatch' | 'role-excess';

export interface DatabaseReadinessInput {
  readonly connected?: boolean;
  readonly waking?: boolean;
  readonly migrationMatch?: boolean;
  /* The session's role may do more than the runtime role's (role-grants.ts). */
  readonly roleExcess?: boolean;
  readonly quotaWarning?: boolean;
}

export function databaseReadiness(input: DatabaseReadinessInput = {}): Readonly<{ state: DatabaseState; ok: boolean; retryable: boolean; message: string }> {
  let state: DatabaseState = 'connected';
  if (input.connected && input.migrationMatch === false) {
    state = 'migration-mismatch';
  } else if (input.connected && input.roleExcess) {
    state = 'role-excess';
  } else if (!input.connected && input.waking) {
    state = 'waking';
  } else if (!input.connected) {
    state = 'unavailable';
  } else if (input.quotaWarning) {
    state = 'quota-warning';
  }

  const states: Record<DatabaseState, { ok: boolean; retryable: boolean; message: string }> = {
    connected: { ok: true, retryable: false, message: 'Database is connected.' },
    waking: { ok: false, retryable: true, message: 'Database is waking; retry shortly.' },
    'quota-warning': { ok: true, retryable: false, message: 'Database is connected with a quota warning.' },
    unavailable: { ok: false, retryable: true, message: 'Database is unavailable.' },
    'migration-mismatch': {
      ok: false,
      retryable: false,
      message: 'Database migration state does not match this release.'
    },
    'role-excess': { ok: false, retryable: false, message: 'Database role holds privileges beyond the runtime role\'s.' }
  };
  return Object.freeze({ state, ...states[state] });
}
