/*
 * The identity directory: who a provider's subject is here, and which scope
 * of kept state is theirs.
 *
 * A principal is the application's own subject. A provider's immutable subject
 * is bound to exactly one principal, the first time it signs in. A scope is
 * the 64-hex key every kept row carries; it is owned by one principal, held by
 * nobody, or retired. The database holds each of these to its rules
 * (db/migrations/034_identity_directory.sql); this module asks in the order
 * that keeps them, and records what it did.
 *
 * Admitting a sign-in is one transaction, taken alone for that provider
 * subject, so two sign-ins at once find or make the same principal. It uses
 * the scope the principal already owns for the connection. Without one it
 * issues the key derived from the provider's ids, and a key of that derivation
 * the migration registered as held is the same account's by construction, so
 * it is released to it. Where that key is retired, or an operator gave it to
 * another principal, the principal is issued a key of the directory's own,
 * which has no history. Retiring a scope ends its history; it is a
 * principal's status that says whether a person may sign in. Nothing is ever
 * released because of a login: history held under a name the account now
 * holds is recorded as a claim for an operator, and stays held. A claim is
 * kept for retired history too. It gives nothing; it is what lets a rule that
 * keeps a person from deciding their own request still know them under a new
 * key, and what keeps their safeguards on until an operator has decided.
 *
 * What cannot be decided safely is refused: a principal that is not active,
 * and a scope an operator holds for review. A refusal keeps what the sign-in
 * established -- the principal, made if this was the first sight of the
 * account, and its login as the provider now gives it -- so the operator
 * decides about someone who exists. A store that cannot answer is an error
 * the caller passes on; no sign-in and no request falls back to an identity
 * the directory did not give.
 */
import { randomBytes, randomUUID } from 'node:crypto';
import { IDENTITY_KEY } from '../../../../../../packages/contracts/src/ids.ts';
import type { PoolClient, Row, TransactionalPool } from '../../../platform/persistence/queryable.ts';
import { read } from '../../../platform/values/fields.ts';
import { PRINCIPAL_ID, type ProviderSubject, type ScopeStanding } from '../domain/account-identity.ts';

export interface IdentityDirectoryDeps {
  readonly pool: () => TransactionalPool;
  /* A new principal's id; random unless a test names it. */
  readonly newPrincipalId?: () => string;
  /* A scope key of the directory's own, for a principal whose derived key is not its to use; random unless a test names it. */
  readonly newScopeKey?: () => string;
}

export interface AdmissionRequest {
  readonly subject: ProviderSubject;
  /* The key derived from the provider's own ids for this connection. */
  readonly issuedKey: string;
  /* The digests an earlier release computed from the account's names. */
  readonly legacyKeys: readonly string[];
}

export interface Admission {
  readonly principalId: string;
  readonly sessionEpoch: number;
  readonly scopeKey: string;
}

/* An operator's decision: who made it, and why. Both are kept with the record. */
export interface OperatorDecision {
  readonly actor: string;
  readonly reason: string;
}

export interface ScopeSummary {
  readonly scopeKey: string;
  readonly state: string;
  readonly origin: string;
  readonly basis: string;
  readonly principalId: string | null;
  readonly connection: string | null;
  readonly stateChangedAt: string;
  readonly claims: number;
}

/* A provider's subject as the directory shows it. The login is what the provider last called it; it identifies nobody. */
export interface ShownIdentity {
  readonly provider: string;
  readonly authority: string;
  readonly subject: string;
  readonly login: string;
}

export interface ScopeClaim {
  readonly principalId: string;
  readonly status: string;
  readonly identities: readonly ShownIdentity[];
  readonly firstSeenAt: string;
  readonly lastSeenAt: string;
  readonly sightings: number;
}

/* A principal whose sign-in was refused because of a scope: who is waiting for a decision about it. */
export interface ScopeRefusal {
  readonly principalId: string;
  readonly status: string;
  readonly identities: readonly ShownIdentity[];
  readonly lastRefusedAt: string;
  /* Refusals kept: one an hour at most, however often it was asked. */
  readonly kept: number;
}

export interface ScopeDescription extends ScopeSummary {
  readonly rows: readonly { readonly table: string; readonly count: number }[];
  /* A repository's own records that name the key as the one who acted. They are kept with the repository. */
  readonly named: readonly { readonly table: string; readonly column: string; readonly count: number }[];
  readonly claimants: readonly ScopeClaim[];
  readonly refused: readonly ScopeRefusal[];
}

/* How an operator names the principals to be shown: by id, by a provider's subject, or by the login a provider last gave. */
export interface PrincipalQuery {
  readonly principalId?: string;
  readonly provider?: string;
  readonly subject?: string;
  readonly login?: string;
}

export interface PrincipalDescription {
  readonly principalId: string;
  readonly status: string;
  readonly sessionEpoch: number;
  readonly createdAt: string;
  readonly statusChangedAt: string;
  readonly identities: readonly ShownIdentity[];
  readonly scopes: readonly { readonly scopeKey: string; readonly origin: string; readonly basis: string; readonly connection: string | null }[];
  /* Standard sessions that carry a scope it owns. */
  readonly sessions: number;
  /* Its latest refused sign-ins, newest first. */
  readonly refusals: readonly { readonly at: string; readonly code: string; readonly scopeKey: string | null }[];
}

const refusal = (status: number, code: string, message: string) => Object.assign(new Error(message), { status, code });
const text = (row: Row | undefined, column: string): string => String(read(row, column) ?? '');
const optional = (row: Row | undefined, column: string): string | null => {
  const value = read(row, column);
  return value === null || value === undefined ? null : String(value);
};
const moment = (row: Row | undefined, column: string): string => {
  const value = read(row, column);
  return value instanceof Date ? value.toISOString() : String(value ?? '');
};
const rowsOf = (outcome: { readonly rows?: readonly Row[] }): readonly Row[] => outcome.rows ?? [];

function requireDecision(decision: OperatorDecision): { actor: string; reason: string } {
  const actor = String(decision && decision.actor || '').trim();
  const reason = String(decision && decision.reason || '').trim();
  if (!/^[A-Za-z0-9][A-Za-z0-9._@-]{0,62}$/.test(actor)) throw new TypeError('An operator decision names who made it');
  if (reason.length < 10 || reason.length > 500) throw new TypeError('An operator decision says why, in 10 to 500 characters');
  return { actor: `operator:${actor}`, reason };
}

function requireScopeKey(value: unknown): string {
  const key = String(value || '');
  if (!IDENTITY_KEY.test(key)) throw new TypeError('A scope key is 64 lower-case hexadecimal characters');
  return key;
}

export function createIdentityDirectory(deps: IdentityDirectoryDeps) {
  const newPrincipalId = deps.newPrincipalId || randomUUID;
  const newScopeKey = deps.newScopeKey || (() => randomBytes(32).toString('hex'));

  async function transaction<T>(work: (client: PoolClient) => Promise<T>): Promise<T> {
    const client = await deps.pool().connect();
    try {
      await client.query('BEGIN');
      const value = await work(client);
      await client.query('COMMIT');
      return value;
    } catch (error) {
      await client.query('ROLLBACK').catch(() => {});
      throw error;
    } finally {
      client.release();
    }
  }

  function record(client: { query: PoolClient['query'] }, kind: string, actor: string, principalId: string | null, scopeKey: string | null, detail: Readonly<Record<string, unknown>> = {}) {
    return client.query(
      'INSERT INTO nv_identity_events(kind,actor,principal_id,scope_key,detail) VALUES ($1,$2,$3,$4,$5::jsonb)',
      [kind, actor, principalId, scopeKey, JSON.stringify(detail)]
    );
  }

  /* The principal a provider subject is bound to, made and bound if this is the first time it is seen. */
  async function principalOf(client: PoolClient, subject: ProviderSubject): Promise<string> {
    const key = [subject.provider, subject.authority, subject.subject];
    const bound = rowsOf(await client.query(
      'SELECT principal_id,login FROM nv_external_identities WHERE provider=$1 AND authority=$2 AND subject=$3', key
    ))[0];
    if (!bound) {
      const principalId = newPrincipalId();
      await client.query('INSERT INTO nv_identity_principals(principal_id) VALUES ($1)', [principalId]);
      await client.query(
        'INSERT INTO nv_external_identities(provider,authority,subject,principal_id,login) VALUES ($1,$2,$3,$4,$5)',
        [...key, principalId, subject.login]
      );
      await record(client, 'principal.created', 'service', principalId, null, { provider: subject.provider, authority: subject.authority, subject: subject.subject });
      return principalId;
    }
    const principalId = text(bound, 'principal_id');
    await client.query(
      'UPDATE nv_external_identities SET login=$4,seen_at=now() WHERE provider=$1 AND authority=$2 AND subject=$3',
      [...key, subject.login]
    );
    if (text(bound, 'login') !== subject.login) {
      await record(client, 'identity.renamed', 'service', principalId, null, { provider: subject.provider, subject: subject.subject, from: text(bound, 'login'), to: subject.login });
    }
    return principalId;
  }

  /* The scope a principal uses for a connection: the one it owns, or the issued key if that is safely its own. */
  async function scopeFor(client: PoolClient, principalId: string, request: AdmissionRequest): Promise<string> {
    const { subject, issuedKey } = request;
    const owned = rowsOf(await client.query(
      `SELECT scope_key FROM nv_identity_scopes
        WHERE principal_id=$1 AND provider=$2 AND authority=$3 AND connection=$4 AND state='owned'`,
      [principalId, subject.provider, subject.authority, subject.connection]
    ))[0];
    if (owned) return text(owned, 'scope_key');
    const ownership = [issuedKey, principalId, subject.provider, subject.authority, subject.subject, subject.connection];
    const existing = rowsOf(await client.query('SELECT state,origin,basis FROM nv_identity_scopes WHERE scope_key=$1 FOR UPDATE', [issuedKey]))[0];
    if (!existing) {
      await client.query(
        `INSERT INTO nv_identity_scopes(scope_key,state,origin,basis,principal_id,provider,authority,subject,connection)
         VALUES ($1,'owned','issued','provider-id',$2,$3,$4,$5,$6)`, ownership
      );
      await record(client, 'scope.issued', 'service', principalId, issuedKey, { connection: subject.connection });
      return issuedKey;
    }
    const state = text(existing, 'state');
    if (state === 'held' && text(existing, 'origin') === 'legacy' && text(existing, 'basis') === 'migration') {
      await client.query(
        `UPDATE nv_identity_scopes SET state='owned',basis='provider-id',principal_id=$2,provider=$3,authority=$4,subject=$5,connection=$6
          WHERE scope_key=$1`, ownership
      );
      await record(client, 'scope.released', 'service', principalId, issuedKey, { basis: 'provider-id', connection: subject.connection });
      return issuedKey;
    }
    if (state === 'held') {
      throw refusal(409, 'IDENTITY_SCOPE_HELD', 'This account\'s records are held for review. Contact the operator.');
    }
    /*
     * Retired, or another principal's by an operator's decision: the derived key is not this principal's to use,
     * and the derivation never changes. Refusing here would shut an active account out for good, and whether a
     * person may sign in is what a principal's status says. A key of the directory's own is issued instead. It has
     * no history, so nothing is given that was not already theirs.
     */
    const fresh = requireScopeKey(newScopeKey());
    await client.query(
      `INSERT INTO nv_identity_scopes(scope_key,state,origin,basis,principal_id,provider,authority,subject,connection)
       VALUES ($1,'owned','issued','provider-id',$2,$3,$4,$5,$6)`, [fresh, ...ownership.slice(1)]
    );
    await record(client, 'scope.issued', 'service', principalId, fresh, { connection: subject.connection, inPlaceOf: issuedKey });
    return fresh;
  }

  /*
   * A sign-in the directory refuses, kept with what the sign-in established. One refusal is kept an hour for a
   * principal, a reason and a scope: a refused person can ask again as often as the service lets them, and this
   * record is never trimmed.
   */
  async function refuse(client: PoolClient, principalId: string, scopeKey: string | null, error: unknown): Promise<{ readonly refusal: unknown }> {
    const code = String(read(error, 'code') || '');
    await client.query(
      `INSERT INTO nv_identity_events(kind,actor,principal_id,scope_key,detail)
       SELECT 'sign-in.refused','service',$1::uuid,$2::text,$3::jsonb
        WHERE NOT EXISTS (
          SELECT 1 FROM nv_identity_events
           WHERE principal_id=$1::uuid AND kind='sign-in.refused' AND scope_key IS NOT DISTINCT FROM $2::text
             AND detail->>'code'=$4::text AND at > now() - interval '1 hour')`,
      [principalId, scopeKey, JSON.stringify({ code }), code]
    );
    return { refusal: error };
  }

  async function admit(request: AdmissionRequest): Promise<Admission> {
    const { subject } = request;
    const issuedKey = requireScopeKey(request.issuedKey);
    if (!subject || !subject.subject || !subject.login || !subject.connection) {
      throw refusal(502, 'PROVIDER_IDENTITY_INCOMPLETE', 'Provider identity is incomplete');
    }
    const outcome = await transaction(async (client): Promise<Admission | { readonly refusal: unknown }> => {
      await client.query('SELECT pg_advisory_xact_lock(hashtextextended($1, 0))', [`nv-identity:${subject.provider}:${subject.authority}:${subject.subject}`]);
      const principalId = await principalOf(client, subject);
      const principal = rowsOf(await client.query('SELECT status,session_epoch FROM nv_identity_principals WHERE principal_id=$1 FOR SHARE', [principalId]))[0];
      const status = text(principal, 'status');
      if (status !== 'active') {
        return refuse(client, principalId, null, status === 'closed'
          ? refusal(403, 'ACCOUNT_CLOSED', 'This account is closed.')
          : refusal(403, 'ACCOUNT_SUSPENDED', 'This account is suspended. Contact the operator.'));
      }
      /* A scope held for review refuses the sign-in once everything else it established has been kept. */
      let scopeKey: string | null = null;
      let held: unknown = null;
      try {
        scopeKey = await scopeFor(client, principalId, { ...request, issuedKey });
      } catch (error) {
        if (read(error, 'code') !== 'IDENTITY_SCOPE_HELD') throw error;
        held = error;
      }
      for (const legacyKey of new Set(request.legacyKeys)) {
        if (legacyKey === scopeKey || !IDENTITY_KEY.test(legacyKey)) continue;
        const claimed = rowsOf(await client.query(
          `INSERT INTO nv_identity_scope_claims(scope_key,principal_id,basis)
           SELECT scope_key,$2,'login' FROM nv_identity_scopes WHERE scope_key=$1 AND state IN ('held','retired')
           ON CONFLICT (scope_key,principal_id) DO UPDATE
             SET last_seen_at=now(),sightings=nv_identity_scope_claims.sightings+1
           RETURNING sightings`,
          [legacyKey, principalId]
        ))[0];
        if (claimed && Number(read(claimed, 'sightings')) === 1) {
          await record(client, 'scope.claimed', 'service', principalId, legacyKey, { basis: 'login' });
        }
      }
      if (scopeKey === null) return refuse(client, principalId, issuedKey, held);
      return { principalId, sessionEpoch: Number(read(principal, 'session_epoch')), scopeKey };
    });
    if ('refusal' in outcome) throw outcome.refusal;
    return outcome;
  }

  /* What the directory says of each scope key given: only scopes an active principal owns are answered. */
  async function standing(scopeKeys: readonly string[]): Promise<Map<string, ScopeStanding>> {
    const keys = [...new Set(scopeKeys.filter(key => IDENTITY_KEY.test(key)))];
    const answer = new Map<string, ScopeStanding>();
    if (!keys.length) return answer;
    const found = await deps.pool().query(
      `SELECT scope.scope_key,scope.principal_id,principal.session_epoch
         FROM nv_identity_scopes scope
         JOIN nv_identity_principals principal ON principal.principal_id=scope.principal_id
        WHERE scope.scope_key=ANY($1::text[]) AND scope.state='owned' AND principal.status='active'`,
      [keys]
    );
    for (const row of rowsOf(found)) {
      answer.set(text(row, 'scope_key'), { principalId: text(row, 'principal_id'), sessionEpoch: Number(read(row, 'session_epoch')) });
    }
    return answer;
  }

  const summary = (row: Row): ScopeSummary => ({
    scopeKey: text(row, 'scope_key'),
    state: text(row, 'state'),
    origin: text(row, 'origin'),
    basis: text(row, 'basis'),
    principalId: optional(row, 'principal_id'),
    connection: optional(row, 'connection'),
    stateChangedAt: moment(row, 'state_changed_at'),
    claims: Number(read(row, 'claims'))
  });
  const identitiesOf = (principal: string): string => `coalesce((
      SELECT jsonb_agg(jsonb_build_object('provider',identity.provider,'authority',identity.authority,'subject',identity.subject,'login',identity.login)
                       ORDER BY identity.provider,identity.authority,identity.subject)
        FROM nv_external_identities identity WHERE identity.principal_id=${principal}), '[]'::jsonb) AS identities`;
  const shownIdentities = (row: Row): ShownIdentity[] => {
    const identities = read(row, 'identities');
    return (Array.isArray(identities) ? identities : []).map(identity => ({
      provider: String(read(identity, 'provider')), authority: String(read(identity, 'authority')),
      subject: String(read(identity, 'subject')), login: String(read(identity, 'login'))
    }));
  };
  const SCOPE_COLUMNS = `scope.scope_key,scope.state,scope.origin,scope.basis,scope.principal_id,scope.connection,scope.state_changed_at,
    (SELECT count(*) FROM nv_identity_scope_claims claim WHERE claim.scope_key=scope.scope_key)::int AS claims`;

  async function listScopes(state?: string): Promise<ScopeSummary[]> {
    const found = await deps.pool().query(
      `SELECT ${SCOPE_COLUMNS} FROM nv_identity_scopes scope WHERE ($1::text IS NULL OR scope.state=$1) ORDER BY scope.state_changed_at,scope.scope_key`,
      [state || null]
    );
    return rowsOf(found).map(summary);
  }

  /*
   * A scope, how many rows each table keeps under it, who has signed in under the name it was kept under, and whose
   * sign-in it refused. Counts and ids; never the rows.
   */
  async function describeScope(scopeKey: string): Promise<ScopeDescription | null> {
    const key = requireScopeKey(scopeKey);
    const scope = rowsOf(await deps.pool().query(`SELECT ${SCOPE_COLUMNS} FROM nv_identity_scopes scope WHERE scope.scope_key=$1`, [key]))[0];
    if (!scope) return null;
    const counted = await deps.pool().query('SELECT table_name,row_count FROM nv_identity_scope_rows($1) WHERE row_count > 0 ORDER BY table_name', [key]);
    const mentioned = await deps.pool().query('SELECT table_name,column_name,row_count FROM nv_identity_scope_mentions($1) WHERE row_count > 0 ORDER BY table_name,column_name', [key]);
    const claims = await deps.pool().query(
      `SELECT claim.principal_id,principal.status,claim.first_seen_at,claim.last_seen_at,claim.sightings,${identitiesOf('claim.principal_id')}
         FROM nv_identity_scope_claims claim
         JOIN nv_identity_principals principal ON principal.principal_id=claim.principal_id
        WHERE claim.scope_key=$1 ORDER BY claim.first_seen_at,claim.principal_id`,
      [key]
    );
    const refusals = await deps.pool().query(
      `SELECT refused.principal_id,principal.status,refused.last_refused_at,refused.kept,${identitiesOf('refused.principal_id')}
         FROM (SELECT principal_id,max(at) AS last_refused_at,count(*)::int AS kept,min(seq) AS first_seq
                 FROM nv_identity_events WHERE kind='sign-in.refused' AND scope_key=$1 AND principal_id IS NOT NULL
                GROUP BY principal_id) refused
         JOIN nv_identity_principals principal ON principal.principal_id=refused.principal_id
        ORDER BY refused.first_seq`,
      [key]
    );
    return {
      ...summary(scope),
      rows: rowsOf(counted).map(row => ({ table: text(row, 'table_name'), count: Number(read(row, 'row_count')) })),
      named: rowsOf(mentioned).map(row => ({ table: text(row, 'table_name'), column: text(row, 'column_name'), count: Number(read(row, 'row_count')) })),
      claimants: rowsOf(claims).map(row => ({
        principalId: text(row, 'principal_id'),
        status: text(row, 'status'),
        identities: shownIdentities(row),
        firstSeenAt: moment(row, 'first_seen_at'),
        lastSeenAt: moment(row, 'last_seen_at'),
        sightings: Number(read(row, 'sightings'))
      })),
      refused: rowsOf(refusals).map(row => ({
        principalId: text(row, 'principal_id'),
        status: text(row, 'status'),
        identities: shownIdentities(row),
        lastRefusedAt: moment(row, 'last_refused_at'),
        kept: Number(read(row, 'kept'))
      }))
    };
  }

  /*
   * The principals an operator asks after: one by its id, one by a provider's subject, or every one whose provider
   * last gave the login named. A login finds whom to look at and decides nothing: two accounts can have held it in
   * turn, and the subject beside each says which is which. Fifty at most.
   */
  async function findPrincipals(query: PrincipalQuery): Promise<PrincipalDescription[]> {
    const principalId = String(query.principalId || '');
    const subject = String(query.subject || '');
    const login = String(query.login || '');
    if ([principalId, subject, login].filter(Boolean).length !== 1) throw new TypeError('A principal is asked after by its id, by a provider subject, or by a login');
    if (principalId && !PRINCIPAL_ID.test(principalId)) throw new TypeError('A principal id is a UUID');
    const found = await deps.pool().query(
      `SELECT principal.principal_id,principal.status,principal.session_epoch,principal.created_at,principal.status_changed_at,${identitiesOf('principal.principal_id')},
              coalesce((SELECT jsonb_agg(jsonb_build_object('scopeKey',scope.scope_key,'origin',scope.origin,'basis',scope.basis,'connection',scope.connection) ORDER BY scope.connection,scope.scope_key)
                          FROM nv_identity_scopes scope WHERE scope.principal_id=principal.principal_id AND scope.state='owned'), '[]'::jsonb) AS scopes,
              (SELECT count(*)::int FROM nv_sessions session
                WHERE session.session_key_hash IS NULL
                  AND session.identity_keys && ARRAY(SELECT scope.scope_key FROM nv_identity_scopes scope WHERE scope.principal_id=principal.principal_id AND scope.state='owned')) AS sessions,
              coalesce((SELECT jsonb_agg(jsonb_build_object('at',recent.at,'code',recent.detail->>'code','scopeKey',recent.scope_key) ORDER BY recent.seq DESC)
                          FROM (SELECT seq,at,detail,scope_key FROM nv_identity_events event
                                 WHERE event.principal_id=principal.principal_id AND event.kind='sign-in.refused' ORDER BY event.seq DESC LIMIT 10) recent), '[]'::jsonb) AS refusals
         FROM nv_identity_principals principal
        WHERE ($1::uuid IS NOT NULL AND principal.principal_id=$1::uuid)
           OR ($2::text <> '' AND EXISTS (SELECT 1 FROM nv_external_identities bound
                                           WHERE bound.principal_id=principal.principal_id AND bound.provider=$4 AND bound.subject=$2))
           OR ($3::text <> '' AND EXISTS (SELECT 1 FROM nv_external_identities bound
                                           WHERE bound.principal_id=principal.principal_id AND bound.provider=$4 AND lower(bound.login)=lower($3)))
        ORDER BY principal.created_at,principal.principal_id LIMIT 50`,
      [principalId || null, subject, login, String(query.provider || 'github')]
    );
    return rowsOf(found).map(row => {
      const scopes = read(row, 'scopes');
      const refusals = read(row, 'refusals');
      return {
        principalId: text(row, 'principal_id'),
        status: text(row, 'status'),
        sessionEpoch: Number(read(row, 'session_epoch')),
        createdAt: moment(row, 'created_at'),
        statusChangedAt: moment(row, 'status_changed_at'),
        identities: shownIdentities(row),
        scopes: (Array.isArray(scopes) ? scopes : []).map(scope => {
          const connection = read(scope, 'connection');
          return { scopeKey: String(read(scope, 'scopeKey')), origin: String(read(scope, 'origin')), basis: String(read(scope, 'basis')), connection: connection === null || connection === undefined ? null : String(connection) };
        }),
        sessions: Number(read(row, 'sessions')),
        refusals: (Array.isArray(refusals) ? refusals : []).map(refusal => {
          const scopeKey = read(refusal, 'scopeKey');
          return { at: new Date(String(read(refusal, 'at'))).toISOString(), code: String(read(refusal, 'code') ?? ''), scopeKey: scopeKey === null || scopeKey === undefined ? null : String(scopeKey) };
        })
      };
    });
  }

  /*
   * A held scope given to a principal, by an operator who has established it
   * is theirs. It becomes the scope the principal uses for its account
   * connection. If the principal already uses one, that one is retired only
   * when the operator says so; otherwise the release is refused and nothing
   * changes. Either way the principal's sessions end and it signs in again.
   */
  async function releaseScope(input: { readonly scopeKey: string; readonly principalId: string; readonly retireCurrent?: boolean } & OperatorDecision): Promise<{ scopeKey: string; principalId: string; retired: string | null }> {
    const key = requireScopeKey(input.scopeKey);
    const decision = requireDecision(input);
    return transaction(async client => {
      const scope = rowsOf(await client.query('SELECT state FROM nv_identity_scopes WHERE scope_key=$1 FOR UPDATE', [key]))[0];
      if (!scope) throw refusal(404, 'IDENTITY_SCOPE_UNKNOWN', 'No such scope');
      if (text(scope, 'state') !== 'held') throw refusal(409, 'IDENTITY_SCOPE_NOT_HELD', 'Only a held scope can be released');
      const principal = rowsOf(await client.query('SELECT status FROM nv_identity_principals WHERE principal_id=$1 FOR UPDATE', [input.principalId]))[0];
      if (!principal) throw refusal(404, 'PRINCIPAL_UNKNOWN', 'No such principal');
      if (text(principal, 'status') !== 'active') throw refusal(409, 'PRINCIPAL_NOT_ACTIVE', 'A scope is released only to an active principal');
      const identities = rowsOf(await client.query(
        'SELECT provider,authority,subject FROM nv_external_identities WHERE principal_id=$1 ORDER BY provider,authority,subject', [input.principalId]
      ));
      if (identities.length !== 1) throw refusal(409, 'PRINCIPAL_IDENTITY_AMBIGUOUS', 'The principal does not have exactly one provider identity');
      const identity = identities[0];
      const connection = `account:${text(identity, 'subject')}`;
      const place = [input.principalId, text(identity, 'provider'), text(identity, 'authority'), connection];
      const current = rowsOf(await client.query(
        `SELECT scope_key FROM nv_identity_scopes WHERE principal_id=$1 AND provider=$2 AND authority=$3 AND connection=$4 AND state='owned' FOR UPDATE`, place
      ))[0];
      let retired: string | null = null;
      if (current) {
        if (!input.retireCurrent) {
          throw refusal(409, 'PRINCIPAL_SCOPE_IN_USE', 'The principal already uses a scope for this connection. Retire it explicitly to release this one.');
        }
        retired = text(current, 'scope_key');
        await client.query(`UPDATE nv_identity_scopes SET state='retired',basis='operator' WHERE scope_key=$1`, [retired]);
        await record(client, 'scope.retired', decision.actor, input.principalId, retired, { reason: decision.reason, replacedBy: key });
      }
      await client.query(
        `UPDATE nv_identity_scopes SET state='owned',basis='operator',principal_id=$2,provider=$3,authority=$4,subject=$5,connection=$6 WHERE scope_key=$1`,
        [key, input.principalId, text(identity, 'provider'), text(identity, 'authority'), text(identity, 'subject'), connection]
      );
      await client.query('UPDATE nv_identity_principals SET session_epoch=session_epoch+1 WHERE principal_id=$1', [input.principalId]);
      await record(client, 'scope.released', decision.actor, input.principalId, key, { basis: 'operator', reason: decision.reason, connection });
      return { scopeKey: key, principalId: input.principalId, retired };
    });
  }

  /* An owned scope taken back into hold, or any scope that is not retired retired. Its sessions end with it. */
  async function settleScope(input: { readonly scopeKey: string; readonly state: 'held' | 'retired' } & OperatorDecision): Promise<{ scopeKey: string; state: string }> {
    const key = requireScopeKey(input.scopeKey);
    const decision = requireDecision(input);
    return transaction(async client => {
      const scope = rowsOf(await client.query('SELECT state,principal_id FROM nv_identity_scopes WHERE scope_key=$1 FOR UPDATE', [key]))[0];
      if (!scope) throw refusal(404, 'IDENTITY_SCOPE_UNKNOWN', 'No such scope');
      const from = text(scope, 'state');
      if (from === 'retired' || from === input.state) throw refusal(409, 'IDENTITY_SCOPE_STATE', `A ${from} scope cannot become ${input.state}`);
      await client.query('UPDATE nv_identity_scopes SET state=$2,basis=\'operator\' WHERE scope_key=$1', [key, input.state]);
      await record(client, input.state === 'held' ? 'scope.held' : 'scope.retired', decision.actor, optional(scope, 'principal_id'), key, { reason: decision.reason, from });
      return { scopeKey: key, state: input.state };
    });
  }

  /*
   * The rows kept under a retired scope, removed. It is the end of a decision already made: the scope was retired,
   * so nobody reads those rows and nobody will. The operator names the backup that holds them, and it is kept with
   * the record of what was removed, by table. A repository's governance records that name the key are the
   * repository's and stay. If anything is still kept under the key afterwards, nothing is removed at all.
   */
  async function purgeScope(input: { readonly scopeKey: string; readonly backup: string } & OperatorDecision): Promise<{ scopeKey: string; removed: { table: string; count: number }[] }> {
    const key = requireScopeKey(input.scopeKey);
    const decision = requireDecision(input);
    const backup = String(input.backup || '').trim();
    if (backup.length < 8 || backup.length > 200) throw new TypeError('A removal names the backup that holds what it removes, in 8 to 200 characters');
    return transaction(async client => {
      const scope = rowsOf(await client.query('SELECT state FROM nv_identity_scopes WHERE scope_key=$1 FOR UPDATE', [key]))[0];
      if (!scope) throw refusal(404, 'IDENTITY_SCOPE_UNKNOWN', 'No such scope');
      if (text(scope, 'state') !== 'retired') throw refusal(409, 'IDENTITY_SCOPE_STATE', `Only a retired scope's rows are removed; this one is ${text(scope, 'state')}`);
      const removed = rowsOf(await client.query('SELECT table_name,row_count FROM nv_identity_scope_purge($1)', [key]))
        .map(row => ({ table: text(row, 'table_name'), count: Number(read(row, 'row_count')) }))
        .filter(entry => entry.count > 0);
      const left = rowsOf(await client.query(`SELECT table_name FROM nv_identity_scope_rows($1) WHERE row_count > 0 AND table_name NOT LIKE 'nv\\_alpha\\_%'`, [key]));
      if (left.length) throw refusal(409, 'IDENTITY_SCOPE_STATE', 'Rows are still kept under this scope; nothing was removed');
      await record(client, 'scope.purged', decision.actor, null, key, { reason: decision.reason, backup, removed: Object.fromEntries(removed.map(entry => [entry.table, entry.count])) });
      return { scopeKey: key, removed };
    });
  }

  /* A principal suspended, restored or closed. Leaving active ends its sessions; closing retires its scopes. */
  async function setPrincipalStatus(input: { readonly principalId: string; readonly status: 'active' | 'suspended' | 'closed' } & OperatorDecision): Promise<{ principalId: string; status: string }> {
    const decision = requireDecision(input);
    return transaction(async client => {
      const principal = rowsOf(await client.query('SELECT status FROM nv_identity_principals WHERE principal_id=$1 FOR UPDATE', [input.principalId]))[0];
      if (!principal) throw refusal(404, 'PRINCIPAL_UNKNOWN', 'No such principal');
      const from = text(principal, 'status');
      if (from === 'closed' || from === input.status) throw refusal(409, 'PRINCIPAL_STATUS', `A principal that is ${from} cannot become ${input.status}`);
      await client.query('UPDATE nv_identity_principals SET status=$2 WHERE principal_id=$1', [input.principalId, input.status]);
      const kind = input.status === 'active' ? 'principal.restored' : input.status === 'suspended' ? 'principal.suspended' : 'principal.closed';
      await record(client, kind, decision.actor, input.principalId, null, { reason: decision.reason, from });
      return { principalId: input.principalId, status: input.status };
    });
  }

  /* Every session of a principal ended: a new epoch, which no session issued before it matches. */
  async function revokeSessions(input: { readonly principalId: string } & OperatorDecision): Promise<{ principalId: string; sessionEpoch: number }> {
    const decision = requireDecision(input);
    return transaction(async client => {
      const advanced = rowsOf(await client.query('UPDATE nv_identity_principals SET session_epoch=session_epoch+1 WHERE principal_id=$1 RETURNING session_epoch', [input.principalId]))[0];
      if (!advanced) throw refusal(404, 'PRINCIPAL_UNKNOWN', 'No such principal');
      await record(client, 'sessions.revoked', decision.actor, input.principalId, null, { reason: decision.reason });
      return { principalId: input.principalId, sessionEpoch: Number(read(advanced, 'session_epoch')) };
    });
  }

  return { admit, standing, listScopes, describeScope, findPrincipals, releaseScope, settleScope, purgeScope, setPrincipalStatus, revokeSessions };
}

export type IdentityDirectory = ReturnType<typeof createIdentityDirectory>;
