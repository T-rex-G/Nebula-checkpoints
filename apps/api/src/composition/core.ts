/*
 * The services every part of the server stands on, built once: the database
 * and its readiness, the counters and guards a request's admission and a
 * sign-in are kept in, who an account is and the session it holds, the live
 * streams, and the shutdown. Building a service starts nothing: each starts
 * its work on first need, or when the entry point says.
 *
 * The HTTP server is only known once the application listens; the shutdown
 * reaches it through `httpServer`.
 */
import * as path from 'node:path';
import type { Server } from 'node:http';
import { accountSessionLookup, createAccountSessions, createClerkTokenVerifier, createIdentityDirectory } from '../modules/identity-access/index.ts';
import { createLiveHub } from '../modules/pulsar/index.ts';
import { createGracefulShutdown } from '../platform/lifecycle/graceful-shutdown.ts';
import { createDatabaseLifecycle } from '../platform/persistence/database-lifecycle.ts';
import { createDatabasePool, databaseTransport } from '../platform/persistence/database-pool.ts';
import { loadMigrations, runMigrations, verifyMigrations } from '../platform/persistence/migrations.ts';
import { readRuntimeStanding, runtimeDifferences } from '../platform/persistence/role-grants.ts';
import { readSessionSettings, settingDifferences } from '../platform/persistence/role-settings.ts';
import { createDurableStores } from '../platform/rate-limit/durable-stores.ts';
import { PRODUCT_NAME } from '../platform/release/version.ts';
import type { Release, Settings } from './configuration.ts';

export function composeCore(release: Release, { secrets, settings }: Settings, httpServer: () => Server) {
  /* The request pool and the background pool, the store's readiness and its upkeep. */
  const database = createDatabaseLifecycle({
    databaseUrl: settings.databaseUrl, migrationMode: secrets.databaseMigrationMode, migrationsDirectory: path.join(release.root, 'db', 'migrations'),
    allowActiveWriters: secrets.databaseMigrationAllowActiveWriters,
    productName: PRODUCT_NAME, eventRetentionDays: settings.eventRetentionDays, sessionRetentionDays: settings.sessionRetentionDays,
    openPool: createDatabasePool, migrations: { load: loadMigrations, run: runMigrations, verify: verifyMigrations },
    sessionDifferences: async client => settingDifferences(await readSessionSettings(client)),
    privilegeDifferences: async client => runtimeDifferences(await readRuntimeStanding(client)),
    enforceRoleStanding: process.env.NODE_ENV === 'production',
    transport: client => databaseTransport(client)
  });
  const { pool } = database;
  const { apiRateLimitStore, durableSingleUseStore } = createDurableStores({ pool });
  /* An account's sign-in with the identity provider (G1a): its token is verified against the configured keys, never fetched ones, and spent once. */
  const accountVerifier = createClerkTokenVerifier({
    issuer: settings.accountIdentity.issuer, authorizedParties: settings.accountIdentity.authorizedParties, keys: settings.accountIdentity.keys
  });
  const accountSessions = createAccountSessions({
    pool, directory: createIdentityDirectory({ pool }), guards: { consumeOnce: claim => durableSingleUseStore().consumeOnce(claim) },
    valueTagKey: secrets.keys.accountSessionValueTag
  });
  /* The session a request's account value opens, asked once per request: by the rate limit first, then by the route's guard (A1). */
  const accountSessionFor = accountSessionLookup(accountSessions);
  const liveHub = createLiveHub({ maxTotal: settings.liveClientsTotal, maxPerKey: settings.liveClientsPerRepo });
  /* Stopping, once, on the first signal: the live streams told why, the open requests finished, then the pool. */
  const { shutdown, shuttingDown } = createGracefulShutdown({
    closeStreams: signal => liveHub.shutdown(signal), server: httpServer, closeDatabase: () => database.close(), exit: code => process.exit(code)
  });
  return { database, apiRateLimitStore, accountVerifier, accountSessions, accountSessionFor, liveHub, shutdown, shuttingDown };
}

export type Core = ReturnType<typeof composeCore>;
