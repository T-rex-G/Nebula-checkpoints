/*
 * Quasar: credential exposure. Detection and its rules, keyed findings, the
 * archives a scan opens, what a finding means in words, the scan worker and its
 * store and their life in the process, and the three provider clients -- the
 * repository reader, the credential verifier and the readability probe -- each
 * a namespace of its own, because each speaks to a different party and their
 * vocabularies overlap. Its routes are in http/. The rest of the server reaches
 * this module through this file, or through domain.ts for its decisions alone.
 */

export * from './domain.ts';
export * as exposureReader from './client/exposure-reader.ts';
export * as credentialVerifier from './client/credential-verification.ts';
export * as readabilityProbe from './client/anonymous-readability-probe.ts';
export { resolveExposureSession } from './application/exposure-session.ts';
export type { ExposureSessionDependencies, ExposureSessionInput } from './application/exposure-session.ts';
export { createExposureHost } from './application/exposure-host.ts';
export type { ExposureHost, ExposureHostDeps } from './application/exposure-host.ts';
export { DEFAULT_BUDGETS, EXPOSURE_BUDGET_VERSION, createExposureRunner, startExposureWorker } from './application/exposure-worker.ts';
export type {
  Budgets,
  ExposureRunner,
  ExposureRunnerOptions,
  ExposureWorkerOptions,
  ObservedFinding,
  ScanConnections,
  ScanReader,
  ScanStore,
  SessionResolver
} from './application/exposure-worker.ts';
export {
  COVERAGE,
  DECODINGS,
  DEFAULT_PROBE_FRESHNESS_MS,
  DEFAULT_VERIFICATION_FRESHNESS_MS,
  DISPOSITIONS,
  EXPOSURE_CONFIG_VERSION,
  ExposureStore,
  ExposureStoreError,
  MAX_FINDINGS_PER_SCAN,
  MAX_OCCURRENCES,
  SCAN_MODES,
  SCAN_STATES,
  SKIPPED_REASONS,
  TERMINAL_STATES
} from './persistence/exposure-store.ts';
export type {
  Disposition,
  ExposureScope,
  ExposureStoreOptions,
  FindingRecord,
  ObservationRecord,
  ReadabilityProbeRecord,
  ScanRecord,
  VerificationRecord
} from './persistence/exposure-store.ts';
export { EXPOSURE_VERIFIABLE_RULES, exposureFindingPayload } from './http/finding-payload.ts';
export { registerExposureRoutes } from './http/exposure-routes.ts';
export type { ExposureRecords, ExposureRouteDeps, GovernanceAccessOptions } from './http/exposure-routes.ts';
