/*
 * Kepler: repository governance. Policies, their review and activation, the
 * evaluation the mutation gateway consults, exceptions, templates, the digital
 * twin, delivery of governance events, the evidence each leaves, the routes
 * that serve them (http/governance-routes.ts), and governance's life in the
 * process (application/governance-host.ts). The rest of the server reaches this
 * module through this file, or through domain.ts for its decisions alone.
 */

export * from './domain.ts';
export {
  DEFAULT_NOTIFICATION_EVENT_TYPES,
  GovernanceDeliveryError,
  MAX_EXPORT_BYTES,
  MAX_EXPORT_EVENTS,
  SUPPORTED_EVENT_TYPES,
  buildGovernanceEvent,
  buildSignedEvidenceExport,
  csvFormulaSafe,
  deriveWebhookSigningSecret,
  normalizeEventTypes,
  normalizeGovernanceEvent,
  normalizeNotificationPreferences,
  normalizeWebhookDefinition,
  normalizeWebhookDestination,
  signWebhookPayload,
  verifySignedEvidenceExport,
  verifyWebhookSignature
} from './delivery/governance-delivery.ts';
export type { GovernanceEvent, NotificationPreferences, SignedEvidenceExport, WebhookDefinition, WebhookDestination } from './delivery/governance-delivery.ts';
export { GUARDED_TO_WEBHOOK_CODE, MAX_WEBHOOK_BODY_BYTES, processWebhookDeliveryBatch, sendPinnedHttpsWebhook, startWebhookWorker } from './delivery/governance-webhook-worker.ts';
export type { WebhookDeliveryStore, WebhookWorker, WebhookWorkerOptions } from './delivery/governance-webhook-worker.ts';
export { GovernanceApiError, assertGovernanceAuthorization, createGovernanceApiService } from './application/governance-api.ts';
export type { GovernanceApiOptions, GovernanceApiStore, GovernanceContext, ServiceInput } from './application/governance-api.ts';
export { createGovernanceHost } from './application/governance-host.ts';
export type { GovernanceHost, GovernanceHostDeps } from './application/governance-host.ts';
export { GovernanceStore, translateDatabaseError } from './persistence/governance-store.ts';
export type { AuthorizationEvidence, GovernanceActor, GovernanceStoreOptions } from './persistence/governance-store.ts';
export { governanceFailure, registerGovernanceLifecycleRoutes, registerGovernanceRoutes } from './http/governance-routes.ts';
export { OWN_WORK, createGovernanceContext } from './http/governance-context.ts';
export type { GovernanceContextDeps, GovernanceGuards } from './http/governance-context.ts';
export type { GovernanceRequest, GovernanceRouteDeps } from './http/governance-routes.ts';
