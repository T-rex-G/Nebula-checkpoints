/*
 * The workspace contract (NX-2 N2.2): what the signed-in workspace may show,
 * for the account session's own workspace, and nothing the server cannot
 * vouch for.
 *
 * It is built from facts the server holds: the workspace the session's row
 * names, the membership's role, the session's two ends, and the features this
 * deployment serves in account mode. No request field chooses any of them.
 *
 * Each capability is in one of five states:
 *   available       the deployment serves it and the role may use it;
 *   not_configured  it is served, and this workspace has not set it up;
 *   unknown         it is served, and its setup cannot be told right now;
 *   unavailable     the deployment does not serve it, or the workspace is
 *                   not one this contract recognises;
 *   denied          it is served, and the role may not use it.
 * This version produces available, unavailable and denied. not_configured
 * and unknown are part of the schema so that a page reading it handles them
 * when a later deployment sends them. Version 2 adds workspace.sites: a
 * deployment may serve domains and sites without repositories, and the
 * reverse (asset-halves.ts), so neither may stand for the other.
 *
 * A workspace kind or role the contract does not recognise makes every
 * capability but the session unavailable, never available. Malformed facts
 * are refused: they are a server fault, not a request's.
 *
 * Its Rust twin is native/crates/nv-contracts/src/workspace.rs, held to this
 * file by native/differential/contracts.cjs.
 */
import { deepFreeze, isPlainObject, refuseWithContractError } from './guards.ts';
import type { Refuse } from './guards.ts';

export const WORKSPACE_CONTRACT_VERSION = 2;

export const CAPABILITY_STATES = Object.freeze(['available', 'not_configured', 'unknown', 'unavailable', 'denied'] as const);
export type WorkspaceCapabilityState = (typeof CAPABILITY_STATES)[number];

/* Why a capability is not available, as a code the page words. */
export const CAPABILITY_REASONS = Object.freeze(['not_offered', 'owner_only', 'unrecognised_workspace'] as const);
export type WorkspaceCapabilityReason = (typeof CAPABILITY_REASONS)[number];

export const CAPABILITY_FAMILIES = Object.freeze(['workspace', 'security', 'agents', 'management', 'account'] as const);
export type WorkspaceCapabilityFamily = (typeof CAPABILITY_FAMILIES)[number];

/* The workspace kinds and roles the database allows (db/migrations/036_account_workspaces.sql). */
const WORKSPACE_KINDS = Object.freeze(['personal'] as const);
const WORKSPACE_ROLES = Object.freeze(['owner'] as const);

/* A workspace id as the database mints it, an RFC 9562 UUID: matches "6f1c2a40-9a0b-4c2e-8f3d-0c5b6a7e8f90", refuses "6F1C2A40-9A0B-4C2E-8F3D-0C5B6A7E8F90". */
export const WORKSPACE_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
/* An instant as the server writes it, UTC to the millisecond or microsecond: matches "2026-12-14T22:10:14.123Z", refuses "2026-12-14 22:10:14". */
export const INSTANT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$/;
/* A feature the deployment names: matches "code-security", refuses "Code_Security". */
const FEATURE = /^[a-z][a-z0-9-]{0,47}$/;
/* Malformed facts are the server's fault, and are answered as one. */
const SERVER_FAULT = 500;

interface CatalogueEntry {
  readonly id: string;
  readonly family: WorkspaceCapabilityFamily;
  /* The feature the deployment must serve; null for what every signed-in workspace has. */
  readonly feature: string | null;
  readonly ownerOnly: boolean;
}

const entry = (id: string, family: WorkspaceCapabilityFamily, feature: string | null, ownerOnly = false): CatalogueEntry => ({ id, family, feature, ownerOnly });

/* Every capability the contract speaks of, in the order the page lists them. */
export const WORKSPACE_CAPABILITIES: readonly CatalogueEntry[] = deepFreeze([
  entry('workspace.overview', 'workspace', null),
  entry('workspace.assets', 'workspace', 'assets'),
  entry('workspace.sites', 'workspace', 'sites'),
  entry('workspace.findings', 'workspace', 'findings'),
  entry('workspace.activity', 'workspace', 'activity'),
  entry('workspace.reports', 'workspace', 'reports'),
  entry('workspace.neural', 'workspace', 'neural'),
  entry('security.code', 'security', 'code-security'),
  entry('security.assessments', 'security', 'assessments'),
  entry('security.defense', 'security', 'cyber-defense'),
  entry('agents.center', 'agents', 'agent-center'),
  entry('management.integrations', 'management', 'integrations', true),
  entry('management.ai-providers', 'management', 'ai-providers', true),
  entry('management.tools', 'management', 'tools-and-skills', true),
  entry('management.policies', 'management', 'policies', true),
  entry('management.audit', 'management', 'audit', true),
  entry('account.session', 'account', null),
  entry('account.settings', 'account', 'account-settings')
]);

export interface WorkspaceFacts {
  readonly workspace: { readonly id: string; readonly kind: string; readonly role: string; readonly createdAt: string };
  readonly session: { readonly expiresAt: string; readonly verifiedUntil: string };
  /* The features this deployment serves in account mode. */
  readonly offered: readonly string[];
}

export interface WorkspaceCapability {
  readonly id: string;
  readonly family: WorkspaceCapabilityFamily;
  readonly state: WorkspaceCapabilityState;
  readonly reason?: WorkspaceCapabilityReason;
}

export interface WorkspaceContract {
  readonly version: typeof WORKSPACE_CONTRACT_VERSION;
  readonly workspace: { readonly id: string; readonly kind: string; readonly role: string; readonly createdAt: string; readonly recognised: boolean };
  readonly session: { readonly expiresAt: string; readonly verifiedUntil: string };
  readonly capabilities: readonly WorkspaceCapability[];
}

const isString = (value: unknown): value is string => typeof value === 'string';

/* The facts, checked: anything malformed is refused, so the contract is never built from a guess. */
function checked(facts: unknown, refuse: Refuse): WorkspaceFacts {
  const invalid = (what: string): never => refuse(`The workspace contract's facts are malformed: ${what}`, 'INVALID_FACTS', SERVER_FAULT);
  if (!isPlainObject(facts)) return invalid('not an object');
  const { workspace, session, offered } = facts;
  if (!isPlainObject(workspace)) return invalid('workspace');
  if (!isString(workspace.id) || !WORKSPACE_ID.test(workspace.id)) return invalid('workspace.id');
  if (!isString(workspace.kind) || !isString(workspace.role)) return invalid('workspace.kind or workspace.role');
  if (!isString(workspace.createdAt) || !INSTANT.test(workspace.createdAt)) return invalid('workspace.createdAt');
  if (!isPlainObject(session)) return invalid('session');
  if (!isString(session.expiresAt) || !INSTANT.test(session.expiresAt)) return invalid('session.expiresAt');
  if (!isString(session.verifiedUntil) || !INSTANT.test(session.verifiedUntil)) return invalid('session.verifiedUntil');
  if (!Array.isArray(offered) || !offered.every(feature => isString(feature) && FEATURE.test(feature))) return invalid('offered');
  return {
    workspace: { id: workspace.id, kind: workspace.kind, role: workspace.role, createdAt: workspace.createdAt },
    session: { expiresAt: session.expiresAt, verifiedUntil: session.verifiedUntil },
    offered
  };
}

/* The contract for one workspace: the facts as the page may read them, and every capability's state. */
export function workspaceContract(input: unknown, refuse: Refuse = refuseWithContractError): WorkspaceContract {
  const facts = checked(input, refuse);
  const recognised = WORKSPACE_KINDS.some(kind => kind === facts.workspace.kind) && WORKSPACE_ROLES.some(role => role === facts.workspace.role);
  const offered = new Set(facts.offered);
  const stateOf = (capability: CatalogueEntry): WorkspaceCapability => {
    const { id, family } = capability;
    if (!recognised && id !== 'account.session') return { id, family, state: 'unavailable', reason: 'unrecognised_workspace' };
    if (capability.feature !== null && !offered.has(capability.feature)) return { id, family, state: 'unavailable', reason: 'not_offered' };
    if (capability.ownerOnly && facts.workspace.role !== 'owner') return { id, family, state: 'denied', reason: 'owner_only' };
    return { id, family, state: 'available' };
  };
  return deepFreeze({
    version: WORKSPACE_CONTRACT_VERSION,
    workspace: { ...facts.workspace, recognised },
    session: { ...facts.session },
    capabilities: WORKSPACE_CAPABILITIES.map(stateOf)
  });
}
