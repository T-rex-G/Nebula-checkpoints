/*
 * The signed-in workspace's pages (NX-2): the address of each, its name, what
 * its capability is for, and what the page says when the capability is not
 * available. No DOM here.
 *
 * Two authorities, each over its own part. The page owns its addresses: this
 * table is the only router, and the server serves the same entry for every
 * address under /workspace. The server owns what an address may show: which
 * capabilities the workspace has is the workspace contract's answer
 * (packages/contracts/src/workspace-contract.ts), read here and nowhere else,
 * and an answer this page does not understand is never guessed at.
 *
 * Nothing here counts, scores or summarises what a workspace holds. A
 * capability that is not available has assessed nothing, and the page says so
 * rather than showing an empty result that would read as a clean one.
 */
import {
  CAPABILITY_FAMILIES, CAPABILITY_REASONS, CAPABILITY_STATES, WORKSPACE_CAPABILITIES, WORKSPACE_CONTRACT_VERSION
} from '../../../../packages/contracts/src/workspace-contract.ts';
import type {
  WorkspaceCapability, WorkspaceCapabilityFamily, WorkspaceCapabilityReason, WorkspaceCapabilityState, WorkspaceContract
} from '../../../../packages/contracts/src/workspace-contract.ts';
import { PRODUCT_NAME } from '../../../../packages/contracts/src/product.ts';

export const WORKSPACE_HOME = '/workspace';
export const ACCOUNT_ENTRY = '/account';

export interface WorkspacePage {
  readonly path: string;
  /* The contract's capability this page shows. */
  readonly capability: string;
  readonly label: string;
  /* What the capability is for, said without claiming anything about this workspace. */
  readonly purpose: string;
}

const page = (path: string, capability: string, label: string, purpose: string): WorkspacePage => Object.freeze({ path, capability, label, purpose });

/* One page for each capability the contract speaks of, in the contract's order. */
export const WORKSPACE_PAGES: readonly WorkspacePage[] = Object.freeze([
  page('/workspace', 'workspace.overview', 'Overview', 'Your workspace, your session, and what this workspace can do.'),
  page('/workspace/assets', 'workspace.assets', 'Assets', 'The repositories, services and other assets this workspace watches.'),
  page('/workspace/findings', 'workspace.findings', 'Findings', 'Security findings across the assets this workspace watches.'),
  page('/workspace/activity', 'workspace.activity', 'Activity', 'What happened in this workspace, and who did it.'),
  page('/workspace/reports', 'workspace.reports', 'Reports', 'Reports drawn from the evidence this workspace keeps.'),
  page('/workspace/neural', 'workspace.neural', 'Neural', 'How the assets, findings and evidence in this workspace relate to one another.'),
  page('/workspace/security/code', 'security.code', 'Code Security', 'Read-only analysis of the source code this workspace is given access to.'),
  page('/workspace/security/assessments', 'security.assessments', 'Security Assessments', 'Assessments of the systems this workspace is authorised to assess.'),
  page('/workspace/security/defense', 'security.defense', 'Cyber Defense', 'Defensive monitoring of, and response for, this workspace\'s assets.'),
  page('/workspace/agents', 'agents.center', 'Agent Center', 'Agents that work in this workspace, under its policies and approvals.'),
  page('/workspace/management/integrations', 'management.integrations', 'Integrations', 'Connections to the tools this workspace uses.'),
  page('/workspace/management/ai-providers', 'management.ai-providers', 'AI Providers', 'The AI models this workspace may use, and on what terms.'),
  page('/workspace/management/tools', 'management.tools', 'Tools & Skills', 'The tools and skills agents in this workspace may use.'),
  page('/workspace/management/policies', 'management.policies', 'Policies & Approvals', 'The rules and approvals that govern this workspace.'),
  page('/workspace/management/audit', 'management.audit', 'Audit', 'The record of the decisions taken in this workspace.'),
  page('/workspace/account', 'account.session', 'Account', 'Who is signed in, the session, and signing out.'),
  page('/workspace/account/settings', 'account.settings', 'Settings', 'Your account\'s settings.')
]);

export const FAMILY_LABELS: Readonly<Record<WorkspaceCapabilityFamily, string>> = Object.freeze({
  workspace: 'Workspace', security: 'Security', agents: 'Agents', management: 'Management', account: 'Account'
});

/* The navigation: each family of the contract, with its pages, in the contract's order. */
export const NAVIGATION: readonly { readonly family: WorkspaceCapabilityFamily; readonly label: string; readonly pages: readonly WorkspacePage[] }[] = Object.freeze(
  CAPABILITY_FAMILIES.map(family => Object.freeze({
    family,
    label: FAMILY_LABELS[family],
    pages: Object.freeze(WORKSPACE_PAGES.filter(one => WORKSPACE_CAPABILITIES.some(entry => entry.id === one.capability && entry.family === family)))
  }))
);

/* An address as the table spells it: one trailing slash is the same page; anything else is its own address. */
function spelled(pathname: string): string {
  return pathname.length > 1 && pathname.endsWith('/') ? pathname.slice(0, -1) : pathname;
}

/* The page at an address, or null: an address the table does not name is not a page, whatever it looks like. */
export function resolvePage(pathname: string): WorkspacePage | null {
  const at = spelled(pathname);
  return WORKSPACE_PAGES.find(one => one.path === at) ?? null;
}

const isWorkspaceAddress = (pathname: string): boolean => pathname === WORKSPACE_HOME || pathname.startsWith(`${WORKSPACE_HOME}/`);

/* A page to return to after signing in: only an address this table names, as it names it. Anything else is not kept. */
export function safeNext(value: unknown): string | null {
  return typeof value === 'string' && resolvePage(value)?.path === value ? value : null;
}

/*
 * Where the page should be once the workspace is open: the account entry
 * gives way to the page the person was sent from, or the overview. Null:
 * stay where it is.
 */
export function addressWhenOpen(pathname: string, remembered: unknown): string | null {
  return spelled(pathname) === ACCOUNT_ENTRY ? safeNext(remembered) ?? WORKSPACE_HOME : null;
}

/*
 * Where the page should be once the workspace is closed -- signed out,
 * refused, or signing out: no workspace address stays in the bar. The page
 * asked for is kept, to return to after signing in, when it is one.
 */
export function addressWhenClosed(pathname: string): { readonly replace: string; readonly remember: string | null } | null {
  return isWorkspaceAddress(pathname) ? { replace: ACCOUNT_ENTRY, remember: safeNext(spelled(pathname)) } : null;
}

const isText = (value: unknown): value is string => typeof value === 'string' && value.length > 0;
const isRecord = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value);
const oneOf = <T extends string>(values: readonly T[], value: unknown): value is T => values.some(one => one === value);

/* One capability as sent: the catalogue's own, in its family, in a state and for a reason this page knows; null otherwise. */
function readCapability(one: unknown, id: string, family: WorkspaceCapabilityFamily): WorkspaceCapability | null {
  if (!isRecord(one) || one.id !== id || one.family !== family || !oneOf(CAPABILITY_STATES, one.state)) return null;
  if (one.reason === undefined) return { id, family, state: one.state };
  return oneOf(CAPABILITY_REASONS, one.reason) ? { id, family, state: one.state, reason: one.reason } : null;
}

/*
 * The contract as the server sent it: the contract, 'incompatible' when it
 * is another version (this page is older or newer than the server), or null
 * when it is not a contract at all. Every capability the catalogue names must
 * be there once, in its family, in a state and for a reason this page knows.
 */
export function readContract(body: unknown): WorkspaceContract | 'incompatible' | null {
  if (!isRecord(body)) return null;
  if (body.version !== WORKSPACE_CONTRACT_VERSION) return typeof body.version === 'number' ? 'incompatible' : null;
  const { workspace, session, capabilities } = body;
  if (!isRecord(workspace) || !isRecord(session) || !Array.isArray(capabilities)) return null;
  if (!isText(workspace.id) || !isText(workspace.kind) || !isText(workspace.role) || !isText(workspace.createdAt) || typeof workspace.recognised !== 'boolean') return null;
  if (!isText(session.expiresAt) || !isText(session.verifiedUntil)) return null;
  if (capabilities.length !== WORKSPACE_CAPABILITIES.length) return null;
  const read = WORKSPACE_CAPABILITIES.map((entry, at) => readCapability(capabilities[at], entry.id, entry.family));
  const known = read.filter((one): one is WorkspaceCapability => one !== null);
  if (known.length !== read.length) return null;
  return {
    version: WORKSPACE_CONTRACT_VERSION,
    workspace: { id: workspace.id, kind: workspace.kind, role: workspace.role, createdAt: workspace.createdAt, recognised: workspace.recognised },
    session: { expiresAt: session.expiresAt, verifiedUntil: session.verifiedUntil },
    capabilities: known
  };
}

export function capabilityOf(contract: WorkspaceContract, id: string): WorkspaceCapability | null {
  return contract.capabilities.find(one => one.id === id) ?? null;
}

type Wording = (label: string, reason?: WorkspaceCapabilityReason) => string | null;

/* The short word beside a page's name in the navigation; null when the page is there to use. */
const STATE_LABELS: Readonly<Record<WorkspaceCapabilityState, Wording>> = Object.freeze({
  available: () => null,
  not_configured: () => 'Not set up',
  unknown: () => 'Unconfirmed',
  denied: (_label, reason) => (reason === 'owner_only' ? 'Owner only' : 'No access'),
  unavailable: () => 'Not available'
});

/* What a page says when its capability is not there to use; null when it is. */
const EXPLANATIONS: Readonly<Record<WorkspaceCapabilityState, Wording>> = Object.freeze({
  available: () => null,
  not_configured: label => `${label} has not been set up for this workspace.`,
  unknown: label => `Whether ${label} is available in this workspace could not be confirmed just now.`,
  denied: (label, reason) => (reason === 'owner_only' ? `Only this workspace's owner can open ${label}.` : `Your role in this workspace does not include ${label}.`),
  unavailable: (label, reason) => (reason === 'unrecognised_workspace'
    ? `This workspace is not one this version of ${PRODUCT_NAME} recognises, so ${label} is not available in it.`
    : `${label} is not available in this workspace.`)
});

export function stateLabel(capability: WorkspaceCapability): string | null {
  return STATE_LABELS[capability.state]('', capability.reason);
}

export function explanation(target: WorkspacePage, capability: WorkspaceCapability): string | null {
  return EXPLANATIONS[capability.state](target.label, capability.reason);
}

/* Said under every page whose capability is not there: nothing was looked at, which is not the same as nothing found. */
export const NOT_ASSESSED = 'Nothing here has been checked, so there are no results to show. That is not the same as a clean result.';

/* How many of the contract's capabilities this workspace may use: a fact about the contract, not about anything it holds. */
export function coverage(contract: WorkspaceContract): { readonly available: number; readonly total: number } {
  return { available: contract.capabilities.filter(one => one.state === 'available').length, total: contract.capabilities.length };
}

/* The tab's title for a page, or for an address that is not one. */
export function documentTitle(target: WorkspacePage | null): string {
  return `${target ? target.label : 'Page not found'} — ${PRODUCT_NAME}`;
}
