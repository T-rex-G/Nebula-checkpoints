/*
 * The signed-in workspace's pages (NX-2, NX-6): the address of each, its name
 * and the one line under it in the navigation, the group it stands in, what
 * its capability is for, what it needs before it can open, and what the page
 * says when its capability is not available. No DOM here.
 *
 * Two authorities, each over its own part. The page owns its addresses: this
 * table is the only router, and the server serves the same entry for every
 * address under /workspace. The server owns what an address may show: which
 * capabilities the workspace has is the workspace contract's answer
 * (packages/contracts/src/workspace-contract.ts), read here and nowhere else,
 * and an answer this page does not understand is never guessed at.
 *
 * The groups are the customer's objectives, not the contract's families: the
 * workspace itself, Code Security and its four areas (all under the one
 * capability security.code), assessments and defence, agents, and the
 * workspace's management. The person's own pages -- profile, sessions,
 * appearance, privacy -- are the account menu's, outside the workspace's
 * navigation. What is not available here is listed once, in its own fold,
 * each with what it needs; it is never called retired, and never hidden.
 *
 * Nothing here counts, scores or summarises what a workspace holds. A
 * capability that is not available has assessed nothing, and its page says so
 * rather than showing an empty result that would read as a clean one.
 */
import {
  CAPABILITY_REASONS, CAPABILITY_STATES, WORKSPACE_CAPABILITIES, WORKSPACE_CONTRACT_VERSION
} from '../../../../packages/contracts/src/workspace-contract.ts';
import type {
  WorkspaceCapability, WorkspaceCapabilityFamily, WorkspaceCapabilityReason, WorkspaceCapabilityState, WorkspaceContract
} from '../../../../packages/contracts/src/workspace-contract.ts';
import { PRODUCT_NAME } from '../../../../packages/contracts/src/product.ts';

export const WORKSPACE_HOME = '/workspace';
export const ACCOUNT_ENTRY = '/account';

/* The groups of the navigation, in its order; 'personal' is the account menu's and is never in the navigation. */
export const NAV_GROUPS = Object.freeze(['workspace', 'code', 'operations', 'agents', 'management', 'personal'] as const);
export type NavGroup = (typeof NAV_GROUPS)[number];
export const GROUP_LABELS: Readonly<Record<NavGroup, string>> = Object.freeze({
  workspace: 'Workspace', code: 'Code Security', operations: 'Assessments & defense', agents: 'Agents', management: 'Management', personal: 'Your account'
});

/* The marks a page is drawn with beside its name (features/shell/WorkspaceRail.tsx draws each). */
export const PAGE_ICONS = Object.freeze([
  'overview', 'assets', 'sites', 'findings', 'activity', 'reports', 'neural', 'code', 'secrets', 'dependencies', 'history', 'assurance', 'assessments', 'defense',
  'agents', 'providers', 'tools', 'integrations', 'policies', 'audit', 'workspace', 'profile', 'sessions', 'appearance', 'privacy'
] as const);
export type PageIcon = (typeof PAGE_ICONS)[number];

export interface WorkspacePage {
  readonly path: string;
  /* The contract's capability this page shows. */
  readonly capability: string;
  readonly label: string;
  /* The one line under the name in the navigation. */
  readonly descriptor: string;
  readonly group: NavGroup;
  readonly icon: PageIcon;
  /* What the capability is for, said without claiming anything about this workspace. */
  readonly purpose: string;
  /* What has to be true before the page can open here, in a sentence. */
  readonly needs: string;
  /* A part of another page's capability: listed only while that capability is available, never on its own in the fold. */
  readonly part: boolean;
}

interface PageSpec {
  readonly path: string; readonly capability: string; readonly label: string; readonly descriptor: string; readonly group: NavGroup;
  readonly icon: PageIcon; readonly purpose: string; readonly needs: string; readonly part?: boolean;
}
const page = (spec: PageSpec): WorkspacePage => Object.freeze({ ...spec, part: spec.part === true });

const CODE_NEEDS = 'Code Security opens once this deployment serves its scanner and a GitHub connection is verified.';

export const WORKSPACE_PAGES: readonly WorkspacePage[] = Object.freeze([
  page({ path: '/workspace', capability: 'workspace.overview', label: 'Overview', descriptor: 'Posture and next steps', group: 'workspace', icon: 'overview',
    purpose: 'Where security stands across this workspace, and what to do next.', needs: 'Every signed-in workspace has it.' }),
  page({ path: '/workspace/assets', capability: 'workspace.assets', label: 'Assets', descriptor: 'Repositories you watch', group: 'workspace', icon: 'assets',
    purpose: 'The repositories, services and other assets this workspace watches.', needs: 'Assets open once this deployment serves repositories from a GitHub App.' }),
  page({ path: '/workspace/assets/sites', capability: 'workspace.sites', label: 'Domains & sites', descriptor: 'Names you have proven', group: 'workspace', icon: 'sites',
    purpose: 'The domains and hosts this workspace has proven it controls, and the passive checks approved for each.',
    needs: 'Domains and sites open once this deployment serves them. They need no connection to GitHub or any other provider.' }),
  page({ path: '/workspace/findings', capability: 'workspace.findings', label: 'Findings', descriptor: 'Everything open, triaged', group: 'workspace', icon: 'findings',
    purpose: 'Security findings across the assets this workspace watches.', needs: 'Findings open once this deployment serves its scanner\'s results.' }),
  page({ path: '/workspace/activity', capability: 'workspace.activity', label: 'Activity', descriptor: 'What happened, and who', group: 'workspace', icon: 'activity',
    purpose: 'What happened in this workspace, and who did it.', needs: 'Activity opens once this deployment serves the control plane\'s record.' }),
  page({ path: '/workspace/reports', capability: 'workspace.reports', label: 'Reports', descriptor: 'Exports and evidence', group: 'workspace', icon: 'reports',
    purpose: 'Reports drawn from the evidence this workspace keeps.', needs: 'Reports open once this deployment serves findings to export.' }),
  page({ path: '/workspace/neural', capability: 'workspace.neural', label: 'Neural', descriptor: 'How it all connects', group: 'workspace', icon: 'neural',
    purpose: 'How what this workspace holds relates: from a finding back to its scan, its repository or its site, and to the record that proves each link.',
    needs: 'Neural opens once this deployment serves repositories, or domains and sites, and the control plane\'s record of them, which it relates.' }),
  page({ path: '/workspace/security/code', capability: 'security.code', label: 'Code review', descriptor: 'Uranus · scans and coverage', group: 'code', icon: 'code',
    purpose: 'Read-only analysis of the source code this workspace is given access to.', needs: CODE_NEEDS }),
  page({ path: '/workspace/security/code/exposure', capability: 'security.code', label: 'Secrets & Exposure', descriptor: 'Credentials found in code', group: 'code', icon: 'secrets',
    purpose: 'Secrets and credentials found in the code a scan read.', needs: CODE_NEEDS, part: true }),
  page({ path: '/workspace/security/code/dependencies', capability: 'security.code', label: 'Dependencies', descriptor: 'Packages and supply chain', group: 'code', icon: 'dependencies',
    purpose: 'What the code depends on, and the supply chain it is built through.', needs: CODE_NEEDS, part: true }),
  page({ path: '/workspace/security/code/scans', capability: 'security.code', label: 'Scan history', descriptor: 'Every scan, by repository', group: 'code', icon: 'history',
    purpose: 'Every scan of the selected repositories, newest first.', needs: CODE_NEEDS, part: true }),
  page({ path: '/workspace/security/code/assurance', capability: 'security.code', label: 'Assurance', descriptor: 'What still holds', group: 'code', icon: 'assurance',
    purpose: 'Which earlier results can still be relied on, and what changed under those that cannot.', needs: CODE_NEEDS, part: true }),
  page({ path: '/workspace/security/assessments', capability: 'security.assessments', label: 'Security Assessments', descriptor: 'Authorised testing', group: 'operations', icon: 'assessments',
    purpose: 'Assessments of the systems this workspace is authorised to assess.', needs: 'Assessments need proof that you control a system and your consent before anything is tested.' }),
  page({ path: '/workspace/security/defense', capability: 'security.defense', label: 'Cyber Defense', descriptor: 'Monitoring and response', group: 'operations', icon: 'defense',
    purpose: 'Defensive monitoring of, and response for, this workspace\'s assets.', needs: 'Cyber Defense needs a monitoring source connected to this workspace.' }),
  page({ path: '/workspace/agents', capability: 'agents.center', label: 'Agent Center', descriptor: 'Agents under your policies', group: 'agents', icon: 'agents',
    purpose: 'Agents that work in this workspace, under its policies and approvals.', needs: 'Agents open only once their tools and approvals have been qualified for this deployment.' }),
  page({ path: '/workspace/management/ai-providers', capability: 'management.ai-providers', label: 'AI Providers', descriptor: 'Models and their terms', group: 'agents', icon: 'providers',
    purpose: 'The AI models this workspace may use, and on what terms.', needs: 'AI providers open with Agent Center.' }),
  page({ path: '/workspace/management/tools', capability: 'management.tools', label: 'Tools & Skills', descriptor: 'What agents may use', group: 'agents', icon: 'tools',
    purpose: 'The tools and skills agents in this workspace may use.', needs: 'Tools and skills open with Agent Center.' }),
  page({ path: '/workspace/management/integrations', capability: 'management.integrations', label: 'Integrations', descriptor: 'GitHub and other connections', group: 'management', icon: 'integrations',
    purpose: 'Connections to the tools this workspace uses.', needs: 'Integrations open once this deployment serves repositories from a GitHub App; only the owner manages them.' }),
  page({ path: '/workspace/management/policies', capability: 'management.policies', label: 'Policies & approvals', descriptor: 'Rules and sign-off', group: 'management', icon: 'policies',
    purpose: 'The rules and approvals that govern this workspace.', needs: 'Policies need the approval model this deployment does not serve yet.' }),
  page({ path: '/workspace/management/audit', capability: 'management.audit', label: 'Audit', descriptor: 'Decisions on record', group: 'management', icon: 'audit',
    purpose: 'The record of the decisions taken in this workspace.', needs: 'Audit needs a signed record of decisions this deployment does not serve yet.' }),
  page({ path: '/workspace/management/workspace', capability: 'workspace.overview', label: 'Workspace administration', descriptor: 'Role, members and identifiers', group: 'management', icon: 'workspace',
    purpose: 'What this workspace is, who is in it, and what it can use.', needs: 'Every signed-in workspace has it.' }),
  page({ path: '/workspace/account', capability: 'account.session', label: 'Profile & security', descriptor: 'Who is signed in, and how', group: 'personal', icon: 'profile',
    purpose: 'Your account, and how you sign in.', needs: 'Every signed-in account has it.' }),
  page({ path: '/workspace/account/sessions', capability: 'account.session', label: 'Sessions', descriptor: 'This session, and signing out', group: 'personal', icon: 'sessions',
    purpose: 'Your session in this browser, and signing out.', needs: 'Every signed-in account has it.' }),
  page({ path: '/workspace/account/appearance', capability: 'account.session', label: 'Appearance', descriptor: 'Theme and motion', group: 'personal', icon: 'appearance',
    purpose: 'How the workspace looks and moves in this browser.', needs: 'Every signed-in account has it.' }),
  page({ path: '/workspace/account/privacy', capability: 'account.session', label: 'Privacy', descriptor: 'What this browser keeps', group: 'personal', icon: 'privacy',
    purpose: 'What this browser keeps for you, and removing it.', needs: 'Every signed-in account has it.' })
]);

/*
 * The contract's capabilities no page draws: account.settings is the server's own account settings, which no
 * deployment serves. The personal pages hold only what the session says and what this browser keeps, so they stand
 * under the session, which every signed-in account has.
 */
export const UNDRAWN_CAPABILITIES: readonly string[] = Object.freeze(['account.settings']);

export const FAMILY_LABELS: Readonly<Record<WorkspaceCapabilityFamily, string>> = Object.freeze({
  workspace: 'Workspace', security: 'Security', agents: 'Agents', management: 'Management', account: 'Account'
});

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

/* Whether a page can be opened under this contract. */
export const isOpen = (contract: WorkspaceContract, target: WorkspacePage): boolean => capabilityOf(contract, target.capability)?.state === 'available';

type Wording = (label: string, reason?: WorkspaceCapabilityReason) => string | null;

/* The short word for a page's state; null when the page is there to use. */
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

/* Said on a result page whose capability is not there: nothing was looked at, which is not the same as nothing found. */
export const NOT_ASSESSED = 'Nothing here has been checked, so there are no results to show. That is not the same as a clean result.';

/* How many of the contract's capabilities this workspace may use: a fact about the contract, not about anything it holds. */
export function coverage(contract: WorkspaceContract): { readonly available: number; readonly total: number } {
  return { available: contract.capabilities.filter(one => one.state === 'available').length, total: contract.capabilities.length };
}

/* The tab's title for a page, or for an address that is not one. */
export function documentTitle(target: WorkspacePage | null): string {
  return `${target ? target.label : 'Page not found'} — ${PRODUCT_NAME}`;
}

/* ---- The navigation, as it is drawn --------------------------------------------- */

export interface NavEntry { readonly page: WorkspacePage }
export interface NavSection { readonly group: NavGroup; readonly label: string; readonly entries: readonly NavEntry[] }
export interface ClosedEntry { readonly page: WorkspacePage; readonly label: string; readonly said: string }
export interface NavigationView {
  /* The groups with something to open, each with what it holds, in the navigation's order. */
  readonly sections: readonly NavSection[];
  /* What is not open here, once each: never a part of a closed page, never a personal page. */
  readonly closed: readonly ClosedEntry[];
}

/*
 * The navigation for a contract. Before one is read nothing is said to be open or closed: every group is listed as
 * the table has it, so the navigation is there to move by while the contract is read.
 */
export function navigationView(contract: WorkspaceContract | null): NavigationView {
  const listed = WORKSPACE_PAGES.filter(one => one.group !== 'personal');
  const open = contract ? listed.filter(one => isOpen(contract, one)) : listed;
  const sections = NAV_GROUPS.filter(group => group !== 'personal')
    .map(group => ({ group, label: GROUP_LABELS[group], entries: open.filter(one => one.group === group).map(one => ({ page: one })) }))
    .filter(section => section.entries.length > 0);
  if (!contract) return { sections, closed: [] };
  const closed = listed.filter(one => !one.part && !isOpen(contract, one)).map(one => {
    const capability = capabilityOf(contract, one.capability);
    /* Code review stands for its whole group when the group is closed: its parts are not listed apart from it. */
    const label = one.group === 'code' ? GROUP_LABELS.code : one.label;
    return { page: one, label, said: capability ? stateLabel(capability) ?? 'Not available' : 'Unconfirmed' };
  });
  return { sections, closed };
}

/* The pages of a group, in the table's order: the account menu's, or the tabs of the personal settings. */
export const pagesOf = (group: NavGroup): readonly WorkspacePage[] => WORKSPACE_PAGES.filter(one => one.group === group);
