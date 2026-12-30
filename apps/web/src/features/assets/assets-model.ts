/*
 * Connected assets as the workspace shows them (Assets and Integrations):
 * the asset service's overview read as the service writes it, and every
 * state, reason and outcome it can be in said in plain words. No DOM here.
 *
 * The overview is read strictly: an answer this page does not understand is
 * not shown as an empty one, because an empty list would read as "nothing is
 * connected" when the truth is "this could not be read". A reason the page
 * has no words for is shown as the service recorded it, never dropped.
 */

export const OVERVIEW_PATH = '/api/assets/v1/overview';
export const START_PATH = '/api/assets/v1/connections/github/start';
export const INTEGRATIONS_PAGE = '/workspace/management/integrations';
export const ASSETS_PAGE = '/workspace/assets';

export const CONNECTION_STATES = Object.freeze(['pending', 'verified', 'stale', 'revoked', 'failed'] as const);
export type ConnectionState = (typeof CONNECTION_STATES)[number];
export const PRESENCES = Object.freeze(['listed', 'removed'] as const);
export type Presence = (typeof PRESENCES)[number];

export interface Connection {
  readonly connectionId: string;
  readonly provider: string;
  readonly installationId: number;
  readonly accountLogin: string;
  readonly accountKind: string;
  readonly repositorySelection: string;
  readonly state: ConnectionState;
  readonly reason: string;
  readonly verifiedAt: string | null;
  readonly proofFresh: boolean;
}

export interface Repository {
  readonly assetId: string;
  readonly connectionId: string;
  readonly fullName: string;
  readonly defaultBranch: string;
  readonly private: boolean;
  readonly presence: Presence;
  readonly selected: boolean;
  readonly authorityId: string | null;
}

export interface Overview {
  readonly provider: { readonly name: 'github'; readonly app: string };
  readonly connections: readonly Connection[];
  readonly repositories: readonly Repository[];
}

/* One answer from the server: its status, its parsed body, and what it says of when to ask again (account-flow.ts's ApiAnswer). */
export interface Answer {
  readonly status: number;
  readonly body: unknown;
  readonly retryAfter?: string | null;
}

const isRecord = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value);
const isText = (value: unknown): value is string => typeof value === 'string' && value.length > 0;
const oneOf = <T extends string>(values: readonly T[], value: unknown): value is T => values.some(one => one === value);
const isCount = (value: unknown): value is number => typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;

function readConnection(one: unknown): Connection | null {
  if (!isRecord(one)) return null;
  const { connectionId, provider, installationId, accountLogin, accountKind, repositorySelection, state, reason, verifiedAt, proofFresh } = one;
  if (!isText(connectionId) || !isText(provider) || !isCount(installationId) || !isText(accountLogin) || typeof accountKind !== 'string') return null;
  if (typeof repositorySelection !== 'string' || !oneOf(CONNECTION_STATES, state) || typeof reason !== 'string') return null;
  if (!(verifiedAt === null || isText(verifiedAt)) || typeof proofFresh !== 'boolean') return null;
  return { connectionId, provider, installationId, accountLogin, accountKind, repositorySelection, state, reason, verifiedAt, proofFresh };
}

function readRepository(one: unknown): Repository | null {
  if (!isRecord(one)) return null;
  const { assetId, connectionId, fullName, defaultBranch, presence, selected, authorityId } = one;
  if (!isText(assetId) || !isText(connectionId) || !isText(fullName) || typeof defaultBranch !== 'string') return null;
  if (typeof one.private !== 'boolean' || !oneOf(PRESENCES, presence) || typeof selected !== 'boolean') return null;
  if (!(authorityId === null || isText(authorityId))) return null;
  return { assetId, connectionId, fullName, defaultBranch, private: one.private, presence, selected, authorityId };
}

/* The overview as the service wrote it, or null when any part of it is not what the service writes. */
export function readOverview(body: unknown): Overview | null {
  if (!isRecord(body) || !isRecord(body.provider) || !Array.isArray(body.connections) || !Array.isArray(body.repositories)) return null;
  if (body.provider.name !== 'github' || typeof body.provider.app !== 'string') return null;
  const connections = body.connections.map(readConnection);
  const repositories = body.repositories.map(readRepository);
  if (connections.some(one => one === null) || repositories.some(one => one === null)) return null;
  return {
    provider: { name: 'github', app: body.provider.app },
    connections: connections.filter((one): one is Connection => one !== null),
    repositories: repositories.filter((one): one is Repository => one !== null)
  };
}

/*
 * The location the service built for the installation flow, or null. The
 * service names GitHub's web origin (a test deployment names its stand-in),
 * so only an absolute web address is followed -- never a script or a path.
 */
export function readStart(body: unknown): string | null {
  if (!isRecord(body) || !isText(body.location)) return null;
  let url: URL;
  try { url = new URL(body.location); } catch { return null; }
  return url.protocol === 'https:' || url.protocol === 'http:' ? url.href : null;
}

/* The state a verification answered, or null. */
export function readVerified(body: unknown): { readonly state: ConnectionState; readonly reason: string } | null {
  if (!isRecord(body) || !oneOf(CONNECTION_STATES, body.state)) return null;
  return { state: body.state, reason: typeof body.reason === 'string' ? body.reason : '' };
}

/* ---- Words ------------------------------------------------------------------ */

const STATE_LABELS: Readonly<Record<ConnectionState, string>> = Object.freeze({
  pending: 'Pending',
  verified: 'Verified',
  stale: 'Needs verifying again',
  revoked: 'Disconnected',
  failed: 'Not connected'
});

const STATE_SENTENCES: Readonly<Record<ConnectionState, string>> = Object.freeze({
  pending: 'GitHub has not yet confirmed this installation, so nothing in it can be used.',
  verified: 'GitHub confirmed this installation reads only contents and metadata of the repositories chosen for it.',
  stale: 'Something changed in GitHub since this installation was last verified. Nothing in it can be used until it is verified again.',
  revoked: 'This installation is disconnected here. Nothing in it can be used.',
  failed: 'This installation could not be connected. Nothing in it can be used.'
});

export const stateLabel = (state: ConnectionState): string => STATE_LABELS[state];
export const stateSentence = (state: ConnectionState): string => STATE_SENTENCES[state];

const REASONS: Readonly<Record<string, string>> = Object.freeze({
  permissions_exceed: 'GitHub granted the app more than read access to contents and metadata.',
  permissions_missing: 'GitHub did not grant the app read access to contents and metadata.',
  all_repositories: 'The installation covers every repository of the account rather than chosen ones.',
  installation_suspended: 'The installation is suspended in GitHub.',
  installation_unreachable: 'GitHub no longer lets the app reach this installation.',
  disconnected: 'It was disconnected from this workspace.',
  installation_deleted: 'The app was removed from the account in GitHub.',
  permissions_changed: 'The installation\'s permissions were changed in GitHub.',
  not_users_installation: 'The GitHub user who connected it cannot reach this installation.',
  app_mismatch: 'The installation belongs to a different GitHub app.',
  installation_mismatch: 'GitHub answered for a different installation than the one asked for.',
  account_changed: 'The installation now belongs to a different GitHub account.',
  token_scope_mismatch: 'GitHub issued a token that reads more than was asked for, so it was not used.'
});

/* Whose repositories can be connected, said before anyone sets out to: the plane can prove a person administers their own account, not an organization. */
export const ACCOUNT_LIMIT = 'Only repositories owned by your own GitHub account can be connected today. An organization\'s repositories cannot be, even when you administer it.';

/* Why a connection is where it is, in words; a reason with no words here is shown as recorded. Null when there is none. */
export function reasonText(reason: string): string | null {
  if (!reason) return null;
  return REASONS[reason] ?? `The service recorded the reason as "${reason}".`;
}

export function accountKindLabel(kind: string): string {
  if (kind === 'Organization' || kind === 'organization') return 'Organization';
  if (kind === 'User' || kind === 'user') return 'Personal account';
  return kind || 'Account';
}

export function selectionLabel(selection: string): string {
  if (selection === 'selected') return 'Chosen repositories';
  if (selection === 'all') return 'Every repository of the account';
  return selection || 'Not stated';
}

/*
 * Whether a connection's proof stands for new work. A verified connection
 * whose proof is more than a day old must be verified again first; any other
 * state has no proof to speak of.
 */
export function proofText(connection: Connection): string | null {
  if (connection.state !== 'verified') return null;
  return connection.proofFresh
    ? 'Verified within the last day.'
    : 'Last verified more than a day ago. Verify it again before new work uses it.';
}

/* ---- Looks ------------------------------------------------------------------ */

/*
 * How a status is drawn beside its word: a tone, as the workspace's stylesheet
 * names its tones, and a glyph, so that two states differ without their tone.
 * The word is always said as well. What says how grave a thing would be, and
 * not how something works, names that: it is drawn on the scale of severities.
 */
export const TONES = Object.freeze(['critical', 'serious', 'warning', 'good', 'info', 'pending', 'neutral'] as const);
export type Tone = (typeof TONES)[number];
export const GLYPH_NAMES = Object.freeze(['check', 'cross', 'alert', 'stop', 'ring', 'dot', 'dash', 'clock', 'key'] as const);
export type Glyph = (typeof GLYPH_NAMES)[number];
export const GRAVITIES = Object.freeze(['critical', 'serious', 'warning', 'high', 'moderate', 'medium', 'low', 'none'] as const);
export type Gravity = (typeof GRAVITIES)[number];
export interface Look { readonly tone: Tone; readonly glyph: Glyph; readonly severity?: Gravity }

const CONNECTION_LOOKS: Readonly<Record<ConnectionState, Look>> = Object.freeze({
  pending: { tone: 'pending', glyph: 'ring' },
  verified: { tone: 'good', glyph: 'check' },
  stale: { tone: 'serious', glyph: 'alert' },
  revoked: { tone: 'neutral', glyph: 'dash' },
  failed: { tone: 'critical', glyph: 'cross' }
});

/* Only a verified connection whose proof still stands is good: one verified more than a day ago needs a look, as a stale one does. */
export const connectionLook = (connection: Connection): Look =>
  (connection.state === 'verified' && !connection.proofFresh ? CONNECTION_LOOKS.stale : CONNECTION_LOOKS[connection.state]);

/* What can be done to a connection here: nothing once it is disconnected. */
export const canAct = (connection: Connection): boolean => connection.state !== 'revoked';

/* ---- The installation flow's outcome ------------------------------------------- */

export const OUTCOMES = Object.freeze({
  connected: 'GitHub is connected. The installation was verified.',
  held: 'GitHub granted more than read access to contents and metadata, or every repository; the connection is held until that is narrowed and verified again.',
  refused: 'The connection was refused, so nothing was connected. The installation may belong to another workspace or to an account you cannot reach.',
  account: `That installation belongs to an organization or to someone else's account, so nothing was connected. ${ACCOUNT_LIMIT}`,
  requested: `GitHub asked the organization's owners to approve the installation. Their approval does not make it connectable here. ${ACCOUNT_LIMIT}`,
  unavailable: 'The connection could not be finished just now, so nothing was connected. Try again.'
} as const);
export type Outcome = keyof typeof OUTCOMES;

/*
 * The flow's outcome in an address's query, and the address without it --
 * the rest of the query and the fragment kept -- or null when the query names
 * none. An outcome this page has no words for is said as unknown.
 */
export function outcomeOf(pathname: string, search: string, hash = ''): { readonly said: string; readonly address: string } | null {
  const query = new URLSearchParams(search);
  if (!query.has('connection')) return null;
  const outcome = query.get('connection') ?? '';
  query.delete('connection');
  const rest = query.toString();
  const said = Object.hasOwn(OUTCOMES, outcome)
    ? OUTCOMES[outcome as Outcome]
    : 'The connection flow ended without an outcome this page recognises. Check the connections below.';
  return { said, address: `${pathname}${rest ? `?${rest}` : ''}${hash}` };
}

/* ---- Repositories ---------------------------------------------------------------- */

export interface RepositoryGroup {
  /* Null for repositories whose connection the overview does not list. */
  readonly connection: Connection | null;
  readonly repositories: readonly Repository[];
}

/* The repositories under the connection each came through, in the overview's order; a connection with none still has its group. */
export function groupByConnection(overview: Overview): readonly RepositoryGroup[] {
  const groups: RepositoryGroup[] = overview.connections.map(connection => ({
    connection, repositories: overview.repositories.filter(one => one.connectionId === connection.connectionId)
  }));
  const known = new Set(overview.connections.map(one => one.connectionId));
  const orphans = overview.repositories.filter(one => !known.has(one.connectionId));
  return orphans.length ? [...groups, { connection: null, repositories: orphans }] : groups;
}

export const presenceLabel = (presence: Presence): string => (presence === 'listed' ? 'Listed by GitHub' : 'No longer listed by GitHub');

/*
 * The toggle a repository offers: select or deselect, or none. Only a listed
 * repository of a verified connection can be selected; a selected one can
 * always be deselected while its connection stands, since that only narrows.
 */
export function toggleOf(repository: Repository, connection: Connection | null): 'select' | 'deselect' | null {
  if (!connection || connection.state === 'revoked') return null;
  if (repository.selected) return 'deselect';
  return repository.presence === 'listed' && connection.state === 'verified' ? 'select' : null;
}

/* Why a repository offers no toggle, when it offers none. */
export function noToggleText(repository: Repository, connection: Connection | null): string | null {
  if (toggleOf(repository, connection)) return null;
  if (!connection) return 'Its connection is not listed for this workspace.';
  if (connection.state === 'revoked') return 'Its connection is disconnected.';
  if (repository.presence === 'removed') return 'GitHub no longer lists it for the installation, so it cannot be selected.';
  return 'Its connection is not verified, so it cannot be selected.';
}

export const togglePath = (assetId: string, toggle: 'select' | 'deselect'): string => `/api/assets/v1/repositories/${encodeURIComponent(assetId)}/${toggle}`;
export const connectionPath = (connectionId: string, action: 'verify' | 'disconnect'): string => `/api/assets/v1/connections/${encodeURIComponent(connectionId)}/${action}`;

/* The repositories code security may work on: selected, and still listed. */
export const selectedRepositories = (overview: Overview): readonly Repository[] =>
  overview.repositories.filter(one => one.selected && one.presence === 'listed');

/* ---- Refusals -------------------------------------------------------------------- */

const CONFLICTS: Readonly<Record<string, string>> = Object.freeze({
  ASSET_NOT_VERIFIED: 'Its connection is not verified. Verify the connection again in Integrations, then select it.',
  ASSET_PROOF_STALE: 'Its connection was last verified more than a day ago. Verify the connection again in Integrations, then select it.',
  ASSET_NOT_LISTED: 'GitHub no longer lists this repository for the installation, so it cannot be selected.',
  ASSET_CHANGED: 'The connection changed while GitHub was being asked, so nothing was recorded. Verify it again.'
});

export const SIGNED_OUT = 401;
const CONFLICT = 409;
const BAD_GATEWAY = 502;

export function codeOf(body: unknown): string {
  return isRecord(body) && typeof body.code === 'string' ? body.code : '';
}

/*
 * Whether an answer says that there is nothing here for this reader, or not any more. That is an answer, and what was
 * shown before it goes. A sign-in that is only to be confirmed again, as the account does by itself, is not over: a
 * read refused for that is one that failed.
 */
const REFUSED = 403;
const NOT_FOUND = 404;
const NOTHING_HERE: ReadonlySet<number> = new Set([SIGNED_OUT, REFUSED, NOT_FOUND]);
const TO_CONFIRM = 'ACCOUNT_REVERIFY';
export const isNothingHere = (answer: Answer | null): boolean => answer !== null && NOTHING_HERE.has(answer.status) && codeOf(answer.body) !== TO_CONFIRM;

/*
 * What a refusal says, in the envelope's own words where it has them. A
 * conflict over a repository this page can explain is explained; GitHub not
 * answering is said as that; anything else is the server's message, or the
 * status when it sent none.
 */
export function failureText(answer: Answer): string {
  const code = codeOf(answer.body);
  if (answer.status === CONFLICT && Object.hasOwn(CONFLICTS, code)) return CONFLICTS[code] ?? '';
  if (answer.status === BAD_GATEWAY && code === 'PROVIDER_UNAVAILABLE') return 'GitHub could not be asked right now. Try again.';
  const message = isRecord(answer.body) && typeof answer.body.error === 'string' ? answer.body.error.trim() : '';
  return message || `The request was not completed (status ${answer.status}).`;
}

/* A request that did not come back at all: no answer, so nothing is known to have changed. */
export const NO_ANSWER = 'The request did not complete, so nothing is known to have changed. Check your connection and try again.';
