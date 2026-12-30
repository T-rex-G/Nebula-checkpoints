/*
 * Activity: what the native control plane recorded in this workspace, newest first.
 *
 * Every connection, selection, admission, scan step and finding decision the plane takes is written to its asset
 * audit in the same transaction as the change; GET /api/assets/v1/activity reads the newest of them back for the
 * workspace's owner. An event names no person: it is the reader's own, another member's, or the service's (a
 * provider delivery or a scan's own step). The words here say what each stage and decision means; a reason the
 * page has no words for is shown as its code, spelt out, never hidden.
 */

import { COMMIT_SHA, RECORD_ID } from '../../../../../packages/contracts/src/ids.ts';
import type { Look } from '../assets/assets-model.ts';
import { SCAN_STAGES, isCount, shortCommit, stageLabel as scanStageWords } from '../code-security/scan-model.ts';
import { dependenciesOf } from '../code-security/dependencies-model.ts';
import { filtersSearch } from '../code-security/findings-address.ts';
import { NO_FILTERS } from '../code-security/standing-model.ts';
import { SITES_PAGE } from '../sites/sites-model.ts';

export const ACTIVITY_PATH = '/api/assets/v1/activity';

export type Decision = 'allow' | 'deny' | 'record';
export type Actor = 'you' | 'member' | 'service';

export interface ActivityEvent {
  readonly at: string;
  readonly stage: string;
  readonly decision: Decision;
  readonly reason: string;
  readonly actor: Actor;
  readonly assetId: string | null;
  readonly fullName: string | null;
  readonly scanId: string | null;
  /* The record's own id: the same event from one read to the next. */
  readonly eventId: string;
  /* For a scan's own steps: the stage the scan had reached (migration 043). */
  readonly scanStage: string | null;
  /* For a triage decision recorded since migration 045: the finding it was about. Null on other stages and earlier rows. */
  readonly findingId: string | null;
  /* The commit of the scan it is about, while the scan is kept. */
  readonly commit: string | null;
  /* For a published result: what it changed. Null for one published before that was kept. */
  readonly change: ResultChange | null;
  /* For a repository judged again by the feed of advisories: how many came to name a version it uses, and how many no longer do. */
  readonly advisories: AdvisoryCounts | null;
  /* For a repository whose earlier results were asked about again: of how many something else is said now, and which way. */
  readonly claims: ClaimCounts | null;
}
export interface AdvisoryCounts { readonly begun: number; readonly ended: number }
/* `changed` counts every check of which something else is said now, the recalled and the restored among them. */
export interface ClaimCounts { readonly recalled: number; readonly restored: number; readonly changed: number }

/* What a published result holds, and how it differs from the repository's result before it. */
export interface ResultChange {
  readonly findings: number;
  /* Whether every eligible file was read. */
  readonly complete: boolean;
  /* The commit of the result before; null when this is the first. */
  readonly since: string | null;
  readonly added: number;
  readonly gone: number;
  /* Whether the two scans looked at the same things. A difference may still be in what a source says of a dependency, and not in the code. */
  readonly alike: boolean;
}

export interface Activity {
  readonly events: readonly ActivityEvent[];
  /* Older records remain than were read; nextCursor asks for them. */
  readonly truncated: boolean;
  readonly nextCursor: string | null;
  /* Where to follow what is recorded next from; null when the plane did not say. */
  readonly liveCursor: string | null;
}

const DECISIONS: ReadonlySet<string> = new Set(['allow', 'deny', 'record']);
const ACTORS: ReadonlySet<string> = new Set(['you', 'member', 'service']);
/* A stage or reason code as migration 038 checks it: "not_owner" matches; "Not-Owner" and "" do not.
   https://regex101.com/?flavor=javascript&regex=%5E%5Ba-z%5D%5Ba-z0-9_%5D%7B0%2C63%7D%24&testString=not_owner%0ANot-Owner */
const CODE = /^[a-z][a-z0-9_]{0,63}$/;
/* The plane's UTC instant: "2026-12-17T09:30:00Z" matches; "2026-12-17 09:30" does not.
   https://regex101.com/?flavor=javascript&regex=%5E%5Cd%7B4%7D-%5Cd%7B2%7D-%5Cd%7B2%7DT%5Cd%7B2%7D%3A%5Cd%7B2%7D%3A%5Cd%7B2%7DZ%24&testString=2026-12-17T09%3A30%3A00Z%0A2026-12-17%2009%3A30 */
const INSTANT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;
/* A lowercase UUID: "0a1b2c3d-0000-4000-8000-000000000001" matches; "abc" does not.
   https://regex101.com/?flavor=javascript&regex=%5E%5B0-9a-f%5D%7B8%7D-%5B0-9a-f%5D%7B4%7D-%5B0-9a-f%5D%7B4%7D-%5B0-9a-f%5D%7B4%7D-%5B0-9a-f%5D%7B12%7D%24&testString=0a1b2c3d-0000-4000-8000-000000000001%0Aabc */
const ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
/* A finding id as migration 045 checks it: "f-sql-orders" matches; "f sql" and "" do not.
   https://regex101.com/?flavor=javascript&regex=%5E%5BA-Za-z0-9_-%5D%7B1%2C128%7D%24&testString=f-sql-orders%0Af%20sql */
const FINDING_ID = /^[A-Za-z0-9_-]{1,128}$/;
/* The plane's cursor, microseconds and an event id: "1766256000123456_0a1b2c3d-0000-4000-8000-000000000001" matches; "yesterday" does not.
   https://regex101.com/?flavor=javascript&regex=%5E%5Cd%7B1%2C19%7D_%5B0-9a-f%5D%7B8%7D-%5B0-9a-f%5D%7B4%7D-%5B0-9a-f%5D%7B4%7D-%5B0-9a-f%5D%7B4%7D-%5B0-9a-f%5D%7B12%7D%24&testString=1766256000123456_0a1b2c3d-0000-4000-8000-000000000001%0Ayesterday */
const CURSOR = /^\d{1,19}_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
/* A repository's name or a site's: a DNS name is at most 253 characters. */
const NAME_MAX = 253;
/* The plane returns at most this many (activity.rs MAX_EVENTS); more is not its answer. */
export const MAX_EVENTS = 200;

const isRecord = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value);
/* null stays null; a string that passes stays; anything else is undefined, which refuses the whole answer. */
function optional(value: unknown, valid: (text: string) => boolean): string | null | undefined {
  if (value === null) return null;
  return typeof value === 'string' && valid(value) ? value : undefined;
}

/* None said, by a plane of before it was kept, is none; anything the plane would not write refuses. */
function readChange(value: unknown): ResultChange | null | undefined {
  if (value === undefined || value === null) return null;
  if (!isRecord(value)) return undefined;
  const { findings, complete, added, gone, alike } = value;
  const since = optional(value.since, text => COMMIT_SHA.test(text));
  if (!isCount(findings) || !isCount(added) || !isCount(gone) || typeof complete !== 'boolean' || typeof alike !== 'boolean' || since === undefined) return undefined;
  return Object.freeze({ findings, complete, since, added, gone, alike });
}

function readAdvisories(value: unknown): AdvisoryCounts | null | undefined {
  if (value === undefined || value === null) return null;
  if (!isRecord(value) || !isCount(value.begun) || !isCount(value.ended)) return undefined;
  return Object.freeze({ begun: value.begun, ended: value.ended });
}

function readClaims(value: unknown): ClaimCounts | null | undefined {
  if (value === undefined || value === null) return null;
  if (!isRecord(value) || !isCount(value.recalled) || !isCount(value.restored) || !isCount(value.changed)) return undefined;
  const { recalled, restored, changed } = value;
  return changed >= Math.max(1, recalled + restored) ? Object.freeze({ recalled, restored, changed }) : undefined;
}

function readEvent(value: unknown): ActivityEvent | null {
  if (!isRecord(value)) return null;
  const { at, stage, decision, reason, actor } = value;
  if (typeof at !== 'string' || !INSTANT.test(at)) return null;
  if (typeof stage !== 'string' || !CODE.test(stage) || typeof reason !== 'string' || !CODE.test(reason)) return null;
  if (typeof decision !== 'string' || !DECISIONS.has(decision) || typeof actor !== 'string' || !ACTORS.has(actor)) return null;
  const assetId = optional(value.assetId, text => ID.test(text));
  const scanId = optional(value.scanId, text => ID.test(text));
  const fullName = optional(value.fullName, text => text.length > 0 && text.length <= NAME_MAX);
  const scanStage = optional(value.scanStage ?? null, text => CODE.test(text));
  const findingId = optional(value.findingId, text => FINDING_ID.test(text));
  const commit = optional(value.commit ?? null, text => COMMIT_SHA.test(text));
  const change = readChange(value.change);
  const { eventId } = value;
  if (assetId === undefined || scanId === undefined || fullName === undefined || scanStage === undefined || findingId === undefined) return null;
  const advisories = readAdvisories(value.advisories);
  const claims = readClaims(value.claims);
  if (commit === undefined || change === undefined || advisories === undefined || claims === undefined || typeof eventId !== 'string' || !ID.test(eventId)) return null;
  return Object.freeze({
    at, stage, decision: decision as Decision, reason, actor: actor as Actor, assetId, fullName, scanId, eventId, scanStage, findingId, commit, change, advisories, claims
  });
}

/* Every event of a list, or null when any is not what the plane writes. */
function readEvents(list: readonly unknown[]): readonly ActivityEvent[] | null {
  const events = list.map(readEvent);
  return events.every((event): event is ActivityEvent => event !== null) ? Object.freeze(events) : null;
}

/* The plane's answer, or null when any part of it is not what the plane sends. */
export function readActivity(body: unknown): Activity | null {
  if (!isRecord(body) || !Array.isArray(body.events) || typeof body.truncated !== 'boolean') return null;
  if (body.events.length > MAX_EVENTS) return null;
  const nextCursor = optional(body.nextCursor ?? null, text => CURSOR.test(text));
  const liveCursor = optional(body.liveCursor ?? null, text => CURSOR.test(text));
  const events = readEvents(body.events);
  if (nextCursor === undefined || liveCursor === undefined || !events) return null;
  return Object.freeze({ events, truncated: body.truncated, nextCursor, liveCursor });
}

/* ---- Following what is recorded next -------------------------------------------------------- */

/*
 * The stream of what is recorded in a workspace after a cursor the plane gave, or, with none, from when it opens. The
 * workspace is the one the page shows: a browser signed in to another one since is refused, not answered with that one's.
 */
export const activityStream = (workspaceId: string, after: string | null): string =>
  `${ACTIVITY_PATH}/stream?${new URLSearchParams({ workspace: workspaceId, ...(after && { after }) }).toString()}`;

/* Whether a page is being told of what is recorded: it is, it is not just now, or it is not at all. */
export type Following = 'live' | 'connecting' | 'off';
const FOLLOWING: Readonly<Record<Following, { readonly label: string; readonly look: Look; readonly sentence: string }>> = Object.freeze({
  live: { label: 'Live', look: { tone: 'good', glyph: 'dot' }, sentence: 'New records appear here as they are written, within seconds.' },
  connecting: { label: 'Connecting', look: { tone: 'neutral', glyph: 'ring' }, sentence: 'New records do not appear just now. None is lost: they come once this page is connected again.' },
  off: { label: 'Not live', look: { tone: 'neutral', glyph: 'dash' }, sentence: 'New records do not appear on their own. Refresh to see them.' }
});
export const followingView = (state: Following) => FOLLOWING[state];

/* What one message of the stream brought, or null when it is not what the server writes. */
export function readFollowed(text: unknown): readonly ActivityEvent[] | null {
  if (typeof text !== 'string') return null;
  try {
    const body: unknown = JSON.parse(text);
    return isRecord(body) && Array.isArray(body.events) && body.events.length <= MAX_EVENTS ? readEvents(body.events) : null;
  } catch {
    return null;
  }
}

/* Records that came while the page was open, above those shown and by their time, each once by its id: the stream may bring one again. */
export function withNewer(shown: Activity, came: readonly ActivityEvent[]): Activity {
  const held = new Set(shown.events.map(event => event.eventId));
  const added = came.filter(event => !held.has(event.eventId));
  if (!added.length) return shown;
  const events = [...added.reverse(), ...shown.events].sort((a, b) => Number(a.at < b.at) - Number(a.at > b.at));
  return Object.freeze({ ...shown, events: Object.freeze(events) });
}

/* Days of the reader's own calendar, both included. */
export interface Dates { readonly from: string; readonly to: string }
const DAY_LENGTH = 'YYYY-MM-DD'.length;
/* What a page asks for: older than a cursor the plane gave, and only events of a stage, a decision, a repository or a scan, from one instant to before another. */
export interface ActivityQuery {
  readonly before?: string | null;
  readonly stage?: string | null;
  readonly decision?: Decision | null;
  readonly assetId?: string | null;
  readonly scanId?: string | null;
  readonly from?: string | null;
  readonly to?: string | null;
  /* Who or what did it, and words: a part of a repository's or site's name, or the beginning of a commit, scan or finding. */
  readonly source?: Actor | null;
  readonly q?: string | null;
}
const QUERY_KEYS = Object.freeze(['before', 'stage', 'decision', 'assetId', 'scanId', 'from', 'to', 'source', 'q'] as const);
export function activityPath(query: ActivityQuery = {}): string {
  const params = new URLSearchParams();
  QUERY_KEYS.forEach(key => {
    const value = query[key];
    if (value) params.set(key, value);
  });
  const said = params.toString();
  return said ? `${ACTIVITY_PATH}?${said}` : ACTIVITY_PATH;
}

/* An older page below what is shown: each event once, by its id, and the older page's word on what remains. */
/* The list an older page was asked for: the filter's path and which read of it is shown. */
export interface ShownRead { readonly path: string; readonly generation: number }
/* An older page continues only the list it was asked under: another filter or a newer read drops it. */
export const olderStillApplies = (asked: ShownRead, now: ShownRead): boolean => asked.path === now.path && asked.generation === now.generation;

export function withOlder(shown: Activity, older: Activity): Activity {
  const held = new Set(shown.events.map(event => event.eventId));
  const added = older.events.filter(event => !held.has(event.eventId));
  return Object.freeze({ ...shown, events: Object.freeze([...shown.events, ...added]), truncated: older.truncated, nextCursor: older.nextCursor });
}

const STAGES: Readonly<Record<string, string>> = Object.freeze({
  connect: 'Connection to GitHub',
  verify: 'Connection checked',
  disconnect: 'Connection removed',
  webhook: 'GitHub delivery',
  select: 'Repository added',
  deselect: 'Repository removed',
  admission: 'Scan requested',
  scan: 'Scan',
  cancel: 'Scan cancellation',
  triage: 'Finding decision',
  watch: 'Continuous monitoring',
  advisory: 'Dependencies judged',
  assurance: 'Assurance',
  site: 'Domain or site'
});
/* The stages a filter offers, in the order a repository meets them. */
export const ACTIVITY_STAGES = Object.freeze(Object.keys(STAGES));
const REASONS: Readonly<Record<string, string>> = Object.freeze({
  verified: 'verified',
  granted: 'granted',
  deselected: 'removed by its owner',
  disconnected: 'removed by its owner',
  admitted: 'admitted',
  admitted_push: 'made on its own, after a push',
  admitted_schedule: 'made on its own, on its schedule',
  admitted_catch_up: 'made on its own, after the branch had moved',
  watch_set: 'turned on',
  watch_changed: 'changed',
  watch_renewed: 'approved again',
  watch_paused: 'paused',
  watch_resumed: 'resumed',
  watch_ended: 'turned off',
  watch_access_ended: 'ended with the repository\'s access',
  watch_expired: 'ended after its ninety days',
  watch_approver_not_owner: 'ended: whoever turned them on is no longer the owner',
  advisory_changed: 'the advisories changed',
  inventory_changed: 'a scan listed its packages',
  claims_changed: 'results reassessed',
  record_taken: 'a record was added',
  record_signed: 'a signed record was added',
  policy_revoked: 'a policy was taken back',
  watches_full: 'as many repositories have them as a workspace may',
  records_full: 'the repository keeps as many records as it may',
  checks_full: 'the repository\'s records claim as many different checks as they may',
  record_ahead: 'the record says it was observed in the future',
  claimed_signed: 'a signed record claims what this one does, and nobody signed this one',
  trust_changed: 'which builders are trusted changed while it was checked',
  not_watched: 'it has no automatic scans to pause, resume or turn off',
  not_selected: 'the repository is not selected',
  store_unavailable: 'the service could not read its records',
  not_owner: 'not the workspace owner',
  unmatched: 'no connection matched',
  recorded: 'nothing here depended on it',
  reverify: 'GitHub is asked again',
  provider_removed: 'GitHub no longer gives access to it',
  installation_deleted: 'the app was removed in GitHub',
  installation_suspended: 'the installation is suspended in GitHub',
  permissions_changed: 'the installation\'s permissions changed',
  permissions_exceed: 'GitHub granted more than read access',
  permissions_missing: 'GitHub did not grant read access',
  all_repositories: 'the installation covers every repository',
  token_scope_mismatch: 'GitHub issued a token wider than asked for',
  not_users_installation: 'an installation its user cannot reach',
  account_not_administered: 'an account that is not the user\'s own',
  account_changed: 'the installation belongs to another account now',
  app_mismatch: 'an installation of another app',
  installation_mismatch: 'GitHub answered for another installation',
  claimed_elsewhere: 'connected to another workspace',
  flow_invalid: 'the connection flow had ended or was not this one',
  out_of_range: 'an id GitHub does not give',
  unknown: 'not something this workspace holds',
  connection_not_verified: 'the connection is not verified',
  connection_changed: 'the connection changed while GitHub was asked',
  repository_not_listed: 'GitHub does not list the repository',
  idempotency_key_reused: 'the request\'s key names another scan',
  scan_queue_full: 'too many scans under way',
  no_authority: 'the repository is not selected',
  revoked: 'the repository\'s access was ended',
  fenced: 'the repository\'s access changed',
  expired: 'the repository\'s access had run out',
  authority_changed: 'the repository\'s access changed',
  not_verified: 'the repository\'s access is not verified',
  not_yet_valid: 'the repository\'s access has not begun',
  version_unsupported: 'the repository\'s access was recorded in a form this version does not read',
  malformed_facts: 'the record of the repository\'s access could not be read',
  workspace_mismatch: 'the access is another workspace\'s',
  asset_mismatch: 'the access is for another repository',
  grantee_mismatch: 'the access is another owner\'s',
  issuer_not_trusted: 'the access came through another app',
  proof_method_mismatch: 'the access was proven another way',
  scope_expansion: 'more than its owner allowed',
  purpose_not_granted: 'not a purpose its owner allowed',
  action_not_granted: 'not something its owner allowed',
  delegation_invalid: 'the access passed on does not hold',
  delegator_refused: 'whoever passed the access on may not',
  delegation_exceeds_delegator: 'more access was passed on than was held',
  consent_required: 'its owner has not agreed to it',
  approval_required: 'nobody has approved it yet',
  self_approval: 'nobody may approve their own request',
  approval_invalid: 'its approval does not hold',
  requester_not_member: 'whoever asked is no longer the owner',
  proof_stale: 'verified more than a day ago',
  provider_configuration: 'GitHub is not configured here',
  provider_unauthorized: 'GitHub refused the app\'s credential',
  provider_forbidden: 'GitHub refused access',
  provider_not_found: 'GitHub does not know it',
  provider_rejected: 'GitHub refused the request',
  provider_rate_limited: 'GitHub\'s request limit was reached',
  provider_timeout: 'GitHub did not answer in time',
  provider_too_large: 'GitHub\'s answer was too large',
  provider_malformed: 'GitHub\'s answer could not be read',
  worker_failed: 'the scanner could not publish its result',
  lookup_undeclared: 'a package no file declares was not looked up',
  lookup_unnamed: 'an advisory no answer named was not looked up',
  lookup_consent_withdrawn: 'a lookup answered after consent was withdrawn',
  lookup_late: 'a lookup answered after its attempt ended',
  lookup_stranded: 'a lookup never finished',
  open: 'reopened',
  accepted_risk: 'accepted as a risk',
  false_positive: 'marked a false positive',
  attempt_started: 'an attempt started',
  lease_lapsed: 'an attempt stopped answering',
  attempts_spent: 'no attempts left',
  tree_listed: 'files listed',
  published: 'result published',
  cancel_requested: 'cancelling asked for',
  cancelled: 'cancelled',
  provider_unavailable: 'GitHub could not be asked',
  publication_invalid: 'result refused as inconsistent',
  time_budget: 'out of time',
  budget_exceeded: 'over its budget',
  engine_error: 'the scanner stopped on an error',
  source_unavailable: 'files unavailable from GitHub',
  site_registered: 'registered',
  site_removed: 'removed by its owner',
  site_history_deleted: 'history past 90 days deleted',
  site_challenge_issued: 'challenge issued',
  site_verification_reserved: 'challenge being read',
  site_verified: 'control proven',
  site_verification_absent: 'nothing found where the challenge asks',
  site_verification_mismatch: 'another value found where the challenge asks',
  site_verification_expired: 'challenge expired',
  site_verification_consumed: 'challenge used already',
  site_verification_wrong_target: 'challenge issued for another name',
  site_verification_unavailable: 'the name could not be read',
  site_verification_limit: 'read as often as a day allows',
  site_verification_not_owner: 'no longer the workspace owner',
  site_policy_approved: 'monitoring policy approved',
  site_policy_revoked: 'monitoring policy revoked',
  site_observation_admitted: 'a check started',
  site_observation_recorded: 'a check was read',
  site_observation_unavailable: 'a check could not be read',
  site_observation_abandoned: 'a check never finished',
  site_observation_stale: 'the site or its policy changed during the check',
  site_observation_not_owner: 'no longer the workspace owner',
  site_observation_site_removed: 'the site was removed',
  site_observation_not_verified: 'control not proven',
  site_observation_proof_expired: 'the proof of control had expired',
  site_observation_no_policy: 'no monitoring policy',
  site_observation_policy_expired: 'the monitoring policy had ended',
  site_observation_scope_expansion: 'reached beyond the site',
  site_observation_class_not_allowed: 'not a check the policy allows',
  site_observation_too_soon: 'sooner than the policy allows',
  site_observation_budget_spent: 'the day\'s observations were used up',
  site_schedule_approved: 'reading on its own approved',
  site_schedule_ended: 'no longer read on its own',
  site_renewal_reserved: 'the published proof being looked for',
  site_proof_renewed: 'the proof goes on: it is still published',
  site_proof_not_renewed: 'the published proof was not found',
  site_read_limit: 'read as often as it may be for now',
  site_suspended: 'reads suspended by the operator'
});
const DECISION_LABELS: Readonly<Record<Decision, string>> = Object.freeze({ allow: 'Allowed', deny: 'Refused', record: 'Recorded' });
const ACTOR_LABELS: Readonly<Record<Actor, string>> = Object.freeze({ you: 'You', member: 'Another member', service: 'The service' });

const own = (table: Readonly<Record<string, string>>, key: string): string | undefined => Object.hasOwn(table, key) ? table[key] : undefined;
export const stageLabel = (stage: string): string => own(STAGES, stage) ?? stage.replaceAll('_', ' ');
export const reasonLabel = (reason: string): string => own(REASONS, reason) ?? reason.replaceAll('_', ' ');
export const decisionLabel = (decision: Decision): string => DECISION_LABELS[decision];
/* Where a scan stood, for a record that says where it stopped or was refused: "at reading files"; null for the rest. */
const STOPS: ReadonlySet<string> = new Set(['lease_lapsed', 'attempts_spent', 'cancelled', 'cancel_requested']);
export function stageNote(event: ActivityEvent): string | null {
  const stage = SCAN_STAGES.find(one => one === event.scanStage);
  if (!stage || !(event.decision === 'deny' || STOPS.has(event.reason))) return null;
  return `at ${scanStageWords(stage)}`;
}
export const actorLabel = (actor: Actor): string => ACTOR_LABELS[actor];

/* A decision as it is drawn beside its word: a shape for each, so the three differ without their tone. */
const DECISION_LOOKS: Readonly<Record<Decision, Look>> = Object.freeze({
  allow: { tone: 'good', glyph: 'check' },
  deny: { tone: 'critical', glyph: 'cross' },
  record: { tone: 'info', glyph: 'dash' }
});
export const decisionLook = (decision: Decision): Look => DECISION_LOOKS[decision];

/* How many of the events read are each decision, and how many there are in all: never a figure for more than was read. */
export function decisionCounts(events: readonly ActivityEvent[]): Readonly<Record<Decision | 'all', number>> {
  const count = (decision: Decision): number => events.filter(event => event.decision === decision).length;
  return Object.freeze({ all: events.length, deny: count('deny'), allow: count('allow'), record: count('record') });
}

/*
 * Steps on the way to something: a scan asked for, begun, listed or tried again, a connection found as it was, a read of a
 * site begun or made. What comes of each is recorded apart, and a result that is the same as the one before changed nothing.
 * Only these are steps: whatever was refused, and a record of a kind this page does not know, is never one.
 */
const STEPS: ReadonlySet<string> = new Set([
  'admitted', 'admitted_push', 'admitted_schedule', 'admitted_catch_up', 'attempt_started', 'tree_listed', 'lease_lapsed', 'cancel_requested', 'recorded', 'reverify',
  'site_challenge_issued', 'site_verification_reserved', 'site_observation_admitted', 'site_observation_recorded', 'site_renewal_reserved', 'site_proof_renewed'
]);
export function isStep(event: ActivityEvent): boolean {
  if (event.decision === 'deny') return false;
  if (event.stage === 'verify' && event.reason === 'verified') return true;
  return STEPS.has(event.reason) || Boolean(event.change?.alike && !event.change.added && !event.change.gone);
}

export interface KeyedEvent extends ActivityEvent {
  readonly key: string;
}

/* Each event with a key that stays the same from one read to the next: the plane's own id for the record. */
export function withKeys(events: readonly ActivityEvent[]): readonly KeyedEvent[] {
  return Object.freeze(events.map(event => Object.freeze({ ...event, key: event.eventId })));
}

/* The keys of this read that the read before did not hold. None on the first read, which has nothing to be new against. */
export function arrivals(before: ReadonlySet<string> | null, keys: readonly string[]): ReadonlySet<string> {
  return new Set(before === null ? [] : keys.filter(key => !before.has(key)));
}

/*
 * What a read again found. Arrivals come in at the top, so only when every record read is new and the plane held more
 * than it returned can more have arrived than were read; then that is said, not a figure that claims to be all of them.
 */
export function arrivalsText(arrived: number, read: number, truncated: boolean, steps = 0): string {
  if (arrived === 0 && steps) return `Nothing new is listed since the last refresh; ${steps} ${steps === 1 ? 'step' : 'steps'} on the way ${steps === 1 ? 'was' : 'were'} recorded.`;
  if (arrived === 0) return 'Nothing new since the last refresh.';
  return `${arrived}${truncated && arrived === read ? ' or more' : ''} new since the last refresh.`;
}

/* How much of what was read a filter shows. Every record read is every record only when the plane did not cut its answer short. */
export function shownText(shown: number, read: number, truncated: boolean): string {
  if (shown < read) return `${shown} of ${read} shown.`;
  return truncated ? `All ${read} records read are shown.` : 'Every record shown.';
}

/* ---- Narrowing what was read, by facet, with how many each holds ------------------------------------------ */

/* What the reader narrows the records read to: a stage, a decision, a repository, or none of each. */
export interface Facets {
  readonly stage: string | null;
  readonly decision: Decision | null;
  readonly assetId: string | null;
}
export const NO_FACETS: Facets = Object.freeze({ stage: null, decision: null, assetId: null });
const FACET_KEYS = Object.freeze(['stage', 'decision', 'assetId'] as const);
type FacetKey = (typeof FACET_KEYS)[number];

const holds = (event: ActivityEvent, facets: Facets, except: FacetKey | null): boolean =>
  FACET_KEYS.every(key => key === except || facets[key] === null || event[key] === facets[key]);

/* The events every facet lets through, in the order read. */
export const narrowed = <T extends ActivityEvent>(events: readonly T[], facets: Facets): readonly T[] => events.filter(event => holds(event, facets, null));

/*
 * What the page's address narrows it to, so that a reload, a bookmark or a link opens the same view: what is untrusted in
 * it is read only as what it may be, and anything else is no narrowing. `everything` lists the steps on the way too, which
 * are otherwise counted and left out; of one scan they are always listed.
 */
export interface ActivityView {
  readonly facets: Facets; readonly scanId: string | null; readonly everything: boolean;
  /* What the service itself narrows the records to, each not there where it does not: their days, who did it, and words. */
  readonly dates?: Dates; readonly source?: Actor; readonly q?: string;
}
export const SOURCES: readonly Actor[] = Object.freeze(['you', 'member', 'service']);
/* The service looks for no fewer letters than these, and no more. */
const LEAST_LETTERS = 2;
const MOST_LETTERS = 100;
export const wordsOf = (typed: string): string | null => { const said = typed.trim().slice(0, MOST_LETTERS); return said.length < LEAST_LETTERS ? null : said; };
export const EVERY_RECORD = 'all';
/* A day of a calendar, as an address and a date field have it: "2026-12-09" matches; "2026-12-9" and "yesterday" do not. */
export const isDay = (value: unknown): value is string => typeof value === 'string' && new Date(`${value}T00:00:00Z`).toJSON()?.slice(0, value.length) === value && value.length === DAY_LENGTH;
export function viewNamed(search: string): ActivityView {
  const params = new URLSearchParams(search);
  const read = <T extends string>(name: string, is: (value: string) => value is T): T | null => {
    const value = params.get(name);
    return value !== null && is(value) ? value : null;
  };
  const isId = (value: string): value is string => RECORD_ID.test(value);
  const [from, to, source, q] = [read('from', isDay), read('to', isDay), read('source', (value): value is Actor => SOURCES.some(one => one === value)), wordsOf(params.get('q') ?? '')];
  return {
    facets: {
      stage: read('stage', (value): value is string => ACTIVITY_STAGES.includes(value)), decision: read('decision', (value): value is Decision => Object.hasOwn(DECISION_LABELS, value)), assetId: read('repo', isId)
    },
    scanId: read('scan', isId), everything: params.get('show') === EVERY_RECORD, ...(from && to && from <= to ? { dates: { from, to } } : {}), ...(source ? { source } : {}), ...(q ? { q } : {})
  };
}
export function viewAddress({ facets, scanId, everything, dates, source, q }: ActivityView): string {
  const params = new URLSearchParams();
  const named = { stage: facets.stage, decision: facets.decision, repo: facets.assetId, scan: scanId, from: dates?.from, to: dates?.to, source, q, show: everything ? EVERY_RECORD : null };
  Object.entries(named).forEach(([name, value]) => { if (value) params.set(name, value); });
  return params.size ? `?${params.toString()}` : '';
}
/* What of a view the service is asked for: its days as the instants that they begin and end at where the reader is. */
export function queryOf({ scanId, dates, source, q }: ActivityView): ActivityQuery {
  const begins = (day: string, later = 0): string => { const at = new Date(`${day}T00:00:00`); at.setDate(at.getDate() + later); return `${at.toISOString().slice(0, 'YYYY-MM-DDTHH:MM:SS'.length)}Z`; };
  return { scanId, ...(dates ? { from: begins(dates.from), to: begins(dates.to, 1) } : {}), ...(source ? { source } : {}), ...(q ? { q } : {}) };
}
/* How many records of each decision there were in each day or week, or none where there are more than one answer looks through. */
export interface ActivityDays { readonly zone: string; readonly bucket: 'day' | 'week'; readonly buckets: readonly { readonly from: string; readonly to: string }[]; readonly counts: readonly Readonly<Record<Decision, number>>[] | null }
export function activityDaysPath({ facets, scanId, source, q }: ActivityView, dates: Dates, zone: string): string {
  const params = new URLSearchParams({ ...dates, zone });
  Object.entries({ stage: facets.stage, decision: facets.decision, assetId: facets.assetId, scanId, source, q }).forEach(([name, value]) => { if (value) params.set(name, value); });
  return `${ACTIVITY_PATH}/days?${params.toString()}`;
}
export function readActivityDays(body: unknown): ActivityDays | null {
  if (!isRecord(body) || body.contract !== 'nv.activity-days/1' || typeof body.zone !== 'string' || (body.bucket !== 'day' && body.bucket !== 'week') || !Array.isArray(body.buckets)) return null;
  const buckets = body.buckets.filter((one): one is { from: string; to: string } => isRecord(one) && [one.from, one.to].every(at => typeof at === 'string' && !Number.isNaN(Date.parse(at))));
  if (!buckets.length || buckets.length !== body.buckets.length) return null;
  const { zone, bucket, counts } = body;
  if (counts === null) return { zone, bucket, buckets, counts };
  const isCounted = (one: unknown): one is Record<Decision, number> => isRecord(one) && [one.allow, one.deny, one.record].every(isCount);
  return Array.isArray(counts) && counts.length === buckets.length && counts.every(isCounted) ? { zone, bucket, buckets, counts } : null;
}
/* The records that the page lists, and how many steps on the way it leaves out of them. */
export function listedOf<T extends ActivityEvent>(events: readonly T[], { scanId, everything }: ActivityView): { readonly listed: readonly T[]; readonly steps: number } {
  const listed = everything || scanId ? events : events.filter(event => !isStep(event));
  return { listed, steps: events.length - listed.length };
}
/* What is left out is always said, with where it is. */
export const stepsText = (steps: number): string => `${steps} ${steps === 1 ? 'step on the way is' : 'steps on the way are'} not listed: All events has ${steps === 1 ? 'it' : 'them'}.`;

/*
 * How many of the events read each value of one facet would show, the other facets kept: what choosing it would leave.
 * Never a figure for more than was read.
 */
export function facetCounts(events: readonly ActivityEvent[], facets: Facets, key: 'stage' | 'assetId'): ReadonlyMap<string, number> {
  const out = new Map<string, number>();
  events.forEach(event => {
    const value = event[key];
    if (value !== null && holds(event, facets, key)) out.set(value, (out.get(value) ?? 0) + 1);
  });
  return out;
}

/* ---- By day ------------------------------------------------------------------------------------------------- */

const pad = (n: number): string => String(n).padStart(2, '0');
/* The day an instant falls on where the reader is, as YYYY-MM-DD. */
export const localDay = (at: string): string => {
  const date = new Date(at);
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`;
};
export interface Day<T> { readonly day: string; readonly events: readonly T[] }
/* The events, newest first, in a run of days; each day once, in the order its first event was read. */
export function byDay<T extends { readonly at: string }>(events: readonly T[], dayOf: (at: string) => string = localDay): readonly Day<T>[] {
  const days = new Map<string, T[]>();
  events.forEach(event => {
    const day = dayOf(event.at);
    days.set(day, [...(days.get(day) ?? []), event]);
  });
  return [...days].map(([day, held]) => ({ day, events: held }));
}
/* A day as its heading says it: today, yesterday, or the date in the reader's own words. */
export function dayHeading(day: string, today: string, yesterday: string): string {
  if (day === today) return 'Today';
  if (day === yesterday) return 'Yesterday';
  const [year, month, date] = day.split('-').map(Number);
  return new Date(year ?? 0, (month ?? 1) - 1, date ?? 1).toLocaleDateString(undefined, { weekday: 'long', day: 'numeric', month: 'long', year: 'numeric' });
}

/* ---- What a record means, and where to look ------------------------------------------------------------------ */

/* What followed from a record, where its reason alone does not say; a refusal with no words here changed nothing it asked for. */
const MEANINGS: Readonly<Record<string, string>> = Object.freeze({
  attempt_started: 'A worker took the scan up.',
  lease_lapsed: 'An earlier attempt stopped answering before it finished; the scan was taken up again.',
  attempts_spent: 'No attempt was left, so the scan failed with no result. An earlier result of the repository, if there is one, still stands, marked not current.',
  tree_listed: 'The repository\'s files at the scanned commit were listed.',
  published: 'The scan finished and its result was published.',
  cancel_requested: 'Cancelling was asked for; the scan stops at its next step.',
  cancelled: 'The scan stopped with no result.',
  source_unavailable: 'GitHub did not serve the files, so the scan has no result.',
  watch_set: 'Its owner has this repository scanned on its own, for ninety days at most.',
  watch_changed: 'Its owner changed when it is scanned on its own, for ninety days from then.',
  watch_renewed: 'It goes on being scanned on its own, for ninety days from then.',
  watch_paused: 'Nothing is scanned on its own until it is resumed. A scan already queued or running goes on.',
  watch_ended: 'It is scanned only when asked. A scan already queued or running goes on.',
  watch_access_ended: 'Selecting the repository again does not turn automatic scans back on.',
  watch_expired: 'It is scanned only when asked, until its owner turns them on again.',
  watch_approver_not_owner: 'It is scanned only when asked, until its owner turns them on again.',
  provider_unavailable: 'GitHub could not be asked, so no scan was started.',
  publication_invalid: 'The result contradicted itself and was refused; nothing was published.',
  engine_error: 'The scan has no result.',
  budget_exceeded: 'The scan has no result.',
  time_budget: 'The scan has no result.',
  not_owner: 'Only the workspace\'s owner may do this; nothing was changed.',
  unmatched: 'A delivery from GitHub matched no connection here, so it changed nothing.',
  recorded: 'A delivery from GitHub was noted. It changed no access.',
  reverify: 'Something changed in GitHub, so what the installation allows is read again.',
  provider_removed: 'The repository can no longer be scanned here. What earlier scans found is kept.',
  connection_changed: 'GitHub reported another change at the same time, so its answer was not used. Ask again.',
  proof_stale: 'The connection has to be verified again before new work.',
  lookup_undeclared: 'The scanner asked about a package that no file it was given declares, so nothing was sent.',
  lookup_unnamed: 'The scanner asked about an advisory that no earlier answer named, so nothing was sent.',
  lookup_consent_withdrawn: 'The answer was not kept. Only the fact that it was asked is.',
  lookup_late: 'The answer was not used. Only the fact that it was asked is kept.',
  lookup_stranded: 'It counts as not answered, so the packages it asked about read as not checked.',
  site_verification_reserved: 'It counts as one of the challenge\'s twenty reads, whatever comes back.',
  site_verification_not_owner: 'Whoever asked no longer owned the workspace, so nothing was proven.',
  site_observation_unavailable: 'Nothing was concluded from it. It counts toward the policy\'s limits.',
  site_observation_abandoned: 'No answer was recorded, so nothing was concluded from it.',
  site_observation_stale: 'The result was not kept.',
  site_observation_not_owner: 'Whoever asked no longer owned the workspace, so nothing was read for them or kept.',
  site_schedule_ended: 'Whoever approved it no longer owns the workspace. The policy stays, and an owner can approve reading on its own again.',
  site_proof_not_renewed: 'The proof ends on its own date, and the checks with it, unless it is found before then or control is proven again.',
  site_read_limit: 'Nothing was read or counted. Try again later.',
  site_suspended: 'Nothing was read. The operator of this deployment stopped reads of this site and can lift that.'
});
/*
 * What a result changed, in figures the plane counted. A difference is called new or no longer found only where the two
 * scans looked at the same things; elsewhere it is said to be a difference between two results. Between two scans of one
 * commit it is never one in the code: an advisory was published since, say, or a source answered this time.
 */
export function changeText({ findings, complete, since, added, gone, alike }: ResultChange, commit: string | null): string {
  const held = findings === 0 ? 'No findings' : `${findings} ${findings === 1 ? 'finding' : 'findings'}`;
  const short = complete ? null : 'Not every file was read.';
  const said = (parts: readonly (string | null)[]): string => [...parts, short].filter(Boolean).join(' ');
  if (since === null) return said([`${held}, in the repository's first result.`]);
  const before = shortCommit(since);
  const unlike = 'The two scans did not look at the same things, or one is from before waived findings were listed';
  if (!added && !gone) return said([`${held}, the same as at ${before}.`, alike ? null : `${unlike}.`]);
  const [came, went] = alike ? [`New since ${before}`, `Verified resolved since ${before}`] : [`Not in the result at ${before}`, `In the result at ${before}, and not here`];
  const why = alike ? null : `${unlike}, so this need not be a change in the code.`;
  return said([`${held}.`, added ? `${came}: ${added}.` : null, gone ? `${went}: ${gone}.` : null, since === commit ? 'It is the same commit, so this is no change in the code.' : why]);
}

/* What a judgement by the feed of advisories changed, and that the code is not what did. It counts matches: one advisory has one with each version it names. */
export function advisoriesText({ begun, ended }: AdvisoryCounts, reason: string): string {
  const matches = (n: number, one: string, many: string): string => `${n} ${n === 1 ? one : many}`;
  const between = 'between an advisory and a version it uses, or may use';
  const over = begun ? matches(ended, 'no longer stands.', 'no longer stand.') : matches(ended, `match ${between}, no longer stands.`, `matches ${between}, no longer stand.`);
  const counts = [
    begun ? `${matches(begun, 'new match', 'new matches')} ${between}.` : null,
    ended ? over : null
  ].filter(Boolean).join(' ');
  return reason === 'advisory_changed' ? `${counts} The advisories changed; its code was not read again.` : counts;
}

/* What asking again about a repository's earlier results changed: what each came to is as it was. */
export function claimsText({ recalled, restored, changed }: ClaimCounts): string {
  const results = (n: number): string => `${n} earlier ${n === 1 ? 'result' : 'results'}`;
  const others = changed - recalled - restored;
  return [
    recalled ? `${results(recalled)} can no longer be relied on as ${recalled === 1 ? 'it stands' : 'they stand'}.` : null,
    restored ? `${results(restored)} ${restored === 1 ? 'stands' : 'stand'} again.` : null,
    others ? `Of ${others === changed ? results(others) : `${others} more`}, something else is said now.` : null
  ].filter(Boolean).join(' ');
}

export function meaningOf(event: ActivityEvent): string | null {
  if (event.advisories) return advisoriesText(event.advisories, event.reason);
  if (event.claims) return claimsText(event.claims);
  if (event.change) return `The scan finished and its result was published. ${changeText(event.change, event.commit)}`;
  if (event.stage === 'watch' && event.decision === 'deny' && event.actor === 'service') return 'The repository could not be looked at. It is tried again, less often while that goes on, and is told here again only if the reason changes.';
  const said = own(MEANINGS, event.reason);
  if (said) return said;
  return event.decision === 'deny' ? 'Refused, so nothing it asked for was done.' : null;
}

const FINDINGS_PAGE = '/workspace/findings';
const CONNECTION_STAGES: ReadonlySet<string> = new Set(['connect', 'verify', 'disconnect', 'webhook']);
/*
 * Where a record leads: its scan, the finding a triage decision named (opened whatever its status while it is listed;
 * the findings page says so when it is not), its repository's finding decisions when it named none, its repository, its
 * site while the workspace keeps it, or its connection. Ids go only into the address.
 */
export function eventLink(event: ActivityEvent): { readonly to: string; readonly text: string } | null {
  const asset = event.assetId ? encodeURIComponent(event.assetId) : null;
  if (event.stage === 'site') return asset && event.fullName ? { to: `${SITES_PAGE}?site=${asset}`, text: 'Open the site' } : null;
  if (event.assetId && event.stage === 'triage' && event.findingId) {
    return { to: `${FINDINGS_PAGE}${filtersSearch({ ...NO_FILTERS, status: 'all', assetId: event.assetId }, `${event.assetId}/${event.findingId}`)}`, text: 'Open the finding' };
  }
  if (event.assetId && event.stage === 'advisory') return { to: dependenciesOf(event.assetId), text: 'Open its dependencies' };
  if (event.stage === 'assurance') return { to: `/workspace/security/code/assurance${asset ? `?repo=${asset}` : ''}`, text: 'See what still holds' };
  if (asset && event.scanId) return { to: `/workspace/security/code?asset=${asset}&scan=${encodeURIComponent(event.scanId)}`, text: 'Open the scan' };
  if (asset && event.stage === 'triage') return { to: `${FINDINGS_PAGE}?repo=${asset}&status=all`, text: 'Open its findings' };
  if (asset) return { to: `/workspace/security/code?asset=${asset}`, text: 'Open the repository\'s scans' };
  return CONNECTION_STAGES.has(event.stage) ? { to: '/workspace/management/integrations', text: 'Open Integrations' } : null;
}
