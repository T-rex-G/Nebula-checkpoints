/*
 * What the service scans on its own, because an owner asked (NX-7, ADR-123):
 * the service's answers read as it writes them, and what each means in words.
 * No DOM here.
 *
 * Nothing is scanned on its own until an owner turns it on for a repository,
 * and an approval lasts ninety days at most. A push only makes the service
 * look at the branch sooner: what is scanned is where the branch then is, and
 * a push that never arrived is found by the hourly look. So the words never
 * say that a push was scanned, only that one arrived and what the look found.
 */
import type { Look } from '../assets/assets-model.ts';
import { reasonLabel } from '../activity/activity-model.ts';
import { isCount, isRecord, isText, maybe, oneOf, readQueue, shortCommit } from './scan-model.ts';
import type { Queue, ScanTrigger } from './scan-model.ts';

export const WATCHES_PATH = '/api/code-security/v1/watches';
export const watchPath = (assetId: string): string => `/api/code-security/v1/assets/${encodeURIComponent(assetId)}/watch`;

export const SCHEDULES = Object.freeze(['day', 'week'] as const);
export type Schedule = (typeof SCHEDULES)[number];
export const WATCH_STATES = Object.freeze(['active', 'paused', 'ended'] as const);
export type WatchState = (typeof WATCH_STATES)[number];

/* What an owner approves for one repository, for ninety days from then. */
export interface Wish {
  readonly onPush: boolean;
  readonly every: Schedule | null;
}
/* The body the service takes: an approval, or a pause and its end. Never both, so that a pause renews and changes nothing. */
export type WatchChange = Wish | { readonly paused: boolean };

/* A repository's latest approval, one that ended included. */
export interface Watch extends Wish {
  readonly assetId: string;
  /* The branch looked at: the repository's default one. */
  readonly branch: string;
  readonly state: WatchState;
  readonly endedReason: string | null;
  readonly endedAt: string | null;
  readonly approvedAt: string;
  readonly expiresAt: string;
  /* When a look was last answered or failed; null until one was. */
  readonly lastLookAt: string | null;
  readonly lastOutcome: string | null;
  /* How many looks in a row have failed. */
  readonly failures: number;
  /* Null while paused, ended, or while a scan is queued or running. */
  readonly nextLookAt: string | null;
  readonly lastDeliveryAt: string | null;
  /* Pushes that arrived and no look has answered yet. */
  readonly pending: number;
  readonly liveScanId: string | null;
}

export interface Watches {
  readonly watches: readonly Watch[];
  /* The most repositories a workspace may have scanned on their own. */
  readonly most: number;
  /* Whether this service looks at any of them at all: its operator lets it, and it has scanners. */
  readonly looks: boolean;
  readonly queue: Queue | null;
}

/* A move of the branch as the service learned of it, and what came of it. */
export interface BranchEvent {
  readonly eventId: string;
  readonly source: 'delivery' | 'look';
  readonly branch: string;
  readonly before: string | null;
  readonly after: string | null;
  readonly receivedAt: string;
  readonly state: 'pending' | 'settled';
  readonly outcome: string | null;
  readonly scanId: string | null;
}

function readWatch(one: unknown): Watch | null {
  if (!isRecord(one)) return null;
  const { assetId, branch, onPush, state, approvedAt, expiresAt, failures, pending } = one;
  if (!isText(assetId) || !isText(branch) || typeof onPush !== 'boolean' || !oneOf(WATCH_STATES, state)) return null;
  if (!isText(approvedAt) || !isText(expiresAt) || !isCount(failures) || !isCount(pending)) return null;
  const every = maybe(one.every, (value): value is Schedule => oneOf(SCHEDULES, value));
  const [endedReason, endedAt, lastLookAt, lastOutcome, nextLookAt, lastDeliveryAt, liveScanId] =
    [one.endedReason, one.endedAt, one.lastLookAt, one.lastOutcome, one.nextLookAt, one.lastDeliveryAt, one.liveScanId].map(value => maybe(value, isText));
  if ([every, endedReason, endedAt, lastLookAt, lastOutcome, nextLookAt, lastDeliveryAt, liveScanId].some(value => value === undefined)) return null;
  if ((state === 'ended') !== Boolean(endedReason)) return null;
  return Object.freeze({
    assetId, branch, onPush, state, approvedAt, expiresAt, failures, pending, every: every ?? null, endedReason: endedReason ?? null, endedAt: endedAt ?? null,
    lastLookAt: lastLookAt ?? null, lastOutcome: lastOutcome ?? null, nextLookAt: nextLookAt ?? null, lastDeliveryAt: lastDeliveryAt ?? null, liveScanId: liveScanId ?? null
  });
}

/* The answer to a read, a change or an end alike: every repository's latest approval, or null when any part is not what the service writes. */
export function readWatches(body: unknown): Watches | null {
  if (!isRecord(body) || !Array.isArray(body.watches) || !isCount(body.most) || typeof body.looks !== 'boolean') return null;
  const queue = readQueue(body.queue);
  const watches = body.watches.map(readWatch);
  return queue !== undefined && watches.every((one): one is Watch => one !== null) ? Object.freeze({ watches, most: body.most, looks: body.looks, queue }) : null;
}

function readEvent(one: unknown): BranchEvent | null {
  if (!isRecord(one)) return null;
  const { eventId, source, branch, receivedAt, state } = one;
  if (!isText(eventId) || (source !== 'delivery' && source !== 'look') || !isText(branch) || !isText(receivedAt)) return null;
  if (state !== 'pending' && state !== 'settled') return null;
  const [before, after, outcome, scanId] = [one.before, one.after, one.outcome, one.scanId].map(value => maybe(value, isText));
  if ([before, after, outcome, scanId].some(value => value === undefined) || (state === 'settled') !== Boolean(outcome)) return null;
  return Object.freeze({ eventId, source, branch, receivedAt, state, before: before ?? null, after: after ?? null, outcome: outcome ?? null, scanId: scanId ?? null });
}
export function readBranchEvents(body: unknown): readonly BranchEvent[] | null {
  if (!isRecord(body) || !Array.isArray(body.events)) return null;
  const events = body.events.map(readEvent);
  return events.every((one): one is BranchEvent => one !== null) ? events : null;
}

/* ---- Asking again ------------------------------------------------------------- */

/* Slower than a scan's own reads: this only says that something new began. */
export const WATCH_POLL_MS = 15_000;
/*
 * How long until the page asks again, or null for not at all: only while the page is visible, and only while something
 * of the repository shown can change with nobody here asking. That is an approval that stands, paused or not; a scan
 * that goes on after the approval was paused or ended; or an answer that did not come.
 */
export function nextWatchPoll(at: { readonly watch: Pick<Watch, 'state' | 'liveScanId'> | null; readonly failed: boolean; readonly visible: boolean; readonly asking: boolean }): number | null {
  const moves = at.failed || (at.watch !== null && (at.watch.state !== 'ended' || at.watch.liveScanId !== null));
  return moves && at.visible && !at.asking ? WATCH_POLL_MS : null;
}

/* ---- Words ---------------------------------------------------------------------- */

/* What the service does about what is approved: `looks` and its queue, as it answers them with the approvals. */
export type Service = Pick<Watches, 'looks' | 'queue'>;

const LOOKS: Readonly<Record<WatchState, Look>> = Object.freeze({
  active: { tone: 'good', glyph: 'check' },
  paused: { tone: 'neutral', glyph: 'dash' },
  ended: { tone: 'neutral', glyph: 'stop' }
});
const OFF: Look = Object.freeze({ tone: 'neutral', glyph: 'ring' });
const FAILING: Look = Object.freeze({ tone: 'serious', glyph: 'alert' });
/* On for its owner, and nothing comes of it: the looks fail, or the service makes none. */
const idle = (watch: Watch, service: Service): boolean => watch.state === 'active' && (watch.failures > 0 || !service.looks);
export function watchLook(watch: Watch | null, service: Service): Look {
  if (!watch) return OFF;
  return idle(watch, service) ? FAILING : LOOKS[watch.state];
}
const LABELS: Readonly<Record<WatchState, string>> = Object.freeze({ active: 'On', paused: 'Paused', ended: 'Off' });
export function watchLabel(watch: Watch | null, service: Service): string {
  if (!watch) return LABELS.ended;
  if (!idle(watch, service)) return LABELS[watch.state];
  return service.looks ? 'On, not getting through' : 'On, not running';
}

const EVERY: Readonly<Record<Schedule, string>> = Object.freeze({ day: 'every day', week: 'every week' });
export const everyLabel = (every: Schedule | null): string => (every ? `Yes, ${EVERY[every]}` : 'No');
/* What was approved: "when main moves, and every day". */
export function wishText(watch: Pick<Watch, 'onPush' | 'every' | 'branch'>): string {
  const when = watch.onPush ? `when ${watch.branch} moves` : null;
  return [when, watch.every ? EVERY[watch.every] : null].filter(Boolean).join(', and ');
}

/* What the form's button does: each save is a new approval, for ninety days from then, so one unchanged is a renewal. */
export function submitLabel(live: Watch | null, wish: Wish): string {
  if (!live) return 'Turn on for 90 days';
  return live.onPush === wish.onPush && live.every === wish.every ? 'Renew for 90 days' : 'Save, for 90 days';
}

const ENDED: Readonly<Record<string, string>> = Object.freeze({
  owner: 'Turned off by its owner.',
  access_ended: 'Ended with the repository\'s access. Selecting the repository again does not turn it back on.',
  expired: 'Ended: its ninety days are over.',
  approver_not_owner: 'Ended: whoever turned it on no longer owns this workspace.'
});
/* What the state means for the reader, its times as `time` writes them. A schedule scans a commit again that it has scanned; pushes alone do not. */
export function watchSentence(watch: Watch | null, service: Service, time: (at: string) => string): string {
  if (!watch) return 'Off. This repository is scanned only when you ask.';
  if (watch.state === 'ended') return `${ENDED[watch.endedReason ?? ''] ?? 'Ended.'} This repository is scanned only when you ask.`;
  const until = `until ${time(watch.expiresAt)}`;
  if (watch.state === 'paused') return `Paused: nothing is scanned on its own until you resume it. It was to be scanned ${wishText(watch)}, ${until}.`;
  if (!service.looks) return `Turned on, but this service makes no automatic scans at present. Once it does, this repository is scanned ${wishText(watch)}, ${until}.`;
  return `Scanned ${wishText(watch)}, ${until}.${watch.every ? '' : ' A new commit is scanned once.'}`;
}

/* What came of a look at the branch. */
const OUTCOMES: Readonly<Record<string, string>> = Object.freeze({
  scan_queued: 'a scan was queued',
  no_new_commit: 'nothing new, its commit is already scanned',
  cancelled: 'its commit is left alone, because its scan was cancelled',
  cannot_be_scanned: 'its commit could not be scanned, so it is left until the next one',
  tried_too_often: 'its commit was tried three times in a day with no result, so it is tried again later',
  scan_under_way: 'a scan was under way, so it looks again once that ends',
  look_lost: 'the service stopped before it was answered',
  no_room: 'automatic scans may take half of the workspace\'s places, come five minutes apart and 24 times a day for one repository, and share what is read from GitHub in an hour'
});
export const outcomeText = (outcome: string): string => OUTCOMES[outcome] ?? reasonLabel(outcome);

/* Where the looks at the branch stand, while it is scanned on its own; null otherwise. */
export function lookText(watch: Watch, { looks, queue }: Service, time: (at: string) => string): string | null {
  if (watch.state !== 'active') return null;
  if (queue && !queue.workers) return 'No scanner is set up for this service, so nothing is looked at until its operator sets one up.';
  if (!looks) return 'This service\'s operator has switched automatic scans off, so nothing is looked at until they are switched on again.';
  /* On a schedule alone the branch is looked at when it is time, whatever scan ends before that. */
  if (watch.liveScanId) return `A scan is under way.${watch.onPush ? ` ${watch.branch} is looked at again once it ends.` : ''}`;
  const next = watch.nextLookAt ? ` Next look: ${time(watch.nextLookAt)}.` : '';
  const failed = watch.failures === 1 ? 'The last look did not get through' : `The last ${watch.failures} looks did not get through`;
  if (watch.lastOutcome === 'no_room') {
    const waits = watch.failures > 0 ? `${failed}, and the next waits` : `${watch.branch} waits to be looked at`;
    return `${waits}, for want of room: ${outcomeText(watch.lastOutcome)}.${next}`;
  }
  if (!watch.lastLookAt || !watch.lastOutcome) return `${watch.branch} has not been looked at yet.${next}`;
  if (watch.failures > 0) return `${failed}: ${outcomeText(watch.lastOutcome)}.${next}`;
  return `Last look at ${watch.branch}, ${time(watch.lastLookAt)}: ${outcomeText(watch.lastOutcome)}.${next}`;
}

/* Whether pushes arrive at all: until one has, only the hourly look finds what is new. Null when pushes were not asked for. */
export function deliveryText(watch: Watch, { looks }: Service, time: (at: string) => string): string | null {
  if (watch.state !== 'active' || !watch.onPush) return null;
  const waiting = watch.pending ? ` ${watch.pending === 1 ? 'One push waits' : `${watch.pending} pushes wait`} for the next look.` : '';
  if (watch.lastDeliveryAt) return `GitHub last told of a push ${time(watch.lastDeliveryAt)}.${waiting}`;
  return `GitHub has told of no push yet.${looks ? ` Until it does, ${watch.branch} is looked at about once an hour.` : ''}`;
}

/* One move of the branch: "main went from 1a2b3c4 to 5d6e7f8". */
export function moveText(event: Pick<BranchEvent, 'branch' | 'before' | 'after'>): string {
  const to = event.after ? ` to ${shortCommit(event.after)}` : '';
  const from = event.before ? ` from ${shortCommit(event.before)}` : '';
  return `${event.branch} went${from}${to}`;
}
export const sourceText = (event: Pick<BranchEvent, 'source'>): string => (event.source === 'delivery' ? 'GitHub told of a push' : 'Found by a look');
/* What the look that followed a move came to. It read where the branch then was, which may be a later commit than the move's own. */
const MOVES: Readonly<Record<string, string>> = Object.freeze({
  scan_queued: 'A scan was queued, of the commit the branch was then at.',
  no_new_commit: 'The branch was then at a commit that is already scanned.',
  cancelled: 'The branch was then at a commit whose scan was cancelled, so it is left alone.',
  cannot_be_scanned: 'The branch was then at a commit that could not be scanned.',
  tried_too_often: 'The branch was then at a commit tried three times in a day with no result. It is tried again later.',
  watch_ended: 'Automatic scans ended before the branch was looked at.'
});
export const eventOutcome = ({ outcome }: Pick<BranchEvent, 'outcome'>): string => (outcome ? MOVES[outcome] ?? `${reasonLabel(outcome)}.` : 'Waiting for the next look.');

/* Why a scan exists, beside when; null for one a person asked for, which is every scan until an owner turns this on. */
const TRIGGERS: Readonly<Record<Exclude<ScanTrigger, 'person'>, string>> = Object.freeze({
  push: 'after a push', schedule: 'on its schedule', catch_up: 'after the branch had moved'
});
export const triggerText = (trigger: ScanTrigger | null): string | null => (trigger && trigger !== 'person' ? TRIGGERS[trigger] : null);
