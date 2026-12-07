/*
 * The cursor a page of verified intelligence events hands back: where the
 * next page starts, as the time and id of the last event read, opaque to the
 * page.
 *
 * The time is the event's as it is stored, to the microsecond, so a page can
 * continue from exactly the row it stopped at. Two older forms are still
 * read: a cursor that names its event to the millisecond, as cursors did
 * while a page was ordered by the millisecond, and a bare time from before
 * ids were part of a cursor, which starts at that time.
 */
import { read } from '../../../platform/values/fields.ts';

export interface EventCursor {
  readonly createdAt: string;
  readonly eventId: string;
  /* The time is the stored one, to the microsecond; otherwise it names a millisecond. */
  readonly exact: boolean;
}

/* A time as the database stores it and a cursor carries it: UTC, six places of a second. */
const STORED_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/;

/* Whether the text is a real instant written that way. */
function storedTime(value: unknown): value is string {
  return typeof value === 'string' && STORED_TIME.test(value) && Number.isFinite(new Date(`${value.slice(0, 23)}Z`).getTime());
}

/*
 * The cursor after an event, or '' when the event has no usable time or id.
 * The time is taken as given when it is a stored time; any other time -- a
 * Date, a time to the millisecond -- makes a cursor to the millisecond.
 */
export function encodeEventCursor(createdAt: unknown, eventId: unknown): string {
  if (!eventId) return '';
  if (storedTime(createdAt)) return Buffer.from(JSON.stringify({ t: createdAt, id: String(eventId) }), 'utf8').toString('base64url');
  const timestamp: Date = Reflect.construct(Date, [createdAt || 0]);
  if (!Number.isFinite(timestamp.getTime())) return '';
  return Buffer.from(JSON.stringify({ t: timestamp.toISOString(), id: String(eventId) }), 'utf8').toString('base64url');
}

/* Where a page starts, or null for the newest events. */
export function decodeEventCursor(value: unknown): EventCursor | null {
  const raw = String(value || '').trim();
  if (!raw) return null;
  try {
    const parsed: unknown = JSON.parse(Buffer.from(raw, 'base64url').toString('utf8'));
    const time: unknown = parsed && read(parsed, 't');
    const eventId = String((parsed && read(parsed, 'id')) || '');
    if (eventId && storedTime(time)) return { createdAt: time, eventId, exact: true };
    const timestamp: Date = Reflect.construct(Date, [time]);
    if (Number.isFinite(timestamp.getTime()) && eventId) return { createdAt: timestamp.toISOString(), eventId, exact: false };
  } catch { /* not a cursor: perhaps a bare time */ }
  const legacy = new Date(raw);
  return Number.isFinite(legacy.getTime()) ? { createdAt: legacy.toISOString(), eventId: '', exact: false } : null;
}
