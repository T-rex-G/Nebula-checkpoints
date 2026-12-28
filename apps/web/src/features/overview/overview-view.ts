/*
 * What the first page is of, as its address has it (NX-9): over which days, of which repository or account, how grave
 * and how sure. A reload, a bookmark or a link opens the same, and each link down from the page carries what the page it
 * leads to knows of it. No DOM here.
 *
 * The address is untrusted. What it says is read only as what it may be, and anything else is left at its default.
 */
import { SEVERITIES, severityLabel, type Severity } from '../code-security/scan-model.ts';
import { VERDICTS, severityChoice, type Filters, type Verdict } from '../code-security/standing-model.ts';
import { isDay, type Dates } from '../activity/activity-model.ts';
import { DAY_MS, NO_VIEW, activityLink, findingsLink, viewOf, viewSearch, type Posture, type View } from './posture-model.ts';

export type { Dates } from '../activity/activity-model.ts';
export interface OverviewView extends View {
  /* Days named one by one; null where the page is of the last so many. */
  readonly dates: Dates | null;
  /* An account at the provider, by its name. A repository is of one account already, so there is never both. */
  readonly account: string | null;
  /* None chosen is all of them. */
  readonly severities: readonly Severity[];
  readonly verdict: Verdict | null;
}
export const PLAIN_VIEW: OverviewView = Object.freeze({ ...NO_VIEW, dates: null, account: null, severities: [], verdict: null });

/* ---- Days ------------------------------------------------------------------------------------ */

/* The most days that the service tells of at once. */
export const MOST_DAYS = 92;
const TWO_DIGITS = 2;
const DAY_LENGTH = 'YYYY-MM-DD'.length;
const two = (value: number): string => String(value).padStart(TWO_DIGITS, '0');
/* The day a moment is of, by the reader's own calendar. */
export const dayOf = (at: Date): string => `${at.getFullYear()}-${two(at.getMonth() + 1)}-${two(at.getDate())}`;
const movedBy = (day: string, days: number): string => new Date(Date.parse(`${day}T00:00:00Z`) + days * DAY_MS).toISOString().slice(0, DAY_LENGTH);
export const daysIn = ({ from, to }: Dates): number => (Date.parse(to) - Date.parse(from)) / DAY_MS + 1;
/* Why days cannot be asked for, or null where they can: both there, in their order, not to come, and no more than are told at once. */
export function datesProblem(dates: Dates, today: string): string | null {
  if (!isDay(dates.from) || !isDay(dates.to)) return 'Choose both days.';
  if (dates.from > dates.to) return 'The first day is after the last.';
  if (dates.to > today) return 'Nothing is known yet of days to come.';
  return daysIn(dates) > MOST_DAYS ? `At most ${MOST_DAYS} days.` : null;
}
/* The days a view is of. */
export const datesOf = ({ days, dates }: OverviewView, today: string): Dates => dates ?? { from: movedBy(today, 1 - days), to: today };

const SHORT_DAY: Intl.DateTimeFormatOptions = Object.freeze({ timeZone: 'UTC', month: 'short', day: 'numeric' });
/* A day in the reader's own words: "Dec 9". */
export const dayText = (day: string, more: Intl.DateTimeFormatOptions = {}): string => new Date(`${day}T00:00:00Z`).toLocaleDateString(undefined, { ...SHORT_DAY, ...more });
export const datesText = ({ from, to }: Dates): string => (from === to ? dayText(from) : `${dayText(from)} – ${dayText(to)}`);
/* ---- The address -------------------------------------------------------------------------------- */

/* An account's name at the provider: "octo-platform" matches; "octo platform" and "a/b" do not.
   https://regex101.com/?flavor=javascript&regex=%5E%5BA-Za-z0-9%5D%5BA-Za-z0-9_-%5D%7B0%2C38%7D%24&testString=octo-platform%0Aocto%20platform%0Aa%2Fb */
const ACCOUNT = /^[A-Za-z0-9][A-Za-z0-9_-]{0,38}$/;
const NAMES = Object.freeze({ from: 'from', to: 'to', account: 'account', severity: 'severity', verdict: 'validation' } as const);

export function readView(search: string, today: string): OverviewView {
  const params = new URLSearchParams(search);
  const own = viewOf(search);
  const [from, to, account] = [params.get(NAMES.from), params.get(NAMES.to), params.get(NAMES.account)];
  const named = (params.get(NAMES.severity) ?? '').split(',');
  const severities = SEVERITIES.filter(one => named.includes(one));
  return {
    ...own, dates: from && to && !datesProblem({ from, to }, today) ? { from, to } : null,
    account: own.assetId === null && account !== null && ACCOUNT.test(account) ? account : null,
    severities: severities.length === SEVERITIES.length ? [] : severities, verdict: VERDICTS.find(one => one === params.get(NAMES.verdict)) ?? null
  };
}
/* Whether the view is of some severities alone: to choose them all is to choose none. */
export const isBySeverity = ({ severities }: Pick<OverviewView, 'severities'>): boolean => severities.length > 0 && severities.length < SEVERITIES.length;
export function searchOf(view: OverviewView): string {
  const { dates, account, severities, verdict } = view;
  const params = new URLSearchParams(viewSearch(dates ? { ...NO_VIEW, assetId: view.assetId } : view));
  const said = [
    [NAMES.from, dates?.from], [NAMES.to, dates?.to], [NAMES.account, account], [NAMES.severity, isBySeverity(view) ? severities.join(',') : null], [NAMES.verdict, verdict]
  ] as const;
  said.forEach(([name, value]) => { if (value) params.set(name, value); });
  return params.size ? `?${params.toString()}` : '';
}
/* What of a view is chosen beside its days, in words. */
export const isNarrowed = (view: OverviewView): boolean => searchOf(view) !== '';
export const severitiesText = (severities: readonly Severity[]): string => severities.map((one, at) => (at ? severityLabel(one).toLowerCase() : severityLabel(one))).join(' & ');
/* What of the kinds of findings the view is narrowed by, as a figure that is not of findings has to say that it is not. */
export const kindsText = (view: Pick<OverviewView, 'severities' | 'verdict'>): string | null => [isBySeverity(view) ? 'severity' : '', view.verdict ? 'validation' : ''].filter(Boolean).join(' or ') || null;

/* ---- What is asked for, and what of it is shown --------------------------------------------------- */

const UTC = 'UTC';
/* The service takes a zone by its area and place. A browser that names its own otherwise is told of days in UTC, and the page says which. */
export const zoneOf = (name: string): string => (name.includes('/') ? name : UTC);
export function trendsPath(view: OverviewView, today: string, zone: string, connectionId: string | null): string {
  const params = new URLSearchParams({ ...datesOf(view, today), zone: zoneOf(zone) });
  if (view.assetId) params.set('assetId', view.assetId);
  else if (connectionId) params.set('connectionId', connectionId);
  return `/api/code-security/v1/trends?${params.toString()}`;
}

/* Whether a repository is of the account that the view is narrowed to. */
export const isOfAccount = ({ account }: Pick<OverviewView, 'account'>, fullName: string): boolean => account === null || fullName.startsWith(`${account}/`);
/* The rows of an answer that are of the view's account. What the answer gives for the whole workspace alone stays as it is, and the page says so beside it. */
export function ofAccount(posture: Posture, view: OverviewView): Posture {
  if (view.account === null) return posture;
  const assets = posture.assets.filter(one => isOfAccount(view, one.fullName));
  const ids = new Set(assets.map(one => one.assetId));
  const own = <T extends { readonly assetId: string }>(rows: readonly T[]): readonly T[] => rows.filter(one => ids.has(one.assetId));
  return { ...posture, assets, open: own(posture.open), assurance: own(posture.assurance), first: own(posture.first) };
}
type Kind = Pick<OverviewView, 'severities' | 'verdict'>;
/* Whether what is counted is as grave and as sure as the view asks for. */
export const isChosen = ({ severities, verdict }: Kind) => (one: { readonly severity: Severity; readonly verdict: string }): boolean =>
  (!severities.length || severities.includes(one.severity)) && (verdict === null || one.verdict === verdict);
export const ofKind = (posture: Posture, view: Kind): Posture => ({ ...posture, open: posture.open.filter(isChosen(view)), first: posture.first.filter(isChosen(view)) });

/* The scans of the view's days, where a reader sees what each of them changed. */
export const scansLink = (view: OverviewView, today: string): string => activityLink(view, 'scan', datesOf(view, today));
/* The findings that a figure of this view counts, where a reader sees them. The list knows no account by itself, but looks for words in a repository's name. */
export const openLink = (view: OverviewView, narrowed: Partial<Filters> = {}): string => findingsLink(view, {
  severity: severityChoice(view.severities), ...(view.verdict ? { verdict: view.verdict } : {}), ...(view.account ? { query: `${view.account}/` } : {}), ...narrowed
});
