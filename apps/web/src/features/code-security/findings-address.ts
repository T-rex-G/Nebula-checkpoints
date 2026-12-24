/*
 * Findings' filters and the finding opened, kept in the address (NX-6), so a reload, a bookmark or a link shared
 * opens the same view. No DOM here.
 *
 * The address is untrusted: each value is read only as what it may be -- a severity, verdict, status or "since" the page
 * knows, a repository or finding id of the shape the plane mints, a category of the shape Uranus names them, a
 * search of bounded length -- and anything else is dropped, leaving that filter at its default. A value at its
 * default is not written, so the plain address is the default view.
 */
import { SEVERITIES } from './scan-model.ts';
import { DISPOSITIONS, DUE_STATES, NO_FILTERS, TRENDS, VERDICTS } from './standing-model.ts';
import type { Filters } from './standing-model.ts';

/* The parameters, by filter. */
const NAMES = Object.freeze({ query: 'q', severity: 'severity', verdict: 'verdict', status: 'status', trend: 'since', due: 'due', assetId: 'repo', category: 'category' } as const);
const FINDING = 'finding';
export const QUERY_MAX = 200;
/* An id as the plane mints a finding's or an asset's: "5a1b2c3d-0000-4000-8000-000000000001", "f-sql-orders" and an engine's
   own "_x" (scan-worker.ts keeps any id of migration 039's ^[A-Za-z0-9_-]{1,128}$) match; "a b", ".." and "" do not.
   https://regex101.com/?flavor=javascript&regex=%5E%5BA-Za-z0-9_-%5D%5BA-Za-z0-9._%3A-%5D%7B0%2C127%7D%24&testString=f-sql-orders%0A_x%0Aa%20b%0A.. */
const ID = /^[A-Za-z0-9_-][A-Za-z0-9._:-]{0,127}$/;
/* A category as Uranus names one: "supply-chain" matches; "Supply Chain" does not.
   https://regex101.com/?flavor=javascript&regex=%5E%5Ba-z%5D%5Ba-z0-9-%5D%7B0%2C31%7D%24&testString=supply-chain%0ASupply%20Chain */
const CATEGORY = /^[a-z][a-z0-9-]{0,31}$/;

const oneOf = <T extends string>(values: readonly T[], value: string | null): value is T => values.some(one => one === value);
const anyOr = <T extends string>(values: readonly T[], value: string | null, fallback: T | 'all'): T | 'all' => {
  if (value === 'all') return 'all';
  return oneOf(values, value) ? value : fallback;
};
const idOr = (value: string | null, fallback: string): string => (value !== null && ID.test(value) ? value : fallback);

export interface FindingsAddress {
  readonly filters: Filters;
  /* The finding opened, as its asset id and finding id joined by "/"; null when none is. */
  readonly finding: string | null;
}

/* The filters and the finding an address names, every value checked; `base` is the view with nothing in the address. */
export function addressFilters(search: string, base: Filters = NO_FILTERS): FindingsAddress {
  const params = new URLSearchParams(search);
  const query = params.get(NAMES.query);
  const category = params.get(NAMES.category);
  const filters: Filters = {
    query: query === null ? base.query : query.slice(0, QUERY_MAX),
    severity: anyOr(SEVERITIES, params.get(NAMES.severity), base.severity),
    verdict: anyOr(VERDICTS, params.get(NAMES.verdict), base.verdict),
    status: anyOr(DISPOSITIONS, params.get(NAMES.status), base.status),
    trend: anyOr(TRENDS, params.get(NAMES.trend), base.trend),
    due: anyOr(DUE_STATES, params.get(NAMES.due), base.due),
    assetId: params.get(NAMES.assetId) === 'all' ? 'all' : idOr(params.get(NAMES.assetId), base.assetId),
    category: category === 'all' || (category !== null && CATEGORY.test(category)) ? category : base.category
  };
  const [asset, finding, ...rest] = (params.get(FINDING) ?? '').split('/');
  const opened = asset && finding && !rest.length && ID.test(asset) && ID.test(finding) ? `${asset}/${finding}` : null;
  return { filters, finding: opened };
}

/* The search part of an address for these filters and this finding: only what differs from `base`, in a fixed order. */
export function filtersSearch(filters: Filters, finding: string | null, base: Filters = NO_FILTERS): string {
  const params = new URLSearchParams();
  (Object.keys(NAMES) as (keyof Filters)[]).forEach(key => {
    const value = key === 'query' ? filters.query.trim().slice(0, QUERY_MAX) : filters[key];
    if (value !== base[key] && value !== '') params.set(NAMES[key], value);
  });
  if (finding) params.set(FINDING, finding);
  const said = params.toString();
  return said ? `?${said}` : '';
}
