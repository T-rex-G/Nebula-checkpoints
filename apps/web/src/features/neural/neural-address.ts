/*
 * What Neural shows, kept in the address: which source, how it is drawn, its search and filters, how it is grouped and
 * what of that is folded, the moment, and the record in focus. So a reload, Back or a bookmark opens the same view, and a
 * finding, a scan, a result, a repository or a site can link to where it stands. No DOM here.
 *
 * The address is untrusted: each value is read only as what it may be and anything else is dropped, and each list in it
 * has a most. An id in it opens nothing by itself: the plane answers each read for the reader's own workspace, and a
 * record that is not in what was read is said to be missing, never drawn.
 */
import { RECORD_ID } from '../../../../../packages/contracts/src/ids.ts';
import { SCAN_STATES, SEVERITIES } from '../code-security/scan-model.ts';
import { DISPOSITIONS, isInstant } from '../code-security/standing-model.ts';
import { CLASSES, SITE_SEVERITIES } from '../sites/sites-model.ts';
import { NO_ASSESSMENT_FILTERS, READINGS } from './assessment-graph.ts';
import type { AssessmentFilters } from './assessment-graph.ts';
import { GROUPINGS, TURNED_MAX, USUAL_FOLDS } from './bench-model.ts';
import type { Folds, GroupBy } from './bench-model.ts';
import { NO_STORY_FILTERS } from './investigation-graph.ts';
import type { StoryFilters } from './investigation-graph.ts';
import { KINDS, NARROWED_BY, isAdvisoryId } from './investigation-model.ts';
import type { Question } from './investigation-model.ts';
import { NODE_KINDS, NO_GRAPH_FILTERS } from './workspace-graph.ts';
import type { GraphFilters } from './workspace-graph.ts';

export const NEURAL_PAGE = '/workspace/neural';
export type Experience = 'code' | 'assessments';
export const VIEWS = Object.freeze(['map', 'list', 'timeline'] as const);
export type View = (typeof VIEWS)[number];

const QUERY_MAX = 200;
/* The most repositories an address opens: each is a read of its own. */
export const OPENED_MAX = 5;
const ALL = 'all';
/* An asset's id as the plane mints one: "5a1b2c3d-0000-4000-8000-000000000001" matches; "a b", "../x" and "" do not.
   https://regex101.com/?flavor=javascript&regex=%5E%5BA-Za-z0-9%5D%5BA-Za-z0-9_-%5D%7B0%2C127%7D%24&testString=5a1b2c3d-0000-4000-8000-000000000001%0Aa%20b%0A..%2Fx */
const ASSET = /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/;
/* A record's id, its kind and its own key: "finding:5a1b/f-sql-1" and "file:5a1b/2222/src/a b.js" match; "finding:" and one with a line break do not.
   https://regex101.com/?flavor=javascript&flags=u&regex=%5E%5Ba-z%5D%7B1%2C20%7D%3A%5CP%7BCc%7D%7B1%2C1024%7D%24&testString=finding%3A5a1b%2Ff-sql-1%0Afinding%3A */
const RECORD = /^[a-z]{1,20}:\P{Cc}{1,1024}$/u;
/* A finding's category as the engine names one: "supply-chain" matches; "Supply Chain" does not.
   https://regex101.com/?flavor=javascript&regex=%5E%5Ba-z%5D%5Ba-z0-9-%5D%7B0%2C31%7D%24&testString=supply-chain%0ASupply%20Chain */
const CATEGORY = /^[a-z][a-z0-9-]{0,31}$/;
/* A finding's own id, as the route takes it: "f-sql-orders" matches; "a/b" and "" do not.
   https://regex101.com/?flavor=javascript&regex=%5E%5BA-Za-z0-9_-%5D%7B1%2C128%7D%24&testString=f-sql-orders%0Aa%2Fb */
const FINDING = /^[A-Za-z0-9_-]{1,128}$/;
/* A group, or a heap of one: "asset:5a1b", "component:npm/lodash", "replaced@asset:5a1b", "answers.5a1b@asset:9" and "texts@" match; "all", "a|b:c" and "" do not.
   https://regex101.com/?flavor=javascript&flags=u&regex=%5E(%3F%3A%5Ba-z%5D%7B1%2C16%7D(%3F%3A%5C.%5B0-9a-f-%5D%7B1%2C64%7D)%3F%40(%3F%3A%5Ba-z%5D%7B1%2C16%7D%3A%5B%5E%7C%5Cp%7BCc%7D%5D%7B1%2C300%7D)%3F%7C%5Ba-z%5D%7B1%2C16%7D%3A%5B%5E%7C%5Cp%7BCc%7D%5D%7B1%2C300%7D)%24&testString=replaced%40asset%3A5a1b%0Aall */
const GROUP = /^(?:[a-z]{1,16}(?:\.[0-9a-f-]{1,64})?@(?:[a-z]{1,16}:[^|\p{Cc}]{1,300})?|[a-z]{1,16}:[^|\p{Cc}]{1,300})$/u;

/* The states a record is narrowed by, as the plane writes them: "scan:failed", "finding:open". */
const STATES: readonly string[] = Object.freeze([...SCAN_STATES.map(state => `scan:${state}`), ...DISPOSITIONS.map(state => `finding:${state}`)]);

const oneOf = <T extends string>(values: readonly T[], value: string | null): value is T => values.some(one => one === value);
const known = <T extends string>(values: readonly T[], value: string | null): T | 'all' => (oneOf(values, value) ? value : ALL);
const shaped = (value: string | null, shape: RegExp): string | null => (value !== null && shape.test(value) ? value : null);
const listed = (value: string | null, mark = ','): readonly string[] => (value ? value.split(mark) : []);
const momentIn = (value: string | null): string | null => (isInstant(value) ? value : null);

/* ---- How a picture is looked at, whichever source it is from ---- */

/* How far around the record chosen is shown: what is joined to it within one relation or two, or everything. */
export const NEAR = Object.freeze(['1', '2'] as const);
export type Near = (typeof NEAR)[number] | 'all';
export interface Looked {
  /* Null when the address names none: the page then chooses by the screen it is on, or by what the reader chose last. */
  readonly view: View | null;
  readonly query: string;
  /* Null for how the source is grouped by itself. */
  readonly group: GroupBy | null;
  readonly folds: Folds;
  /* The moment looked at, and another that it is compared with. */
  readonly at: string | null;
  readonly against: string | null;
  /* Whether the workbench takes the whole window. */
  readonly isWide: boolean;
  /* The record in focus, how much is shown around it, and the record whose way to it is told, where that is not the one it is told to by itself; and whether by inferred relations too. */
  readonly node: string | null;
  readonly near: Near;
  readonly toward: string | null;
  readonly byRule: boolean;
}
export const PLAIN: Looked = Object.freeze({ view: null, query: '', group: null, folds: USUAL_FOLDS, at: null, against: null, isWide: false, node: null, near: ALL, toward: null, byRule: false });

/* All or none folded, and the groups turned the other way since: "all|asset:5a1b". */
function foldsIn(value: string | null): Folds {
  const [first, ...rest] = listed(value, '|'), from = first === 'all' || first === 'none' ? first : 'usual';
  const turned = [...new Set((from === 'usual' ? [first ?? '', ...rest] : rest).filter(one => GROUP.test(one)))].slice(0, TURNED_MAX);
  return from === 'usual' && !turned.length ? USUAL_FOLDS : { from, turned };
}
function lookedIn(params: URLSearchParams): Looked {
  const [view, group, node] = [params.get('view'), params.get('group'), shaped(params.get('node'), RECORD)], [at, against] = [momentIn(params.get('at')), momentIn(params.get('with'))];
  return {
    view: oneOf(VIEWS, view) ? view : null, query: (params.get('q') ?? '').slice(0, QUERY_MAX), group: oneOf(GROUPINGS, group) ? group : null, folds: foldsIn(params.get('fold')),
    at, against: against === at ? null : against, isWide: params.get('wide') === '1',
    node, near: node ? known(NEAR, params.get('near')) : ALL, toward: node ? shaped(params.get('to'), RECORD) : null, byRule: node !== null && params.get('by') === 'rule'
  };
}
const said = (params: URLSearchParams): string => { const text = params.toString(); return text ? `?${text}` : ''; };
const put = (params: URLSearchParams, name: string, value: string | null, usual: string | null = null): void => { if (value && value !== usual) params.set(name, value); };
/* Only what differs from the plain view, in a fixed order: how it is drawn and searched comes before a source's filters, and what is in focus after them. */
function putDrawn(params: URLSearchParams, { at, against, view, query }: Looked): void {
  put(params, 'at', at);
  put(params, 'with', against);
  put(params, 'view', view);
  put(params, 'q', query.trim().slice(0, QUERY_MAX));
}
function putFocus(params: URLSearchParams, { group, folds, isWide, node, near, toward, byRule }: Looked): void {
  put(params, 'group', group);
  put(params, 'fold', [...(folds.from === 'usual' ? [] : [folds.from]), ...folds.turned].join('|'));
  put(params, 'wide', isWide ? '1' : null);
  put(params, 'node', node);
  if (!node) return;
  put(params, 'near', near, ALL);
  put(params, 'to', toward);
  put(params, 'by', byRule ? 'rule' : null);
}

/* ---- The two experiences ---- */

export interface NeuralAddress extends Looked {
  readonly experience: Experience;
  readonly filters: GraphFilters;
  readonly sites: AssessmentFilters;
  /* The repositories opened. */
  readonly opened: readonly string[];
  /* The site whose tries are read, for its time. */
  readonly timeOf: string | null;
}

/* What an address names, every value checked. What was read of a repository holds no past, so a moment is taken only of a site whose tries are read. */
export function neuralAddress(search: string): NeuralAddress {
  const params = new URLSearchParams(search);
  const hidden = new Set(listed(params.get('hide')));
  const experience = params.get('experience') === 'assessments' ? 'assessments' : 'code', timeOf = experience === 'assessments' ? shaped(params.get('time'), ASSET) : null;
  return {
    ...lookedIn(params), ...(timeOf ? {} : { at: null, against: null }), experience, timeOf,
    filters: {
      kinds: new Set(NODE_KINDS.filter(kind => !hidden.has(kind))), severity: known(SEVERITIES, params.get('severity')), assetId: shaped(params.get('repo'), ASSET) ?? ALL,
      state: known(STATES, params.get('state')), category: shaped(params.get('category'), CATEGORY) ?? ALL, inferred: params.get('links') !== 'recorded'
    },
    sites: { severity: known(SITE_SEVERITIES, params.get('severity')), check: known(CLASSES, params.get('check')), reading: known(READINGS, params.get('reading')) },
    opened: [...new Set(listed(params.get('open')).filter(one => ASSET.test(one)))].slice(0, OPENED_MAX)
  };
}

/*
 * The repositories opened, as an address names them: those a record shown is of come last, because an address holds only
 * the last OPENED_MAX, and one without the record's own repository would open on nothing.
 */
export const openedFor = (opened: readonly string[], shown: readonly (string | null | undefined)[]): readonly string[] => {
  const own = new Set(shown.filter(one => one && opened.includes(one)));
  return [...opened.filter(one => !own.has(one)), ...opened.filter(one => own.has(one))];
};

/* The address of a view of Code Security: only what differs from the plain page. */
export function codeSearch(shown: Looked & Pick<NeuralAddress, 'filters' | 'opened'>): string {
  const { filters } = shown;
  const params = new URLSearchParams();
  putDrawn(params, { ...shown, at: null, against: null });
  put(params, 'severity', filters.severity, ALL);
  put(params, 'repo', filters.assetId, ALL);
  put(params, 'state', filters.state, ALL);
  put(params, 'category', filters.category, ALL);
  put(params, 'links', filters.inferred ? null : 'recorded');
  put(params, 'hide', NODE_KINDS.filter(kind => !filters.kinds.has(kind)).join(','));
  /* The last named are kept (openedFor). */
  put(params, 'open', shown.opened.slice(-OPENED_MAX).join(','));
  putFocus(params, shown);
  return said(params);
}

/* The address of a view of Security Assessments. */
export function assessmentsSearch(shown: Looked & Pick<NeuralAddress, 'sites' | 'timeOf'>): string {
  const params = new URLSearchParams({ experience: 'assessments' });
  put(params, 'time', shown.timeOf);
  putDrawn(params, shown.timeOf ? shown : { ...shown, at: null, against: null });
  put(params, 'severity', shown.sites.severity, ALL);
  put(params, 'check', shown.sites.check, ALL);
  put(params, 'reading', shown.sites.reading, ALL);
  putFocus(params, shown);
  return said(params);
}

/* ---- One question followed (ADR-129) ---- */

export interface InvestigationAddress extends Looked {
  readonly question: Question;
  /* For an advisory: the one repository it is asked of alone, or else those followed beside the ones its answer follows. */
  readonly repo: string | null;
  readonly opened: readonly string[];
  readonly filters: StoryFilters;
}
/* "advisory:GHSA-synt-hetc-node"; or "finding:" or "claim:" and a repository's id, a slash and the record's own. */
function questionIn(value: string | null): Question | null {
  const [of, rest] = [value?.slice(0, value.indexOf(':')), value?.slice(value.indexOf(':') + 1) ?? ''];
  if (of === 'advisory') return isAdvisoryId(rest) ? { of, id: rest } : null;
  const [assetId = '', own = '', ...more] = rest.split('/');
  if (more.length || !RECORD_ID.test(assetId)) return null;
  if (of === 'finding') return FINDING.test(own) ? { of, assetId, findingId: own } : null;
  return of === 'claim' && RECORD_ID.test(own) ? { of, assetId, claimId: own } : null;
}
const asText = (question: Question): string => {
  if (question.of === 'advisory') return `advisory:${question.id}`;
  return question.of === 'finding' ? `finding:${question.assetId}/${question.findingId}` : `claim:${question.assetId}/${question.claimId}`;
};

/* The question an address names, with how it is looked at, every value checked; null where it names none. */
export function investigationAddress(search: string): InvestigationAddress | null {
  const params = new URLSearchParams(search);
  const question = questionIn(params.get('investigate'));
  if (!question) return null;
  const hidden = new Set(listed(params.get('hide')));
  const repo = question.of === 'advisory' ? shaped(params.get('repo'), RECORD_ID) : null;
  const opened = question.of === 'advisory' && !repo ? [...new Set(listed(params.get('open')).filter(one => RECORD_ID.test(one)))].slice(0, OPENED_MAX) : [];
  return {
    ...lookedIn(params), question, repo, opened,
    filters: { hidden: new Set(KINDS.filter(kind => hidden.has(kind))), severity: known(SEVERITIES, params.get('severity')), state: known(NARROWED_BY, params.get('state')), inferred: params.get('links') !== 'recorded' }
  };
}

/* The address of a question looked at so: only what differs from the plain question. */
export function investigationSearch(shown: InvestigationAddress): string {
  const { filters } = shown;
  const params = new URLSearchParams({ investigate: asText(shown.question) });
  put(params, 'repo', shown.repo);
  put(params, 'open', shown.opened.join(','));
  putDrawn(params, shown);
  put(params, 'severity', filters.severity, ALL);
  put(params, 'state', filters.state, ALL);
  put(params, 'links', filters.inferred ? null : 'recorded');
  put(params, 'hide', KINDS.filter(kind => filters.hidden.has(kind)).join(','));
  putFocus(params, shown);
  return said(params);
}

/* ---- The way in from elsewhere ---- */

const asked = (question: Question, repo: string | null): string => `${NEURAL_PAGE}${investigationSearch({ ...PLAIN, question, repo, opened: [], filters: NO_STORY_FILTERS })}`;
/* An advisory followed through the workspace, or through the repository it was seen in. */
export const investigateAdvisory = (id: string, assetId: string | null = null): string => asked({ of: 'advisory', id }, assetId);
export const investigateFinding = (assetId: string, findingId: string): string => asked({ of: 'finding', assetId, findingId }, null);
export const investigateClaim = (assetId: string, claimId: string): string => asked({ of: 'claim', assetId, claimId }, null);

const inCode = (assetId: string, node: string): string => `${NEURAL_PAGE}${codeSearch({ ...PLAIN, filters: NO_GRAPH_FILTERS, opened: [assetId], node })}`;
export const repositoryInNeural = (assetId: string): string => inCode(assetId, `repository:${assetId}`);
export const scanInNeural = (assetId: string, scanId: string): string => inCode(assetId, `scan:${scanId}`);
export const findingInNeural = (assetId: string, findingId: string): string => inCode(assetId, `finding:${assetId}/${findingId}`);
export const siteInNeural = (assetId: string): string => `${NEURAL_PAGE}${assessmentsSearch({ ...PLAIN, sites: NO_ASSESSMENT_FILTERS, timeOf: null, node: `site:${assetId}` })}`;
