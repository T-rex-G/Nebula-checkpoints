/*
 * What Neural shows, kept in the address: which experience, how it is drawn, its search and filters, the repositories
 * opened, and the record in focus. So a reload, Back or a bookmark opens the same view, and a finding, a scan, a
 * repository or a site can link to where it stands. No DOM here.
 *
 * The address is untrusted: each value is read only as what it may be and anything else is dropped. An id in it opens
 * nothing by itself: the plane answers each read for the reader's own workspace, and a record that is not in what was
 * read is said to be missing, never drawn.
 */
import { RECORD_ID } from '../../../../../packages/contracts/src/ids.ts';
import { SCAN_STATES, SEVERITIES } from '../code-security/scan-model.ts';
import { DISPOSITIONS, isInstant } from '../code-security/standing-model.ts';
import { CLASSES, SITE_SEVERITIES } from '../sites/sites-model.ts';
import { NO_ASSESSMENT_FILTERS, READINGS } from './assessment-graph.ts';
import type { AssessmentFilters } from './assessment-graph.ts';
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

/* The states a record is narrowed by, as the plane writes them: "scan:failed", "finding:open". */
const STATES: readonly string[] = Object.freeze([...SCAN_STATES.map(state => `scan:${state}`), ...DISPOSITIONS.map(state => `finding:${state}`)]);

const oneOf = <T extends string>(values: readonly T[], value: string | null): value is T => values.some(one => one === value);
const known = <T extends string>(values: readonly T[], value: string | null): T | 'all' => (oneOf(values, value) ? value : ALL);
const shaped = (value: string | null, shape: RegExp): string | null => (value !== null && shape.test(value) ? value : null);
const listed = (value: string | null): readonly string[] => (value ? value.split(',') : []);

export interface NeuralAddress {
  readonly experience: Experience;
  /* Null when the address names none: the page then chooses by the screen it is on. */
  readonly view: View | null;
  readonly query: string;
  readonly filters: GraphFilters;
  readonly sites: AssessmentFilters;
  /* The repositories opened. */
  readonly opened: readonly string[];
  /* The record in focus, and the one a path is asked to. */
  readonly node: string | null;
  readonly toward: string | null;
}

/* What an address names, every value checked. */
export function neuralAddress(search: string): NeuralAddress {
  const params = new URLSearchParams(search);
  const view = params.get('view');
  const hidden = new Set(listed(params.get('hide')));
  const node = shaped(params.get('node'), RECORD);
  return {
    experience: params.get('experience') === 'assessments' ? 'assessments' : 'code',
    view: oneOf(VIEWS, view) ? view : null,
    query: (params.get('q') ?? '').slice(0, QUERY_MAX),
    filters: {
      kinds: new Set(NODE_KINDS.filter(kind => !hidden.has(kind))), severity: known(SEVERITIES, params.get('severity')), assetId: shaped(params.get('repo'), ASSET) ?? ALL,
      state: known(STATES, params.get('state')), category: shaped(params.get('category'), CATEGORY) ?? ALL, inferred: params.get('links') !== 'recorded'
    },
    sites: { severity: known(SITE_SEVERITIES, params.get('severity')), check: known(CLASSES, params.get('check')), reading: known(READINGS, params.get('reading')) },
    opened: [...new Set(listed(params.get('open')).filter(one => ASSET.test(one)))].slice(0, OPENED_MAX),
    node, toward: node ? shaped(params.get('to'), RECORD) : null
  };
}

const said = (params: URLSearchParams): string => { const text = params.toString(); return text ? `?${text}` : ''; };
const put = (params: URLSearchParams, name: string, value: string | null, usual: string | null = null): void => { if (value && value !== usual) params.set(name, value); };
type Shown = Pick<NeuralAddress, 'view' | 'query' | 'node'>;

/*
 * The repositories opened, as an address names them: those a record shown is of come last, because an address holds only
 * the last OPENED_MAX, and one without the record's own repository would open on nothing.
 */
export const openedFor = (opened: readonly string[], shown: readonly (string | null | undefined)[]): readonly string[] => {
  const own = new Set(shown.filter(one => one && opened.includes(one)));
  return [...opened.filter(one => !own.has(one)), ...opened.filter(one => own.has(one))];
};

/* The address of a view of Code Security: only what differs from the plain page, in a fixed order. */
export function codeSearch(shown: Shown & Pick<NeuralAddress, 'filters' | 'opened' | 'toward'>): string {
  const { filters } = shown;
  const params = new URLSearchParams();
  put(params, 'view', shown.view);
  put(params, 'q', shown.query.trim().slice(0, QUERY_MAX));
  put(params, 'severity', filters.severity, ALL);
  put(params, 'repo', filters.assetId, ALL);
  put(params, 'state', filters.state, ALL);
  put(params, 'category', filters.category, ALL);
  put(params, 'links', filters.inferred ? null : 'recorded');
  put(params, 'hide', NODE_KINDS.filter(kind => !filters.kinds.has(kind)).join(','));
  /* The last named are kept (openedFor). */
  put(params, 'open', shown.opened.slice(-OPENED_MAX).join(','));
  put(params, 'node', shown.node);
  if (shown.node) put(params, 'to', shown.toward);
  return said(params);
}

/* The address of a view of Security Assessments. */
export function assessmentsSearch(shown: Shown & Pick<NeuralAddress, 'sites'>): string {
  const params = new URLSearchParams({ experience: 'assessments' });
  put(params, 'view', shown.view);
  put(params, 'q', shown.query.trim().slice(0, QUERY_MAX));
  put(params, 'severity', shown.sites.severity, ALL);
  put(params, 'check', shown.sites.check, ALL);
  put(params, 'reading', shown.sites.reading, ALL);
  put(params, 'node', shown.node);
  return said(params);
}

/* ---- One question followed (ADR-129) ---- */

/* How far around the record chosen is shown: what is joined to it within one relation or two, or everything. */
export const NEAR = Object.freeze(['1', '2'] as const);
export type Near = (typeof NEAR)[number] | 'all';
export interface InvestigationAddress extends Shown {
  readonly question: Question;
  /* For an advisory: the one repository it is asked of alone, or else those followed beside the ones its answer follows. */
  readonly repo: string | null;
  readonly opened: readonly string[];
  /* The moment looked at, and another that it is compared with. */
  readonly at: string | null;
  readonly against: string | null;
  readonly filters: StoryFilters;
  readonly near: Near;
  /* The record whose way to the one chosen is told, where that is not the one the question starts at; and whether by inferred relations too. */
  readonly toward: string | null;
  readonly byRule: boolean;
}
/* "advisory:GHSA-synt-hetc-node", or "finding:" and a repository's id, a slash and the finding's own. */
function questionIn(value: string | null): Question | null {
  const [of, rest = ''] = value?.startsWith('finding:') ? ['finding', value.slice('finding:'.length)] : ['advisory', value?.startsWith('advisory:') ? value.slice('advisory:'.length) : ''];
  if (of === 'advisory') return isAdvisoryId(rest) ? { of, id: rest } : null;
  const [assetId = '', findingId = '', ...more] = rest.split('/');
  return RECORD_ID.test(assetId) && FINDING.test(findingId) && !more.length ? { of: 'finding', assetId, findingId } : null;
}
const momentIn = (value: string | null): string | null => (isInstant(value) ? value : null);

/* The question an address names, with how it is looked at, every value checked; null where it names none. */
export function investigationAddress(search: string): InvestigationAddress | null {
  const params = new URLSearchParams(search);
  const question = questionIn(params.get('investigate'));
  if (!question) return null;
  const view = params.get('view'), hidden = new Set(listed(params.get('hide')));
  const [node, at] = [shaped(params.get('node'), RECORD), momentIn(params.get('at'))];
  const against = momentIn(params.get('with'));
  const repo = question.of === 'advisory' ? shaped(params.get('repo'), RECORD_ID) : null;
  const opened = question.of === 'advisory' && !repo ? [...new Set(listed(params.get('open')).filter(one => RECORD_ID.test(one)))].slice(0, OPENED_MAX) : [];
  return {
    question, repo, opened, at, against: against === at ? null : against, view: oneOf(VIEWS, view) ? view : null, query: (params.get('q') ?? '').slice(0, QUERY_MAX),
    filters: { hidden: new Set(KINDS.filter(kind => hidden.has(kind))), severity: known(SEVERITIES, params.get('severity')), state: known(NARROWED_BY, params.get('state')), inferred: params.get('links') !== 'recorded' },
    node, near: node ? known(NEAR, params.get('near')) : ALL, toward: node ? shaped(params.get('to'), RECORD) : null, byRule: node !== null && params.get('by') === 'rule'
  };
}

/* The address of a question looked at so: only what differs from the plain question, in a fixed order. */
export function investigationSearch(shown: InvestigationAddress): string {
  const { question, filters } = shown;
  const params = new URLSearchParams({ investigate: question.of === 'advisory' ? `advisory:${question.id}` : `finding:${question.assetId}/${question.findingId}` });
  put(params, 'repo', shown.repo);
  put(params, 'open', shown.opened.join(','));
  put(params, 'at', shown.at);
  put(params, 'with', shown.against);
  put(params, 'view', shown.view);
  put(params, 'q', shown.query.trim().slice(0, QUERY_MAX));
  put(params, 'severity', filters.severity, ALL);
  put(params, 'state', filters.state, ALL);
  put(params, 'links', filters.inferred ? null : 'recorded');
  put(params, 'hide', KINDS.filter(kind => filters.hidden.has(kind)).join(','));
  put(params, 'node', shown.node);
  if (!shown.node) return said(params);
  put(params, 'near', shown.near, ALL);
  put(params, 'to', shown.toward);
  put(params, 'by', shown.byRule ? 'rule' : null);
  return said(params);
}

/* ---- The way in from elsewhere ---- */

const asked = (question: Question, repo: string | null): string => `${NEURAL_PAGE}${investigationSearch({
  question, repo, opened: [], at: null, against: null, view: null, query: '', filters: NO_STORY_FILTERS, node: null, near: ALL, toward: null, byRule: false
})}`;
/* An advisory followed through the workspace, or through the repository it was seen in. */
export const investigateAdvisory = (id: string, assetId: string | null = null): string => asked({ of: 'advisory', id }, assetId);
export const investigateFinding = (assetId: string, findingId: string): string => asked({ of: 'finding', assetId, findingId }, null);

const inCode =(assetId: string, node: string): string => `${NEURAL_PAGE}${codeSearch({ view: null, query: '', filters: NO_GRAPH_FILTERS, opened: [assetId], node, toward: null })}`;
export const repositoryInNeural = (assetId: string): string => inCode(assetId, `repository:${assetId}`);
export const scanInNeural = (assetId: string, scanId: string): string => inCode(assetId, `scan:${scanId}`);
export const findingInNeural = (assetId: string, findingId: string): string => inCode(assetId, `finding:${assetId}/${findingId}`);
export const siteInNeural = (assetId: string): string => `${NEURAL_PAGE}${assessmentsSearch({ view: null, query: '', sites: NO_ASSESSMENT_FILTERS, node: `site:${assetId}` })}`;
