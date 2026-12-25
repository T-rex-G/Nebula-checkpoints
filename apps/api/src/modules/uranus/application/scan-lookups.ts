/*
 * The scan worker's dependency lookups (ADR-114 §3). The engine's own clients build their requests as before; this
 * transport never sends them. It tells the plane only which kind of question a request is and which identifiers it
 * names, and the plane, under the scan's lease and the owner's consent, builds the request itself, asks, caches and
 * answers. Anything else a client builds is refused here and asked of no one. Only a definite answer (`checked`,
 * `unknown`) reaches the client; every other ending throws, which the clients count as unknown, never as a finding.
 */
import type { GuardedFetchInput } from '../../../platform/network/guarded-fetch.ts';
import { OSV_NAMES } from '../domain/ecosystems.ts';
import type { AuditTransport } from '../client/advisory-lookup.ts';
import { EPSS_URL, KEV_URL } from '../client/exploit-intel.ts';
import type { Broker } from './scan-worker.ts';

const OSV_QUERY_URL = 'https://api.osv.dev/v1/querybatch';
const OSV_RECORD_PREFIX = 'https://api.osv.dev/v1/vulns/';
const DEPS_DEV_PREFIX = 'https://api.deps.dev/v3/systems/';
const NPM_PREFIX = 'https://registry.npmjs.org/';
const PYPI_PREFIX = 'https://pypi.org/pypi/';
const PYPI_SUFFIX = '/json';
const EPSS_PREFIX = `${EPSS_URL}?`;
/* system / 'packages' / name / 'versions' / version */
const DEPS_DEV_PARTS = 5;
const HTTP_OK = 200;
const DEFINITE: ReadonlySet<string> = new Set(['checked', 'unknown']);
/* After one of these, the kind is not asked again: the plane would answer the same for the rest of the scan, or the source asked to be left alone. */
const SETTLED: ReadonlySet<string> = new Set(['not_asked', 'quota_exhausted', 'rate_limited']);
/* The plane's grammar for a package (lookups.rs, `printable`). It refuses a whole batch for one name or version outside it. */
const MAX_NAME = 256;
const MAX_VERSION = 128;
/* Printable ASCII without spaces: accepts '@types/node', refuses '^1 || 2'. https://regex101.com/?regex=%5E%5B!-~%5D%2B%24&testString=%40types%2Fnode */
const PRINTABLE = /^[!-~]+$/;
const FROM_OSV: ReadonlyMap<string, string> = new Map(Object.entries(OSV_NAMES).map(([own, osv]) => [osv, own]));

export type LookupKind = 'osv_query' | 'osv_record' | 'licence' | 'epss' | 'kev' | 'registry';
export interface LookupQuestion {
  readonly kind: LookupKind;
  readonly identifiers: readonly unknown[];
}

const isRecord = (value: unknown): value is Record<string, unknown> => Boolean(value) && typeof value === 'object' && !Array.isArray(value);

function osvQueries(body: unknown): unknown[] | null {
  let parsed: unknown;
  try { parsed = JSON.parse(String(body)); } catch { return null; }
  const queries = isRecord(parsed) ? parsed.queries : null;
  if (!Array.isArray(queries)) return null;
  const identifiers = queries.map(query => {
    const pkg = isRecord(query) ? query.package : null;
    const ecosystem = isRecord(pkg) ? FROM_OSV.get(String(pkg.ecosystem)) : undefined;
    return isRecord(pkg) && isRecord(query) && ecosystem ? { ecosystem, name: String(pkg.name), version: String(query.version) } : null;
  });
  return identifiers.every(Boolean) ? identifiers : null;
}

function depsDevPackage(rest: string): unknown[] | null {
  const parts = rest.split('/');
  if (parts.length !== DEPS_DEV_PARTS || parts[1] !== 'packages' || parts[3] !== 'versions') return null;
  return [{ ecosystem: parts[0], name: decodeURIComponent(parts[2] || ''), version: decodeURIComponent(parts[4] || '') }];
}

/* The kind and identifiers an engine request names, or null for a request no lookup stands for. */
export function questionOf(input: GuardedFetchInput): LookupQuestion | null {
  const url = String(input.url);
  if (url === OSV_QUERY_URL && input.method === 'POST') {
    const identifiers = osvQueries(input.body);
    return identifiers ? { kind: 'osv_query', identifiers } : null;
  }
  if (input.method === 'HEAD' && url.startsWith(NPM_PREFIX)) return { kind: 'registry', identifiers: [{ ecosystem: 'npm', name: decodeURIComponent(url.slice(NPM_PREFIX.length)) }] };
  if (input.method === 'HEAD' && url.startsWith(PYPI_PREFIX) && url.endsWith(PYPI_SUFFIX)) {
    return { kind: 'registry', identifiers: [{ ecosystem: 'pypi', name: decodeURIComponent(url.slice(PYPI_PREFIX.length, -PYPI_SUFFIX.length)) }] };
  }
  if (input.method !== 'GET') return null;
  if (url.startsWith(OSV_RECORD_PREFIX)) return { kind: 'osv_record', identifiers: [decodeURIComponent(url.slice(OSV_RECORD_PREFIX.length))] };
  if (url.startsWith(DEPS_DEV_PREFIX)) {
    const identifiers = depsDevPackage(url.slice(DEPS_DEV_PREFIX.length));
    return identifiers ? { kind: 'licence', identifiers } : null;
  }
  if (url.startsWith(EPSS_PREFIX)) {
    const cves = new URLSearchParams(url.slice(EPSS_PREFIX.length)).get('cve');
    return cves ? { kind: 'epss', identifiers: cves.split(',') } : null;
  }
  if (url === KEV_URL) return { kind: 'kev', identifiers: [] };
  return null;
}

const printable = (value: unknown, most: number): boolean =>
  typeof value === 'string' && value.length <= most && PRINTABLE.test(value) && value !== '.' && value !== '..';
/* The places of a batch's packages the plane would not take: left out, so that the others are still asked about. */
function outsideGrammar(question: LookupQuestion): number[] {
  if (question.kind !== 'osv_query') return [];
  return question.identifiers.flatMap((one, at) => (isRecord(one) && printable(one.name, MAX_NAME) && printable(one.version, MAX_VERSION) ? [] : [at]));
}
/* A batch's answer with `null`, which the engine reads as unknown, at the places left out; nothing when it is not one result for each package asked. */
function withUnasked(body: string, asked: number, left: readonly number[]): string {
  let parsed: unknown;
  try { parsed = JSON.parse(body); } catch { return ''; }
  const results: unknown = isRecord(parsed) ? parsed.results : null;
  if (!Array.isArray(results) || results.length !== asked) return '';
  return JSON.stringify({ results: left.reduce<unknown[]>((whole, at) => [...whole.slice(0, at), null, ...whole.slice(at)], results) });
}

/* What each kind's questions came to, for the run's log and coverage. */
export type LookupTally = Record<string, number>;
/* The questions of one source: how many were answered, and how many were not. */
export interface AnswerTally { answered: number; missed: number }
/* Those whose answers findings are made of, by source: OSV's queries, deps.dev's licences, and whether a registry has the name. */
export interface SourceTallies { readonly advisories: AnswerTally; readonly licences: AnswerTally; readonly registry: AnswerTally }
const SOURCE_OF: Readonly<Partial<Record<LookupKind, keyof SourceTallies>>> = Object.freeze({ osv_query: 'advisories', licence: 'licences', registry: 'registry' });

/* One transport for every client: each request becomes a question to the plane, under this scan's lease, until `over` says the lookups' time is spent. */
export function lookupTransport(broker: Pick<Broker, 'call'>, scanId: string, lease: string, over: () => boolean = () => false): {
  readonly transport: AuditTransport; readonly tally: Readonly<LookupTally>; readonly sources: SourceTallies;
} {
  const settled = new Map<LookupKind, string>();
  const tally: LookupTally = {};
  const sources: SourceTallies = { advisories: { answered: 0, missed: 0 }, licences: { answered: 0, missed: 0 }, registry: { answered: 0, missed: 0 } };
  const transport: AuditTransport = async (input: GuardedFetchInput) => {
    const question = questionOf(input);
    if (!question) throw new Error('No lookup stands for this request');
    const known = settled.get(question.kind);
    const left = outsideGrammar(question);
    const asked: LookupQuestion = left.length ? { kind: question.kind, identifiers: question.identifiers.filter((_, at) => !left.includes(at)) } : question;
    const nothing = left.length > 0 && !asked.identifiers.length;
    /* A broker that cannot be reached, or a question past the lookups' time, is an unavailable answer, counted like any other. */
    const answer = known || nothing || over() ? null : await broker.call('POST', `/internal/scans/v1/${scanId}/lookups`, lease, asked).catch(() => null);
    const body = answer && answer.status === HTTP_OK && isRecord(answer.body) ? answer.body : null;
    const status = known || (body ? String(body.status) : 'unavailable');
    tally[status] = (tally[status] || 0) + 1;
    /* An OSV query is answered only by `checked`: the engine reads any other batch answer as no answer. Elsewhere `unknown` is the source's answer that it has no such package. */
    const source = SOURCE_OF[question.kind];
    if (source) sources[source][body && (status === 'checked' || (status === 'unknown' && question.kind !== 'osv_query')) ? 'answered' : 'missed'] += 1;
    /* Without its record an advisory has no fix and no severity, and the finding made of it is another one. */
    if (question.kind === 'osv_record' && !(body && DEFINITE.has(status))) sources.advisories.missed += 1;
    if (SETTLED.has(status)) settled.set(question.kind, status);
    if (!body || !DEFINITE.has(status)) throw new Error(`The lookup was ${status}`);
    const text = typeof body.body === 'string' ? body.body : '';
    return { statusCode: Number(body.statusCode), body: left.length ? withUnasked(text, asked.identifiers.length, left) : text };
  };
  return { transport, tally, sources };
}
