/*
 * The code security worker's findings (NX-5, ADR-113; scan-worker.ts publishes them): each finding as the control
 * plane stores it, with its evidence in the engine's own words and the advisories a dependency finding claims, every
 * value held to the plane's rules before it leaves. No source text leaves with it.
 */
import { createHash } from 'node:crypto';
import { SECRET_RULE, secretIds } from './scan-secret-ids.ts';
import { standardsFor } from '../../posture/domain.ts';

export const SEVERITIES = Object.freeze(['critical', 'serious', 'warning']);
export const isObject = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value);

/*
 * A finding's evidence (version 1): how Uranus came to it, in the engine's own
 * words and the places it names -- never a value or a line of the source. The
 * kind says what kind of reading it is: a fact the file states, a pattern, a
 * flow the tracer followed from an entry point to a sink, or an endpoint the
 * surface map found. The trace's places are held by the store to the files
 * the broker released to this attempt, and its lines to their length. The
 * subject is what a dependency or credential finding is about (a package and
 * version, a credential's kind), never the credential.
 */
export const EVIDENCE_VERSION = 1;
export const TRACE_STEPS = 32;
const EVIDENCE_KINDS = Object.freeze(['fact', 'pattern', 'traced', 'surface']);
const STEP_ROLES = Object.freeze(['entrypoint', 'propagation', 'sink']);
const REACH_AUTH = Object.freeze(['guarded', 'unknown', 'open', 'platform']);
export interface TraceStep {
  readonly path: string;
  readonly line: number;
  readonly role: string;
  readonly note: string;
}
export interface FindingEvidence {
  readonly v: number;
  readonly kind: string;
  readonly trace: readonly TraceStep[];
  readonly traceTruncated?: boolean;
  readonly reach?: { readonly method: string; readonly route: string | null; readonly auth: string; readonly framework: string | null };
  readonly origin?: string;
  readonly blocker?: string;
  readonly check?: string;
  readonly standards?: { readonly cwe: string; readonly cweName: string | null; readonly owasp: string | null; readonly owaspName: string | null; readonly top25: number | null };
  readonly subject?: Readonly<Record<string, string | boolean>>;
  /* A credential the keyed pass found (scan-exposure.ts): the detector, how often and on which lines. */
  readonly secret?: SecretMark;
  /* The scanned repository waives it: by a note beside the code ("source") or in its own policy file ("policy"). Never in whose words. */
  readonly waived?: string;
}
/* Where a credential is and what matched it: never the value, a part of it, its length or a digest of it. */
export interface SecretMark {
  readonly rule: string;
  readonly count: number;
  readonly lines: readonly number[];
  readonly truncated?: boolean;
  readonly encoding?: string;
}

/* A finding as the control plane stores it: what the engine said, no source text. */
export interface FindingRow {
  readonly findingId: string;
  readonly ruleId: string;
  readonly category: string;
  readonly severity: string;
  readonly verdict: string;
  readonly title: string;
  readonly why: string;
  readonly fix: string;
  readonly path: string | null;
  readonly line: number | null;
  readonly evidence: FindingEvidence | null;
  /* A dependency finding's advisories as the engine named them: a claim the plane binds at publication (ADR-114 §5). */
  readonly advisories?: readonly AdvisoryClaim[];
}
export interface AdvisoryClaim {
  readonly id: string;
  readonly cve: string | null;
}

/* The plane's bounds, in UTF-8 bytes (nv-authority-pg scans.rs): a value over one would refuse the publication. */
const PATH_BYTES = 4096;
const NOTE_BYTES = 200;
const RULE_BYTES = 128;
const CATEGORY_BYTES = 64;
const VERDICT_BYTES = 64;
const TITLE_BYTES = 300;
const EXPLANATION_BYTES = 4000;
const METHOD_BYTES = 16;
const ROUTE_BYTES = 512;
const FRAMEWORK_BYTES = 64;
const ORIGIN_BYTES = 64;
const REASON_BYTES = 600;
const NAME_BYTES = 214;
const VERSION_BYTES = 128;
const ECOSYSTEM_BYTES = 32;
const CREDENTIAL_BYTES = 120;

/*
 * The plane bounds text in UTF-8 bytes and refuses control characters in evidence (nv-authority-pg scans.rs,
 * Evidence::holds): one value that breaks either would refuse the whole publication, so every value is made
 * to keep the plane's rules here, before it leaves.
 */
const encoder = new TextEncoder();
const bytesOf = (text: string): number => encoder.encode(text).length;
/* The longest prefix of the text that fits in `max` UTF-8 bytes, cut between code points. */
function fitBytes(text: string, max: number): string {
  if (bytesOf(text) <= max) return text;
  return [...text].reduce((kept, char) => {
    const size = bytesOf(char);
    return kept.full || kept.used + size > max ? { ...kept, full: true } : { text: kept.text + char, used: kept.used + size, full: false };
  }, { text: '', used: 0, full: false }).text;
}
/*
 * Control characters (Unicode category Cc): "a\tb" holds one at the tab; "a b" holds none.
 * https://regex101.com/?flavor=javascript&flags=gu&regex=%5Cp%7BCc%7D&testString=a%09b%0Aa%20b
 */
const CONTROL = /\p{Cc}/gu;
/* The same class, tested once: "a\tb" matches; "a b" does not. https://regex101.com/?flavor=javascript&flags=u&regex=%5Cp%7BCc%7D&testString=a%09b%0Aa%20b */
const HAS_CONTROL = /\p{Cc}/u;
const clip = (value: unknown, max: number): string => fitBytes(String(value ?? ''), max);
/* A short evidence text: control characters become spaces, then it is trimmed and fitted; nothing left is absent. */
function words(value: unknown, max: number): string | null {
  if (typeof value !== 'string') return null;
  return fitBytes(value.replace(CONTROL, ' ').trim(), max).trim() || null;
}
const noteOf = (value: unknown): string => fitBytes(String(value ?? '').replace(CONTROL, ' '), NOTE_BYTES);
const lineOf = (value: unknown): number | null => (Number.isSafeInteger(value) && Number(value) >= 1 ? Number(value) : null);
/* A path is the file's identity: one the plane would refuse is left out, not altered. */
const pathOf = (value: unknown): string | null => (typeof value === 'string' && value && !HAS_CONTROL.test(value) && bytesOf(value) <= PATH_BYTES ? value : null);

function traceOf(value: unknown): { trace: TraceStep[]; truncated: boolean } {
  if (!Array.isArray(value)) return { trace: [], truncated: false };
  const steps = value.filter(isObject).flatMap(step => {
    const path = pathOf(step.path);
    const line = lineOf(step.line);
    const role = String(step.role);
    return path && line && STEP_ROLES.includes(role) ? [{ path, line, role, note: noteOf(step.note) }] : [];
  });
  return { trace: steps.slice(0, TRACE_STEPS), truncated: steps.length > TRACE_STEPS || steps.length < value.length };
}

/* The facts a dependency, licence or credential finding is about, each a short word or a flag. */
const SUBJECT_TEXT = Object.freeze({
  package: NAME_BYTES, version: VERSION_BYTES, ecosystem: ECOSYSTEM_BYTES, licence: VERSION_BYTES, credential: CREDENTIAL_BYTES,
  resembles: NAME_BYTES, fixed: VERSION_BYTES
} as const);
const SUBJECT_FLAGS = Object.freeze(['direct', 'dev']);
function subjectOf(detail: unknown): Record<string, string | boolean> | null {
  if (!isObject(detail)) return null;
  const said = Object.entries(SUBJECT_TEXT).flatMap(([key, max]): [string, string][] => {
    const text = words(detail[key], max);
    return text ? [[key, text]] : [];
  });
  const flags = SUBJECT_FLAGS.flatMap((key): [string, boolean][] => {
    const flag = detail[key];
    return typeof flag === 'boolean' ? [[key, flag]] : [];
  });
  const subject: Record<string, string | boolean> = Object.fromEntries([...said, ...flags]);
  return Object.keys(subject).length ? subject : null;
}

/* The most evidence the database keeps for one finding, as jsonb text (041), less a margin for how it is stored. */
const JSONB_EVIDENCE_BYTES = 16_384;
const STORAGE_MARGIN_BYTES = 1024;
export const EVIDENCE_TEXT_BUDGET = JSONB_EVIDENCE_BYTES - STORAGE_MARGIN_BYTES;
/* jsonb's text is compact JSON with a space after each colon and each comma between members: two per member, but one fewer. */
const SPACES_PER_MEMBER = 2;
function spacesOf(value: unknown): number {
  if (Array.isArray(value)) return value.reduce((sum: number, item: unknown) => sum + spacesOf(item), Math.max(0, value.length - 1));
  if (!isObject(value)) return 0;
  const members = Object.values(value);
  return members.reduce((sum: number, item: unknown) => sum + spacesOf(item), Math.max(0, members.length * SPACES_PER_MEMBER - 1));
}
export const jsonbBytes = (value: unknown): number => bytesOf(JSON.stringify(value)) + spacesOf(value);
/* Evidence over the budget drops its last trace steps, marked truncated, until it fits; if nothing fits, there is none. */
function fitted(evidence: FindingEvidence): FindingEvidence | null {
  if (jsonbBytes(evidence) <= EVIDENCE_TEXT_BUDGET) return evidence;
  if (!evidence.trace.length) return null;
  return fitted({ ...evidence, trace: evidence.trace.slice(0, -1), traceTruncated: true });
}

/* The keyed pass's mark, in the plane's bounds (nv-authority-pg scans.rs, SecretMark): the engine's own findings have none. */
export const SECRET_LINES = 20;
/*
 * A detector's name as the plane takes one: 1 to 64 lower-case letters, digits or hyphens.
 * "aws-access-key" matches; "AWS key" does not.
 * https://regex101.com/?flavor=javascript&regex=%5E%5Ba-z0-9-%5D%7B1%2C64%7D%24&testString=aws-access-key%0AAWS%20key
 */
const DETECTOR = /^[a-z0-9-]{1,64}$/;
function secretOf(value: unknown): SecretMark | null {
  if (!isObject(value) || typeof value.rule !== 'string' || !DETECTOR.test(value.rule)) return null;
  const count = lineOf(value.count);
  if (count === null) return null;
  const named = (Array.isArray(value.lines) ? value.lines : []).flatMap(line => lineOf(line) ?? []);
  const lines = [...new Set(named)].sort((a, b) => a - b);
  const truncated = value.truncated === true || lines.length > SECRET_LINES;
  return { rule: value.rule, count, lines: lines.slice(0, SECRET_LINES), ...(truncated ? { truncated } : {}), ...(value.encoding === 'base64' ? { encoding: value.encoding } : {}) };
}

export function evidenceOf(finding: Record<string, unknown>): FindingEvidence | null {
  const kind = String(finding.evidence);
  if (!EVIDENCE_KINDS.includes(kind)) return null;
  const { trace, truncated } = traceOf(finding.trace);
  const reach = isObject(finding.reach) && REACH_AUTH.includes(String(finding.reach.auth))
    ? {
      method: words(finding.reach.method, METHOD_BYTES) ?? 'ANY', route: words(finding.reach.route, ROUTE_BYTES), auth: String(finding.reach.auth),
      framework: words(finding.reach.framework, FRAMEWORK_BYTES)
    }
    : null;
  /* Read from the rule, not from the finding: the labels are the catalogue's. */
  const known = standardsFor(String(finding.rule));
  const standards = known ? { cwe: known.cwe, cweName: known.cweName, owasp: known.owasp, owaspName: known.owaspName, top25: known.top25 ? known.top25.rank : null } : null;
  const origin = words(finding.source, ORIGIN_BYTES);
  const blocker = words(finding.blocker, REASON_BYTES);
  const check = words(finding.check, REASON_BYTES);
  const subject = subjectOf(finding.detail);
  const secret = secretOf(finding.secret);
  const waived = isObject(finding.suppression) ? { waived: finding.suppression.policy ? 'policy' : 'source' } : {};
  return fitted({
    v: EVIDENCE_VERSION, kind, trace,
    ...(truncated ? { traceTruncated: true } : {}),
    ...(reach ? { reach } : {}), ...(origin ? { origin } : {}), ...(blocker ? { blocker } : {}), ...(check ? { check } : {}),
    ...(standards ? { standards } : {}), ...(subject ? { subject } : {}), ...(secret ? { secret } : {}), ...waived
  });
}

/* The rules whose findings name advisories (a vulnerable version, a range's vulnerable floor, a malicious package), at most as many as the engine lists, in 044's grammar. */
const ADVISORY_RULES: ReadonlySet<string> = new Set(['DEP-003', 'DEP-005', 'DEP-006']);
export const MAX_ADVISORIES = 6;
/*
 * An advisory id as 044 keeps one: a letter, then 2 to 63 letters, digits, dots, underscores or hyphens.
 * "GHSA-35jh-r3h4-6jhm" and "MAL-2024-1" match; "1GHSA-x" and "GH" do not.
 * https://regex101.com/?flavor=javascript&regex=%5E%5BA-Za-z%5D%5BA-Za-z0-9._-%5D%7B2%2C63%7D%24&testString=GHSA-35jh-r3h4-6jhm%0AMAL-2024-1%0A1GHSA-x%0AGH
 */
const ADVISORY_ID = /^[A-Za-z][A-Za-z0-9._-]{2,63}$/;
/*
 * A CVE as 044 keeps one: "CVE-", a four-digit year, a hyphen and four to seven digits.
 * "CVE-2021-23337" matches; "CVE-21-1" and "cve-2021-23337" do not.
 * https://regex101.com/?flavor=javascript&regex=%5ECVE-%5Cd%7B4%7D-%5Cd%7B4%2C7%7D%24&testString=CVE-2021-23337%0ACVE-21-1%0Acve-2021-23337
 */
const CVE_ID = /^CVE-\d{4}-\d{4,7}$/;
/*
 * The advisory ids and CVEs a dependency finding's own detail lists, each id once. They are the engine's claim, not
 * evidence: the plane binds them to its own lookups for the scan's package version, so they are sent only beside a
 * subject that names the version, ecosystem and package. An id out of grammar is left out; a CVE out of grammar is null.
 */
export function advisoryClaims(finding: Record<string, unknown>, evidence: FindingEvidence | null): AdvisoryClaim[] {
  const subject = evidence?.subject;
  if (!ADVISORY_RULES.has(String(finding.rule)) || !subject?.ecosystem || !subject.package || !subject.version) return [];
  const listed: unknown[] = isObject(finding.detail) && Array.isArray(finding.detail.advisories) ? finding.detail.advisories : [];
  const named = listed.filter(isObject).filter(advisory => typeof advisory.id === 'string' && ADVISORY_ID.test(advisory.id));
  const once = named.filter((advisory, at) => named.findIndex(other => other.id === advisory.id) === at);
  return once.slice(0, MAX_ADVISORIES).map(advisory => ({
    id: String(advisory.id), cve: typeof advisory.cve === 'string' && CVE_ID.test(advisory.cve) ? advisory.cve : null
  }));
}

/*
 * A finding id the engine gave that the plane keeps as it is: 1 to 128 letters, digits, underscores or hyphens.
 * "SEC-011-a1b2" matches; "bad id" does not, and is kept as its SHA-256 instead.
 * https://regex101.com/?flavor=javascript&regex=%5E%5BA-Za-z0-9_-%5D%7B1%2C128%7D%24&testString=SEC-011-a1b2%0Abad%20id
 */
const FINDING_ID = /^[A-Za-z0-9_-]{1,128}$/;

/*
 * What to do about a committed credential, in this product's words: the catalogue's own name an exposure page that lists
 * history, and a scan reads one commit.
 */
const SECRET_FIX = 'Revoke or replace the credential with its provider first, then load it from an environment variable or a secret store when the application runs. '
  + 'Deleting it here leaves it in earlier commits, which this scan does not read.';
const fixOf = (finding: Record<string, unknown>): unknown => (finding.rule === SECRET_RULE ? SECRET_FIX : finding.fix);

/*
 * What an audit found, with what the scanned repository waives: who has a repository scanned decides about its findings
 * here, and no note in its code does (ADR-130). A waived credential is counted and said to be set aside (ADR-120).
 */
export function foundBy({ findings, suppressed }: { readonly findings?: unknown; readonly suppressed?: unknown }): unknown[] {
  const [found, waived]: unknown[][] = [findings, suppressed].map(list => (Array.isArray(list) ? list : []));
  return [...(found ?? []), ...(waived ?? []).filter(one => !(isObject(one) && one.rule === SECRET_RULE))];
}

export function findingRows(findings: readonly unknown[]): FindingRow[] {
  const secrets = secretIds(findings.filter(isObject));
  return findings.filter(isObject).flatMap((finding): FindingRow[] => {
    const severity = String(finding.severity);
    if (!SEVERITIES.includes(severity)) return [];
    const raw = String(finding.id ?? '');
    const findingId = secrets.get(finding) ?? (FINDING_ID.test(raw) ? raw : createHash('sha256').update(raw).digest('hex'));
    const line = lineOf(finding.line);
    const path = typeof finding.path === 'string' && finding.path && bytesOf(finding.path) <= PATH_BYTES ? finding.path : null;
    const evidence = evidenceOf(finding);
    const advisories = advisoryClaims(finding, evidence);
    return [{
      findingId, ruleId: clip(finding.rule, RULE_BYTES) || 'unknown', category: clip(finding.category, CATEGORY_BYTES) || 'unknown', severity,
      verdict: clip(finding.verdict, VERDICT_BYTES) || 'unknown', title: clip(finding.title, TITLE_BYTES) || clip(finding.rule, TITLE_BYTES) || 'Finding',
      why: clip(finding.why, EXPLANATION_BYTES), fix: clip(fixOf(finding), EXPLANATION_BYTES), path, line, evidence, ...(advisories.length ? { advisories } : {})
    }];
  });
}
