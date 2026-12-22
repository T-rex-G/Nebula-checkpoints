/*
 * Value-free ids for findings whose line carries a secret: split from scan-worker.ts, which publishes them.
 */
import { createHash } from 'node:crypto';
import { RULES } from '../domain/audit-catalog.ts';
import { LEDGER } from '../domain/audit-ledger.ts';

const isObject = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value);
const lineOf = (value: unknown): number | null => (Number.isSafeInteger(value) && Number(value) >= 1 ? Number(value) : null);

/*
 * A committed credential's identity (SCR-001), and any finding of the secrets class on a line whose value the engine's
 * lexer cannot tell from a name. The engine's id digests the tokens of the finding's line; in JavaScript, TypeScript
 * and Python a value is a quoted literal and is left out, but an unquoted value (.env, YAML, TOML) is one of the
 * tokens: the id would change with the secret, and anyone holding it could test a guess offline. The published id is
 * made from the rule, the path, the kind of credential and its place among that file's findings of that rule and kind,
 * in line order -- never from the value. Rotating the secret keeps the finding, and a repeated scan of the commit names
 * it the same. SCR-001 is named so in every file, as before.
 */
export const SECRET_RULE = 'SCR-001';
/*
 * Every rule whose finding sits on a line that may hold a secret: the ledger's secrets class, the catalog's secrets
 * category, and a secret baked into a container image (IAC-003: a Dockerfile's ENV or ARG value is unquoted).
 */
const SECRET_RULES: ReadonlySet<string> = new Set([
  ...(LEDGER.find(one => one.id === 'secrets')?.rules ?? []),
  ...Object.entries(RULES).filter(([, definition]) => definition.category === 'secrets').map(([rule]) => rule),
  SECRET_RULE, 'IAC-003'
]);
/*
 * The files whose values the engine lexes as quoted literals (code-audit.ts semanticLines): only there is its own id
 * value-free. Not JSX or TSX: their element text lexes as names, so an unquoted value there would be digested.
 */
const LITERAL_LEXED: ReadonlySet<string> = new Set(['js', 'mjs', 'cjs', 'ts', 'mts', 'cts', 'py']);
const SECRET_ID_VERSION = 'scr-v1';
const SECRET_ID_HEX = 24;
const byText = (a: string, b: string): number => Number(a > b) - Number(a < b);
const extensionOf = (path: string): string => {
  const base = path.slice(path.lastIndexOf('/') + 1);
  const dot = base.lastIndexOf('.');
  return dot > 0 ? base.slice(dot + 1).toLowerCase() : '';
};
/*
 * A finding the credential pass named under the scan's key (scan-exposure.ts, ADR-120) already has its id: the place-made
 * id above is for a credential found without a key, where nothing made from its value may leave.
 */
export const KEYED_ID = 'xs1-';
const valueBearing = (finding: Record<string, unknown>): boolean => !String(finding.id).startsWith(KEYED_ID) && (finding.rule === SECRET_RULE
  || (SECRET_RULES.has(String(finding.rule)) && !LITERAL_LEXED.has(extensionOf(String(finding.path ?? '')))));
export function secretIds(findings: readonly Record<string, unknown>[]): Map<Record<string, unknown>, string> {
  const secrets = findings.filter(valueBearing)
    .sort((a, b) => byText(String(a.path ?? ''), String(b.path ?? '')) || (lineOf(a.line) ?? 0) - (lineOf(b.line) ?? 0));
  const ordinals = new Map<string, number>();
  const ids = new Map<Record<string, unknown>, string>();
  secrets.forEach(finding => {
    const kind = isObject(finding.detail) ? String(finding.detail.credential ?? '') : '';
    const place = [String(finding.rule), String(finding.path ?? ''), kind].join('\0');
    const ordinal = ordinals.get(place) || 0;
    ordinals.set(place, ordinal + 1);
    ids.set(finding, createHash('sha256').update(`${SECRET_ID_VERSION}\0${place}\0${ordinal}`).digest('hex').slice(0, SECRET_ID_HEX));
  });
  return ids;
}
