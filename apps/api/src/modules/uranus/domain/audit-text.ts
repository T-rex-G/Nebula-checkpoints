import { createHash } from 'node:crypto';

/*
 * Small readers every family of rules shares: the line an offset sits on, a
 * JSON document read without throwing, the line a key is written on, a
 * provider's text made plain, a finding's digest, and the waiver a team
 * writes beside a line.
 */

export function lineOf(text: string, index: number): number {
  let line = 1;
  for (let cursor = text.indexOf('\n'); cursor !== -1 && cursor < index; cursor = text.indexOf('\n', cursor + 1)) line += 1;
  return line;
}

/* No name and no number is longer, no line is set in further, and a rule knows a payload that is encoded in the code by less (SUP-004). */
const LONGEST_RUN = 2048;
/*
 * A source file as the rules and the tracer read it. A word of thousands of letters, a picture in hexadecimal for
 * instance, is data, and a run of blanks as long says nothing: but many an expression looks at such a run once from each of
 * its signs, and a file of Go with one word of sixteen thousand took six seconds. What is past the longest is left out,
 * and every line keeps its number.
 */
export function readable(text: string): string {
  return text.replace(/\b\w{2049,}/g, word => word.slice(0, LONGEST_RUN)).replace(/(?<![^\S\n])[^\S\n]{2049,}/g, blanks => blanks.slice(0, LONGEST_RUN));
}

/* A JSON document, or null when the text is not one; what it holds is read field by field. */
export function parseJson(text: string): unknown {
  try { return JSON.parse(text); } catch { return null; }
}

export function keyLine(text: string, key: string): number {
  const index = text.indexOf(`"${key}"`);
  return index < 0 ? 1 : lineOf(text, index);
}

export function plain(value: unknown, limit: number): string {
  const text = String(value || '').replace(/[\u0000-\u001f\u007f]+/g, ' ').replace(/\s+/g, ' ').trim();
  return text.length > limit ? `${text.slice(0, limit - 1).trimEnd()}…` : text;
}

export function fingerprint(rule: string, filePath: string, context: string): string {
  return createHash('sha256').update(`${rule}\0${filePath}\0${context}`).digest('hex').slice(0, 24);
}

/*
 * A finding a team has looked at and decided about, recorded where the code
 * is: a comment on the line or the line above naming the rule, and ideally
 * why --
 *
 *   // nv-audit-ignore SEC-005 -- the token is a display nonce, not a secret
 *   # nv-audit-ignore SEC-024: the pickle comes from our own signed cache
 *
 * A directive must name the rule it waives; a bare "ignore everything" is not
 * honoured, so a suppression can never hide the next, different mistake on
 * the same line. Waived findings are not scored and are still reported, with
 * their reason, so nothing disappears silently.
 */
const WAIVER = /nv-audit-ignore\s+([A-Z]{3}-\d{3}(?:\s*,\s*[A-Z]{3}-\d{3})*)/g;
const MAX_REASON = 200;
/*
 * What follows the rules is read by hand, not by the expression: one expression for the whole line tried every way to
 * share a run of spaces between its parts, and a line of 800 spaces held a scan for twelve seconds. Of several notes on
 * a line, the first that is one counts.
 */
function waiverOn(text: string): { rules: string[]; reason: string | null } | null {
  if (!text.includes('nv-audit-ignore')) return null;
  const said = text.trimEnd().replace(/(?:\*\/|-->)$/, '').trimEnd();
  for (const match of said.matchAll(WAIVER)) {
    const rules = (match[1] ?? '').split(',').map(part => part.trim());
    const from = match.index + match[0].length;
    if (from === said.length) return { rules, reason: null };
    const separator = /\s*(?:--|:|\u2014)\s*/y;
    separator.lastIndex = from;
    const start = separator.test(said) ? separator.lastIndex : said.length;
    // A note that stops at its separator was never finished.
    if (start < said.length && said.length - start <= MAX_REASON && !said.includes('*', start)) return { rules, reason: said.slice(start) };
  }
  return null;
}
/* A waiver: why the finding was waived, if the note says, and the line the note is on. */
export interface Suppression {
  readonly reason: string | null;
  readonly line: number | null;
  readonly policy?: string;
}
export function suppression(lines: readonly string[] | null | undefined, line: number, rule: string): Suppression | null {
  if (!lines) return null;
  for (const index of [line - 1, line - 2]) {
    const waiver = waiverOn(lines[index] || '');
    if (waiver?.rules.includes(rule)) return Object.freeze({ reason: waiver.reason, line: index + 1 });
  }
  return null;
}
