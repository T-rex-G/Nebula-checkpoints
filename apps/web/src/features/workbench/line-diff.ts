/*
 * The lines of one text against another: each kept (' '), removed ('-') or
 * added ('+'), in order, by their longest common subsequence. Past four
 * million line pairs the table would not fit, and the whole of the first is
 * given as removed and the whole of the second as added.
 */
export type DiffLine = readonly [' ' | '-' | '+', string];

export const LINE_DIFF_LIMIT = 4_000_000;

export function lineDiff(a: readonly string[], b: readonly string[]): DiffLine[] {
  if (a.length * b.length > LINE_DIFF_LIMIT) {
    return [...a.map((line): DiffLine => ['-', line]), ...b.map((line): DiffLine => ['+', line])];
  }
  const n = a.length;
  const m = b.length;
  const dp = Array.from({ length: n + 1 }, () => new Uint32Array(m + 1));
  const at = (i: number, k: number): number => dp[i]?.[k] ?? 0;
  for (let i = n - 1; i >= 0; i -= 1) {
    const row = dp[i];
    if (!row) continue;
    for (let k = m - 1; k >= 0; k -= 1) row[k] = a[i] === b[k] ? at(i + 1, k + 1) + 1 : Math.max(at(i + 1, k), at(i, k + 1));
  }
  const out: DiffLine[] = [];
  let i = 0;
  let k = 0;
  while (i < n && k < m) {
    if (a[i] === b[k]) { out.push([' ', a[i] ?? '']); i += 1; k += 1; }
    else if (at(i + 1, k) >= at(i, k + 1)) { out.push(['-', a[i] ?? '']); i += 1; }
    else { out.push(['+', b[k] ?? '']); k += 1; }
  }
  while (i < n) { out.push(['-', a[i] ?? '']); i += 1; }
  while (k < m) { out.push(['+', b[k] ?? '']); k += 1; }
  return out;
}
