/*
 * The CWE Top 25 Most Dangerous Software Weaknesses: one list for each edition that is spoken of here, with each weakness in
 * its place.
 *
 * A place belongs to a weakness and an edition. The list of 2026 is the first that counts exploitation in, so it and the one
 * of 2025 do not measure the same, and a difference between them is neither a rise nor a fall: nothing here says that it is.
 *
 * A scan stores the rank of a finding's weakness without a year. Every engine that stored one read the list of 2025
 * (apps/api/src/modules/posture/domain/security-standards.ts), so beside a stored finding it means 2025, whatever is
 * current. What is told of an edition is therefore told from here, by the weakness, and never from that number.
 *
 * Read on 28 December 2026: https://cwe.mitre.org/top25/archive/2026/2026_cwe_top25.html, and both lists as views 1477 and
 * 1435 of CWE 5.1. config/standards.json says which edition is current.
 */
export const CWE_TOP25_CONTRACT_VERSION = 1;

export const CWE_TOP25 = Object.freeze({
  '2025': Object.freeze([
    'CWE-79', 'CWE-89', 'CWE-352', 'CWE-862', 'CWE-787', 'CWE-22', 'CWE-416', 'CWE-125', 'CWE-78', 'CWE-94', 'CWE-120', 'CWE-434', 'CWE-476',
    'CWE-121', 'CWE-502', 'CWE-122', 'CWE-863', 'CWE-20', 'CWE-284', 'CWE-200', 'CWE-306', 'CWE-918', 'CWE-77', 'CWE-639', 'CWE-770'
  ]),
  '2026': Object.freeze([
    'CWE-79', 'CWE-78', 'CWE-89', 'CWE-306', 'CWE-284', 'CWE-94', 'CWE-22', 'CWE-502', 'CWE-416', 'CWE-862', 'CWE-20', 'CWE-787', 'CWE-918',
    'CWE-287', 'CWE-434', 'CWE-122', 'CWE-288', 'CWE-269', 'CWE-121', 'CWE-125', 'CWE-200', 'CWE-863', 'CWE-693', 'CWE-77', 'CWE-98'
  ])
});

/* Where an edition has a weakness; null where it does not have it. */
export interface Top25Place { readonly edition: string; readonly rank: number | null }

/* Keys that are years come in their order, so the newest is last. */
const NEWEST_FIRST = Object.freeze(Object.entries(CWE_TOP25).reverse());

/* Where each edition has a weakness ("CWE-89"), the newest first; nothing where none of them has it. */
export function top25Of(cwe: string): readonly Top25Place[] {
  const places = NEWEST_FIRST.map(([edition, list]) => ({ edition, rank: list.indexOf(cwe) + 1 || null }));
  return places.some(one => one.rank) ? places : [];
}

/* The same for a reader: "CWE Top 25: 2026 #2, 2025 #9", or "CWE Top 25: 2025 #24, not in 2026's list"; null where there is nothing to say. */
export function top25Words(cwe: string): string | null {
  const places = top25Of(cwe);
  if (!places.length) return null;
  const said = [
    ...places.filter(one => one.rank).map(one => `${one.edition} #${one.rank}`), ...places.filter(one => !one.rank).map(one => `not in ${one.edition}'s list`)
  ];
  return `CWE Top 25: ${said.join(', ')}`;
}
