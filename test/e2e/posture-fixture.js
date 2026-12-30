// @ts-check
'use strict';

/*
 * What the first page reads of a synthetic workspace, in the form the native control plane writes it (nv.posture/1, GET
 * /api/code-security/v1/posture, ADR-128). It is counted here from the same findings, assessment, advisories and earlier
 * results as every other page of that workspace is given (workspace-fixtures.js), by the definitions of
 * docs/reference/METRIC_CONTRACTS.md, so that two pages that say different things of it show a fault in a page.
 *
 * What became of it over the days is the history below: results of its own, which end at the findings that stand.
 * test/posture-model.test.js adds them up.
 */
const NOW = '2026-12-20T10:20:00Z';
const DAY_MS = 86_400_000;
const SEVERITIES = ['critical', 'serious', 'warning'];
const RATED = ['critical', 'high', 'moderate', 'low', null];

/*
 * Results, the earliest first: the day, whose (its place in the fixture's repositories), whether it was the first, could
 * be compared with the one before it or could not, and what it changed: how many of a severity are new, back or gone.
 * The last one of each could not be compared, as the plane decides it from what the scan says of itself: a source did
 * not answer in full, and a part was read. What such a one changed is known here alone, and is in no figure.
 */
const HISTORY = [
  { day: '2026-10-06', repo: 0, how: 'first', starts: { serious: 1, warning: 2 }, moved: [] },
  { day: '2026-10-20', repo: 0, how: 'compared', moved: [['new', 'serious', 1], ['gone', 'serious', 1]] },
  { day: '2026-11-05', repo: 0, how: 'compared', moved: [['new', 'critical', 1], ['new', 'warning', 1]] },
  { day: '2026-11-12', repo: 0, how: 'compared', moved: [['gone', 'critical', 1]] },
  { day: '2026-11-24', repo: 0, how: 'compared', moved: [['new', 'serious', 1], ['gone', 'warning', 2]] },
  { day: '2026-11-28', repo: 0, how: 'compared', moved: [] },
  { day: '2026-11-30', repo: 1, how: 'first', starts: {}, moved: [] },
  { day: '2026-12-02', repo: 0, how: 'compared', moved: [['new', 'warning', 2]] },
  { day: '2026-12-05', repo: 0, how: 'compared', moved: [['gone', 'serious', 1], ['gone', 'warning', 1]] },
  { day: '2026-12-09', repo: 0, how: 'compared', moved: [['back', 'warning', 1]] },
  { day: '2026-12-11', repo: 0, how: 'compared', moved: [['new', 'serious', 1]] },
  { day: '2026-12-15', repo: 0, how: 'compared', moved: [['gone', 'serious', 1], ['gone', 'warning', 1]] },
  { day: '2026-12-15', repo: 1, how: 'compared', moved: [['new', 'serious', 1]] },
  { day: '2026-12-17', repo: 0, how: 'compared', moved: [['gone', 'warning', 2]] },
  { day: '2026-12-17', repo: 1, how: 'compared', moved: [] },
  { day: '2026-12-18', repo: 0, how: 'compared', moved: [['new', 'serious', 1]] },
  { day: '2026-12-18', repo: 0, how: 'compared', moved: [['new', 'warning', 3]] },
  { day: '2026-12-20', repo: 1, how: 'not compared', moved: [] },
  { day: '2026-12-20', repo: 0, how: 'not compared', moved: [['new', 'critical', 1], ['new', 'serious', 1], ['gone', 'serious', 1]] }
];

const sum = numbers => numbers.reduce((all, one) => all + one, 0);
/* The items of a list by a key, each key once, in the order in which it is first met. */
function grouped(list, keyOf) {
  const groups = new Map();
  for (const one of list) groups.set(keyOf(one), [...(groups.get(keyOf(one)) ?? []), one]);
  return [...groups.values()];
}
const isAside = ({ disposition }) => Boolean(disposition && disposition.state !== 'open' && (!disposition.expiresAt || disposition.expiresAt > NOW));

/* Where an open finding stands against its day, as the Findings page works it out. */
function dueOf(finding, sla) {
  if (!sla) return 'undated';
  const days = sla[finding.severity];
  const left = Date.parse(finding.firstSeen) + days * DAY_MS - Date.parse(NOW);
  if (left < 0) return 'overdue';
  return left <= Math.min(7, Math.max(1, Math.ceil(days / 4))) * DAY_MS ? 'soon' : 'later';
}

function openOf(tracked, slaOf) {
  return grouped(tracked, one => [one.assetId, one.severity, one.verdict].join(' ')).map(list => {
    const [{ assetId, severity, verdict }] = list;
    const open = list.filter(one => !isAside(one));
    const due = state => open.filter(one => dueOf(one, slaOf(assetId)) === state).length;
    return { assetId, severity, verdict, open: open.length, decided: list.length - open.length, overdue: due('overdue'), soon: due('soon'), undated: due('undated') };
  });
}

function changesOf(results, decisions) {
  const movedBy = list => list.filter(one => one.how === 'compared').flatMap(one => one.moved);
  const moves = movedBy(results);
  const count = (list, how) => sum(movedBy(list).filter(([what]) => how.includes(what)).map(([, , many]) => many));
  return {
    days: grouped(results, one => one.day).map(list => ({
      day: list[0].day, results: list.length, compared: list.filter(one => one.how === 'compared').length, added: count(list, ['new', 'back']), gone: count(list, ['gone'])
    })),
    first: results.filter(one => one.how === 'first').length, notCompared: results.filter(one => one.how === 'not compared').length,
    moved: grouped(moves, ([how, severity]) => `${severity} ${how}`).map(list => ({ severity: list[0][1], how: list[0][0], count: sum(list.map(([, , many]) => many)) })),
    movedTruncated: false,
    decided: grouped(decisions, one => one.state).map(list => ({ what: list[0].state, count: list.length }))
  };
}

/* Each advisory once, however many versions and repositories it names: from the first that it named until it names none. */
function advisoriesOf(knowns, from) {
  const each = grouped(knowns.flatMap(one => [...one.found, ...one.ended]), one => one.advisoryId).map(list => {
    const named = list.filter(one => !one.endedAt);
    const last = list.filter(one => one.endedAt).sort((a, b) => b.endedAt.localeCompare(a.endedAt))[0];
    return { severity: list[0].severity, names: named.length > 0, isAffected: named.some(one => one.state === 'affected'), since: list.map(one => one.since).sort()[0], last };
  });
  const open = RATED.map(severity => {
    const rated = each.filter(one => one.names && one.severity === severity);
    const affected = rated.filter(one => one.isAffected).length;
    return { severity, affected, possible: rated.length - affected };
  });
  const ended = each.filter(one => !one.names && one.last.endedAt >= from);
  return {
    feed: knowns.find(one => one.feed)?.feed ?? null, open: open.filter(one => one.affected + one.possible > 0),
    begun: each.filter(one => one.since >= from).length, ended: grouped(ended, one => one.last.endedReason).map(list => ({ what: list[0].last.endedReason, count: list.length }))
  };
}

/* The claims of a repository as the Assurance page tallies them: those that something took the place of are in none. */
function reliedOf(asset) {
  const live = asset.claims.filter(one => one.state !== 'replaced');
  const holds = live.filter(one => one.state === 'current' && one.outcome === 'pass');
  const failed = live.filter(one => one.state === 'current' && one.outcome === 'fail');
  const again = live.filter(one => one.state === 'stale' || one.state === 'requalifying');
  const unasked = live.filter(one => one.state === null);
  const signed = holds.filter(one => one.evidence.record?.signature).length;
  return {
    assetId: asset.assetId, fullName: asset.fullName, access: asset.access, asked: asset.asked, reviewedAt: asset.reviewedAt, uncompared: asset.uncompared, truncated: asset.truncated,
    holds: holds.length, stated: holds.filter(one => one.evidence.record).length - signed, signed, failed: failed.length, again: again.length, unasked: unasked.length,
    unknown: live.length - holds.length - failed.length - again.length - unasked.length
  };
}

/* The scans that wait or run now, and what became of those that ended in these days: how many succeeded is the history's to say. */
function scansOf(listed, results, from) {
  const live = state => listed.filter(one => one.state === state).length;
  const ended = states => listed.filter(one => states.includes(one.state) && one.finishedAt >= from);
  const took = ended(['succeeded']).map(one => (Date.parse(one.finishedAt) - Date.parse(one.requestedAt)) / 1000).sort((a, b) => a - b);
  const within = share => took[Math.max(Math.ceil(took.length * share) - 1, 0)] ?? null;
  return {
    queued: live('queued'), running: live('running'), succeeded: results.length, failed: ended(['failed']).length, stopped: ended(['cancelled', 'fenced']).length,
    p50Seconds: within(0.5), p95Seconds: within(0.95)
  };
}
const UNFOLLOWED = { active: 0, paused: 0, ended: [], failing: 0, pending: 0, lookedAt: null };

/*
 * The answer for a workspace, or for one repository of it, over the days with today. `standing` is its findings answer,
 * `scans` its scans, `knowns` what its feed says of each of its repositories by asset, `assurance` its earlier results,
 * and `history` what became of it, by the places of `order`.
 */
function postureOf({ standing, order, scans = [], followed = UNFOLLOWED, looks = true, knowns = {}, assurance = [], history = HISTORY }, { days = 30, assetId = null } = {}) {
  const from = new Date(Date.parse(`${NOW.slice(0, 10)}T00:00:00Z`) - (days - 1) * DAY_MS).toISOString().slice(0, 10);
  const asked = one => !assetId || one.assetId === assetId;
  const assets = standing.assets.filter(asked);
  const counted = assets.filter(one => one.selected && one.presence === 'listed');
  const isCounted = one => counted.some(asset => asset.assetId === one.assetId);
  const slaOf = id => counted.find(one => one.assetId === id)?.latestSucceeded?.coverage.sla ?? null;
  const tracked = standing.tracked.filter(isCounted);
  const recent = history.map(one => ({ ...one, assetId: order[one.repo] })).filter(one => asked(one) && one.assetId && one.day >= from);
  const placed = recent.filter(isCounted);
  const leftOut = new Set(recent.filter(one => !isCounted(one)).map(one => one.assetId)).size;
  const graver = (a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) || Number(a.verdict !== 'confirmed') - Number(b.verdict !== 'confirmed')
    || a.fullName.localeCompare(b.fullName) || (a.path ?? '').localeCompare(b.path ?? '') || (a.line ?? 0) - (b.line ?? 0);
  return {
    contract: 'nv.posture/1', asOf: NOW, days, from, assetId, assets, assetsTruncated: standing.assetsTruncated,
    open: openOf(tracked, slaOf),
    changes: { ...changesOf(placed, tracked.map(one => one.disposition).filter(one => one && one.decidedAt >= from)), leftOut },
    followed, looks, scans: scansOf(scans.filter(isCounted), placed, from),
    advisories: advisoriesOf(counted.map(one => knowns[one.assetId]).filter(Boolean), from),
    assurance: assurance.filter(isCounted).map(reliedOf), assuranceTruncated: false,
    first: tracked.filter(one => !isAside(one)).sort(graver).slice(0, 10).map(one => ({
      findingId: one.findingId, ruleId: one.ruleId, severity: one.severity, verdict: one.verdict, title: one.title, path: one.path, line: one.line,
      assetId: one.assetId, fullName: one.fullName, firstSeen: one.firstSeen
    }))
  };
}

module.exports = { HISTORY, NOW, postureOf };
