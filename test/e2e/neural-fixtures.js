// @ts-check
'use strict';

/*
 * Made-up records for Neural, as many as are asked for, in the forms that the native control plane writes:
 * nv.investigation/1, nv.relationships/1, the list of sites and the tries of a check. The same call gives the same
 * documents, so a picture, a test and a measurement (neural-measure.js) can be made again.
 * No name, id, commit or advisory here is a real one.
 */

const OWNER = 'octo-owner';
const AS_OF = '2026-12-20T10:19:50Z';
const MINUTE = 60_000;
const DAY = 1440;
/* So many minutes before the documents were read. */
const ago = minutes => new Date(Date.parse(AS_OF) - minutes * MINUTE).toISOString().replace('.000', '');

const hex = (value, length) => value.toString(16).padStart(length, '0').slice(-length);
/* An id as the plane mints one: `family` tells its kind and `nth` which of them it is. */
const idOf = (family, nth) => `${hex(family, 8)}-0000-4000-8000-${hex(nth, 12)}`;
const asset = nth => (nth < 5 ? `5a1b2c3d-0000-4000-8000-00000000000${nth + 1}` : idOf(0x5a1b2c3d, 0x100 + nth));
/* Forty figures that look like a commit's and are the same for the same number. */
function commit(nth) {
  let [state, text] = [(nth + 1) * 2654435761 % 4294967296, ''];
  while (text.length < 40) { state = (state * 1664525 + 1013904223) % 4294967296; text += hex(state, 8); }
  return text.slice(0, 40);
}

const NAMES = ['payments-api', 'website', 'mobile-app', 'infra', 'docs', 'checkout', 'ledger', 'billing', 'notifier', 'gateway', 'search', 'identity', 'reports', 'exports', 'scheduler', 'webhooks',
  'mailer', 'catalog', 'pricing', 'inventory', 'shipping', 'returns', 'support', 'console', 'status', 'metrics', 'archive', 'importer', 'partners', 'widgets', 'sdk-js', 'sdk-go', 'terraform', 'runbooks',
  'design-system', 'etl', 'warehouse', 'risk', 'onboarding', 'profiles'];
const nameOf = nth => `${OWNER}/${NAMES[nth % NAMES.length]}${nth < NAMES.length ? '' : `-${nth}`}`;

const API = '/api/code-security/v1';
const evidence = (record, key, path) => ({ record, key, path });
const node = (id, kind, label, over = {}) => ({ id, kind, label, state: null, severity: null, at: null, until: null, assetId: null, facts: {}, ...over });
const edge = (relation, source, target, held, over = {}) => ({ id: `${relation}:${source}>${target}`, source, target, relation, basis: 'observed', evidence: held, rule: null, at: null, until: null, ...over });

/* ---- One question: nv.investigation/1 ---- */

const ADVISORY = 'GHSA-made-0020-abcd';
/* What was checked of a scan, and what a record of a build says was. */
const SCANNED = [
  ['scan.dependencies', 'No advisory of the feed names a version in its inventory', 'The 214 packages of its inventory. A range that names no version to begin from is in no inventory.'],
  ['scan.packages', 'No critical or serious finding about its packages', 'Every manifest and lockfile of the commit.'], ['scan.code', 'No critical or serious finding in the code', 'Every file of the commit that the engine reads.']
];
const RECORDED = ['The server\'s tests pass', 'The native core\'s tests pass', 'The browser tests pass', 'The image starts and answers', 'Every query names its workspace', 'A backup comes back row by row', 'No secret is tracked',
  'The licence of each package is allowed', 'The build gives the same bytes twice', 'The migrations end the same from any start'];
const FOUND = [
  ['The package is older than its fixed version', 'serious', 'dependencies', 'package-lock.json', 118], ['An object is merged with keys from the request', 'critical', 'code', 'src/settings/merge.ts', 27],
  ['Install step runs a script fetched over the network', 'serious', 'supply-chain', '.github/workflows/release.yml', 31], ['A template is compiled from request input', 'warning', 'code', 'src/mail/render.ts', 54]
];
const TOUCHES = ['now', 'before'];
/* What became of a result that was in doubt, answer by answer. */
const COURSE = ['current', 'stale', 'requalifying', 'current', 'stale', 'unknown', 'requalifying'];

/*
 * An advisory followed through a workspace: `repositories` of them to their scans, findings and results, and `named`
 * more by name alone. `isPlain` leaves out what a page of before NX-9 could not read.
 */
function investigation({ repositories = 3, named = 0, scans = 2, versions = 1, findings = 2, claims = 8, doubted = 3, answers = 3, records = 1, events = 4, isPlain = false } = {}) {
  const [nodes, edges, unknown] = [[], [], [{ part: 'repositories', reason: 'once_not_looked_for', assetId: null }, { part: 'deployed', reason: 'no_collector', assetId: null }]];
  const root = `advisory:${ADVISORY}`, named_ = ago(3 * DAY + 47);
  nodes.push(node(root, 'advisory', ADVISORY, { state: 'in_feed', severity: 'high', facts: {
    aliases: 'CVE-2026-0000020', feedAsOf: ago(4 * 60), feedName: 'Security team feed', modified: ago(2 * DAY), summary: 'Keys of a merged object can reach the prototype of every object', ...(!isPlain && { toldSince: ago(DAY + 70) })
  } }));
  if (!isPlain) {
    const text = `text:${ADVISORY}/1`;
    nodes.push(node(text, 'text', ADVISORY, { state: 'stated', severity: 'moderate', at: named_, until: ago(DAY + 70), facts: { modified: ago(4 * DAY), summary: 'Keys of a merged object can reach its prototype' } }));
    edges.push(edge('said_before', root, text, evidence('nv_workspace_advisory_texts', `${ADVISORY}/1`, `${API}/investigation?advisory=${ADVISORY}`), { at: named_, until: ago(DAY + 70) }));
  }
  const versionOf = (repo, nth) => ['lodash@4.17.20', 'lodash@4.17.19', 'lodash-es@4.17.20', 'lodash.merge@4.6.1'][(repo + nth) % 4];
  const dependency = (repo, nth, since = named_) => {
    const [assetId, label] = [asset(repo), versionOf(repo, nth)], id = `dependency:${idOf(0xde000000 + repo, nth)}`, isOver = nth % 5 === 4;
    const [name, version] = label.split('@'), until = isOver ? ago(DAY + 70) : null;
    nodes.push(node(id, 'dependency', label, { state: isOver ? 'ended' : 'affected', at: since, until, assetId, facts: {
      name, version, ecosystem: 'npm', match: nth % 3 === 2 ? 'possible' : 'affected', direct: nth === 0, dev: false, source: 'lock', manifest: 'package-lock.json', fixed: '4.17.21', brought: 'advisory', ...(isOver && { endedReason: 'not_declared' })
    } }));
    if (!isOver && nth % 3 === 2) nodes.at(-1).state = 'possible';
    const held = evidence('nv_asset_advisories', id.slice('dependency:'.length), `${API}/assets/${assetId}/dependencies`);
    edges.push(edge(nth % 3 === 2 ? 'may_name' : 'names', root, id, held, { at: since, until }), edge('states', `repository:${assetId}`, id, held));
    return id;
  };

  for (let repo = 0; repo < repositories; repo += 1) {
    const assetId = asset(repo), hub = `repository:${assetId}`, path = `${API}/assets/${assetId}/assurance`;
    const push = (id, kind, label, over) => { nodes.push(node(id, kind, label, { assetId, ...over })); return id; };
    push(hub, 'repository', nameOf(repo), { state: 'listed', facts: { access: true, followed: true } });
    const read = Array.from({ length: scans }, (_, nth) => {
      const [sha, id, at] = [commit(repo * 100 + nth), `scan:${idOf(0x9c000000 + repo, nth)}`, ago(nth * 3 * DAY + repo * 37 + 55)];
      const held = evidence('nv_code_scans', id.slice(5), `${API}/scans/${id.slice(5)}`);
      push(`revision:${assetId}/${sha}`, 'revision', sha);
      push(id, 'scan', sha, { state: 'succeeded', at, facts: { commit: sha, coverage: (repo + nth) % 4 === 3 ? 'incomplete' : 'complete', findingCount: findings, trigger: nth % 2 ? 'push' : 'person' } });
      edges.push(edge('scanned_by', hub, id, held, { at }), edge('read', id, `revision:${assetId}/${sha}`, held, { at }));
      return { id, at, held };
    });
    const [latest] = read;
    const named__ = Array.from({ length: versions }, (_, nth) => dependency(repo, nth));
    named__.forEach(id => edges.push(edge('listed', latest.id, id, evidence('nv_asset_advisories', id.slice(11), `${API}/assets/${assetId}/dependencies`))));
    for (let nth = 0; nth < findings; nth += 1) {
      const [title, severity, category, file, line] = FOUND[nth % FOUND.length], id = `finding:${assetId}/f-made-${nth}`;
      push(id, 'finding', nth < FOUND.length ? title : `${title} (${nth + 1})`, { state: nth % 7 === 5 ? 'accepted_risk' : 'open', severity, at: latest.at, facts: { ruleId: `made.${category}.${nth}`, category, verdict: nth % 2 ? 'needs-validation' : 'confirmed', path: file, line: line + nth } });
      const held = evidence('nv_code_scan_findings', `${latest.id.slice(5)}/f-made-${nth}`, latest.held.path);
      edges.push(edge('found', latest.id, id, held, { at: latest.at }));
      if (category === 'dependencies' && named__.length) edges.push(edge('about', id, named__[nth % named__.length], held, { at: latest.at }), edge('cites', id, root, held, { at: latest.at }));
    }
    const gates = Array.from({ length: records }, (_, nth) => push(`record:${idOf(0x4ec00000 + repo, nth)}`, 'record', nth ? `Release gate ${nth + 1}` : 'Release gate', {
      at: ago(5 * DAY + nth * 90 + repo), facts: { digest: commit(9000 + repo * 10 + nth) + commit(9500 + nth).slice(0, 24), policy: 'release-gate 1', artifact: `sha256:${commit(9900 + repo)}${commit(9950 + nth).slice(0, 24)}`, byYou: nth === 0 }
    }));
    const changes = [];
    for (let nth = 0; nth < claims; nth += 1) {
      const id = `claim:${idOf(0xc1a00000 + repo, nth)}`, isStated = nth % 3 !== 0 && gates.length > 0, own = SCANNED[Math.floor(nth / 3) % SCANNED.length];
      const touched = nth < doubted ? TOUCHES[nth % 4 === 3 ? 1 : 0] : nth % 5 === 0 ? 'unsaid' : 'never';
      const course = nth < doubted ? Array.from({ length: answers }, (_, seq) => COURSE[seq % COURSE.length]) : [];
      if (touched === 'before' && course.length) course[course.length - 1] = 'current';
      const state = course.at(-1) ?? 'current', at = isStated ? ago(5 * DAY + nth) : ago(4 * DAY + nth * 3), from = isStated ? gates[nth % gates.length] : read[Math.min(1, read.length - 1)].id;
      const label = isStated ? `${RECORDED[nth % RECORDED.length]}${nth < RECORDED.length ? '' : ` (${nth + 1})`}` : own[1];
      push(id, 'claim', label, { state, at, facts: {
        key: isStated ? `gate.${nth}` : own[0], scope: isStated ? `${120 + nth * 7} programs, on both versions of the database.` : own[2], outcome: nth % 11 === 9 ? 'fail' : 'pass', engine: isStated ? 'release gate' : 'uranus', engineVersion: isStated ? '24' : '3.0.0',
        observedAt: at, freshUntil: ago(-26 * DAY), stated: isStated, touched, ...(isStated && { restsOn: `${versionOf(repo, 0).replace('@', ' ')} (installed)` })
      } });
      const held = evidence('nv_assurance_claims', id.slice(6), path);
      edges.push(edge('claimed', hub, id, held, { at }), edge('made_from', id, from, held, { at }));
      let before = id;
      course.forEach((one, seq) => {
        const [answer, begun] = [`standing:${id.slice(6)}/${seq + 1}`, seq === 0 ? at : ago(3 * DAY + 45 - (seq - 1) * 290 - nth)], until = seq + 1 < course.length ? ago(3 * DAY + 45 - seq * 290 - nth) : null;
        const isInDoubt = one === 'stale' || one === 'unknown';
        push(answer, 'standing', one, { state: one, at: begun, until, facts: { claim: label, outcome: 'pass', namesIt: isInDoubt, seq: seq + 1, ...(isInDoubt && { because: 'advisory_affects' }) } });
        const said = evidence('nv_assurance_changes', `${id.slice(6)}/${seq + 1}`, path);
        edges.push(edge(seq ? 'followed_by' : 'became', before, answer, said, { at: begun, until }));
        if (isInDoubt) {
          edges.push(edge('because', answer, root, said, { at: begun, until }));
          if (named__.length) edges.push({ ...edge('rests_on', id, named__[0], said, { at: begun, until, basis: 'inferred', rule: 'The version that the result\'s reason names, where the advisory named it in this repository at that time.' }), id: `rests_on:${id}>${named__[0]}@${seq + 1}` });
          changes.push({ at: begun, answer });
        }
        before = answer;
      });
    }
    for (let nth = 0; nth < events; nth += 1) {
      const id = `event:${idOf(0xe0000000 + repo, nth)}`, isAdvisory = nth % 2 === 0, about = isAdvisory ? null : changes[nth % Math.max(changes.length, 1)], at = isAdvisory ? named_ : about?.at ?? ago(DAY + nth);
      push(id, 'event', isAdvisory ? 'advisory:advisory_changed' : 'assurance:claims_changed', { state: 'record', at, facts: isAdvisory ? { actor: 'service', stage: 'advisory', reason: 'advisory_changed', begun: versions, ended: 0 } : { actor: 'service', stage: 'assurance', reason: 'claims_changed', changed: doubted, recalled: doubted, restored: 0 } });
      const held = evidence('nv_asset_audit', id.slice(6), '/api/assets/v1/activity'), rule = 'The first record of such a change in this repository\'s activity, within five seconds of when it was written.';
      edges.push(edge('about', id, hub, held, { at }));
      const target = isAdvisory ? named__[0] : about?.answer;
      if (target) edges.push(edge('recorded_with', id, target, held, { at, basis: 'inferred', rule }));
    }
  }
  for (let nth = repositories; nth < repositories + named; nth += 1) {
    nodes.push(node(`repository:${asset(nth)}`, 'repository', nameOf(nth), { state: 'listed', assetId: asset(nth), facts: { access: nth % 9 !== 8, followed: false } }));
    if (nth % 9 === 8) unknown.push({ part: 'access', reason: 'ended', assetId: asset(nth) });
    dependency(nth, 0);
  }
  const bound = (part, read, cap, truncated = false) => ({ part, read, cap, truncated });
  const all = repositories + named;
  return {
    schema: 'nv.investigation/1', view: 'code_security', root, asOf: AS_OF, nodes, edges, unknown,
    limits: [bound('matches', all * versions, 200), bound('repositories', all, 40), bound('followed', repositories, 6, named > 0), bound('findings', findings * repositories, 40), bound('claims', claims * repositories, 60), bound('standings', answers, 20)]
  };
}

/* About so many records of one question: of 100, 500 and 2,000 the first is what an owner of a few repositories sees, and the last more than the plane has ever answered. */
const SIZES = Object.freeze({
  100: { repositories: 3, named: 3, scans: 2, versions: 1, findings: 3, claims: 8, doubted: 3, answers: 3, records: 1, events: 4 },
  500: { repositories: 6, named: 24, scans: 4, versions: 2, findings: 8, claims: 20, doubted: 8, answers: 3, records: 2, events: 6 },
  2000: { repositories: 6, named: 34, scans: 8, versions: 4, findings: 40, claims: 60, doubted: 22, answers: 8, records: 4, events: 16 }
});
const sized = (count, over = {}) => investigation({ ...SIZES[count], ...over });

/* ---- A finding followed through its scans ---- */

/* A finding that some of its scans have, with a result of each of them, all but the latest replaced by a newer check. */
function findingInvestigation({ scans = 5, isGone = false } = {}) {
  const [nodes, edges] = [[], []], assetId = asset(0), hub = `repository:${assetId}`, id = `finding:${assetId}/f-made-merge`, path = `${API}/assets/${assetId}`;
  const push = (one, kind, label, over) => { nodes.push(node(one, kind, label, { assetId, ...over })); return one; };
  push(hub, 'repository', nameOf(0), { state: 'listed', facts: { access: true, followed: true } });
  const read = Array.from({ length: scans }, (_, nth) => {
    const [sha, scan, at, hasIt] = [commit(700 + nth), `scan:${idOf(0x9d000000, nth)}`, ago(nth * 2 * DAY + 95), isGone ? nth > 1 : nth !== 2];
    const held = evidence('nv_code_scans', scan.slice(5), `${API}/scans/${scan.slice(5)}`);
    push(scan, 'scan', sha, { state: 'succeeded', at, facts: { commit: sha, coverage: 'complete', findingCount: hasIt ? 4 : 3, hasIt, trigger: nth % 2 ? 'push' : 'person' } });
    push(`revision:${assetId}/${sha}`, 'revision', sha);
    edges.push(edge('scanned_by', hub, scan, held, { at }), edge('read', scan, `revision:${assetId}/${sha}`, held, { at }));
    return { scan, at, hasIt, held };
  });
  const first = read.at(-1), last = read.find(one => one.hasIt);
  push(id, 'finding', 'An object is merged with keys from the request', { state: isGone ? 'no_longer_found' : 'open', severity: 'critical', at: first.at, until: isGone ? read[1].at : null, facts: {
    ruleId: 'made.code.merge', category: 'code', verdict: 'confirmed', path: 'src/settings/merge.ts', line: 27, evidenceKind: 'traced', cwe: 'CWE-1321', entry: 'POST /settings (guarded)', why: 'The body of the request is merged into the settings with every key that it names.',
    fix: 'Copy only the keys that the settings have.', ...(isGone ? { lastSeen: last.at } : { trend: 'unchanged', occurrences: read.filter(one => one.hasIt).length })
  } });
  const held = evidence('nv_code_scan_findings', `${last.scan.slice(5)}/f-made-merge`, last.held.path);
  read.filter(one => one.hasIt).forEach(one => edges.push(edge('found', one.scan, id, evidence('nv_code_scan_findings', `${one.scan.slice(5)}/f-made-merge`, one.held.path), { at: one.at })));
  let before = id;
  [['src/routes/settings.ts', 18, 'entrypoint', 'the body of the request is read'], ['src/settings/service.ts', 41, 'propagation', 'passed on unchanged'], ['src/settings/merge.ts', 27, 'sink', 'merged key by key']].forEach(([file, line, role, note], nth) => {
    const place = push(`place:${assetId}/f-made-merge/${nth}`, 'place', `${file}:${line}`, { at: last.at, facts: { path: file, line, role, note, commit: commit(700) } });
    edges.push(edge(nth ? 'then' : 'shown_by', before, place, held, { at: last.at }));
    before = place;
  });
  [['open', 700, null, 'The route is open to customers after all.'], ['accepted_risk', 3 * DAY, 700, 'Only the support team can call this route.']].forEach(([state, from, to, reason], nth) => {
    const [decision, event, at] = [`decision:${idOf(0xdec00000, nth)}`, `event:${idOf(0xe1000000, nth)}`, ago(from)];
    push(decision, 'decision', state, { state, at, until: to === null ? null : ago(to), facts: { reason, byYou: true, ...(state === 'accepted_risk' && { expiresAt: ago(-30 * DAY) }) } });
    edges.push(edge('decided', id, decision, evidence('nv_code_finding_decisions', decision.slice(9), `${path}/findings/f-made-merge/decisions`), { at, until: to === null ? null : ago(to) }));
    push(event, 'event', `triage:${state}`, { state: 'record', at, facts: { actor: 'you', stage: 'triage', reason: state } });
    const audit = evidence('nv_asset_audit', event.slice(6), '/api/assets/v1/activity');
    edges.push(edge('about', event, hub, audit, { at }), edge('recorded_with', event, decision, audit, { at, basis: 'inferred', rule: 'The first record in the activity that says the same was decided of this finding, within five seconds of the decision.' }));
  });
  read.forEach((one, nth) => SCANNED.forEach(([key, label, scope], which) => {
    const claim = `claim:${idOf(0xc2a00000 + which, nth)}`, isOver = nth > 0, at = ago(nth * 2 * DAY + 94);
    push(claim, 'claim', label, { state: isOver ? 'replaced' : 'current', at, until: isOver ? read[nth - 1].at : null, facts: { key, scope, outcome: which === 2 && one.hasIt ? 'fail' : 'pass', engine: 'uranus', engineVersion: '3.0.0', observedAt: one.at, freshUntil: ago(-28 * DAY), stated: false } });
    const own = evidence('nv_assurance_claims', claim.slice(6), `${path}/assurance`);
    edges.push(edge('claimed', hub, claim, own, { at, until: isOver ? read[nth - 1].at : null }), edge('made_from', claim, one.scan, own, { at }));
  }));
  return { schema: 'nv.investigation/1', view: 'code_security', root: id, asOf: AS_OF, nodes, edges, limits: [{ part: 'results', read: scans, cap: 21, truncated: false }, { part: 'decisions', read: 2, cap: 50, truncated: false }, { part: 'claims', read: scans * 3, cap: 60, truncated: false }], unknown: [{ part: 'deployed', reason: 'no_collector', assetId: null }] };
}

/* ---- An earlier result followed ---- */

/* A result that a record states, put in doubt by an advisory, checked again and replaced by a newer check, with what each answer rests on. */
function claimInvestigation() {
  const assetId = asset(0), hub = `repository:${assetId}`, path = `${API}/assets/${assetId}/assurance`, advisory = `advisory:${ADVISORY}`;
  const [root, older, gate] = [`claim:${idOf(0xc3a00000, 1)}`, `claim:${idOf(0xc3a00000, 2)}`, `record:${idOf(0x4ec10000, 1)}`], part = `part:${gate.slice(7)}/installed/npm/lodash`;
  const facts = { key: 'server.tests', scope: '464 programs, on both versions of the database.', outcome: 'pass', engine: 'release gate', engineVersion: '24', freshUntil: ago(-26 * DAY), stated: true, restsOn: 'lodash 4.17.20 (installed)' };
  const own = key => evidence('nv_assurance_claims', key.slice(6), path), change = nth => evidence('nv_assurance_changes', `${root.slice(6)}/${nth}`, path);
  const [made, doubted, asked] = [ago(5 * DAY), ago(3 * DAY + 44), ago(2 * DAY)];
  const nodes = [
    node(hub, 'repository', nameOf(0), { state: 'listed', assetId, facts: { access: true, followed: true } }),
    node(root, 'claim', RECORDED[0], { state: 'stale', at: made, assetId, facts: { ...facts, observedAt: made, since: doubted } }),
    node(older, 'claim', RECORDED[0], { state: 'replaced', at: ago(19 * DAY), until: made, assetId, facts: { ...facts, observedAt: ago(19 * DAY) } }),
    node(gate, 'record', 'Release gate', { at: made, assetId, facts: { digest: commit(9100) + commit(9101).slice(0, 24), policy: 'release-gate 1', artifact: `sha256:${commit(9102)}${commit(9103).slice(0, 24)}`, byYou: true } }),
    node(part, 'part', 'lodash@4.17.20', { at: made, assetId, facts: { layer: 'installed', ecosystem: 'npm', name: 'lodash', version: '4.17.20', foundIn: 'npm ls in the image' } }),
    node(advisory, 'advisory', ADVISORY, { state: 'in_feed', severity: 'high', facts: { aliases: 'CVE-2026-0000020', modified: ago(2 * DAY), summary: 'Keys of a merged object can reach the prototype of every object', toldSince: ago(3 * DAY + 47) } }),
    ...[['current', made, doubted, null], ['stale', doubted, asked, 'advisory_affects'], ['requalifying', asked, ago(DAY), 'advisory_affects'], ['stale', ago(DAY), null, 'advisory_affects revision_moved']].map(([state, at, until, because], nth) => node(`standing:${root.slice(6)}/${nth + 1}`, 'standing', state, {
      state, at, until, assetId, facts: { claim: RECORDED[0], outcome: 'pass', seq: nth + 1, ...(because && { because }) } })),
    node(`event:${idOf(0xe2000000, 1)}`, 'event', 'assurance:claims_changed', { state: 'record', at: doubted, assetId, facts: { actor: 'service', stage: 'assurance', reason: 'claims_changed', changed: 3, recalled: 3, restored: 0 } })
  ];
  const answer = nth => `standing:${root.slice(6)}/${nth}`, event = `event:${idOf(0xe2000000, 1)}`, audit = evidence('nv_asset_audit', event.slice(6), '/api/assets/v1/activity');
  const edges = [
    edge('claimed', hub, root, own(root), { at: made }), edge('claimed', hub, older, own(older), { at: ago(19 * DAY), until: made }), edge('replaced_by', older, root, evidence('nv_assurance_standings', older.slice(6), path), { at: made }), edge('made_from', root, gate, own(root), { at: made }),
    edge('part_of', part, gate, evidence('nv_assurance_components', `${gate.slice(7)}/installed/npm/lodash`, path), { at: made }), edge('rests_on', root, part, evidence('nv_assurance_needs', `${root.slice(6)}/installed/npm/lodash`, path), { at: made }),
    { ...edge('names', advisory, part, change(2), { at: doubted }), id: `names:${advisory}>${part}@2` },
    edge('became', root, answer(1), change(1), { at: made, until: doubted }), edge('followed_by', answer(1), answer(2), change(2), { at: doubted, until: asked }), edge('followed_by', answer(2), answer(3), change(3), { at: asked, until: ago(DAY) }), edge('followed_by', answer(3), answer(4), change(4), { at: ago(DAY) }),
    ...[2, 3, 4].map(nth => edge('because', answer(nth), advisory, change(nth), { at: nodes.find(one => one.id === answer(nth)).at, until: nodes.find(one => one.id === answer(nth)).until })),
    edge('about', event, hub, audit, { at: doubted }), edge('recorded_with', event, answer(2), audit, { at: doubted, basis: 'inferred', rule: 'The first record of such a change in this repository\'s activity, within five seconds of when it was written.' })
  ];
  return { schema: 'nv.investigation/1', view: 'code_security', root, asOf: AS_OF, nodes, edges, limits: [{ part: 'standings', read: 4, cap: 20, truncated: false }], unknown: [{ part: 'advisory', reason: 'as_told_last', assetId: null }, { part: 'deployed', reason: 'no_collector', assetId: null }] };
}

/* ---- The hub: nv.relationships/1 of one repository, and a list of many ---- */

const PACKAGES = ['lodash@4.17.20', 'minimist@1.2.0', 'left-pad@1.0.0', 'express@4.18.2', 'qs@6.11.0', 'ws@8.13.0', 'semver@7.5.1', 'axios@1.4.0', 'react@19.3.0', 'pg@8.22.0'];
function relationships(nth, { scans = 3, findings = 6, packages = 12, advisories = 3, events = 8, decisions = 2 } = {}) {
  const [nodes, edges] = [[], []], assetId = asset(nth), hub = `repository:${assetId}`, connection = 'connection:0f5c2a40-1a0b-4c2e-8f3d-0c5b6a7e8f01';
  const push = (id, kind, label, over) => { nodes.push({ id, kind, label, state: null, severity: null, at: null, facts: {}, ...over }); return id; };
  const join = (relation, source, target, record, key, path, over = {}) => edges.push({ id: `${relation}:${source}>${target}`, source, target, relation, basis: 'observed', evidence: { record, key, path }, rule: null, at: null, ...over });
  push(hub, 'repository', nameOf(nth), { state: 'repository:listed', at: ago(9 * DAY), facts: { authority: 'verified', defaultBranch: 'main', presence: 'listed', private: true, provider: 'github' } });
  push(connection, 'connection', OWNER, { state: 'connection:verified', at: ago(120), facts: { provider: 'github', reason: 'verified' } });
  join('lists', connection, hub, 'nv_asset_grants', idOf(0x90000000, nth), '/api/assets/v1/overview', { basis: 'verified', at: ago(120) });
  const held = Array.from({ length: scans }, (_, one) => {
    const [id, sha, at, isFailed] = [idOf(0x50000000 + nth, one), commit(300 + nth * 40 + one), ago(one * 2 * DAY + 65), one % 4 === 1];
    const scan = push(`scan:${id}`, 'scan', sha, { state: isFailed ? 'scan:failed' : 'scan:succeeded', at, facts: { attempts: 1, commit: sha, coverage: 'complete', findingCount: isFailed ? 0 : findings, finishedAt: at, reason: isFailed ? 'source_unavailable' : 'published', stage: 'finished' } });
    const revision = push(`revision:${assetId}/${sha}`, 'revision', sha);
    join('scanned_by', hub, scan, 'nv_code_scans', id, `${API}/scans/${id}`, { at });
    join('read', scan, revision, 'nv_code_scans', id, `${API}/scans/${id}`, { at });
    return { scan, id, at };
  });
  const [latest] = held;
  const files = new Set(), found = [];
  for (let one = 0; one < findings; one += 1) {
    const [title, severity, category, file, line] = FOUND[one % FOUND.length], path = one < FOUND.length ? file : `src/part${one % 40}/${file.split('/').at(-1)}`;
    const id = push(`finding:${assetId}/f-hub-${one}`, 'finding', one < FOUND.length ? title : `${title} (${one + 1})`, { state: one % 6 === 4 ? 'finding:accepted_risk' : 'finding:open', severity, at: latest.at, facts: { ruleId: `made.${category}.${one % 9}`, category, verdict: one % 2 ? 'needs-validation' : 'confirmed', path, line: line + one } });
    const place = `file:${assetId}/${commit(300 + nth * 40)}/${path}`;
    if (!files.has(place)) { files.add(place); push(place, 'file', path); }
    join('found', latest.scan, id, 'nv_code_scan_findings', `${latest.id}/f-hub-${one}`, `${API}/scans/${latest.id}`, { at: latest.at });
    join('names', id, place, 'nv_code_scan_findings', `${latest.id}/f-hub-${one}`, `${API}/scans/${latest.id}`, { at: latest.at });
    found.push(id);
  }
  found.slice(0, decisions).forEach((id, one) => {
    const decision = push(`decision:${idOf(0xd0000000 + nth, one)}`, 'decision', 'accepted_risk', { at: ago(DAY + one), facts: { disposition: 'accepted_risk', expiresAt: ago(-20 * DAY), lapsed: false, reason: 'Only the support team can call this route.' } });
    join('decided', id, decision, 'nv_code_finding_decisions', decision.slice(9), `${API}/assets/${assetId}/findings/f-hub-${one}/decisions`, { at: ago(DAY + one) });
  });
  for (let one = 0; one < packages; one += 1) {
    const base = PACKAGES[one % PACKAGES.length], label = one < PACKAGES.length ? base : `${base.split('@')[0]}-${one}@${base.split('@')[1]}`, [name, version] = label.split('@');
    const id = push(`package:${latest.id}/${one}`, 'package', label, { facts: { dev: one % 5 === 4, direct: one % 3 === 0, ecosystem: 'npm', manifest: 'package-lock.json', name, purl: `pkg:npm/${label}`, source: 'lock', version } });
    join('listed', latest.scan, id, 'nv_code_scan_components', `${latest.id}/${one}`, `${API}/assets/${assetId}/dependencies`);
    if (one < advisories) {
      const advisory = push(`advisory:${latest.id}/GHSA-made-00${10 + one}`, 'advisory', `GHSA-made-00${10 + one}`, { facts: { source: 'osv' } });
      join('matches', id, advisory, 'nv_code_scan_lookups', `${latest.id}/${one}`, `${API}/assets/${assetId}/dependencies`);
    }
  }
  for (let one = 0; one < events; one += 1) {
    const [scan, at] = [held[one % held.length], ago(one * 190 + 60)];
    const id = push(`event:${idOf(0xe3000000 + nth, one)}`, 'event', 'scan:published', { at, facts: { actor: one % 2 ? 'you' : 'service', decision: 'allow', reason: one % 2 ? 'admitted' : 'published', stage: 'scan' } });
    join('about', id, scan.scan, 'nv_asset_audit', id.slice(6), '/api/assets/v1/activity', { at });
  }
  const bound = (part, read, cap) => ({ part, read, cap, truncated: read >= cap });
  return { schema: 'nv.relationships/1', view: 'code_security', assetId, asOf: AS_OF, nodes, edges, unknown: [{ part: 'finding_packages', reason: 'not_recorded' }], limits: [bound('scans', scans, 20), bound('findings', findings, 500), bound('packages', packages, 500), bound('advisories', advisories, 500), bound('events', events, 200)] };
}
const HUB_SIZES = Object.freeze({
  100: { scans: 4, findings: 20, packages: 40, advisories: 4, events: 12 }, 500: { scans: 12, findings: 120, packages: 200, advisories: 20, events: 60 }, 2000: { scans: 20, findings: 500, packages: 500, advisories: 200, events: 200, decisions: 200 }
});
const hub = count => relationships(0, HUB_SIZES[count]);
/* A workspace's list of so many repositories, as the overview answers it. */
const overview = count => ({
  provider: { name: 'github', app: 'nebulavisory-fixture-app' },
  connections: [{ connectionId: '0f5c2a40-1a0b-4c2e-8f3d-0c5b6a7e8f01', provider: 'github', installationId: 4100001, accountLogin: OWNER, accountKind: 'User', repositorySelection: 'selected', state: 'verified', reason: 'verified', verifiedAt: ago(120), proofFresh: true }],
  repositories: Array.from({ length: count }, (_, nth) => ({ assetId: asset(nth), connectionId: '0f5c2a40-1a0b-4c2e-8f3d-0c5b6a7e8f01', fullName: nameOf(nth), defaultBranch: 'main', private: nth % 3 !== 1, presence: 'listed', selected: nth % 5 !== 4, authorityId: null }))
});

/* ---- Sites, and what was tried of one check ---- */

const CLASSES = ['tls_certificate', 'dns_email_policy', 'security_headers'];
const SHOWN = {
  tls_certificate: { subject: 'CN=www', issuer: 'CN=Fixture CA', notBefore: ago(60 * DAY), notAfter: ago(-9 * DAY), names: ['www'] }, dns_email_policy: { spf: [], dmarc: ['v=DMARC1; p=none'] }, security_headers: { status: 200, headers: { 'x-content-type-options': 'nosniff' } }
};
const RULES = { tls_certificate: [['certificate_expiring', 'medium']], dns_email_policy: [['spf_missing', 'medium'], ['dmarc_monitor_only', 'low']], security_headers: [['csp_missing', 'medium'], ['hsts_missing', 'high'], ['framing_unrestricted', 'low']] };
const siteId = nth => (nth === 0 ? '7d1b2c3d-0000-4000-8000-000000000101' : idOf(0x7d1b2c3d, 0x200 + nth));
const found = (one, rules, observationId, observedAt) => rules.map(([rule, severity]) => ({ findingId: `${one}/${rule}`, observationId, rule, class: one, severity, evidence: rule.replaceAll('_', ' '), observedAt, rulesVersion: 2 }));
/* So many sites, every fourth of them not proven yet, the others read under a policy. */
const sites = count => ({ checks: 'on', sites: Array.from({ length: count }, (_, nth) => {
  const [assetId, isPending] = [siteId(nth), nth % 4 === 3], target = `${['www', 'shop', 'api', 'status', 'mail'][nth % 5]}${nth < 5 ? '' : nth}.example-fixture.com`, at = ago(90 + nth);
  const base = { assetId, kind: 'host', target, epoch: 2, registeredAt: ago(40 * DAY + nth), challenge: null, suspended: false, reads: ['control_proof', ...CLASSES] };
  if (isPending) return { ...base, state: 'pending', verifiedMethod: null, verifiedAt: null, verifiedUntil: null, provenAt: null, policy: null, observations: [], findings: [], unjudged: [], checks: [] };
  const observation = one => idOf(0x9a1b2c3d, nth * 16 + CLASSES.indexOf(one));
  return {
    ...base, state: 'verified', verifiedMethod: 'dns_txt', verifiedAt: ago(DAY), verifiedUntil: ago(-6 * DAY), provenAt: ago(39 * DAY), unjudged: [],
    policy: { policyId: idOf(0x8e1b2c3d, nth), classes: CLASSES, intervalSeconds: 86_400, dailyBudget: 6, approvedAt: ago(38 * DAY), expiresAt: ago(-50 * DAY), expired: false, scheduled: true },
    observations: CLASSES.map(one => ({ observationId: observation(one), class: one, policyId: idOf(0x8e1b2c3d, nth), epoch: 2, observedAt: at, result: SHOWN[one] })),
    findings: CLASSES.flatMap(one => found(one, RULES[one], observation(one), at)),
    checks: CLASSES.map(one => ({ class: one, current: true, reason: null, due: false, nextDue: ago(-DAY), lastAttempt: { observationId: observation(one), state: 'recorded', admittedAt: at, endedAt: at, scheduled: true } }))
  };
}) });
/*
 * The tries of one check of a site, the latest first, `limit` a page: what it shows comes and goes over the weeks, and
 * every sixth try came to nothing, so that whether a finding was there then is not known.
 */
function tries(assetId, one, { count = 24, limit = 50, before = null } = {}) {
  const all = Array.from({ length: count }, (_, nth) => {
    const [admittedAt, isLost] = [ago(90 + nth * DAY), nth % 6 === 4], observationId = idOf(0x9b000000 + CLASSES.indexOf(one), nth);
    const rules = RULES[one].filter((_rule, which) => (nth + which * 5) % 17 < 11);
    return { observationId, class: one, policyId: idOf(0x8e1b2c3d, 0), epoch: 2, state: isLost ? 'unavailable' : 'recorded', admittedAt, endedAt: admittedAt, scheduled: nth % 3 !== 0, result: isLost ? null : SHOWN[one], findings: isLost ? [] : found(one, rules, observationId, admittedAt), unjudged: [] };
  });
  const from = before ? Number(before) : 0;
  return { observations: all.slice(from, from + limit), nextCursor: from + limit < all.length ? String(from + limit) : null };
}

/* ---- Names that nobody chose for a page ---- */

const HOSTILE = Object.freeze({
  markup: '<img src=x onerror="document.title=1"><b>bold</b>', long: `${'a-very-long-name-without-a-break'.repeat(12)}.ts`, backwards: 'src/\u202Egnp.elif\u202C.js', hidden: 'pay\u200Bments\u2066-api\u2069', arabic: 'مشروع-الدفع/ملف.ts', empty: ''
});
/* The same document with the names of its repositories, versions, findings and results made of those above. */
function hostile(document) {
  const words = Object.values(HOSTILE);
  let nth = 0;
  return { ...document, nodes: document.nodes.map(one => (['repository', 'dependency', 'finding', 'claim'].includes(one.kind) ? { ...one, label: words[(nth += 1) % words.length] } : one)) };
}

module.exports = { ADVISORY, AS_OF, HOSTILE, asset, claimInvestigation, findingInvestigation, hostile, hub, investigation, nameOf, overview, relationships, siteId, sites, sized, tries };
