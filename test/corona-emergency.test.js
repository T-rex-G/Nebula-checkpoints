'use strict';

const assert = require('assert');
const { createAccountBoundary } = require('../apps/web/src/features/access/account-boundary.ts');
const { createNeuralActions } = require('../apps/web/src/features/neural/neural-actions.ts');

/* Whether the FREEZE field, as the confirmation dialog drew it, declines autocorrect and autocapitalise. */
function freezeDeclinesKeyboard(effects) {
  const dialog = effects.find(([kind, request]) => kind === 'modal' && request.title === 'Activate Emergency Shield');
  const field = dialog && dialog[1].bodyHTML.match(/<input id="neuralEmergencyConfirm"[^>]*>/);
  return Boolean(field) && ['autocorrect="off"', 'autocapitalize="off"', 'spellcheck="false"'].every(attribute => field[0].includes(attribute));
}

function browser(options = {}) {
  const effects = [];
  const state = {
    work: options.work || { owner: 'incident-owner', repo: 'incident-repo', branch: 'incident-branch' },
    me: { login: 'incident-operator' }, uiEpoch: 0
  };
  const stored = new Map();
  const button = { disabled: false };
  const containment = {
    manifestId: 'incident-id', signature: 'synthetic-signature', signatureValid: true,
    persisted: false, evidence: null,
    manifest: {
      kind: 'nebulaverse-emergency-manifest', owner: 'incident-owner', repo: 'incident-repo',
      refs: [{ name: 'incident-branch', sha: 'a'.repeat(40) }],
      controls: options.controls || { readOnly: true, freezeSync: true, sessionsRevoked: 2, sessionRevocationAvailable: true }
    }
  };
  const sandbox = {
    state,
    reading: { safety: { globalControls: options.globalControls !== false } },
    modal: async input => {
      effects.push(['modal', input]);
      if (/^(Emergency containment active|Containment status needs review)$/.test(input.title) && options.duringReport) options.duringReport(state);
      if (input.title === 'Activate Emergency Shield') {
        if (options.beforeConfirmation) options.beforeConfirmation(state);
        return options.cancelConfirmation !== true;
      }
      return true;
    },
    document: {
      getElementById: id => id === 'neuralEmergencyConfirm' ? { value: options.confirmValue === undefined ? 'FREEZE' : options.confirmValue } : button,
      body: { classList: { toggle: (...args) => effects.push(['class', ...args]) } }
    },
    stepUpApi: async (...args) => {
      effects.push(['contain', ...args]);
      if (options.containmentError) throw options.containmentError;
      if (options.afterContainment) options.afterContainment(state);
      return options.cancelStepUp ? null : options.containment || containment;
    },
    api: async url => { effects.push(['activity', url]); return { commits: [] }; },
    setStream: (...args) => effects.push(['stream', ...args]),
    toast: (...args) => effects.push(['toast', ...args]),
    localStorage: {
      setItem(key, value) {
        if (options.storageError) throw new Error('Browser storage is full');
        stored.set(key, JSON.parse(value));
      },
      removeItem: key => stored.delete(key)
    },
    dlFile: (...args) => {
      if (options.downloadError) throw new Error('Download unavailable');
      effects.push(['download', ...args]);
    },
    location: { reload: () => effects.push(['reload']) },
    discardHeldRepaints() {}, clearActivityFeed() {}, clearPosture() {}, paintUnread() {}, clearCsrfToken() {},
    clearGovernanceState() {}, clearExposureState() {}, clearAuditState() {}, clearSiteScanState() {},
    purgePrivateCaches: async () => {
      effects.push(['purge']);
      if (options.duringPurge) options.duringPurge(state);
    },
    sessionStorage: { clear() {} },
    navigator: { serviceWorker: {} },
    idb: async () => ({
      transaction() {
        const tx = { objectStore: () => ({ clear() {} }) };
        queueMicrotask(() => tx.oncomplete());
        return tx;
      }
    }),
    forgetRepositoryWork() {},
    $: () => null,
    transport: { cache: { clear() {} } }
  };
  /* The shield purges through the workbench's own purge, the account boundary (features/access/account-boundary.ts). */
  const boundary = createAccountBoundary({
    state, discardHeldRepaints: sandbox.discardHeldRepaints, clearActivityFeed: sandbox.clearActivityFeed, clearPosture: sandbox.clearPosture,
    paintUnread: sandbox.paintUnread, clearCsrfToken: sandbox.clearCsrfToken, clearGovernanceState: sandbox.clearGovernanceState,
    clearExposureState: sandbox.clearExposureState, clearAuditState: sandbox.clearAuditState, clearSiteScanState: sandbox.clearSiteScanState,
    forgetRepositoryWork: sandbox.forgetRepositoryWork,
    cacheNames: async () => { await sandbox.purgePrivateCaches(); return []; }, deleteCache: async () => {},
    sessionStorage: () => sandbox.sessionStorage, localStorage: () => sandbox.localStorage, serviceWorker: () => sandbox.navigator.serviceWorker.controller,
    openQueue: () => sandbox.idb(), queueCleared: () => {}, find: selector => sandbox.$(selector), forgetReads: () => sandbox.transport.cache.clear(),
    channel: () => null, writeStorage: () => {}, onStorage: () => {}, marker: () => '', reload: () => {}
  });
  sandbox.purgeLocalData = full => { effects.push(['purgeFull', full]); return boundary.purge(full); };
  /* The shield as the neural map raises it (features/neural/neural-actions.ts), over the page above. */
  const actions = createNeuralActions({
    state, reading: () => sandbox.reading, api: sandbox.api, stepUp: sandbox.stepUpApi, setSafety: async () => {},
    modal: sandbox.modal, toast: sandbox.toast, find: id => sandbox.document.getElementById(id),
    mark: (name, on) => sandbox.document.body.classList.toggle(name, on), storage: () => sandbox.localStorage,
    download: sandbox.dlFile, purge: sandbox.purgeLocalData, reload: sandbox.location.reload,
    now: () => Date.now(), iso: () => new Date().toISOString(), load: async () => {}, closeLiveStream: () => {},
    setStream: sandbox.setStream, openFile: () => {}, switchTab: () => {}, securityScan: () => {}, recovery: () => {},
    safeguards: () => {}, stageExpanded: () => false, collapseStage: () => {}, explain: () => {}, open: () => {}
  });
  return { run: () => actions.emergencyShield(), state, effects, stored, button };
}

(async () => {
  const hosted = browser({ globalControls: false });
  await hosted.run();
  assert(!hosted.effects.some(([kind]) => ['modal', 'contain', 'activity', 'purge'].includes(kind)),
    'hosted alpha must refuse identity-wide containment before confirmation or side effects');
  assert(hosted.effects.some(([kind, message]) => kind === 'toast' && message.includes('Safeguards')));

  const success = browser();
  await success.run();
  assert.strictEqual(success.state.work, null, 'the real privacy purge must clear the open repository');
  assert.strictEqual(success.state.me, null, 'the incident response must not resurrect the purged identity');
  assert.strictEqual(success.state.uiEpoch, 1);
  assert(!success.effects.some(([kind]) => kind === 'toast'), 'successful containment must not be reported as failure');
  const incident = success.stored.get('nv_incident_incident-owner/incident-repo');
  assert.strictEqual(incident.repository, 'incident-owner/incident-repo');
  assert.strictEqual(incident.branch, 'incident-branch');
  assert.strictEqual(incident.manifestId, 'incident-id');
  assert.strictEqual(incident.snapshot.owner, 'incident-owner');
  assert(success.effects.some(([kind, filename]) => kind === 'download' && filename.startsWith('nebulavisory-emergency-incident-owner-incident-repo-')));
  assert(success.effects.some(([kind, dialog]) => kind === 'modal' && dialog.title === 'Emergency containment active') && freezeDeclinesKeyboard(success.effects),
    'containment is said once done, and FREEZE, typed exactly, is asked in a field that declines what a phone keyboard would correct or capitalise');
  assert(success.effects.some(([kind]) => kind === 'reload'), 'reload reconstructs the current authorized session after the purge');
  assert.deepStrictEqual(success.effects.filter(([kind]) => kind === 'contain').map(([, action, , url]) => [action, url]),
    [['sessions.revoke-others', '/api/repo/incident-owner/incident-repo/emergency-manifest']],
    'the signed containment transaction is asked once, through step-up for revoking the other sessions');
  assert(!success.effects.some(([kind, url]) => kind === 'activity' && /emergency-manifest/.test(url)), 'the containment never bypasses step-up');
  assert.strictEqual(success.button.disabled, false);

  const switchedRepo = browser({ beforeConfirmation(state) {
    state.work = { owner: 'later-owner', repo: 'later-repo', branch: 'later-branch' };
  } });
  await switchedRepo.run();
  const request = switchedRepo.effects.find(([kind]) => kind === 'contain');
  assert.strictEqual(request[3], '/api/repo/incident-owner/incident-repo/emergency-manifest');
  assert.strictEqual(switchedRepo.stored.get('nv_incident_incident-owner/incident-repo').branch, 'incident-branch');
  assert(!switchedRepo.stored.has('nv_incident_later-owner/later-repo'));

  for (const phase of ['beforeConfirmation', 'afterContainment', 'duringPurge']) {
    const changed = browser({ [phase](state) { state.uiEpoch++; } });
    await changed.run();
    assert.strictEqual(changed.stored.size, 0, `${phase}: never persist an old identity's incident after an account boundary`);
    assert(!changed.effects.some(([kind]) => ['download', 'reload'].includes(kind)), `${phase}: never deliver a stale incident to the next session`);
  }

  /* The page is marked while containment holds, the purge keeps the sign-in, and the evidence is said to be kept and handed over when it was. */
  assert.deepStrictEqual(success.effects.filter(([kind]) => kind === 'class'), [['class', 'neural-emergency-active', true]]);
  assert.deepStrictEqual(success.effects.filter(([kind]) => kind === 'purgeFull').map(([, full]) => full), [false]);
  const kept = success.stored.get('nv_snap_incident-owner/incident-repo');
  assert(kept && kept.owner === 'incident-owner' && kept.refs.length === 1, 'the containment snapshot is kept for its repository');
  const said = success.effects.filter(([kind]) => kind === 'modal').at(-1)[1].bodyHTML;
  assert(said.includes('saved in this browser') && !said.includes('not saved') && said.includes('download requested'));

  /* FREEZE, in any case and with spaces around it, confirms; anything else asks nothing. */
  for (const value of [' freeze ', 'Freeze']) {
    const typed = browser({ confirmValue: value });
    await typed.run();
    assert(typed.effects.some(([kind]) => kind === 'contain'), `${JSON.stringify(value)} confirms`);
  }
  for (const value of ['FREEZ', 'freeze it', '']) {
    const wrong = browser({ confirmValue: value });
    await wrong.run();
    assert(!wrong.effects.some(([kind]) => ['contain', 'activity'].includes(kind)), `${JSON.stringify(value)} asks nothing`);
    assert(wrong.effects.some(([kind, message]) => kind === 'toast' && message === 'Emergency confirmation did not match'));
  }

  /* Another repository or account opened during the dialog: nothing is asked. During the containment: nothing is purged. */
  const movedInDialog = browser({ beforeConfirmation(state) { state.uiEpoch++; } });
  await movedInDialog.run();
  assert(!movedInDialog.effects.some(([kind]) => ['contain', 'activity'].includes(kind)));
  const movedInContainment = browser({ afterContainment(state) { state.uiEpoch++; } });
  await movedInContainment.run();
  assert(!movedInContainment.effects.some(([kind]) => ['purge', 'purgeFull'].includes(kind)));
  /* Or while its report is read: the session is not reloaded into the one opened since. */
  const movedInReport = browser({ duringReport(state) { state.uiEpoch++; } });
  await movedInReport.run();
  assert(movedInReport.stored.size > 0 && !movedInReport.effects.some(([kind]) => kind === 'reload'));

  /* One control confirmed is not containment, and the page is not marked as contained. */
  const partial = browser({ controls: { readOnly: true, freezeSync: false, sessionRevocationAvailable: false } });
  await partial.run();
  assert.strictEqual(partial.effects.filter(([kind]) => kind === 'modal').at(-1)[1].title, 'Containment status needs review');
  assert.deepStrictEqual(partial.effects.filter(([kind]) => kind === 'class'), [['class', 'neural-emergency-active', false]]);

  /* A repository's name is shown as text. */
  const named = browser({ work: { owner: '<b>o</b>', repo: 'r', branch: 'main' } });
  await named.run();
  const asked = named.effects.find(([kind]) => kind === 'modal')[1].bodyHTML;
  assert(asked.includes('&lt;b&gt;o&lt;/b&gt;/r') && !asked.includes('<b>o</b>'));

  for (const flag of ['cancelConfirmation', 'cancelStepUp']) {
    const cancelled = browser({ [flag]: true });
    await cancelled.run();
    assert(cancelled.state.work, 'cancelling must not purge repository state');
    assert(!cancelled.effects.some(([kind]) => ['purge', 'download', 'reload'].includes(kind)));
    assert(!cancelled.effects.some(([kind]) => kind === 'toast'), 'a cancellation is not reported as a failure');
    if (flag === 'cancelStepUp') assert(cancelled.effects.some(([kind, label]) => kind === 'stream' && label === 'AUTHORIZATION CANCELLED'));
  }

  const unavailableDelivery = browser({ storageError: true, downloadError: true });
  await unavailableDelivery.run();
  const deliveryDialog = unavailableDelivery.effects.filter(([kind]) => kind === 'modal').at(-1)[1];
  assert.strictEqual(deliveryDialog.title, 'Emergency containment active');
  assert(deliveryDialog.bodyHTML.includes('not saved in this browser'));
  assert(deliveryDialog.bodyHTML.includes('download unavailable'));
  assert(!unavailableDelivery.effects.some(([kind]) => kind === 'toast'), 'a local evidence delivery failure must not claim server controls failed');

  const interrupted = browser({ containmentError: new Error('Response lost after safety save') });
  await interrupted.run();
  const notice = interrupted.effects.find(([kind]) => kind === 'toast')[1];
  assert(notice.includes('completion could not be confirmed'));
  assert(notice.includes('Controls may already be active'));
  assert(interrupted.state.work, 'an unconfirmed response must preserve recovery context');
  assert.strictEqual(interrupted.button.disabled, false);

  console.log('Corona emergency containment regressions passed');
})().catch(error => { console.error(error); process.exitCode = 1; });
