/*
 * What the neural map does to the repository it shows, and for it: the
 * read-only switch, a recovery snapshot captured and its impact previewed,
 * every other session revoked, the Emergency Shield, the verified live
 * events connected or let go of, and what a node's card offers.
 *
 * Each asks the server through the workbench's own calls; none draws the
 * map. What the map holds is read when it is needed, and the map is read
 * again once an action has changed what it shows.
 *
 * The Emergency Shield is bound to the repository it was raised for. The
 * workbench's epoch moves when the reader opens another repository or the
 * account changes, and the privacy purge the shield runs moves it once more;
 * a step that finds it anywhere else stops, so a containment never reports
 * on, or reloads into, a repository or an identity it was not raised for.
 */

import type { ModalRequest } from '../../components/modal.ts';
import { PRODUCT_NAME, PRODUCT_SLUG } from '../../../../../packages/contracts/src/product.ts';

export interface NeuralWork { readonly owner: string; readonly repo: string; readonly branch?: string }

/* The workbench state the actions read: the repository open and the epoch of what is shown. */
export interface NeuralWorkbench { readonly work: NeuralWork | null; readonly uiEpoch: number }

/* What the map read, as far as its actions need it. */
export interface NeuralReading {
  readonly safety?: { readonly readOnly?: boolean; readonly globalControls?: boolean; readonly recordsHeld?: boolean } | null;
  readonly live?: { readonly available?: boolean; readonly connected?: boolean; readonly reason?: string } | null;
  readonly signedSnapshots?: { readonly snapshots?: readonly { readonly snapshot?: unknown }[] } | null;
  readonly storedSnapshot?: unknown;
}

/* What a node's card asks for (features/neural/graph-card.ts says which a node offers). */
export interface CardRequest { readonly action: string; readonly path?: string; readonly branch?: string; readonly url?: string }

interface Snapshot { readonly refs: readonly unknown[]; readonly manifest?: { readonly branch?: string; readonly truncated?: boolean; readonly files?: readonly unknown[] } | null }
interface Revoked { readonly available?: boolean; readonly revoked?: unknown; readonly login?: string; readonly cancelled?: boolean; readonly error?: string }
interface StorageLike { setItem(key: string, value: string): void }
interface Field { readonly value: string }
interface Toggle { disabled: boolean }
interface BranchSelect { value: string; readonly options: ArrayLike<{ readonly value: string }>; dispatchEvent(event: Event): boolean }

export interface NeuralActionsDeps {
  readonly state: NeuralWorkbench;
  /* What the map read last, or nothing yet. */
  readonly reading: () => NeuralReading | null;
  readonly api: (path: string, init?: { method?: string; body?: unknown }) => Promise<unknown>;
  readonly stepUp: (action: string, scope: object, path: string, init: { method: string; body: unknown }, label: string) => Promise<unknown>;
  readonly setSafety: (patch: { readOnly: boolean }) => Promise<unknown>;
  readonly modal: (request: ModalRequest) => Promise<boolean>;
  readonly toast: (message: string, kind?: string) => void;
  readonly find: (id: string) => unknown;
  /* The page's body classes: the shield marks the page while containment holds. */
  readonly mark: (name: string, on: boolean) => void;
  readonly storage: () => StorageLike;
  readonly download: (name: string, text: string, type: string) => void;
  /* The workbench's privacy purge: full, or keeping the sign-in. */
  readonly purge: (full: boolean) => Promise<unknown>;
  readonly reload: () => void;
  readonly now: () => number;
  readonly iso: () => string;
  /* The map read again; the live stream let go of; the stream's label. */
  readonly load: (force: boolean) => Promise<unknown> | unknown;
  readonly closeLiveStream: () => void;
  readonly setStream: (label: string, live: boolean) => void;
  /* Where a card's actions lead. */
  readonly openFile: (path: string | undefined) => void;
  readonly switchTab: (tab: string) => void;
  readonly securityScan: () => void;
  readonly recovery: () => void;
  readonly safeguards: () => void;
  readonly stageExpanded: () => boolean;
  readonly collapseStage: () => void;
  readonly explain: () => unknown;
  readonly open: (url: string) => void;
}

export interface NeuralActions {
  toggleReadOnly(): Promise<void>;
  previewRecovery(): Promise<void>;
  captureSnapshot(silent: boolean): Promise<Snapshot | null>;
  revokeOtherSessions(showResult: boolean): Promise<Revoked>;
  emergencyShield(): Promise<void>;
  liveConnection(): Promise<unknown>;
  cardAction(request: CardRequest): Promise<void>;
  switchBranch(name: string | undefined): void;
}

/* Text as it may stand in markup. */
export function markup(value: unknown): string {
  return String(value == null ? '' : value).replace(/[&<>'"]/g, ch => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', "'": '&#39;', '"': '&quot;' } as Record<string, string>)[ch] as string);
}

/* A count from a server response, as it may appear in markup: a number, whatever the response held. */
export function count(value: unknown): number {
  const n = Number(value);
  return Number.isFinite(n) ? Math.round(n) : 0;
}

/* What went wrong, in the words the error carries. */
function said(error: unknown): string {
  return (error as { message?: string } | null | undefined)?.message as string;
}

export function createNeuralActions(deps: NeuralActionsDeps): NeuralActions {
  const { state } = deps;
  function workPath(): string {
    const w = state.work;
    return w ? `${encodeURIComponent(w.owner)}/${encodeURIComponent(w.repo)}` : '';
  }

  async function toggleReadOnly(): Promise<void> {
    const reading = deps.reading();
    if (!reading) return;
    const next = !(reading.safety as { readOnly?: boolean }).readOnly;
    try {
      await deps.setSafety({ readOnly: next });
      deps.toast(next ? 'Read-only containment enabled' : 'Read-only mode disabled', 'ok');
      await deps.load(true);
    } catch (error) { deps.toast(said(error), 'err'); }
  }

  async function previewRecovery(): Promise<void> {
    const reading = deps.reading();
    const signed = reading && reading.signedSnapshots && reading.signedSnapshots.snapshots && reading.signedSnapshots.snapshots[0];
    const snapshot = signed && signed.snapshot || (reading && reading.storedSnapshot);
    if (!snapshot) { deps.toast('Capture a recovery snapshot first', 'err'); return; }
    try {
      const preview = await deps.api(`/api/repo/${workPath()}/restore-preview`, { method: 'POST', body: { snapshot } }) as { counts?: Record<string, unknown>; warnings?: readonly unknown[] };
      const c = preview.counts || {};
      await deps.modal({
        title: 'Recovery impact preview', okText: 'Close',
        bodyHTML: `<div class="neural-report-banner"><b>No repository changes were made.</b><p>${count(c.refsToMove)} branch(es) would move, ${count(c.refsToRecreate)} would be recreated and ${count(c.newerRefsPreserved)} newer branch(es) would be preserved.</p></div>
          <p class="hint">Files changed since the snapshot: ${count(c.filesModified)} modified, ${count(c.filesToRestore)} missing from the current tree, ${count(c.newerFilesPreserved)} newer file(s) preserved.</p>
          ${(preview.warnings || []).map(warning => `<p class="hint">\u26a0 ${markup(warning)}</p>`).join('')}`
      });
    } catch (error) { deps.toast(said(error), 'err'); }
  }

  async function captureSnapshot(silent: boolean): Promise<Snapshot | null> {
    const work = state.work;
    if (!work) return null;
    try {
      if (!silent) deps.toast('Capturing branch refs and repository manifest\u2026', 'ok');
      let signed: { snapshot?: Snapshot } | null = null;
      try { signed = await deps.api(`/api/repo/${workPath()}/signed-snapshot`, { method: 'POST', body: { manifest: true } }) as { snapshot?: Snapshot }; } catch { /* unsigned below */ }
      const snap = signed && signed.snapshot ? signed.snapshot : await deps.api(`/api/repo/${workPath()}/refs-snapshot?manifest=1`) as Snapshot;
      const storageKey = `nv_snap_${work.owner}/${work.repo}`;
      try {
        deps.storage().setItem(storageKey, JSON.stringify(snap));
      } catch {
        const compact = { ...snap, manifest: snap.manifest ? { branch: snap.manifest.branch, truncated: snap.manifest.truncated, fileCount: (snap.manifest.files || []).length } : null };
        try { deps.storage().setItem(storageKey, JSON.stringify(compact)); } catch { /* kept nowhere */ }
      }
      if (!silent) deps.toast(`${snap.refs.length} refs captured${signed ? ' and cryptographically signed' : ''} for recovery`, 'ok');
      return snap;
    } catch (error) { if (!silent) deps.toast(said(error), 'err'); throw error; }
  }

  async function revokeOtherSessions(showResult: boolean): Promise<Revoked> {
    try {
      const out = await deps.stepUp('sessions.revoke-others', {}, '/api/security/revoke-others', {
        method: 'POST', body: { confirm: true }
      }, 'Revoke every other active session') as Revoked | null;
      if (!out) return { available: false, revoked: 0, cancelled: true };
      if (showResult) await deps.modal({ title: 'Session containment', okText: 'Done', bodyHTML: `<p class="hint">${out.available ? `<b>${count(out.revoked)}</b> other session(s) revoked for <span class="mono">${markup(out.login || '')}</span>.` : `Session inventory is unavailable because this deployment is using cookie-only sessions. Connect Neon to enable cross-device revocation.`}</p>` });
      return out;
    } catch (error) { if (showResult) deps.toast(said(error), 'err'); return { available: false, revoked: 0, error: said(error) }; }
  }

  async function emergencyShield(): Promise<void> {
    const work = state.work;
    if (!work) return;
    if (deps.reading()?.safety?.recordsHeld === true) {
      deps.toast('Changes are already off: records kept earlier under this account\u2019s name are held for review.', 'err');
      return;
    }
    if (deps.reading()?.safety?.globalControls === false) {
      deps.toast('Identity-wide Emergency Shield is unavailable in hosted alpha. Use repository Safeguards and session revocation.', 'err');
      return;
    }
    const operation = Object.freeze({
      owner: work.owner, repo: work.repo, branch: work.branch,
      path: workPath(), epoch: state.uiEpoch
    });
    const repository = `${operation.owner}/${operation.repo}`;
    const ok = await deps.modal({
      title: 'Activate Emergency Shield', danger: true, okText: 'Contain incident',
      bodyHTML: `<div class="neural-report-banner"><b>Activate containment for ${markup(repository)}.</b><p>${PRODUCT_NAME} captures repository references and a file manifest, enables read-only mode, freezes synchronization, revokes other database-backed sessions and records tamper-evident evidence. These steps can complete separately; an interrupted request may leave controls active.</p></div>
        <label class="field-label" for="neuralEmergencyConfirm">Type <span class="mono">FREEZE</span> to confirm</label><input id="neuralEmergencyConfirm" type="text" autocomplete="off" autocapitalize="off" autocorrect="off" spellcheck="false" placeholder="FREEZE">
        <p class="hint">This is a Recovery Snapshot Lite and incident manifest. It is not a complete off-platform mirror of Git and LFS objects.</p>`
    });
    if (!ok || state.uiEpoch !== operation.epoch) return;
    const confirm = deps.find('neuralEmergencyConfirm') as Field | null;
    if (!confirm || confirm.value.trim().toUpperCase() !== 'FREEZE') { deps.toast('Emergency confirmation did not match', 'err'); return; }
    const button = deps.find('neuralEmergencyBtn') as Toggle | null; if (button) button.disabled = true;
    deps.setStream('CONTAINING INCIDENT', false);
    let confirmed = false;
    try {
      const [containment, activityResult] = await Promise.all([
        deps.stepUp('sessions.revoke-others', {}, `/api/repo/${operation.path}/emergency-manifest`, {
          method: 'POST', body: { confirm: 'FREEZE' }
        }, 'Activate Emergency Shield and revoke other sessions') as Promise<Containment | null>,
        deps.api(`/api/repo/${operation.path}/activity?days=30`).catch((error: unknown) => ({ error: said(error) }))
      ]);
      if (state.uiEpoch !== operation.epoch) return;
      if (!containment) {
        deps.setStream('AUTHORIZATION CANCELLED', false);
        return;
      }
      confirmed = true;
      const manifest = containment.manifest || {};
      /* The privacy purge clears the repository open and the identity shown. The
         incident stays bound to its own repository, and the cleared identity is
         never restored from a response that may predate an account change. */
      let purgeFailed = false;
      try { await deps.purge(false); } catch { purgeFailed = true; }
      const epochAfterPurge = operation.epoch + 1;
      if (state.uiEpoch !== epochAfterPurge) return;
      const report = {
        kind: 'nebulaverse-emergency-containment-report', version: 2, generatedAt: deps.iso(),
        repository, branch: operation.branch,
        manifestId: containment.manifestId || '', signature: containment.signature || '',
        persisted: !!containment.persisted, evidence: containment.evidence || null,
        controls: manifest.controls || {}, snapshot: manifest, activity: activityResult
      };
      let stored = false;
      try {
        deps.storage().setItem(`nv_incident_${repository}`, JSON.stringify(report));
        deps.storage().setItem(`nv_snap_${repository}`, JSON.stringify(manifest));
        stored = true;
      } catch {
        const compact = { ...report, snapshot: { ...manifest, manifest: manifest.manifest ? { branch: manifest.manifest.branch, fileCount: (manifest.manifest.files || []).length, truncated: !!manifest.manifest.truncated } : null } };
        try { deps.storage().setItem(`nv_incident_${repository}`, JSON.stringify(compact)); } catch { /* kept nowhere */ }
      }
      let downloaded = false;
      try {
        deps.download(`${PRODUCT_SLUG}-emergency-${operation.owner}-${operation.repo}-${deps.now()}.json`, JSON.stringify(report, null, 2), 'application/json');
        downloaded = true;
      } catch { /* Evidence delivery cannot undo confirmed server controls. */ }
      const controls = manifest.controls || {};
      const active = controls.readOnly === true && controls.freezeSync === true;
      deps.mark('neural-emergency-active', active);
      const refs = Array.isArray(manifest.refs) ? manifest.refs.length : 0;
      await deps.modal({
        title: active ? 'Emergency containment active' : 'Containment status needs review', okText: 'Reload current session',
        bodyHTML: `<div class="neural-report-banner"><b>${markup(repository)}</b><p>${active ? 'Read-only mode and synchronization freeze are active.' : 'The response did not confirm both containment controls. Check Safeguards before retrying.'} ${controls.sessionRevocationAvailable ? `${count(controls.sessionsRevoked)} other session(s) were revoked.` : 'Cross-device session revocation was unavailable.'}</p></div>
          <p class="hint">Reference snapshot: ${refs} branch ref(s) captured \u00b7 ${containment.persisted ? 'stored in Neon' : stored ? 'saved in this browser' : 'not saved in this browser'} \u00b7 ${downloaded ? 'download requested' : 'download unavailable'} \u00b7 evidence ${containment.evidence ? 'recorded' : 'unavailable'}.</p>
          ${purgeFailed ? '<p class="hint">Private browser data cleanup could not be completed. Reload the current session before continuing.</p>' : ''}
          <p class="hint">Review the downloaded JSON evidence, protected files and recovery preview before making restore decisions.</p>`
      });
      if (state.uiEpoch === epochAfterPurge) deps.reload();
    } catch (error) {
      deps.toast(confirmed
        ? `Containment responded, but its report could not be displayed: ${said(error)}. Reload Safeguards to check the controls.`
        : `Emergency Shield completion could not be confirmed: ${said(error)}. Controls may already be active; check Safeguards before retrying.`, 'err');
    } finally { if (button) button.disabled = false; }
  }

  async function liveConnection(): Promise<unknown> {
    const reading = deps.reading();
    if (!reading || !reading.live || !reading.live.available) {
      deps.toast((reading && reading.live && reading.live.reason) || 'Verified live events require Neon and a GitHub repository', 'err');
      return undefined;
    }
    if (reading.live.connected) {
      const ok = await deps.modal({ title: 'Disconnect verified live events?', danger: true, okText: 'Disconnect', bodyHTML: `<p class="hint">${PRODUCT_NAME} will remove its repository webhook. Existing evidence events remain in Neon.</p>` });
      if (!ok) return undefined;
      await deps.api(`/api/repo/${workPath()}/live-events`, { method: 'DELETE' });
      deps.closeLiveStream();
      deps.toast('Verified live events disconnected', 'ok');
      return deps.load(true);
    }
    const ok = await deps.modal({
      title: 'Connect verified live events', okText: 'Create GitHub webhook',
      bodyHTML: `<div class="neural-report-banner"><b>Signature-verified event stream</b><p>${PRODUCT_NAME} creates a repository webhook for pushes, pull requests, workflows, issues, releases, references and deployments. Payloads are authenticated with HMAC-SHA256 and only a minimized event record is stored.</p></div><p class="hint">Your GitHub token needs repository administration access and <b>Webhooks: write</b>. No Render database or paid AI service is added.</p>`
    });
    if (!ok) return undefined;
    try {
      await deps.api(`/api/repo/${workPath()}/live-events/connect`, { method: 'POST', body: {} });
      deps.toast('Verified live events connected', 'ok');
      await deps.load(true);
    } catch (error) { deps.toast(said(error), 'err'); }
    return undefined;
  }

  function switchBranch(name: string | undefined): void {
    const select = deps.find('branchSelect') as BranchSelect | null;
    if (!select || ![...Array.from(select.options)].some(o => o.value === name)) { deps.toast('Branch is not available in the current selector', 'err'); return; }
    select.value = name as string; select.dispatchEvent(new Event('change', { bubbles: true })); deps.switchTab('editor');
  }

  async function cardAction({ action, path, branch, url }: CardRequest): Promise<void> {
    if (action === 'open-file') { deps.switchTab('editor'); deps.openFile(path); }
    else if (action === 'branch') switchBranch(branch);
    else if (['commits', 'pulls', 'issues', 'actions'].includes(action)) deps.switchTab(action);
    else if (action === 'security-scan') deps.securityScan();
    else if (action === 'snapshot') { await captureSnapshot(false); await deps.load(true); }
    else if (action === 'recovery-preview') void previewRecovery();
    else if (action === 'recovery') deps.recovery();
    else if (action === 'safeguards') deps.safeguards();
    else if (action === 'exposure') { if (deps.stageExpanded()) deps.collapseStage(); deps.switchTab('exposure'); }
    else if (action === 'revoke') void revokeOtherSessions(true);
    else if (action === 'external-url' && /^https:\/\//.test(url || '')) deps.open(url as string);
    else if (action === 'explain') void deps.explain();
    else if (action === 'refresh') void deps.load(true);
  }

  return { toggleReadOnly, previewRecovery, captureSnapshot, revokeOtherSessions, emergencyShield, liveConnection, cardAction, switchBranch };
}

interface Containment {
  readonly manifestId?: string;
  readonly signature?: string;
  readonly persisted?: boolean;
  readonly evidence?: unknown;
  readonly manifest?: {
    readonly controls?: { readonly readOnly?: boolean; readonly freezeSync?: boolean; readonly sessionRevocationAvailable?: boolean; readonly sessionsRevoked?: unknown };
    readonly refs?: unknown;
    readonly manifest?: { readonly branch?: string; readonly truncated?: boolean; readonly files?: readonly unknown[] } | null;
  };
}
