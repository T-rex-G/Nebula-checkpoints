/*
 * The security tools, composed: governance at work; the Exposure screen, its
 * view and its controls; the safety record and the locked paths; the deployed
 * site's check; the repository audit with its kept history and the team's
 * decisions; and the findings inbox across the workspace. What they ask of
 * the rest of the page -- the tool open, a file opened, a repository opened at
 * a tool, the workspace's posture read again, Safeguards shown -- is handed in
 * by `hooks`, and asked for only when it is needed, by which time the rest is
 * composed.
 */

import * as codeowners from '../../../../packages/contracts/src/codeowners.ts';
import { capabilityWithdrawn, pageStore, state } from '../platform/page-state.ts';
import { writeRoute } from '../platform/router.ts';
import type { Route } from '../platform/router.ts';
import { createGovernance } from '../features/governance/governance-actions.ts';
import type { Governance } from '../features/governance/governance-actions.ts';
import { render as drawGovernance } from '../features/governance/GovernanceView.tsx';
import { historyPreferred, ruleLabel as exposureRuleLabel } from '../features/exposure/exposure-words.ts';
import { createExposure } from '../features/exposure/exposure-controller.ts';
import type { ExposureController, ExposureState } from '../features/exposure/exposure-controller.ts';
import { createExposureView } from '../features/exposure/exposure-view.ts';
import type { ExposureView } from '../features/exposure/exposure-view.ts';
import { bindExposureControls } from '../features/exposure/exposure-controls.ts';
import { createSafety } from '../features/safeguards/safety-controller.ts';
import type { Safety } from '../features/safeguards/safety-controller.ts';
import { createSiteCheck } from '../features/parallax/site-check.ts';
import type { SiteCheck } from '../features/parallax/site-check.ts';
import RenderedAudit from '../features/parallax/RenderedAudit.tsx';
import { AUDIT_POLL, createAuditController, transientAuditError } from '../features/uranus/audit-controller.ts';
import type { AuditController } from '../features/uranus/audit-controller.ts';
import { createAuditHistory } from '../features/uranus/audit-history-controller.ts';
import type { AuditHistory } from '../features/uranus/audit-history-controller.ts';
import { auditDay, createAuditTriage, triageEventWord } from '../features/uranus/audit-triage-controller.ts';
import type { AuditTriage } from '../features/uranus/audit-triage-controller.ts';
import * as AuditScreen from '../features/uranus/AuditScreen.tsx';
import * as AuditMemory from '../features/uranus/audit-memory.ts';
import * as AuditReports from '../features/uranus/audit-reports.ts';
import * as AuditSbom from '../features/uranus/audit-sbom.ts';
import * as findingsInbox from '../features/findings/findings-model.ts';
import { renderFindingsInbox } from '../features/findings/FindingsInbox.tsx';
import { createFindingsInbox } from '../features/findings/findings-controller.ts';
import type { FindingsInboxController } from '../features/findings/findings-controller.ts';
import { POSTURE_TTL_MS } from '../features/posture/posture-controller.ts';
import { offlineError } from '../features/workbench/offline-queue.ts';
import CapabilityUI from '../features/capabilities/capability-ui.ts';
import { timeAgo } from '../platform/text.ts';
import type { Shell } from './shell.ts';
import type { Chrome } from './chrome.ts';
import { editor, find, record } from './dom.ts';
import { workPath } from './work.ts';

export interface SecurityHooks {
  /* The tool open, another chosen, and a file opened in the editor. */
  readonly currentTab: () => string;
  readonly switchTab: (tab: string) => void;
  readonly openFile: (path: string) => Promise<unknown>;
  /* The overview shown; a repository opened at one of its tools. */
  readonly showOverview: () => void;
  readonly openRepositoryTool: (owner: string, repo: string, tool: string) => Promise<unknown>;
  /* The workspace's posture read again once something in it changed. */
  readonly invalidatePosture: () => void;
  /* Safeguards shown, for the repository open or one of the reader's own. */
  readonly openSafeguards: () => void;
  /* The address told what was written for it, so it does not read it back as a new place. */
  readonly wroteRoute: (route: Route) => void;
}

export interface Security {
  readonly governance: Governance;
  readonly exposure: ExposureController;
  readonly exposureView: ExposureView;
  readonly safety: Safety;
  readonly siteCheck: SiteCheck;
  readonly audit: AuditController;
  readonly auditHistory: AuditHistory;
  readonly auditTriage: AuditTriage;
  readonly findings: FindingsInboxController;
  /* The Exposure screen's state, made when there is none. */
  readonly exposureState: () => ExposureState;
  readonly loadExposure: (options?: Parameters<ExposureController['load']>[0]) => Promise<void>;
  /* A file handed to the reader to save. */
  readonly download: (name: string, text: string, type?: string) => void;
  /* A fix prompt onto the clipboard; true once it is there. */
  readonly copyPrompt: (text: string) => Promise<boolean>;
}

/* A failure that never reached the server, as the browser tells it. */
const isOffline = (error: unknown): boolean => offlineError(error, navigator.onLine);

/* A file handed to the reader to save: never focused, never read aloud, and let go of once taken. */
function download(name: string, text: string, type?: string): void {
  const anchor = document.createElement('a');
  anchor.setAttribute('aria-hidden', 'true');
  anchor.tabIndex = -1;
  anchor.href = URL.createObjectURL(new Blob([text], { type: type || 'application/json' }));
  anchor.download = name;
  document.body.appendChild(anchor);
  anchor.click();
  setTimeout(() => { URL.revokeObjectURL(anchor.href); anchor.remove(); }, 2000);
}

export function composeSecurity(shell: Shell, chrome: Chrome, hooks: SecurityHooks): Security {
  const { api } = shell.transport;
  const toast = (message: unknown, kind?: string): void => { shell.toast(message, kind === 'ok' || kind === 'err' ? kind : ''); };
  const modal = shell.modal;

  /*
   * Governance at work (features/governance/governance-actions.ts): the
   * Policy Digital Twin read with its delivery evidence and archive, and
   * everything done to a policy's life, its exceptions, notifications,
   * exports and webhooks. An answer for a repository no longer open is
   * dropped.
   */
  const governance = createGovernance({
    state,
    mutate: change => pageStore.mutate('governance', change),
    api: (path, init) => api(path, init),
    modal: request => modal(request),
    toast,
    stepUp: (action, scope, path, init, label) => shell.stepUp.send(action, scope, path, init, label),
    $: <T extends HTMLElement = HTMLElement>(selector: string): T | null => document.querySelector<T>(selector),
    doc: document,
    storage: () => localStorage,
    draw: (root, input) => drawGovernance(root, input),
    requestAnimationFrame: run => requestAnimationFrame(run),
    setTimeout: (run, ms) => setTimeout(run, ms),
    clearTimeout: timer => clearTimeout(typeof timer === 'number' ? timer : undefined),
    now: () => Date.now(),
    randomId: () => (window.crypto && typeof window.crypto.randomUUID === 'function'
      ? window.crypto.randomUUID()
      : `${Date.now()}-${Math.random().toString(36).slice(2)}`),
    cssEscape: value => CSS.escape(value)
  });

  /*
   * The Exposure screen at work (features/exposure/exposure-controller.ts):
   * its findings, history and reports read, a running scan followed, a scan
   * requested and canceled, the two-press checks, the history cleared and an
   * export collected whole. What is drawn stays here until it moves.
   *
   * The screen leads with what was proven, not with a list: a findings list
   * on its own invites "nothing here, so nothing is wrong", which a partial
   * scan does not support. Nothing rendered here is built from a credential:
   * the server sends a placeholder, bounded locations and a narration drawn
   * from a lookup table, all inserted as text, never as markup.
   */
  const exposureHistoryPreferred = (): boolean => historyPreferred(() => localStorage);
  const exposure = createExposure({
    state,
    api: (path, options) => api(path, options),
    /* The screen's state is the page's 'exposure' slice; the controller hands it over as it holds it. */
    mutate: change => pageStore.mutate('exposure', () => change(exposure.current())),
    render: () => exposureView.render(),
    announce: message => exposureView.announce(message),
    invalidatePosture: () => hooks.invalidatePosture(),
    scopeKey: () => exposureView.scopeKey(),
    path: () => workPath(),
    shown: () => Boolean(find('#tab-exposure')?.classList.contains('active')),
    hidden: () => document.hidden,
    readsHistory: () => { const depth = find<HTMLInputElement>('#exposureHistoryToggle'); return depth ? depth.checked : exposureHistoryPreferred(); },
    timers: { set: (run, ms) => setTimeout(run, ms), clear: handle => clearTimeout(typeof handle === 'number' ? handle : undefined) },
    now: () => Date.now(),
    download: (name, text, type) => download(name, text, type),
    reports: AuditReports
  });
  /* The screen's state, made when there is none: the page's 'exposure' slice. */
  const exposureState = (): ExposureState => exposure.current();
  const loadExposure = (options?: Parameters<ExposureController['load']>[0]): Promise<void> => exposure.load(options);

  /*
   * The Exposure screen drawn (features/exposure/exposure-view.ts): the proof
   * card and its facts, the history, the toolbar and the findings, and what
   * is said aloud.
   */
  const exposureView = createExposureView({
    doc: document,
    $: selector => find(selector),
    current: () => exposureState(),
    work: () => state.work,
    visiting: () => Boolean(record(state.work)?.visitor),
    mutate: change => pageStore.mutate('exposure', () => change(exposure.current())),
    filter: () => exposure.filter(),
    loadMore: () => { void loadExposure({ append: true, filterOnly: true }); },
    historyPreferred: () => exposureHistoryPreferred(),
    timeAgo: iso => timeAgo(typeof iso === 'string' ? iso : null),
    now: () => Date.now(),
    option: (word, value) => new Option(word, value),
    exportMenu: (run, className, kinds) => AuditScreen.exportMenu(run, className, kinds),
    exportFindings: kind => exposure.exportFindings(kind),
    frame: run => requestAnimationFrame(run),
    timers: { set: (run, ms) => setTimeout(run, ms), clear: handle => clearTimeout(typeof handle === 'number' ? handle : undefined) }
  });
  governance.wire(find('#govRoot'));

  /*
   * The safety record and the locked paths (features/safeguards/safety-controller.ts,
   * features/safeguards/protected-paths.ts): read from the server and shown,
   * read as the server reads a lock, and changed through it.
   */
  const safety = createSafety({
    api: (path, options) => api(path, options),
    safety: () => state.safety,
    setSafety: value => { state.safety = value; },
    work: () => state.work,
    toast,
    body: () => document.body,
    $: selector => find(selector),
    /* Nothing Commit would send where the deployment serves no commit (C2). */
    fileChanged: () => { const file = record(state.file); return !capabilityWithdrawn('write') && Boolean(file && file.dirty && !file.binary); },
    openSafeguards: () => hooks.openSafeguards()
  });

  /* A fix prompt onto the clipboard; true once it is there, so the button that asked can say so. */
  async function copyPrompt(text: string): Promise<boolean> {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      toast('The clipboard is not available here', 'err');
      return false;
    }
  }
  const transient = (error: unknown): boolean => transientAuditError(error, isOffline);

  /*
   * The deployed-site check (features/parallax/site-check.ts): the Website
   * page for any address, and the link to it on a repository's audit, drawn
   * again when a check ends. Bound to the repository rather than the branch:
   * the address typed (or the repository's declared homepage) is remembered
   * per repository as an origin, and the last check's fingerprints per
   * origin, both under the audit prefix the account purge removes.
   */
  const siteCheck = createSiteCheck({
    api: path => api(path),
    work: () => state.work,
    epoch: () => state.uiEpoch,
    stored: name => { try { return localStorage.getItem(name); } catch { return null; } },
    store: (name, value) => localStorage.setItem(name, value),
    memory: {
      prefix: AuditMemory.STORE_PREFIX,
      readPrevious: key => AuditMemory.readPrevious(key),
      remember: (key, value) => AuditMemory.remember(key, value),
      diff: (result, previous) => AuditMemory.diff(result, previous)
    },
    decision: () => CapabilityUI.decision('site-check'),
    screen: {
      render: (view, handlers) => AuditScreen.renderSiteScan(find('#siteRoot'), view, handlers),
      refuse: reason => {
        const root = find('#siteRoot');
        if (!root) return;
        AuditScreen.clear(root);
        const note = document.createElement('p');
        note.className = 'audit-lede audit-muted';
        note.textContent = reason;
        root.appendChild(note);
      },
      clear: () => AuditScreen.clear(find('#siteRoot'))
    },
    rendered: { mount: () => RenderedAudit.mount(find('#renderedAuditRoot'), { api, download }), dispose: () => RenderedAudit.dispose(find('#renderedAuditRoot')) },
    page: () => chrome.pages.current(),
    showPage: name => chrome.showPage(name),
    showAudit: () => { void chrome.showPage('work'); hooks.switchTab('audit'); },
    repaintAudit: () => audit.repaint(),
    copyPrompt: text => copyPrompt(text),
    copyText: text => navigator.clipboard.writeText(text),
    prompts: result => AuditReports.allPrompts(result),
    toast,
    download: (name, text, type) => download(name, text, type),
    reports: AuditReports,
    transient,
    transientTries: () => AUDIT_POLL.transientTries,
    pause: ms => new Promise(resolve => setTimeout(resolve, ms)),
    now: () => Date.now()
  });

  /*
   * The repository audit's page (features/uranus/audit-controller.ts): its
   * view for the branch open, which it holds, its controls and exports, and
   * an audit run. One result per repository in memory, bound to the identity
   * and branch it was taken for; a result for another repository or a
   * previous session never paints this one. The kept history and the team's
   * decisions ride on the same view.
   */
  const audit = createAuditController({
    api: path => api(path),
    work: () => state.work,
    epoch: () => state.uiEpoch,
    provider: () => { const provider = record(state.me)?.provider; return typeof provider === 'string' && provider ? provider : 'github'; },
    forgetHistory: () => auditHistory.forget(),
    forgetWatch: () => auditHistory.forgetWatch(),
    decision: feature => CapabilityUI.decision(feature),
    screen: {
      render: (view, handlers) => AuditScreen.render(find('#auditRoot'), view, handlers),
      clear: () => AuditScreen.clear(find('#auditRoot')),
      present: () => Boolean(find('#auditRoot'))
    },
    shown: () => Boolean(find('#tab-audit')?.classList.contains('active')),
    site: { link: () => siteCheck.link(), open: options => siteCheck.open(options) },
    history: {
      load: () => auditHistory.load(),
      watch: options => auditHistory.watch(options),
      detail: id => auditHistory.detail(id),
      clear: () => auditHistory.clear(),
      reveal: id => {
        const details = find(`#auditRoot details[data-audit-id="${CSS.escape(id)}"]`);
        if (details) details.scrollIntoView({ block: 'center', behavior: document.documentElement.dataset.motion === 'off' ? 'auto' : 'smooth' });
      }
    },
    triage: { decide: finding => auditTriage.decide(finding), reopen: finding => auditTriage.reopen(finding), history: finding => auditTriage.history(finding) },
    openFinding: finding => auditTriage.open(finding),
    copyPrompt: text => copyPrompt(text),
    copyText: text => navigator.clipboard.writeText(text),
    toast,
    download: (name, text, type) => download(name, text, type),
    reports: AuditReports,
    sbom: AuditSbom,
    memory: AuditMemory,
    offline: isOffline,
    pause: ms => new Promise(resolve => setTimeout(resolve, ms)),
    now: () => Date.now()
  });
  find('#siteHomeBtn')?.addEventListener('click', () => hooks.showOverview());
  find('#findingsHomeBtn')?.addEventListener('click', () => hooks.showOverview());
  find('#settingsBtnFindings')?.addEventListener('click', () => { void chrome.openSettings(); });
  find('#findingsRefresh')?.addEventListener('click', () => { void findings.load(true); });

  /*
   * Every open finding across the workspace (features/findings), read from
   * GET /api/workspace/findings. Owners come from each repository's
   * CODEOWNERS file, read once per repository and only for the repositories
   * on screen. Decisions go through each repository's own triage route, one
   * finding at a time, so the permissions are the audit screen's own.
   */
  const findings = createFindingsInbox({
    api: (path, options) => api(path, options),
    identity: () => state.me,
    epoch: () => state.uiEpoch,
    offered: () => CapabilityUI.decision('findings.inbox').status === 'Supported',
    explain: () => CapabilityUI.explain('findings.inbox'),
    toast,
    showPage: () => chrome.showPage('findings'),
    showing: () => chrome.pages.current() === 'findings',
    writeRoute: filters => {
      const route: Route = { kind: 'findings', query: findingsInbox.serializeFilters(filters) };
      hooks.wroteRoute(route);
      writeRoute(route);
    },
    parseFilters: query => findingsInbox.parseFilters(query),
    model: findingsInbox.model,
    present: () => Boolean(find('#findingsRoot')),
    render: (view, inboxState, actions) => renderFindingsInbox(find('#findingsRoot'), view, inboxState, actions),
    focus: {
      search: () => {
        const focused = document.activeElement;
        return focused instanceof HTMLInputElement && focused.classList.contains('fi-search') ? { caret: focused.selectionStart } : null;
      },
      restore: caret => {
        const search = find<HTMLInputElement>('#findingsRoot .fi-search');
        if (search) { search.focus(); if (caret !== null) search.setSelectionRange(caret, caret); }
      }
    },
    codeowners,
    exposureLabel: rule => exposureRuleLabel(rule),
    openTool: (owner, repo, tool) => hooks.openRepositoryTool(owner, repo, tool),
    invalidatePosture: () => hooks.invalidatePosture(),
    offline: isOffline,
    day: at => auditDay(at),
    decisionWord: disposition => triageEventWord(disposition),
    now: () => Date.now(),
    keepMs: POSTURE_TTL_MS
  });
  find('#settingsBtnSite')?.addEventListener('click', () => { void chrome.openSettings(); });

  /*
   * The kept audits of the branch open, read with the team's decisions, the
   * clocks and the watch over the latest; a kept audit's findings; and the
   * history cleared on a second press (features/uranus/audit-history-controller.ts).
   * Every answer lands in the view drawn for the repository, branch and
   * session it was asked in, and a read let go of never leaves the page
   * waiting on it.
   */
  const auditHistory = createAuditHistory({
    api: (path, options) => api(path, options),
    work: () => state.work,
    epoch: () => state.uiEpoch,
    key: () => audit.key(),
    view: () => audit.view(),
    repaint: () => audit.repaint(),
    toast,
    later: (run, ms) => setTimeout(run, ms),
    cancel: timer => clearTimeout(typeof timer === 'number' ? timer : undefined),
    now: () => Date.now()
  });
  /*
   * The team's decisions about the audit's findings, made from the audit, the
   * audit re-scored after each, and a finding opened in the editor
   * (features/uranus/audit-triage-controller.ts): each for the audit it was
   * made from.
   */
  const auditTriage = createAuditTriage({
    api: (path, options) => api(path, options),
    work: () => state.work,
    view: () => audit.view(),
    modal: request => modal(request),
    chosen: () => {
      const picked = find<HTMLInputElement>('#modalBody input[name="triageDisposition"]:checked');
      return {
        disposition: picked ? picked.value : '',
        reason: find<HTMLTextAreaElement>('#triageReason')?.value || '',
        days: find<HTMLInputElement>('#triageDays')?.value || ''
      };
    },
    paint: () => audit.paint(),
    metrics: () => auditHistory.metrics(),
    toast,
    now: () => Date.now(),
    showEditor: () => hooks.switchTab('editor'),
    openFile: path => hooks.openFile(path),
    editor: () => editor(state.cm)
  });

  /*
   * The Exposure screen's controls (features/exposure/exposure-controls.ts):
   * scan, retry, cancel, open all, clear and older scans, the history-depth
   * preference, and the lists' disclosures, presses and typed questions.
   */
  bindExposureControls({
    $: selector => find(selector),
    current: () => exposureState(),
    mutate: change => pageStore.mutate('exposure', () => change(exposure.current())),
    tally: current => exposureView.tally(current),
    request: () => exposure.request(),
    refreshScan: () => exposure.refreshScan(),
    load: options => loadExposure(options),
    cancel: () => exposure.cancel(),
    toggleAll: () => exposure.toggleAll(),
    clearHistory: () => exposure.clearHistory(),
    loadHistory: options => exposure.loadHistory(options),
    loadReport: scanId => exposure.loadReport(scanId),
    verify: fingerprint => exposure.verify(fingerprint),
    accept: fingerprint => exposure.accept(fingerprint),
    probe: fingerprint => exposure.probe(fingerprint),
    remember: (key, value) => localStorage.setItem(key, value),
    isDisclosure: target => target instanceof HTMLDetailsElement
  });

  return Object.freeze({
    governance, exposure, exposureView, safety, siteCheck, audit, auditHistory, auditTriage, findings,
    exposureState, loadExposure, download, copyPrompt
  });
}

