/*
 * The repository's workflow runs (Actions, CI): a card for each run, its
 * header the one toggle. Everything that opens under it -- the jobs, their
 * steps, the run's actions -- is for reading, so a tap there, a selection or
 * a scroll never closes the run under the reader. Jobs are disclosures of
 * their own: the failed and running ones open, the rest fold to one line,
 * so a run of eight jobs is eight lines, not a hundred and twenty. A run's
 * jobs are read once, the first time it is opened.
 *
 * A list is drawn only for the repository it was read for, while that
 * repository is open, and only the latest reading of it; a run's jobs and its re-run are asked of the
 * repository the list was read for. A run is re-run once at a time: its
 * button waits for the answer before it can be pressed again. A provider's
 * address is followed only when it is a web address.
 */

import { EMPTY_ICON } from '../../components/icons.ts';

export interface ActionRun {
  readonly id?: unknown;
  readonly name?: unknown;
  readonly status?: unknown;
  readonly conclusion?: unknown;
  readonly branch?: unknown;
  readonly event?: unknown;
  readonly sha?: unknown;
  readonly created_at?: unknown;
  readonly html_url?: unknown;
  readonly number?: unknown;
}

interface Stated { readonly status?: unknown; readonly conclusion?: unknown; readonly name?: unknown }
interface ActionJob extends Stated { readonly steps?: readonly Stated[] }

export interface ActionRunsDeps {
  readonly document: { createElement(tag: string): HTMLElement };
  readonly host: () => HTMLElement;
  /* The repository open, as its path (owner/repo), and who it is: the same object while it stays open. */
  readonly place: () => string;
  readonly opened: () => unknown;
  /* A list read through the page's short cache; anything else asked afresh. */
  readonly cached: (path: string) => Promise<unknown>;
  readonly api: (path: string, init?: { method: string }) => Promise<unknown>;
  readonly ago: (iso: unknown) => string;
  readonly escape: (text: string) => string;
  /* The run's actions offered as the page's capabilities decide. */
  readonly capabilities: (root: HTMLElement) => void;
  /* A run opened brought into view below the bars. */
  readonly reveal: (box: HTMLElement) => void;
  readonly toast: (message: string, kind?: string) => void;
  /* A web address opened apart from the page. */
  readonly open: (url: string) => void;
}

export interface ActionRuns {
  /* The runs read and drawn; resolves once drawn, or once the reading is no longer wanted. */
  load(): Promise<void>;
}

/* A run, job or step's state: running until it completes, then how it ended. */
export function tone(item: Stated): 'running' | 'success' | 'failure' | 'neutral' {
  if (item.status !== 'completed') return 'running';
  return item.conclusion === 'success' ? 'success' : item.conclusion === 'failure' ? 'failure' : 'neutral';
}

/* Its state in words: the status while it runs, how it ended once it has. */
export function word(item: Stated): string {
  if (item.status !== 'completed') return String(item.status || 'queued').replace('_', ' ');
  return String(item.conclusion || 'done');
}

export function createActionRuns(deps: ActionRunsDeps): ActionRuns {
  /* Each reading counted, so only the latest is drawn. */
  let readings = 0;

  async function load(): Promise<void> {
    const host = deps.host();
    const reading = ++readings;
    const work = deps.opened();
    const at = deps.place();
    host.innerHTML = '<div class="skeleton" style="height:64px"></div>'.repeat(3);
    const wanted = (): boolean => reading === readings && deps.opened() === work;
    let runs: unknown;
    try {
      runs = await deps.cached(`/api/repo/${at}/actions`);
    } catch (error) {
      if (!wanted()) return;
      host.innerHTML = '';
      deps.toast(String((error as { message?: unknown } | null)?.message ?? error), 'err');
      return;
    }
    if (!wanted()) return;
    host.innerHTML = '';
    const list = Array.isArray(runs) ? runs as ActionRun[] : [];
    if (!list.length) {
      host.innerHTML = `<div class="card editor-empty"><div class="empty-icon">${EMPTY_ICON.actions}</div><p>No workflow runs yet.<br>Add a workflow under <span class="mono">.github/workflows/</span> to light up CI.</p></div>`;
      return;
    }
    list.forEach((run, i) => host.appendChild(card(run, i, at)));
  }

  function card(run: ActionRun, i: number, at: string): HTMLElement {
    const { escape } = deps;
    const el = deps.document.createElement('div');
    el.className = 'card list-item run-item';
    el.style.animationDelay = Math.min(i * 40, 360) + 'ms';
    const toggle = deps.document.createElement('button');
    toggle.setAttribute('type', 'button');
    toggle.className = 'run-toggle';
    toggle.setAttribute('aria-expanded', 'false');
    toggle.innerHTML = `<span class="li-head"><span class="run-status"><span class="run-dot ${tone(run)}"></span></span><span class="li-title"></span><span class="badge">${escape(word(run))}</span><svg class="run-chev" width="14" height="14" viewBox="0 0 24 24" aria-hidden="true"><path d="M6 9l6 6 6-6"/></svg></span>`
      + `<span class="li-meta"><span>#${Number(run.number) || 0}</span><span class="mono">${escape(String(run.branch || ''))}</span>`
      + `<span>${escape(String(run.event ?? ''))}</span><span class="mono commit-sha">${escape(String(run.sha || '').slice(0, 7))}</span><span>${escape(deps.ago(run.created_at))}</span></span>`;
    (toggle.querySelector('.li-title') as HTMLElement).textContent = String(run.name || 'workflow');
    const jobsBox = deps.document.createElement('div');
    jobsBox.className = 'run-jobs';
    jobsBox.hidden = true;
    const boxId = `runJobs${Number(run.id) || i}`;
    jobsBox.setAttribute('id', boxId);
    toggle.setAttribute('aria-controls', boxId);
    el.append(toggle, jobsBox);
    toggle.addEventListener('click', () => { void flip(); });

    async function flip(): Promise<void> {
      const open = !jobsBox.hidden;
      jobsBox.hidden = open;
      toggle.setAttribute('aria-expanded', String(!open));
      el.classList.toggle('open', !open);
      if (open) return;
      if (jobsBox.dataset.loaded) { deps.reveal(jobsBox); return; }
      jobsBox.innerHTML = '<div class="skeleton" style="height:44px;margin-top:10px"></div>';
      try {
        const jobs = await deps.api(`/api/repo/${at}/actions/${run.id}/jobs`);
        jobsBox.dataset.loaded = '1';
        jobsBox.innerHTML = '';
        const list = Array.isArray(jobs) ? jobs as ActionJob[] : [];
        if (!list.length) jobsBox.innerHTML = '<p class="hint">This run reported no jobs.</p>';
        for (const job of list) jobsBox.appendChild(jobOf(job));
        jobsBox.appendChild(actionsOf());
        deps.reveal(jobsBox);
      } catch (error) {
        jobsBox.innerHTML = `<p class="hint">\u26a0 ${escape(String((error as { message?: unknown } | null)?.message ?? error))}</p>`;
      }
    }

    function actionsOf(): HTMLElement {
      const acts = deps.document.createElement('div');
      acts.className = 'detail-actions';
      acts.innerHTML = '<button type="button" class="btn btn-ghost small" data-rerun data-feature="workflows.rerun">Re-run</button>\n<button type="button" class="btn btn-ghost small" data-open>Open on the provider</button>';
      deps.capabilities(acts);
      const rerun = acts.querySelector('[data-rerun]') as HTMLButtonElement;
      rerun.addEventListener('click', async () => {
        /* Once at a time: pressed again while the first is asked, it waits. */
        if (rerun.getAttribute('aria-busy') === 'true') return;
        rerun.setAttribute('aria-busy', 'true');
        try {
          await deps.api(`/api/repo/${at}/actions/${run.id}/rerun`, { method: 'POST' });
          deps.toast('Re-run requested \u2726', 'ok');
        } catch (error) {
          deps.toast(String((error as { message?: unknown } | null)?.message ?? error), 'err');
        } finally {
          rerun.removeAttribute('aria-busy');
        }
      });
      /* Only a web address leaves the app; anything else a provider sends is not followed. */
      const openButton = acts.querySelector('[data-open]') as HTMLButtonElement;
      if (/^https:\/\//i.test(String(run.html_url || ''))) openButton.addEventListener('click', () => deps.open(String(run.html_url)));
      else openButton.hidden = true;
      return acts;
    }
    return el;
  }

  function jobOf(job: ActionJob): HTMLElement {
    const { escape } = deps;
    const el = deps.document.createElement('details');
    el.className = 'run-job';
    el.dataset.state = tone(job);
    if (tone(job) === 'failure' || tone(job) === 'running') el.setAttribute('open', '');
    const steps = Array.isArray(job.steps) ? job.steps : [];
    const failed = steps.filter(step => tone(step) === 'failure').length;
    el.innerHTML = `<summary class="run-job-head"><span class="run-dot ${tone(job)}"></span><b></b><span class="run-job-word">${escape(word(job))}</span><span class="run-job-n">${steps.length} step${steps.length === 1 ? '' : 's'}${failed ? ` \u00b7 ${failed} failed` : ''}</span></summary>`;
    (el.querySelector('b') as HTMLElement).textContent = String(job.name ?? '');
    const list = deps.document.createElement('ol');
    list.className = 'run-steps';
    for (const step of steps) {
      const row = deps.document.createElement('li');
      row.className = 'step-row';
      row.dataset.state = tone(step);
      row.innerHTML = `<span class="run-dot ${tone(step)}"></span><span class="step-name"></span><span class="step-word">${escape(word(step))}</span>`;
      (row.querySelector('.step-name') as HTMLElement).textContent = String(step.name ?? '');
      list.appendChild(row);
    }
    el.appendChild(list);
    return el;
  }

  return { load };
}
