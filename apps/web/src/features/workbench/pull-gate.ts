/*
 * The audit gate on a pull request: what the reader's latest audit of its
 * head says about merging it, after the team's decisions, and what the
 * repository's active policies will do with that when Merge is pressed.
 * The same facts travel inside the merge itself, where the policy is
 * applied; this only shows them first, so a refusal is never the first the
 * reader hears of it.
 *
 * The gate is read for the pull request last opened, in the repository it
 * was opened in, and drawn only while its place in the detail is still on
 * the page. It is read again as the pull requests are shown again with that
 * detail still open: the reader may have audited the head meanwhile, from
 * the gate's own offer, and the gate would otherwise go on saying it was
 * not audited. A reader the gate refuses -- not a collaborator, who cannot
 * merge either -- is shown nothing; any other failure says the gate could
 * not be read. Everything said is set as text. The document is handed in,
 * so the same code runs on the page and under a test.
 */

import { field } from '../../platform/values.ts';

/* A name the table itself holds, never one every object inherits. */
const own = <T>(table: Readonly<Record<string, T>>, name: string): T | undefined => (Object.prototype.hasOwnProperty.call(table, name) ? table[name] : undefined);

/* Why the gate holds a merge, by the reason it names. */
export const GATE_REASON: Readonly<Record<string, (gate: Gate) => string>> = Object.freeze({
  critical: () => 'An open confirmed critical finding',
  serious: () => 'Open confirmed serious findings',
  exploited: gate => `${gate.exploited === 1 ? 'A dependency' : `${gate.exploited} dependencies`} exploited in the wild, in code that ships`,
  secret: () => 'A credential in the code',
  overdue: gate => `${gate.overdue} ${gate.overdue === 1 ? 'finding' : 'findings'} past ${gate.overdue === 1 ? 'its' : 'their'} deadline`,
  introduced: gate => `${gate.introduced} serious or critical ${gate.introduced === 1 ? 'finding' : 'findings'} not on the base branch`
});

/* What a policy does with the gate, by its effect and mode. */
export const GATE_EFFECT: Readonly<Record<string, (mode: unknown) => string>> = Object.freeze({
  deny: mode => (mode === 'block' ? 'refuses this merge' : mode === 'warn' ? 'warns against this merge and records it' : 'records that it would refuse this merge'),
  'require-approval': mode => (mode === 'block' ? 'holds this merge for approval' : mode === 'warn' ? 'warns that this merge needs approval' : 'records that this merge would need approval'),
  allow: () => 'allows this merge'
});

export interface Gate {
  readonly state?: string;
  readonly blocking?: readonly string[];
  readonly complete?: boolean;
  readonly evidence?: string;
  readonly commitSha?: unknown;
  readonly auditedAt?: unknown;
  readonly grade?: unknown;
  readonly open?: Readonly<Record<string, number>>;
  readonly base?: string;
  readonly exploited?: number;
  readonly overdue?: number;
  readonly introduced?: number;
}

interface GatePolicy {
  readonly policyKey?: unknown;
  readonly mode?: unknown;
  readonly effect?: string;
  readonly rules?: readonly { readonly description?: unknown }[];
}

export interface GateAnswer {
  readonly available?: boolean;
  readonly gate?: Gate;
  readonly pull?: { readonly fork?: boolean; readonly headSha?: unknown };
  readonly enforcement?: { readonly available?: boolean; readonly policies?: unknown };
}

/* The pull request the gate is drawn for. */
export interface GatePull {
  readonly number?: unknown;
  readonly head?: unknown;
  readonly base?: unknown;
}

export interface GateDrawing {
  readonly ago: (date: unknown) => string;
  readonly moment: (date: unknown) => string;
  /* Whether the repository open has a branch of this name, so its head can be audited here. */
  readonly branchKnown: (name: unknown) => boolean;
  /* The head audited on the Audit tab. */
  readonly audit: (head: unknown) => void;
}

/* The gate, drawn into `host` for `pull` from the server's answer, or said unread when there is none. */
export function renderPullGate(doc: { createElement(tag: string): HTMLElement }, host: HTMLElement, pull: GatePull, answer: GateAnswer | null, drawing: GateDrawing): void {
  const node = (tag: string, className: string | null, text?: string): HTMLElement => {
    const el = doc.createElement(tag);
    if (className) el.className = className;
    if (text !== undefined) el.textContent = text;
    return el;
  };
  host.replaceChildren();
  const gate = answer && answer.gate;
  const blocking = (): readonly string[] => (gate as Gate).blocking as readonly string[];
  const head = node('div', 'pr-gate-head');
  head.appendChild(node('span', 'pr-gate-title', 'Audit gate'));
  let state = 'unavailable';
  let word = 'Not read';
  if (answer && answer.available === false) { state = 'unavailable'; word = 'No history'; }
  else if (gate && gate.state === 'current') { state = blocking().length ? 'hold' : 'pass'; word = blocking().length ? `${blocking().length} ${blocking().length === 1 ? 'reason' : 'reasons'} to hold` : 'Passes'; }
  else if (gate && gate.state === 'stale') { state = 'stale'; word = 'Audit is behind the head'; }
  else if (gate && gate.state === 'missing') { state = 'missing'; word = 'Not audited'; }
  else if (gate && gate.state === 'unavailable' && gate.complete === false) { state = 'incomplete'; word = 'Audit incomplete'; }
  const badge = node('span', 'nv-chip pr-gate-chip');
  badge.dataset.tone = state === 'pass' ? 'good' : state === 'hold' ? 'critical' : 'pending';
  badge.appendChild(node('span', null, word));
  head.appendChild(badge);
  host.dataset.state = state;
  host.appendChild(head);
  const line = (text: string, className = 'pr-gate-line'): void => { host.appendChild(node('p', className, text)); };
  const answered = answer as GateAnswer;
  const read = gate as Gate;
  if (!answer) line('The audit gate could not be read just now. The merge is still judged by any active policy when it runs.');
  else if (answer.available === false) line('This server keeps no audit history, so there is no audit of this head to judge it by.');
  else if (read.state === 'missing') {
    line(answered.pull && answered.pull.fork
      ? 'This pull request comes from a fork, so no audit of this repository describes its head.'
      : `You have not audited ${String(pull.head)}. Audit it before merging, so the merge is judged by what it brings in.`);
  } else if (read.state === 'stale') {
    line(`Your latest audit of ${String(pull.head)} is of ${String(read.commitSha || '').slice(0, 7)}; the head is now ${String((answered.pull as { headSha?: unknown }).headSha || '').slice(0, 7)}. Audit it again before merging.`);
  } else if (read.state === 'unavailable' && read.complete === false) {
    /*
     * The kept audit was read; it is the evidence in it that falls short. An
     * audit kept before audits recorded their own completeness is cured by
     * auditing again; a recorded gap waits on an approval.
     */
    const sha = String(read.commitSha || '').slice(0, 7);
    line(read.evidence === 'unrecorded'
      ? `Your audit of ${String(pull.head)} at ${sha} was kept before audits recorded how complete they were. Audit it again so the gate can judge it; until then the merge waits on an approval.`
      : `Part of your audit of ${String(pull.head)} at ${sha} could not be completed: some files, findings or dependency answers are missing. The gate cannot clear this head on its own, so the merge waits on an approval.`);
  } else if (read.state === 'unavailable') {
    line('The kept audits could not be read just now.');
  } else {
    const open = read.open || {};
    const counts = ['critical', 'serious', 'warning'].filter(severity => open[severity]).map(severity => `${open[severity]} ${severity}`);
    /* When, as long ago as it was, with the moment on hover; which commit, as code. */
    const facts = node('p', 'pr-gate-line');
    const when = node('time', null, drawing.ago(read.auditedAt));
    when.setAttribute('datetime', String(read.auditedAt || ''));
    when.title = drawing.moment(read.auditedAt);
    facts.append(`Grade ${String(read.grade)} \u00b7 audited `, when, ' at ', node('code', 'pr-gate-sha', String(read.commitSha || '').slice(0, 7)),
      ` \u00b7 ${counts.length ? `${counts.join(', ')} open` : 'nothing open'}${read.base === 'missing' ? ` \u00b7 ${String(pull.base)} not audited, so nothing is compared with it` : ''}`);
    host.appendChild(facts);
    if (blocking().length) {
      const list = node('ul', 'pr-gate-reasons');
      for (const reason of blocking()) {
        const said = own(GATE_REASON, reason);
        if (said) list.appendChild(node('li', null, said(read)));
      }
      host.appendChild(list);
    }
    if (read.complete === false) line('Part of this audit could not be completed, so there may be more than this.', 'pr-gate-line pr-gate-muted');
  }
  const policies = answer && answer.enforcement && Array.isArray(answer.enforcement.policies) ? answer.enforcement.policies as readonly GatePolicy[] : [];
  const acting = policies.filter(policy => policy.effect !== 'allow');
  if (acting.length) {
    for (const policy of acting) {
      const effect = (own(GATE_EFFECT, String(policy.effect)) || (GATE_EFFECT.allow as (mode: unknown) => string))(policy.mode);
      const sentence = node('p', 'pr-gate-policy');
      sentence.dataset.mode = String(policy.mode);
      sentence.dataset.effect = String(policy.effect);
      const rule = (policy.rules as readonly { readonly description?: unknown }[]).find(item => item.description);
      sentence.textContent = `Policy ${String(policy.policyKey)} (${String(policy.mode)}) ${effect}${rule ? `: ${String(rule.description)}` : '.'}`;
      host.appendChild(sentence);
    }
  } else if (gate && (state === 'hold' || state === 'missing' || state === 'stale' || state === 'incomplete') && answered.enforcement && answered.enforcement.available) {
    line('No active policy acts on the gate yet. The Audit merge gate template in Governance does.', 'pr-gate-line pr-gate-muted');
  }
  if (gate && (gate.state === 'missing' || gate.state === 'stale' || gate.evidence === 'unrecorded') && !(answered.pull && answered.pull.fork)) {
    if (drawing.branchKnown(pull.head)) {
      const go = node('button', 'btn btn-ghost small pr-gate-audit', 'Audit this head') as HTMLButtonElement;
      go.type = 'button';
      go.addEventListener('click', () => drawing.audit(pull.head));
      host.appendChild(go);
    }
  }
  host.hidden = false;
}

export interface PullGateDeps {
  /* Whether the deployment offers the code audit here. */
  readonly offered: () => boolean;
  /* The repository open, as owner/name. */
  readonly where: () => string;
  readonly read: (where: string, number: unknown) => Promise<unknown>;
  readonly draw: (host: HTMLElement, pull: GatePull, answer: GateAnswer | null) => void;
}

export interface PullGate {
  /* The gate read and drawn into the detail `box` for `pull`. */
  paint(pull: GatePull, box: HTMLElement): Promise<void>;
  /* The gate last drawn read again, if its detail is still shown as it was, in the repository open. */
  refresh(): Promise<void>;
}

export function createPullGate(deps: PullGateDeps): PullGate {
  let asking = 0;
  /* The gate last asked for: its pull request, its detail, its place there and its repository. */
  let last: { readonly pull: GatePull; readonly box: HTMLElement; readonly host: HTMLElement; readonly where: string } | null = null;

  async function paint(pull: GatePull, box: HTMLElement): Promise<void> {
    const host = box.querySelector<HTMLElement>('#prGate');
    if (!host || !deps.offered()) return;
    asking += 1;
    const asked = asking;
    const where = deps.where();
    last = { pull, box, host, where };
    try {
      const answer = await deps.read(where, pull.number);
      if (asked !== asking || !host.isConnected || where !== deps.where()) return;
      deps.draw(host, pull, answer as GateAnswer);
    } catch (error) {
      if (asked !== asking || !host.isConnected || where !== deps.where()) return;
      /* A reader who is not a collaborator cannot merge either: there is nothing to show them. */
      if (field(error, 'status') === 403) return;
      deps.draw(host, pull, null);
    }
  }

  return {
    paint,
    async refresh() {
      /*
       * A detail closed, drawn again for another pull request or one with no
       * gate, or left with its repository, has no gate of its own to read.
       */
      if (!last || last.box.hidden || !last.host.isConnected || last.box.querySelector('#prGate') !== last.host || last.where !== deps.where()) return;
      await paint(last.pull, last.box);
    }
  };
}
