/*
 * How the next files are sent, as the reader chooses on the upload screen --
 * a commit for each file or one for all of them, and by Git, by Git LFS or
 * automatically by size -- and the route each queued file is labelled with.
 *
 * The label is the server's own decision, not a second copy of it: the page
 * and the upload router both ask planUploadTransport, so what the reader is
 * shown before an upload and what carries it cannot disagree. Each queued
 * file keeps the transport it was queued with, so its label is read again
 * from that, not from where the control now stands, when the deployment's
 * limits arrive: moving the control does not relabel a file on its way.
 *
 * A choice the deployment withholds -- the single commit, Git LFS -- is let
 * go for the one always offered, so the next upload is not sent a way it
 * cannot honour.
 */

import { normalizeTransportChoice, planUploadTransport } from '../../../../../packages/contracts/src/upload-planning.ts';
import type { TransportChoice, TransportPlan } from '../../../../../packages/contracts/src/upload-planning.ts';

export type UploadMode = 'single' | 'batch';

/* What each route is called on a queued file. */
export const ROUTE_LABEL: Readonly<Record<string, string>> = Object.freeze({
  'git-data': 'Git Data API',
  'git-push': 'native git push',
  lfs: 'Git LFS \u2726'
});

/* The deployment's limits a plan is made under, in megabytes, as /api/config sends them. */
export interface TransportLimits {
  readonly nativePushMaxMb?: unknown;
  readonly contentsMaxMb?: unknown;
}

/*
 * The plan a file of `size` travels by when `transport` is asked for, under
 * these limits, for an account of `provider`. It throws while a limit is not
 * known: a plan made on a guess is not made.
 */
export function transportPlan(limits: TransportLimits, provider: unknown, size: number, transport: string): TransportPlan {
  return planUploadTransport({
    size,
    requested: transport,
    lfsAvailable: (provider ? provider : 'github') === 'github',
    gitPushMaxBytes: Number(limits.nativePushMaxMb) * 1048576,
    gitDataMaxBytes: Number(limits.contentsMaxMb) * 1048576
  });
}

/* The words on a queued file: the route its plan takes, and a swap the reader did not ask for, named. */
export function routeLabel(plan: () => TransportPlan): string {
  let planned: TransportPlan;
  try { planned = plan(); } catch { return 'checking limits\u2026'; }
  if (planned.refusal) return 'too large for this deployment';
  const label = ROUTE_LABEL[String(planned.route)] ?? String(planned.route);
  if (!planned.fallback) return label;
  return `${label} \u2014 ${planned.fallback.to === 'lfs' ? 'Git' : 'Git LFS'} cannot carry this`;
}

/* A queued file's label: the size and transport it was queued with, and its words. */
export interface QueuedLabel {
  readonly dataset: { readonly size?: string; readonly transport?: string };
  textContent: string | null;
}

export interface UploadChoicesDeps {
  /* Shows `value` as the choice made in the mode or transport control. */
  readonly paint: (control: 'mode' | 'transport', value: string) => void;
  readonly limits: () => TransportLimits;
  readonly provider: () => unknown;
  /* The labels of the files now in the queue. */
  readonly queued: () => Iterable<QueuedLabel>;
}

export interface UploadChoices {
  mode(): UploadMode;
  transport(): TransportChoice;
  chooseMode(value: unknown): void;
  chooseTransport(value: unknown): void;
  plan(size: number, transport: string): TransportPlan;
  label(size: number, transport: string): string;
  relabel(): void;
  /* What the deployment offers: a choice it withholds that is the one made returns to the one always offered. */
  offered(offer: { readonly batch?: boolean; readonly lfs?: boolean }): void;
}

export function createUploadChoices(deps: UploadChoicesDeps): UploadChoices {
  let mode: UploadMode = 'single';
  let transport: TransportChoice = 'auto';

  const plan = (size: number, requested: string): TransportPlan => transportPlan(deps.limits(), deps.provider(), size, requested);
  const label = (size: number, requested: string): string => routeLabel(() => plan(size, requested));

  return {
    mode: () => mode,
    transport: () => transport,
    chooseMode(value) {
      mode = value === 'batch' ? 'batch' : 'single';
      deps.paint('mode', mode);
    },
    chooseTransport(value) {
      transport = normalizeTransportChoice(value);
      deps.paint('transport', transport);
    },
    plan,
    label,
    relabel() {
      for (const queued of deps.queued()) {
        const size = Number(queued.dataset.size);
        if (!Number.isFinite(size)) continue;
        queued.textContent = label(size, queued.dataset.transport || 'auto');
      }
    },
    offered(offer) {
      if (offer.batch === false && mode === 'batch') {
        mode = 'single';
        deps.paint('mode', mode);
      }
      if (offer.lfs === false && transport === 'lfs') {
        transport = 'auto';
        deps.paint('transport', transport);
      }
    }
  };
}
