/*
 * Two branches of the repository open compared: how far the head is ahead
 * of the base and behind it, how many files differ, the difference in each,
 * and -- when the head is ahead -- a pull request opened from that
 * difference, with the two branches compared already chosen as its head
 * and its base. Its button declares what it needs (`pulls.write`), and the
 * page's capabilities decide whether it is offered, as for every control
 * that declares one.
 *
 * A comparison belongs to the repository and the two branches it was asked
 * for: one answered after another was asked for, or after another
 * repository opened, is drawn nowhere. What the provider sends is set as
 * text. The document is handed in, so the same code runs on the page and
 * under a test.
 */

import { escapeHtml } from '../../platform/html.ts';
import { field, items } from '../../platform/values.ts';

/* The two branches chosen: the base compared against, and the head compared with it. */
export interface Sides {
  readonly base: string;
  readonly head: string;
}

export interface ComparisonDeps {
  readonly host: () => HTMLElement | null;
  /* The repository open, as owner/name, or none. */
  readonly where: () => string | null;
  readonly sides: () => Sides;
  readonly compare: (where: string, sides: Sides) => Promise<unknown>;
  /* The difference of each file, drawn into its place. */
  readonly files: (host: HTMLElement, files: readonly unknown[]) => void;
  /* The page's capabilities applied to what was drawn. */
  readonly applyCapabilities: (root: HTMLElement) => void;
  /* A pull request opened from the two branches compared. */
  readonly openPull: (sides: Sides) => void;
}

export interface Comparison {
  run(): Promise<void>;
  /* The comparison shown emptied, and one on its way let go. */
  clear(): void;
}

export function createComparison(deps: ComparisonDeps): Comparison {
  let asking = 0;

  async function run(): Promise<void> {
    const host = deps.host();
    const where = deps.where();
    if (!host || !where) return;
    const sides = deps.sides();
    asking += 1;
    const asked = asking;
    host.innerHTML = '<div class="skeleton" style="height:90px;margin-top:14px"></div>';
    try {
      const result = await deps.compare(where, sides);
      if (asked !== asking || where !== deps.where()) return;
      const files = items(field(result, 'files'));
      const ahead = Number(field(result, 'ahead_by')) || 0;
      host.innerHTML = `
      <div class="cmp-stats">
        <span><b>${ahead}</b> ahead</span>
        <span><b>${Number(field(result, 'behind_by')) || 0}</b> behind</span>
        <span><b>${files.length}</b> files changed</span>
        <span class="mono" style="color:var(--teal)">${escapeHtml(sides.head)} vs ${escapeHtml(sides.base)}</span>
      </div>
      ${ahead > 0 ? '<button class="btn btn-primary small" id="cmpPrBtn" data-feature="pulls.write" style="margin:4px 0 10px">Open PR from this diff \u2726</button>' : ''}
      <div id="cmpFiles"></div>`;
      const place = host.querySelector('#cmpFiles') as HTMLElement;
      deps.files(place, files);
      if (!files.length) place.innerHTML = '<p class="hint">Branches are identical.</p>';
      const open = host.querySelector('#cmpPrBtn');
      if (open) open.addEventListener('click', () => deps.openPull(sides));
      deps.applyCapabilities(host);
    } catch (error) {
      if (asked !== asking || where !== deps.where()) return;
      host.innerHTML = `<p class="hint" style="margin-top:14px">\u26a0 ${escapeHtml(field(error, 'message'))}</p>`;
    }
  }

  return {
    run,
    clear() {
      asking += 1;
      const host = deps.host();
      if (host) host.innerHTML = '';
    }
  };
}
