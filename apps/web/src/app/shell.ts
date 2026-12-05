/*
 * The page's shell, composed: every request the page makes, a sensitive action
 * authorized once, the short notices, Safe Passage, the overlays' motion and
 * the one dialog. The page composes these first and hands them on by name.
 * What they ask of the rest of the page -- the repository read again, the
 * page cleared when an alpha session ends, the open repository's path, the
 * floating actions settled after a dialog -- is handed in by `hooks`, and
 * asked for only when it is needed, by which time the rest is composed.
 */

import { createTransport } from '../platform/transport.ts';
import type { Transport } from '../platform/transport.ts';
import { state } from '../platform/page-state.ts';
import { createStepUp } from '../features/security/step-up.ts';
import type { StepUp } from '../features/security/step-up.ts';
import { createToasts } from '../components/toasts.ts';
import type { Toast } from '../components/toasts.ts';
import { createSafePassage } from '../features/governance/safe-passage.ts';
import OverlayMotion from '../components/overlay-motion.ts';
import type { OverlayMotion as Overlays } from '../components/overlay-motion.ts';
import { anchorOverlayOrigin } from '../components/overlay-origin.ts';
import { createModal } from '../components/modal.ts';
import type { Modal, ModalRequest } from '../components/modal.ts';
import TrustUI from '../features/trust/TrustViews.tsx';
import { find, need } from './dom.ts';

export interface ShellHooks {
  /* A write was refused because the branch moved: the open repository is read again. */
  readonly onBranchChanged: () => void;
  /* The alpha session ended or was revoked: the page is cleared before the refusal is thrown. */
  readonly onAlphaEnded: (code: string) => Promise<void>;
  /* The open repository's path in the API, or null with none open. */
  readonly repository: () => string | null;
  /* A dialog just finished: a reader between actions, not one reading down the page. */
  readonly dialogClosed: () => void;
}

export interface Shell {
  readonly transport: Transport;
  readonly stepUp: StepUp;
  readonly toast: Toast;
  readonly presentError: (error: unknown) => HTMLElement | null;
  readonly takeSafePassage: ReturnType<typeof createSafePassage>;
  readonly overlays: Overlays;
  readonly dialog: Modal<HTMLElement>;
  readonly modal: (request: ModalRequest<HTMLElement>) => Promise<boolean>;
}

export function composeShell(hooks: ShellHooks): Shell {
  /*
   * Every request the page makes. A write refused because its branch moved
   * reads the repository again; an alpha session that ended or was revoked
   * clears the page and shows why before the refusal reaches the caller.
   */
  const transport = createTransport({
    fetch: (input, init) => fetch(input, init),
    identity: () => state.me,
    storage: () => localStorage,
    now: () => Date.now(),
    onBranchChanged: () => hooks.onBranchChanged(),
    onAlphaEnded: code => hooks.onAlphaEnded(code)
  });
  const { api } = transport;

  /* The page's short notices (components/toasts.ts): shown, said with their tone, and gone. */
  const showToast = createToasts({
    document,
    stack: () => find('#toasts'),
    setTimeout: (run, ms) => setTimeout(run, ms),
    vibrate: ms => { if (navigator.vibrate) navigator.vibrate(ms); }
  });
  const toast: Toast = (message, kind = '') => showToast(message, kind);
  /* An error with nothing to say is said as such by the dialog itself (features/trust/trust-ui.ts's errorView). */
  const presentError = (error: unknown): HTMLElement | null => TrustUI.presentError(error);

  /*
   * Every overlay here opened with an animation and closed with none, a cut.
   * The rules that fixed that live in components/overlay-motion.ts, next to a
   * test that can drive the timer fallback without a browser: the safety of a
   * deferred hide is entirely in what happens when the animation never ends,
   * and that case cannot be reached from the page.
   */
  const overlays = OverlayMotion.createOverlayMotion();
  const { openOverlay, closeOverlay, overlayOpen } = overlays;

  /* The page's one dialog (components/modal.ts). */
  const dialog = createModal<HTMLElement>({
    elements: () => ({
      scrim: need<HTMLElement>('#scrim'), modal: need<HTMLElement>('#modal'), title: need<HTMLElement>('#modalTitle'), body: need<HTMLElement>('#modalBody'),
      ok: need<HTMLButtonElement>('#modalOk'), cancel: need<HTMLButtonElement>('#modalCancel'), close: find<HTMLButtonElement>('#modalClose')
    }),
    overlay: { openOverlay, closeOverlay, overlayOpen },
    anchor: anchorOverlayOrigin,
    epoch: () => state.uiEpoch,
    identity: () => state.me,
    activeElement: () => document.activeElement,
    setTimeout: (run, ms) => setTimeout(run, ms),
    requestAnimationFrame: run => requestAnimationFrame(run),
    /*
     * A dialog just finished is a reader between actions, not one reading down
     * the page: the floating actions come back, wherever the page is scrolled.
     */
    onClosed: () => hooks.dialogClosed()
  });
  dialog.wire();
  const modal = (request: ModalRequest<HTMLElement>): Promise<boolean> => dialog.open(request);

  /* Step-up: a sensitive action authorized once, now (features/security/step-up.ts). */
  const stepUp = createStepUp({
    modal, api, toast: (message, kind) => toast(message, kind), identity: () => state.me,
    field: id => find<HTMLInputElement>(`#${id}`)
  });

  /* Safe Passage, as the page offers it (features/governance/safe-passage.ts). */
  const takeSafePassage = createSafePassage({
    modal, api, toast: (message, kind) => toast(message, kind), presentError, repository: () => hooks.repository()
  });

  return Object.freeze({ transport, stepUp, toast, presentError, takeSafePassage, overlays, dialog, modal });
}
