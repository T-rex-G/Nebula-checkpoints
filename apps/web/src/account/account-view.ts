/*
 * The account page's drawing of a state (ADR-102). Built from elements and
 * text, never from markup strings: nothing the server or the provider says is
 * ever parsed as HTML here.
 *
 * One panel, one state at a time. Clerk's sign-in form is mounted only while
 * the person is signed out, and taken away the moment anything else is true.
 * A state that ends a flow -- a refusal, a fault -- moves focus to its
 * heading, so a screen reader hears what happened. The signed-in workspace is
 * not drawn here: it is its own shell (WorkspaceShell.tsx), drawn in place of
 * this panel, which then only names the state for anything that reads it.
 */
import type { AccountState, Refusal } from './account-flow.ts';
import type { ClerkLike } from './clerk-scripts.ts';
import { PRODUCT_NAME } from '../../../../packages/contracts/src/product.ts';

export interface AccountViewHandlers {
  readonly signOut: () => void;
  readonly retry: () => void;
}

interface Copy {
  readonly title: string;
  readonly lead: string;
}

const REFUSED: Readonly<Record<Refusal, Copy>> = Object.freeze({
  suspended: { title: 'This account is suspended', lead: 'Access is paused by the operator. Your workspace and its records are kept. Contact the operator to restore access.' },
  closed: { title: 'This account is closed', lead: 'A closed account cannot sign in again. Contact the operator if you think this is a mistake.' },
  held: { title: 'This account is held for review', lead: 'Earlier records under this account are waiting for an operator\'s decision. Contact the operator.' },
  unverified: { title: 'Your sign-in could not be verified', lead: 'Sign in again. If this keeps happening, the deployment\'s identity settings need attention.' }
});

/* A sign-out that did not finish, by which session was not confirmed ended. The workspace stays hidden either way. */
function signOutFailed(server: boolean, provider: boolean): Copy {
  if (!server && !provider) {
    return { title: 'Sign-out did not finish', lead: `Neither ${PRODUCT_NAME} nor Clerk confirmed that your sign-in ended. Your workspace stays hidden here. Try again.` };
  }
  if (!server) {
    return { title: 'Sign-out did not finish', lead: `Your Clerk sign-in ended, but ${PRODUCT_NAME} could not confirm that your session here ended. Your workspace stays hidden. Try again.` };
  }
  return { title: 'Sign-out did not finish', lead: `Your ${PRODUCT_NAME} session ended, but Clerk could not be reached to end your sign-in there. Try again before leaving this device.` };
}

const UNAVAILABLE: Readonly<Record<'configuration' | 'provider' | 'service', Copy>> = Object.freeze({
  configuration: { title: 'Sign-in is not set up here', lead: 'This deployment does not sign accounts in yet. Nothing was sent anywhere.' },
  provider: { title: 'Sign-in could not reach the identity provider', lead: 'Check your connection and try again. Your workspace is unaffected.' },
  service: { title: `${PRODUCT_NAME} is not answering`, lead: 'Your sign-in is safe. Try again in a moment.' }
});

function element<K extends keyof HTMLElementTagNameMap>(doc: Document, tag: K, className?: string, text?: string): HTMLElementTagNameMap[K] {
  const node = doc.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

export function createAccountView(doc: Document, handlers: AccountViewHandlers) {
  const panel = (id: string): HTMLElement => {
    const node = doc.getElementById(id);
    if (!node) throw new Error(`The account page is missing #${id}`);
    return node;
  };
  const title = panel('acctTitle');
  const lead = panel('acctLead');
  const status = panel('acctStatus');
  const mount = panel('acctSignIn');
  const body = panel('acctBody');
  let clerk: ClerkLike | null = null;
  let mounted = false;

  function heading(copy: Copy, announce: boolean): void {
    title.textContent = copy.title;
    lead.textContent = copy.lead;
    if (announce) title.focus({ preventScroll: true });
  }

  function progress(text: string): void {
    status.replaceChildren(element(doc, 'span', 'acct-spinner'), element(doc, 'span', 'acct-status-text', text));
    status.hidden = false;
  }

  function button(text: string, kind: 'primary' | 'secondary', onClick: () => void): HTMLButtonElement {
    const node = element(doc, 'button', `acct-btn acct-btn-${kind}`, text);
    node.type = 'button';
    node.addEventListener('click', onClick);
    return node;
  }

  function signInForm(show: boolean): void {
    mount.hidden = !show;
    if (show && clerk && !mounted) {
      clerk.mountSignIn(mount, { routing: 'hash', withSignUp: true, fallbackRedirectUrl: '/account', signUpFallbackRedirectUrl: '/account' });
      mounted = true;
    }
    if (!show && clerk && mounted) {
      clerk.unmountSignIn(mount);
      mounted = false;
    }
  }

  function render(state: AccountState): void {
    status.hidden = true;
    body.replaceChildren();
    switch (state.kind) {
      case 'loading':
        signInForm(false);
        heading({ title: 'Sign in', lead: 'Preparing a secure sign-in.' }, false);
        progress('Connecting to the identity provider…');
        return;
      case 'signed-out':
        heading({ title: `Sign in to ${PRODUCT_NAME}`, lead: 'Your account opens a private workspace that only you can see.' }, false);
        signInForm(true);
        return;
      case 'opening':
        signInForm(false);
        heading({ title: 'Opening your workspace', lead: `Verifying your sign-in with ${PRODUCT_NAME}.` }, false);
        progress('Verifying…');
        return;
      case 'signed-in':
        /* The workspace shell is drawn in this panel's place, and takes focus to its own heading. */
        signInForm(false);
        heading({ title: 'Your workspace is open', lead: 'You are signed in. Your workspace is yours alone.' }, false);
        return;
      case 'signing-out':
        signInForm(false);
        heading({ title: 'Signing out', lead: 'Ending your session here and with Clerk.' }, false);
        progress('Signing out…');
        return;
      case 'refused': {
        signInForm(false);
        heading(REFUSED[state.refusal], true);
        const again = state.refusal === 'unverified';
        const actions = element(doc, 'div', 'acct-actions');
        actions.append(button(again ? 'Sign in again' : 'Sign out', again ? 'primary' : 'secondary', handlers.signOut));
        body.replaceChildren(actions);
        return;
      }
      case 'sign-out-failed': {
        signInForm(false);
        heading(signOutFailed(state.server, state.provider), true);
        const actions = element(doc, 'div', 'acct-actions');
        actions.append(button('Try again', 'primary', handlers.signOut));
        body.replaceChildren(actions);
        return;
      }
      case 'unavailable': {
        signInForm(false);
        heading(UNAVAILABLE[state.reason], true);
        if (state.reason === 'configuration') return;
        const actions = element(doc, 'div', 'acct-actions');
        actions.append(button('Try again', 'primary', handlers.retry), button('Sign out', 'secondary', handlers.signOut));
        body.replaceChildren(actions);
        return;
      }
    }
  }

  return Object.freeze({
    render,
    attach(instance: ClerkLike) { clerk = instance; }
  });
}

export type AccountView = ReturnType<typeof createAccountView>;
