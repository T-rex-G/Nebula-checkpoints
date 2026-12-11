/*
 * The account page's drawing of a state (ADR-102). Built from elements and
 * text, never from markup strings: nothing the server or the provider says is
 * ever parsed as HTML here.
 *
 * One panel, one state at a time. Clerk's sign-in form is mounted only while
 * the person is signed out, and taken away the moment anything else is true.
 * A state that ends a flow -- a workspace opened, a refusal, a fault -- moves
 * focus to its heading, so a screen reader hears what happened.
 */
import type { AccountState, Refusal } from './account-flow.ts';
import type { ClerkLike } from './clerk-scripts.ts';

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
    return { title: 'Sign-out did not finish', lead: 'Neither NebulaVisory nor Clerk confirmed that your sign-in ended. Your workspace stays hidden here. Try again.' };
  }
  if (!server) {
    return { title: 'Sign-out did not finish', lead: 'Your Clerk sign-in ended, but NebulaVisory could not confirm that your session here ended. Your workspace stays hidden. Try again.' };
  }
  return { title: 'Sign-out did not finish', lead: 'Your NebulaVisory session ended, but Clerk could not be reached to end your sign-in there. Try again before leaving this device.' };
}

const UNAVAILABLE: Readonly<Record<'configuration' | 'provider' | 'service', Copy>> = Object.freeze({
  configuration: { title: 'Sign-in is not set up here', lead: 'This deployment does not sign accounts in yet. Nothing was sent anywhere.' },
  provider: { title: 'Sign-in could not reach the identity provider', lead: 'Check your connection and try again. Your workspace is unaffected.' },
  service: { title: 'NebulaVisory is not answering', lead: 'Your sign-in is safe. Try again in a moment.' }
});

function element<K extends keyof HTMLElementTagNameMap>(doc: Document, tag: K, className?: string, text?: string): HTMLElementTagNameMap[K] {
  const node = doc.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function formatTime(value: string): string {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' });
}

function formatDate(value: string): string {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleDateString(undefined, { year: 'numeric', month: 'long', day: 'numeric' });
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

  function fact(label: string, value: string, mono = false): HTMLElement {
    const row = element(doc, 'div', 'acct-fact');
    row.append(element(doc, 'dt', 'acct-fact-label', label), element(doc, 'dd', mono ? 'acct-fact-value acct-mono' : 'acct-fact-value', value));
    return row;
  }

  function workspace(state: Extract<AccountState, { kind: 'signed-in' }>): HTMLElement[] {
    const card = element(doc, 'section', 'acct-card');
    card.setAttribute('aria-labelledby', 'acctWorkspaceTitle');
    const head = element(doc, 'div', 'acct-card-head');
    const name = element(doc, 'h2', 'acct-card-title', 'Personal workspace');
    name.id = 'acctWorkspaceTitle';
    head.append(name, element(doc, 'span', 'acct-badge', state.body.workspace.role === 'owner' ? 'Owner' : state.body.workspace.role));
    const facts = element(doc, 'dl', 'acct-facts');
    facts.append(
      fact('Signed in as', state.email || 'Your Clerk account'),
      fact('Created', formatDate(state.body.workspace.createdAt)),
      fact('Workspace ID', state.body.workspace.id, true),
      fact('Session', `Confirmed with Clerk until ${formatTime(state.body.session.verifiedUntil)} · ends ${formatTime(state.body.session.expiresAt)}`)
    );
    card.append(head, facts);

    const next = element(doc, 'section', 'acct-card acct-card-quiet');
    next.setAttribute('aria-labelledby', 'acctNextTitle');
    const nextTitle = element(doc, 'h2', 'acct-card-title', 'Connect GitHub');
    nextTitle.id = 'acctNextTitle';
    next.append(nextTitle, element(doc, 'p', 'acct-note',
      'Repositories arrive with the GitHub App connection, the next release. Signing in gives no repository access, and only you can open this workspace.'));

    const actions = element(doc, 'div', 'acct-actions');
    actions.append(button('Sign out', 'secondary', handlers.signOut));
    return [card, next, actions];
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
        heading({ title: 'Sign in to NebulaVisory', lead: 'Your account opens a private workspace that only you can see.' }, false);
        signInForm(true);
        return;
      case 'opening':
        signInForm(false);
        heading({ title: 'Opening your workspace', lead: 'Verifying your sign-in with NebulaVisory.' }, false);
        progress('Verifying…');
        return;
      case 'signed-in':
        signInForm(false);
        heading({ title: 'Your workspace', lead: 'You are signed in. Your workspace is yours alone.' }, true);
        body.replaceChildren(...workspace(state));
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
