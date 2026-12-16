/*
 * The workspace's Integrations and Assets pages, drawn inside the workspace
 * shell (apps/web/src/account/WorkspaceShell.tsx) once the contract says
 * their capability is available. What each state means is
 * assets-model.ts's; this draws it.
 *
 * Every answer the service can give is shown as what it is: still reading,
 * could not be read, refused in the server's own words, empty, or the
 * connections and repositories it listed. Nothing the service sends is ever
 * parsed as markup. Outcomes -- of the installation flow, of verifying,
 * disconnecting, selecting -- are said once in a live region and stay on
 * the page until the next one.
 */
import { useCallback, useEffect, useRef, useState } from 'react';
import type { ReactElement, ReactNode } from 'react';

import {
  INTEGRATIONS_PAGE, NO_ANSWER, OVERVIEW_PATH, SIGNED_OUT, START_PATH, accountKindLabel, canAct, connectionPath, failureText, groupByConnection,
  noToggleText, outcomeOf, presenceLabel, proofText, readOverview, readStart, readVerified, reasonText, selectionLabel, stateLabel, stateSentence,
  toggleOf, togglePath
} from './assets-model.ts';
import type { Answer, Connection, Overview, Repository } from './assets-model.ts';

/* What a page needs of the shell: the server, and the account flow when the server refuses the session. */
export interface PageDeps {
  readonly api: (method: 'GET' | 'POST', path: string, body?: unknown) => Promise<Answer>;
  readonly reauthenticate: () => void;
}

/* A link to another page of the workspace, drawn by the shell. */
export type PageLinkOf = (to: string, text: string) => ReactElement;

export type Send = (method: 'GET' | 'POST', path: string, body?: unknown) => Promise<Answer | null>;

const OK_FROM = 200;
const OK_BELOW = 300;
export const succeeded = (answer: Answer): boolean => answer.status >= OK_FROM && answer.status < OK_BELOW;

/*
 * One request, answered or null when no answer came back. A refused session
 * hands the page back to the account flow -- once, until an answer is not a
 * refusal -- and is still returned, so the page says the server's words.
 */
export function useSend(deps: PageDeps): Send {
  const asked = useRef(false);
  return useCallback(async (method, path, body) => {
    let answer: Answer;
    try { answer = await deps.api(method, path, body); } catch { return null; }
    if (answer.status !== SIGNED_OUT) asked.current = false;
    else if (!asked.current) { asked.current = true; deps.reauthenticate(); }
    return answer;
  }, [deps]);
}

export type Loaded<T> =
  | { readonly kind: 'loading' }
  | { readonly kind: 'ready'; readonly value: T }
  | { readonly kind: 'failed'; readonly said: string };

/* An answer read into a value, or why it could not be. */
export function loaded<T>(answer: Answer | null, read: (body: unknown) => T | null, unreadable: string): Loaded<T> {
  if (!answer) return { kind: 'failed', said: NO_ANSWER };
  if (!succeeded(answer)) return { kind: 'failed', said: failureText(answer) };
  const value = read(answer.body);
  return value === null ? { kind: 'failed', said: unreadable } : { kind: 'ready', value };
}

/* The overview, read when the page opens and again on reload; what is shown stays until the next answer replaces it. */
export function useOverview(send: Send): { readonly standing: Loaded<Overview>; readonly reload: () => void } {
  const [standing, setStanding] = useState<Loaded<Overview>>({ kind: 'loading' });
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    let live = true;
    void (async () => {
      const answer = await send('GET', OVERVIEW_PATH);
      if (live) setStanding(loaded(answer, readOverview, 'The answer about connected assets could not be read, so nothing is shown.'));
    })();
    return () => { live = false; };
  }, [send, attempt]);
  const reload = useCallback(() => setAttempt(n => n + 1), []);
  return { standing, reload };
}

export function formatInstant(value: string): string {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
}

export function When({ at }: { readonly at: string }): ReactElement {
  return <time dateTime={at}>{formatInstant(at)}</time>;
}

export function Fact({ label, children }: { readonly label: string; readonly children: ReactNode }): ReactElement {
  return (
    <div className="ws-fact">
      <dt className="ws-fact-label">{label}</dt>
      <dd className="ws-fact-value">{children}</dd>
    </div>
  );
}

/* An outcome, said once to a screen reader and kept in view until the next. The region is there before anything is said in it. */
export function Outcome({ said }: { readonly said: string }): ReactElement {
  return (
    <>
      <div className="ws-sr" role="status" aria-live="polite" aria-atomic="true">{said}</div>
      {said ? <p className="ws-notice">{said}</p> : null}
    </>
  );
}

export function Reading({ what }: { readonly what: string }): ReactElement {
  return <p className="ws-text ws-status" role="status">{what}</p>;
}

export function Failed({ said, retry }: { readonly said: string; readonly retry: () => void }): ReactElement {
  return (
    <div className="ws-card ws-card-quiet" role="alert">
      <p className="ws-text">{said}</p>
      <div className="ws-actions"><button type="button" className="ws-btn ws-btn-secondary" onClick={retry}>Try again</button></div>
    </div>
  );
}

/* A question before something that cannot be undone here: the browser's own modal dialog, focus on the safe answer, and back where it came from. */
function ConfirmDialog({ open, title, children, confirm, busy, onConfirm, onCancel }: {
  readonly open: boolean; readonly title: string; readonly children: ReactNode; readonly confirm: string; readonly busy: boolean;
  readonly onConfirm: () => void; readonly onCancel: () => void;
}): ReactElement {
  const dialog = useRef<HTMLDialogElement>(null);
  const cancel = useRef<HTMLButtonElement>(null);
  const from = useRef<Element | null>(null);
  useEffect(() => {
    const node = dialog.current;
    if (!node) return;
    if (open && !node.open) {
      from.current = document.activeElement;
      node.showModal();
      cancel.current?.focus();
    } else if (!open && node.open) {
      node.close();
      if (from.current instanceof HTMLElement && from.current.isConnected) from.current.focus();
    }
  }, [open]);
  return (
    <dialog ref={dialog} className="ws-dialog" aria-labelledby="wsDialogTitle" aria-describedby="wsDialogBody"
      onCancel={event => { event.preventDefault(); if (!busy) onCancel(); }}>
      <h2 className="ws-card-title" id="wsDialogTitle">{title}</h2>
      <div className="ws-dialog-body" id="wsDialogBody">{children}</div>
      <div className="ws-actions">
        <button ref={cancel} type="button" className="ws-btn ws-btn-secondary" onClick={onCancel} disabled={busy}>Cancel</button>
        <button type="button" className="ws-btn ws-btn-primary" onClick={onConfirm} disabled={busy}>{busy ? `${confirm}…` : confirm}</button>
      </div>
    </dialog>
  );
}

/* ---- Integrations ----------------------------------------------------------- */

type Action = 'verify' | 'disconnect';

function ConnectionItem({ connection, working, error, onVerify, onDisconnect }: {
  readonly connection: Connection; readonly working: Action | null; readonly error: string | null;
  readonly onVerify: () => void; readonly onDisconnect: () => void;
}): ReactElement {
  const reason = reasonText(connection.reason);
  const proof = proofText(connection);
  const titleId = `wsConnection-${connection.connectionId}`;
  return (
    <li className="ws-row ws-row-stack">
      <div className="ws-card-head">
        <h3 className="ws-subtitle" id={titleId}>{connection.accountLogin}</h3>
        <span className="ws-state">{stateLabel(connection.state)}</span>
      </div>
      <dl className="ws-facts">
        <Fact label="State">{stateSentence(connection.state)}{reason ? ` ${reason}` : ''}</Fact>
        <Fact label="Account">{accountKindLabel(connection.accountKind)}</Fact>
        <Fact label="Repositories">{selectionLabel(connection.repositorySelection)}</Fact>
        <Fact label="Last verified">{connection.verifiedAt ? <When at={connection.verifiedAt} /> : 'Never'}</Fact>
        {proof ? <Fact label="Proof">{proof}</Fact> : null}
        <Fact label="Installation"><span className="ws-mono">{connection.installationId}</span></Fact>
      </dl>
      {error ? <p className="ws-text ws-error" role="alert">{error}</p> : null}
      {canAct(connection) ? (
        <div className="ws-actions">
          <button type="button" className="ws-btn ws-btn-secondary ws-btn-small" disabled={working !== null}
            aria-label={`Verify again, ${connection.accountLogin}`} onClick={onVerify}>{working === 'verify' ? 'Verifying…' : 'Verify again'}</button>
          <button type="button" className="ws-btn ws-btn-secondary ws-btn-small" disabled={working !== null}
            aria-label={`Disconnect, ${connection.accountLogin}`} onClick={onDisconnect}>Disconnect</button>
        </div>
      ) : null}
    </li>
  );
}

export function IntegrationsPage({ deps }: { readonly deps: PageDeps }): ReactElement {
  const send = useSend(deps);
  const { standing, reload } = useOverview(send);
  const [said, say] = useState('');
  const [starting, setStarting] = useState(false);
  const [startError, setStartError] = useState<string | null>(null);
  const [working, setWorking] = useState<{ readonly id: string; readonly action: Action } | null>(null);
  const [errors, setErrors] = useState<Readonly<Record<string, string>>>({});
  const [asking, setAsking] = useState<Connection | null>(null);

  /* The installation flow's outcome, from the address it came back to: said once, then taken out of the address. */
  useEffect(() => {
    const outcome = outcomeOf(window.location.pathname, window.location.search, window.location.hash);
    if (!outcome) return;
    window.history.replaceState(window.history.state, '', outcome.address);
    say(outcome.said);
  }, []);

  const failed = (id: string, text: string | null): void => setErrors(now => {
    const { [id]: _gone, ...rest } = now;
    return text ? { ...rest, [id]: text } : rest;
  });

  const connect = async (): Promise<void> => {
    setStarting(true);
    setStartError(null);
    const answer = await send('POST', START_PATH);
    const location = answer && succeeded(answer) ? readStart(answer.body) : null;
    /* GitHub takes the page from here; the button stays busy until it does. */
    if (location) { window.location.assign(location); return; }
    setStarting(false);
    if (!answer) setStartError(NO_ANSWER);
    else setStartError(succeeded(answer) ? 'The service did not say where to continue in GitHub, so nothing was started.' : failureText(answer));
  };

  const verify = async (connection: Connection): Promise<void> => {
    setWorking({ id: connection.connectionId, action: 'verify' });
    failed(connection.connectionId, null);
    const answer = await send('POST', connectionPath(connection.connectionId, 'verify'));
    setWorking(null);
    reload();
    const verified = answer && succeeded(answer) ? readVerified(answer.body) : null;
    if (verified) {
      const reason = reasonText(verified.reason);
      say(`GitHub was asked again about ${connection.accountLogin}: ${stateLabel(verified.state).toLowerCase()}.${reason ? ` ${reason}` : ''}`);
      return;
    }
    if (!answer) { failed(connection.connectionId, NO_ANSWER); return; }
    failed(connection.connectionId, succeeded(answer) ? 'The answer could not be read. The connection below is as the service now lists it.' : failureText(answer));
  };

  const disconnect = async (): Promise<void> => {
    if (!asking) return;
    const connection = asking;
    setWorking({ id: connection.connectionId, action: 'disconnect' });
    failed(connection.connectionId, null);
    const answer = await send('POST', connectionPath(connection.connectionId, 'disconnect'));
    setWorking(null);
    setAsking(null);
    reload();
    if (answer && succeeded(answer)) {
      say(`${connection.accountLogin} is disconnected here. The GitHub App stays installed on that account until it is removed in GitHub's settings for it.`);
      return;
    }
    failed(connection.connectionId, answer ? failureText(answer) : NO_ANSWER);
  };

  const overview = standing.kind === 'ready' ? standing.value : null;
  const connectLabel = overview?.connections.some(canAct) ? 'Connect another account' : 'Connect GitHub';
  return (
    <>
      <Outcome said={said} />
      <section className="ws-card" aria-labelledby="wsConnectTitle">
        <h2 className="ws-card-title" id="wsConnectTitle">GitHub</h2>
        <p className="ws-text">
          Connecting installs {overview?.provider.app ? <>the <span className="ws-mono">{overview.provider.app}</span> GitHub App</> : 'a GitHub App'} on
          an account you choose, for the repositories you choose. It asks to read contents and metadata only. An installation granted more than that, or
          every repository of the account, is held until it is narrowed in GitHub and verified again.
        </p>
        <div className="ws-actions">
          <button type="button" className="ws-btn ws-btn-primary" onClick={() => { void connect(); }} disabled={starting}>
            {starting ? 'Opening GitHub…' : connectLabel}
          </button>
        </div>
        {startError ? <p className="ws-text ws-error" role="alert">{startError}</p> : null}
      </section>
      <section className="ws-card" aria-labelledby="wsConnectionsTitle">
        <h2 className="ws-card-title" id="wsConnectionsTitle">Connections</h2>
        {standing.kind === 'loading' ? <Reading what="Reading this workspace's connections…" /> : null}
        {standing.kind === 'failed' ? <Failed said={standing.said} retry={reload} /> : null}
        {overview && overview.connections.length === 0 ? <p className="ws-text ws-muted">No GitHub installation is connected to this workspace.</p> : null}
        {overview && overview.connections.length > 0 ? (
          <ul className="ws-rows">
            {overview.connections.map(connection => (
              <ConnectionItem key={connection.connectionId} connection={connection}
                working={working?.id === connection.connectionId ? working.action : null} error={errors[connection.connectionId] ?? null}
                onVerify={() => { void verify(connection); }} onDisconnect={() => setAsking(connection)} />
            ))}
          </ul>
        ) : null}
      </section>
      <ConfirmDialog open={asking !== null} title={asking ? `Disconnect ${asking.accountLogin}?` : 'Disconnect?'} confirm="Disconnect"
        busy={working?.action === 'disconnect'} onConfirm={() => { void disconnect(); }} onCancel={() => setAsking(null)}>
        <p className="ws-text">
          This ends this workspace&apos;s access, here, to the repositories the installation on {asking?.accountLogin ?? 'that account'} covers.
          Nothing new reads them, and they can no longer be selected.
        </p>
        <p className="ws-text ws-muted">
          The GitHub App stays installed on {asking?.accountLogin ?? 'that account'}. Removing it from GitHub is done in GitHub&apos;s settings for that account.
        </p>
      </ConfirmDialog>
    </>
  );
}

/* ---- Assets ----------------------------------------------------------------- */

function RepositoryItem({ repository, connection, working, error, onToggle }: {
  readonly repository: Repository; readonly connection: Connection | null; readonly working: boolean; readonly error: string | null;
  readonly onToggle: (toggle: 'select' | 'deselect') => void;
}): ReactElement {
  const toggle = toggleOf(repository, connection);
  const why = noToggleText(repository, connection);
  const [verb, busy] = toggle === 'select' ? ['Select', 'Selecting…'] : ['Deselect', 'Deselecting…'];
  return (
    <li className="ws-row">
      <div className="ws-row-main">
        <p className="ws-row-title ws-mono">{repository.fullName}</p>
        <p className="ws-row-meta">
          {repository.private ? 'Private' : 'Public'}
          <span aria-hidden="true"> · </span>default branch <span className="ws-mono">{repository.defaultBranch || 'not named'}</span>
          <span aria-hidden="true"> · </span>{presenceLabel(repository.presence)}
          <span aria-hidden="true"> · </span>{repository.selected ? 'Selected' : 'Not selected'}
        </p>
        {error ? <p className="ws-text ws-error" role="alert">{error}</p> : null}
        {why ? <p className="ws-row-meta">{why}</p> : null}
      </div>
      {toggle ? (
        <button type="button" className="ws-btn ws-btn-secondary ws-btn-small" disabled={working} aria-label={`${verb} ${repository.fullName}`}
          onClick={() => onToggle(toggle)}>
          {working ? busy : verb}
        </button>
      ) : null}
    </li>
  );
}

export function AssetsPage({ deps, link }: { readonly deps: PageDeps; readonly link: PageLinkOf }): ReactElement {
  const send = useSend(deps);
  const { standing, reload } = useOverview(send);
  const [said, say] = useState('');
  const [working, setWorking] = useState<string | null>(null);
  const [errors, setErrors] = useState<Readonly<Record<string, string>>>({});

  const toggle = async (repository: Repository, which: 'select' | 'deselect'): Promise<void> => {
    setWorking(repository.assetId);
    setErrors(({ [repository.assetId]: _gone, ...rest }) => rest);
    const answer = await send('POST', togglePath(repository.assetId, which));
    setWorking(null);
    reload();
    if (answer && succeeded(answer)) {
      say(which === 'select' ? `${repository.fullName} is selected.` : `${repository.fullName} is no longer selected.`);
      return;
    }
    const text = answer ? failureText(answer) : NO_ANSWER;
    setErrors(now => ({ ...now, [repository.assetId]: text }));
  };

  if (standing.kind === 'loading') return <><Outcome said={said} /><Reading what="Reading this workspace's repositories…" /></>;
  if (standing.kind === 'failed') return <><Outcome said={said} /><Failed said={standing.said} retry={reload} /></>;
  const groups = groupByConnection(standing.value);
  if (groups.length === 0) {
    return (
      <section className="ws-card ws-card-quiet" aria-labelledby="wsAssetsEmpty">
        <h2 className="ws-card-title" id="wsAssetsEmpty">No repositories</h2>
        <p className="ws-text">No GitHub installation is connected to this workspace, so it has no repositories.</p>
        {link(INTEGRATIONS_PAGE, 'Connect GitHub in Integrations')}
      </section>
    );
  }
  return (
    <>
      <Outcome said={said} />
      <p className="ws-text ws-muted">Selected repositories are the ones Code Security may read. Only a listed repository of a verified connection can be selected.</p>
      {groups.map(({ connection, repositories }) => {
        const id = connection?.connectionId ?? 'unlisted';
        const proof = connection ? proofText(connection) : null;
        return (
          <section className="ws-card" key={id} aria-labelledby={`wsGroup-${id}`}>
            <div className="ws-card-head">
              <h2 className="ws-card-title" id={`wsGroup-${id}`}>{connection ? connection.accountLogin : 'Connection not listed'}</h2>
              {connection ? <span className="ws-state">{stateLabel(connection.state)}</span> : null}
            </div>
            {connection && connection.state !== 'verified' ? <p className="ws-text ws-muted">{stateSentence(connection.state)}</p> : null}
            {connection?.state === 'verified' && !connection.proofFresh && proof ? <p className="ws-text ws-muted">{proof}</p> : null}
            {repositories.length === 0
              ? <p className="ws-text ws-muted">GitHub lists no repositories for this installation.</p>
              : (
                <ul className="ws-rows">
                  {repositories.map(repository => (
                    <RepositoryItem key={repository.assetId} repository={repository} connection={connection} working={working === repository.assetId}
                      error={errors[repository.assetId] ?? null} onToggle={which => { void toggle(repository, which); }} />
                  ))}
                </ul>
              )}
          </section>
        );
      })}
      {link(INTEGRATIONS_PAGE, 'Manage connections in Integrations')}
    </>
  );
}
