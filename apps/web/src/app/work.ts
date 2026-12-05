/*
 * The repository open in the workbench, as the composition reads it: its
 * path in the API, whether the reader is visiting somebody else's, and its
 * branches' heads -- the head a write expects to land on, and the head a
 * write that landed leaves behind. A write sent with the head it expects is
 * refused by the server when the branch moved meanwhile, rather than laid
 * over a change the reader never saw.
 */

import { pageStore, state } from '../platform/page-state.ts';
import { record } from './dom.ts';

const SHA = /^[0-9a-f]{40}$/i;

/* A record the page keeps, to change inside the store's own change of it. */
function isEntry(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}

/* The open repository's path in the API, owner and name; empty with none open. */
export function workPath(): string {
  const work = record(state.work);
  return work ? `${String(work.owner)}/${String(work.repo)}` : '';
}

/* Whether the repository open is somebody else's, read but not written to. */
export function visiting(): boolean {
  return Boolean(record(state.work)?.visitor);
}

/* The branch open, or the one named. */
function branchOf(branch: unknown): unknown {
  return branch === undefined ? record(state.work)?.branch : branch;
}

/* The open repository's record of a branch, or null when it has none by that name. */
function branchRecord(branch: unknown): Record<string, unknown> | null {
  const branches = record(state.work)?.branches;
  if (!Array.isArray(branches)) return null;
  const found: unknown = branches.find(item => record(item)?.name === branch);
  return isEntry(found) ? found : null;
}

/* The head the branch was last read at, or empty when it is not known. */
export function branchHead(branch?: unknown): string {
  const sha = branchRecord(branchOf(branch))?.sha;
  return typeof sha === 'string' && SHA.test(sha) ? sha : '';
}

/* A write's body with the head it expects the branch to be at, where that head is known. */
export function guardedWrite(extra: Readonly<Record<string, unknown>> = {}, branch?: unknown): Readonly<Record<string, unknown>> {
  const expectedHeadSha = branchHead(branch);
  return expectedHeadSha ? { ...extra, expectedHeadSha } : extra;
}

/* The head a write left the branch at, kept as the head the next write expects. */
export function rememberHead(commit: unknown, branch?: unknown): void {
  if (!SHA.test(String(commit || ''))) return;
  const entry = branchRecord(branchOf(branch));
  if (entry) pageStore.mutate('work', () => { entry.sha = String(commit); });
}
