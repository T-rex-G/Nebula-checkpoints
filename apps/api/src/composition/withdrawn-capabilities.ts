/*
 * The release capability document's features this product no longer offers,
 * withdrawn from the document every deployment serves (NX-2 closure, A2/A3).
 * config/public-alpha-capabilities.json stays as alpha.17 qualified it; what
 * /api/capabilities projects, what the route guards check and what an older
 * page's caps read is the release document with these marked Unavailable.
 *
 *  - Retired: every route each one gated answers 410 ROUTE_RETIRED in every
 *    profile (the NX-0 ledger's retire rows, ACCOUNT_ROUTE_TABLE's `retired`).
 *    `lfs` is not withdrawn: besides uploads (retired) it gates reading a
 *    repository's LFS objects, which the GitHub profile still does.
 *  - Held: restoring, resetting and reverting a repository write to it. The
 *    ledger defers them to the owner; until then their routes check
 *    `recovery.write`, which is withdrawn, so each refuses before any
 *    provider call. Comparing, previewing and signing snapshots stay under
 *    `recovery`.
 */

import type { CapabilityDocument } from '../../../../packages/contracts/src/capability.ts';
/* The registry itself, not the composition's re-exports: the continuity tooling reads this list from a release archive too. */
import capabilityRegistry from '../../../../src/capability-registry.js';

const { withdrawCapabilities } = capabilityRegistry;

/* Served in every profile, so it names no page: the GitHub profile has no /workspace (C2). */
const RETIRED = 'Retired: this deployment no longer offers this operation.';
const HELD = 'Held: writing to a repository to restore, reset or revert it waits for the owner\'s decision (NX-0 ledger, deferred).';

export const WITHDRAWN_CAPABILITIES: Readonly<Record<string, string>> = Object.freeze({
  'branches.write': RETIRED,
  'file.batch': RETIRED,
  'file.delete': RETIRED,
  'file.rename': RETIRED,
  'file.write': RETIRED,
  'folder.move': RETIRED,
  'issues.write': RETIRED,
  'native-push': RETIRED,
  notifications: RETIRED,
  'pulls.write': RETIRED,
  'releases.write': RETIRED,
  'repository.create': RETIRED,
  'repository.delete': RETIRED,
  'stars.read': RETIRED,
  'stars.write': RETIRED,
  'upload-security': RETIRED,
  'workflows.rerun': RETIRED,
  'recovery.write': HELD
});

/* Where accounts sign in no GitHub account is connected, and none can be (G1a). */
export const NOT_CONNECTED = 'Not connected: where accounts sign in, no GitHub account is connected. What this workspace offers is its contract, /api/workspaces/current/contract.';

/*
 * The document served where accounts sign in: every feature it describes, in
 * every provider and profile, withdrawn as not connected. It keeps its shape,
 * so an older page that asks reads each feature Unavailable and offers none.
 */
export function withdrawEveryCapability(document: CapabilityDocument): CapabilityDocument {
  const providers = document.providers ?? {};
  const features = new Set(Object.values(providers).flatMap(profiles => Object.values(profiles).flatMap(entries => Object.keys(entries))));
  return withdrawCapabilities(document, Object.fromEntries([...features].map(feature => [feature, NOT_CONNECTED])));
}
