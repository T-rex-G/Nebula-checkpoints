# Security principles

What a change to Nebulavisory has to keep, whatever the change is for. Who decides what, and what is untrusted, is in
[CLAUDE.md](../../CLAUDE.md). Which process holds what is in [Architecture](../architecture/ARCHITECTURE.md).

A principle says what is meant to hold. It does not say that nothing is missing. The known gaps are in the
[NX-7 handoff](../architecture/mission/NX7_HANDOFF.md), backlog 7, and in the [project state](PROJECT_STATE.md).

The last column names the [decision](../architecture/ARCHITECTURE_DECISIONS.md), with its point, and a test that the
decision gives for it. Rust tests without a folder are in `native/crates/nv-authority-pg/tests/`, the others in `test/`.

| Principle | What it asks of a change | Decided in, held by |
|---|---|---|
| Refuse what is not known | A route, a state, an event or a field that nobody named is refused and not guessed at. A document is taken whole or not at all | ADR-107, ADR-125, ADR-127; `account-route-policy.test.js` |
| Judge a right where it is used | The question is asked again at each step, in the transaction that writes. Work ends when the access it stands on ends | ADR-113 (4 and 9); `scan_races.rs` |
| A message from outside never adds access | It can end access, or be a reason to look. A right rests on a proof, and a proof has an age | ADR-112 (5 and 6), ADR-123; `native/apps/nv-control-plane/tests/assets_flow.rs` |
| Each process holds the least | It is given the settings, secrets and database rights that it needs. A database role that can do more is refused at the start | ADR-101, ADR-111 (4); `role-grants.test.js`, `postgres.rs`, `genesis-host.test.js` |
| Two walls between workspaces | The query names the workspace, and row security stands behind it. Another workspace's record is answered like one that does not exist | ADR-107, ADR-112 (4); `scan_races.rs` |
| A secret stays where it was put | It is in no log, answer, finding or picture. A credential found in a repository is told by where it stands, never by its value, a part of it or a plain digest of it | ADR-112 (3), ADR-120; `scan-exposure.test.js` |
| Read, never run | Source is text. It is not installed, built or started, and the process that analyses it can reach nothing but the plane | ADR-097, ADR-113 (3 and 5); `scan-worker.test.js`, `module-boundaries.test.js` |
| Every input has a bound | What a stranger can send is limited in size, number and time, and is counted against somebody. A bound that was met is said | ADR-105, ADR-112 (6); `rate-admission-server.test.js`, `native-assets-bridge.test.js` |
| What leaves is chosen | Nobody but the repository's own provider is told anything of it before its owner allowed that. The address comes from this code, never from what was read, and no redirect is followed | ADR-114 (2 and 3), ADR-121; `native/apps/nv-control-plane/tests/assets_flow.rs`, `site_probe.rs` beside it |
| Nothing is said to be absent that was not looked for | What was cut short, skipped, old or never asked is said, and the answer is then "not known" | ADR-120 (5), ADR-125, ADR-127 (9); `advisories.rs`, `scan-exposure.test.js` |
| Evidence is added to, not changed | A result names the commit, the rules and the records it rests on. What becomes of it later is written beside it | ADR-127 (1 and 7); `assurance.rs` |
| The same facts give the same answer | A decision reads facts. It asks no model, and it does not depend on the order in which things arrived | ADR-127 (6); `native/crates/nv-authority/src/assurance/tests.rs` |
| A signature says who, not whether it is true | It names the maker. It does not make the thing right or harmless. Nor does a rank, a star or another program's confidence | [NX-7 handoff](../architecture/mission/NX7_HANDOFF.md), "What these cases have in common"; ADR-127, second addendum; `assurance-model.test.js`, for a signature alone |
| There is always a stop | An operator can stop what the service does by itself. A stop takes no approval back and deletes nothing | ADR-122 (6), ADR-123 (10); `sites.rs` |

A new principle needs a decision, and a test that fails when the rule is taken out.
