# Nebulavisory Roadmap

Public alpha: **NO-GO**

The last immutable automated baseline is recorded in
[Project State](PROJECT_STATE.md). The independent-review remediation successor
must be frozen, qualified, and reviewed externally before any live-provider dispatch; this roadmap
does not convert planned work into release evidence.

**Current scope (26 December 2026): NX-8, intelligence and investigation.**
NX-1 to NX-6 made the present product: accounts, repositories connected read
only, scans of one commit with their evidence, and domains and sites. NX-7 made
it follow what changes, and is in `main` since 26 December: scans by a push or a
schedule, activity followed as it is recorded, a dependency judged again when
what is known of it changes, one baseline for a new database, and an earlier
result asked about again when something it rests on changes (ADR-123 to ADR-127
of the [decisions](../architecture/ARCHITECTURE_DECISIONS.md)). All of it was
shown on local processes, and none of it has run on a host.

NX-8 is to find more exactly and to explain better. Its five parts are in this
tree, by pull requests 100 to 107. Each was shown on local processes, a
simulated GitHub and made data, and none of them has run on a host:

1. The engine: candidate 3.2.0 beside 3.0.0, which stays in force. On programs
   that nobody here had read it finds 52 of 64 weak ones, where 3.0.0 finds 26
   ([its record](../architecture/mission/URANUS_3.2.0_CANDIDATE.md)). Only the
   owner can put it in force.
2. Where a workspace stands: figures that each say what they count, out of what
   and what they do not say. Those of what is open lead to the list they count
   (ADR-128, and the [metric contracts](../reference/METRIC_CONTRACTS.md)).
3. An investigation of the evidence: one advisory or one finding followed
   through the records it touches, since when, and what changed (ADR-129).
4. Advisories from a source that is named, with what it covers (ADR-125,
   addendum), and records of a build made from what the build left behind
   (ADR-127, addendum).
5. A foundation for governed agents, inert and off: no model runs, and no tool
   reaches anything ([its contracts](../architecture/mission/GOVERNED_AGENTS.md)).

What it leaves for later:

- When a finding was first seen is not kept beside each result, so no page can
  say how long a repair takes.
- 43 tests that the engine's candidate lacks, and two faults that both engines
  have. Its record names them.
- A page that was refused for asking too often says so and waits for its reader.
  It should ask again by itself.
- The native tests leave no report that the record of a build can read, and no
  workflow makes such a record.
- No archive of the public source of advisories was imported: its terms wait for
  the owner. That source has only some of Node.js's own advisories, so by it
  alone no result that rests on the runtime is known to hold, a build's own two
  among them. A feed has to hold those that Node.js publishes as well.
- One advisory in a very large workspace is looked up without an index of its
  own.
- A real phone, VoiceOver and another screen reader, and WebKit beyond what CI
  runs.

What may come after it, as candidates: agents whose every action is allowed from
outside the agent, and defence that recommends before it acts.

The open gates are in [NX6_GENESIS](../architecture/mission/NX6_GENESIS.md),
section 16.11, the backlog in
[NX7_HANDOFF](../architecture/mission/NX7_HANDOFF.md), and the outside sources
in the [research registry](../reference/RESEARCH_REGISTRY.md). None of it is a
promise.

The phases below are the direction of the earlier programme, kept as it was
written. [Six-system hardening](SIX_SYSTEM_HARDENING.md) was its scope in
October 2026. GitLab and Gitea connections and qualification jobs are removed;
their older records are historical. The
[beta plan](../superpowers/plans/2026-10-06-beta-0-0-1-qualification.md)
describes future readiness work, not a completed beta or permission to launch.

## Phase 1 — Secure Access and Policy Digital Twin

**Status:** Historical Phase 1 work is complete; the recorded alpha.17
baseline's automated gate passed while its own independent review
`912555dd-72ab-4662-9645-2313007eea3d` failed, and public alpha is NO-GO. A
later remediation review passed against a successor; that does not change the
recorded baseline's result.

Tasks 1–21 delivered and qualified the secure access, central mutation,
governance, evidence, recovery, and provider-compatibility foundation. This
closure is not a production-readiness or hosted-public-alpha claim.

## Controlled hosted public-alpha readiness

**Status:** Independent-review remediation successor in progress; follow-up
review, live-provider, hosted, manual-accessibility, and final gates remain pending.

The successor programme establishes product truth, controlled invitation and
sandbox enforcement, credential and privacy lifecycle controls, capability-aware
UX, Render/Neon operations, and exact-candidate qualification. The cohort
remains closed until all release gates pass.

## Phase 2 — Repository Trust Digital Twin

**Status:** Planned after public-alpha readiness.

Model repository trust posture, controls, permissions, CI/CD, dependencies,
security configuration, governance drift, evidence, and explainable scoring.

## Phase 3 — Verified Recovery Game Day

**Status:** Planned after Phase 2.

Exercise restore workflows, measure recovery point and time, verify results,
record evidence, and track remediation.

## Phase 4 — Organization-Wide Intelligence

**Status:** Planned after Phase 3.

Add multi-repository governance visibility, inherited policies, portfolio
analysis, trends, reporting, and prioritised remediation.

## Phase 5 — Customer-Controlled Evidence Retention

**Status:** Accepted later-phase direction, planned after Phase 4.

Persist the stable signed evidence envelopes from Phase 1 to customer-controlled
S3-compatible storage under customer credentials, region, and retention policy.
This is not implemented in the current successor.
