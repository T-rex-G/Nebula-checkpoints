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

NX-8 is to find more exactly and to explain better. Its parts, each in small
pull requests:

1. The engine: a candidate beside 3.0.0, which stays in force. It is measured on
   cases it has not seen, and only the owner can put it in force.
2. Where a workspace stands: figures that each say what they count, out of what
   and what they do not say, and that lead to the list they count.
3. An investigation of the evidence: how records relate, since when, and what
   changed.
4. Advisories from a source that is named, with what it covers, and records of a
   build made from what the build left behind.
5. A foundation for governed agents, inert and off: no model runs, and no tool
   reaches anything.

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
