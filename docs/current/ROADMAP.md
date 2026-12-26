# Nebulavisory Roadmap

Public alpha: **NO-GO**

The last immutable automated baseline is recorded in
[Project State](PROJECT_STATE.md). The independent-review remediation successor
must be frozen, qualified, and reviewed externally before any live-provider dispatch; this roadmap
does not convert planned work into release evidence.

**Current scope (24 December 2026): NX-7, continuous security intelligence.**
NX-1 to NX-6 made the present product: accounts, repositories connected read
only, scans of one commit with their evidence, and domains and sites. NX-7
makes it follow what changes. In this order, each in small pull requests:

1. A bounded consolidation: the governing record, then one baseline of the
   database for new installations *(both proposed; the baseline is ADR-126)*.
2. The continuous loop for a connected repository: a signed change at the
   provider, or a schedule the owner chose, leads to a scan of one commit, to
   what changed in its findings, and to live activity. An advisory that changes
   is judged against the inventory already held. *(Proposed, all of it: scans by
   a push or a schedule, activity followed as it is recorded, and a dependency
   judged again when what is known of it changes, ADR-123 to ADR-125 of the
   [decisions](../architecture/ARCHITECTURE_DECISIONS.md); and the same loop
   over a second provider, a made-up one.)*
3. A measured candidate of the engine beside the qualified 3.0.0.
4. Assurance Recall: a conclusion is marked stale when what it stood on moves,
   and only then. *(Proposed, a first slice of it: ADR-127. What is deployed is
   not collected, and is said to be not known.)*

The open gates are in [NX6_GENESIS](../architecture/mission/NX6_GENESIS.md),
section 16.11, and the backlog and research in
[NX7_HANDOFF](../architecture/mission/NX7_HANDOFF.md). None of it is a promise.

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
