# Nebulavisory Roadmap

Public alpha: **NO-GO**

The last immutable automated baseline is recorded in
[Project State](PROJECT_STATE.md). The independent-review remediation successor
must be frozen, qualified, and reviewed externally before any live-provider dispatch; this roadmap
does not convert planned work into release evidence.

**Current scope (28 December 2026): NX-9, one product.**
NX-1 to NX-6 made the present product: accounts, repositories connected read
only, scans of one commit with their evidence, and domains and sites. NX-7 made
it follow what changes, and is in `main` since 26 December: scans by a push or a
schedule, activity followed as it is recorded, a dependency judged again when
what is known of it changes, one baseline for a new database, and an earlier
result asked about again when something it rests on changes (ADR-123 to ADR-127
of the [decisions](../architecture/ARCHITECTURE_DECISIONS.md)). All of it was
shown on local processes, and none of it has run on a host.

NX-8 was to find more exactly and to explain better: figures that each say what
they count, an advisory or a finding followed through its records, advisories
from a source that is named, records of a build, a candidate for the engine and
contracts for governed agents (pull requests 100 to 107, ADR-125, ADR-127 to
ADR-129).

NX-9 makes one product of it. Its parts are in this tree, by pull request 109
and those on top of it. Each was shown on local processes, a simulated GitHub
and made data, and none of them has run on a host:

1. What NX-8 left open is closed: a workspace is told nothing by the list of
   another, an archive of advisories that lost a record ends no match, and a
   record of a build counts as signed only by a key that is trusted now (ADR-125
   and ADR-127, addenda).
2. The earlier product, a Git workbench, is deleted, and its addresses answer
   410 (ADR-130). Its tables stand, and what becomes of them is the owner's.
3. The first page is a dashboard to work from, and Neural a workbench for one
   investigation (ADR-131, and the
   [metric contracts](../reference/METRIC_CONTRACTS.md)).
4. What is handed to others follows CycloneDX 1.7, CWE's list of 2026 and ASVS
   5.0.0, and [one file](../../config/standards.json) says which editions are in
   use (ADR-132). The server runs on Express 5 (ADR-095, amendment). Of the 253
   requirements of ASVS up to level 2, which is the aim, 78 are met, 69 in part,
   14 not met, 83 do not apply and 9 are not known. Of all 345, level 3 with
   them, 79 are met, 72 in part, 16 not met, 102 do not apply and 76 are not
   known. It is [our own reading](../../config/asvs-5.0.0.json), row by row, and
   no conformity is claimed.
5. The engine is 3.3.0 since 30 December, by the owner's decision, as the
   baseline of development. It finds 58 of 64 weak programs that nobody here had
   read, where 3.0.0 finds 30, and it
   [misses its gate](../architecture/mission/URANUS_3.3.0_CANDIDATE.md) on two
   lines: 19 right programs are reported where 18 were allowed, and 9 confirmed
   where 5 were. The gate was not changed, and 3.0.0 comes back by one revert. What one server bears is
   [measured](../architecture/mission/LOAD_PROFILE.md).

What it leaves for later:

- Eight readers at once of a workspace with 1,000 repositories are mostly
  refused.
- How long the page of where a workspace stands takes to answer still tells, on
  some runs of CI, that another workspace has data: 0.36 of 8.5 ms on 30
  December. The same code passes on others, and the cause is not known.
- The plane's own reader of manifests does not know `uv.lock`, `pylock.toml`,
  `pdm.lock` and `bun.lock`, which the engine reads now.
- What the next candidate of the engine has to do better is known by its kind,
  filters of a database and addresses that are fetched. 35 of 177 sampled changes
  to its code are noticed by no test.
- No workflow makes a record of a build, and no key of a builder is trusted
  anywhere.
- No archive of the public source of advisories was imported: its terms wait for
  the owner. No source that this service can be given has all of Node.js's own
  advisories, so no result that rests on the runtime is known to hold.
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
