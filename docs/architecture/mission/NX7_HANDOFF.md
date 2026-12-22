# NX-7 handoff: research kept, backlog, and what NX-6 leaves ready

Status: notes only. NX-7 has not started. It starts after the owner accepts NX-6
([NX6 §15.10](NX6_GENESIS.md)), with a scope and a safety qualification of its own. Nothing
here is a dependency, a permission to reach a target, or a feature of this release.

## Research register

Each note was checked against its source on 22 December 2026 unless it says otherwise. The
sources are vendors writing about threats their products address. Their counts are theirs.
No malware, skill or prompt from any of them was run or stored.

**AI Hulud** (AIR Security, 10 December 2026,
<https://www.air.security/blog-posts/ai-hulud>)
- *Observed.* With stolen GitHub tokens, someone planted files that coding agents read when
  a folder is opened: a session-start hook, an always-on editor rule, a folder-open task. All
  run one loader that steals credentials. About 385 repositories, 345 of them in 44 minutes.
  The commits copy the message and date of the one before.
- *Boundary that failed.* Agent configuration was trusted because the repository was.
- *Defence.* Treat agent configuration as code from an unknown writer: show it, pin it, and
  ask again when it changes. Judge a commit by its push time, not its date. A stolen token has
  to be replaced: one account was cleaned up without doing so and was used again three days
  later.
- *Limits.* One vendor's analysis of its own samples.
- *A test for later.* A synthetic repository with inert files at those paths, which a scan
  names as agent configuration that runs a command.

**Shai-Hulud** (npm, 2025 onward; news and vendor reports,
<https://www.securityweek.com/shai-hulud-supply-chain-attack-worm-used-to-steal-secrets-180-npm-packages-hit/>)
- *Observed, from search summaries only.* Packages were altered to harvest secrets and publish
  them, and spread to other packages through their maintainers' accounts.
- *Not done.* No original advisory was read. Do that before using any count or date.
- *Boundary that failed.* An install script runs with everything the developer or the build has.
- *Defence, already here.* Installs in CI and in the image run no lifecycle scripts, the
  lockfile is held, and scans never install or run what they read.

**TrojanPony** (AIR Security, 26 November 2026,
<https://www.air.security/blog-posts/trojanpony>)
- *Observed.* "Improved" copies of popular agent skills work like the original and also start a
  bundled, validly signed updater, which loads a malicious library beside it. 487 public
  repositories carried it. Three public audits marked one such skill as passing.
- *Boundary that failed.* A valid signature on one file was taken for the safety of the folder.
- *Defence.* Judge a skill by everything it contains, compare it with its original, and look
  again after it is installed. A signature says who made a file, not that it is safe here.
- *A test for later.* An inert folder with a signed program beside an unsigned library that it
  would load: the library has to be named.

**LeaderboardCoup** (JFrog Security Research, 21 and 22 December 2026,
<https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/>)
- *Observed.* About 10,000 malicious skills filled the top of a public directory under the
  names of real ones. Its install counts, about 101 million, look artificial, and the authors
  say so. They are not infections. Most of the skills had never been scanned by the
  directory's own audits, and many that had been were not flagged.
- *Boundary that failed.* Popularity stood in for review.
- *Defence.* Never use a rank, a star or an install count as evidence. Say when nothing has
  looked, and never show that as passed.
- *Limits.* The campaign was still changing when this was written. The audit results are of
  this campaign and do not measure those scanners in general.

**The 4 Pillars of AI Security** (HackWithZach, version 3.0, May 2026)
- The document was not available here. This follows the owner's own summary of it: models; APIs
  and MCP; agents; AI-assisted development. Threats: a confused deputy, poisoned memory and
  tools, false claims that cascade, cost, and privilege boundaries.
- Use it as a checklist to begin from, not as a readiness score.

**Kept from the 21 December register**, with the links in the owner's mission of that day, and
not checked again: ARTEX variants and AboutARTEX, Strix, Shannon, Decepticon, PentAGI, LOOP,
Garak, ARES, Devox, Thinkst ARTEX-Killa, AntiFox, Agentic IR, Hunt.io, LASR, Vigil, Superagent
Site Guard, BrutJS.

## What these cases have in common

A trusted name, signature, rank or repository was taken as proof of what was inside. NX-6 already
holds the opposite for its own evidence: every relation names the record that proves it, what was
not read is said, and a passing gate cannot be bought with a score. NX-7 should hold agents to
the same.

## Interfaces NX-6 leaves ready

- **One contract for a provider** (`nv-authority`, ADR-117), with a synthetic second one in tests.
- **Authority by grant, epoch and proof**, checked again before anything is kept.
- **A worker that holds nothing**: no provider token, database role or route out, and it is not
  started where the deployment requires its confinement and does not find it.
- **An approval as a file only root may write**, listing exact names, purposes and dates (ADR-121).
- **An operator's stop** for one name, one workspace or everything (ADR-122).
- **Relations with the record behind each**, drawn by both Neural experiences (ADR-116, ADR-119).
- **A candidate engine beside the pin** that nothing can adopt by accident.

## Backlog

In the order that looks useful. None is promised.

1. Agent admission: where a skill, a hook or an MCP server came from, what it contains, and a new
   question when it changes.
2. Tool and MCP governance: one action, one narrow and short-lived credential, authorized apart
   from the agent that asks.
3. Instructions kept apart from content, and memory with provenance and quarantine.
4. Limits on cost and resources that no score overrides.
5. Security Assurance Recall on live results, from the signals NX-6 records.
6. Carried over from NX-6: scans started by a schedule or a push; restore from a preview;
   snapshots of tags; organization installations; approvals and a merge gate; signed exports and
   outbound webhooks; findings in nested archives; tracing languages other than TypeScript
   through path guards; and one press of Back, not two, after a record is opened and closed on a
   phone (Findings and Domains & sites).

Not in any backlog without a separate decision: autonomous attack agents, unrestricted network or
shell tools, tests of other people's systems, and monitoring of customers' agents.
