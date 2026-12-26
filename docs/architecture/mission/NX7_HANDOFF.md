# NX-7 handoff: research kept, backlog, and what NX-6 leaves ready

Status: NX-6 is merged (pull request #92, `0cc9b7b2`), and the owner opened NX-7 on 24 December 2026.
Its order is in the [roadmap](../../current/ROADMAP.md): a bounded consolidation, the continuous loop
for repositories, a measured engine candidate, and Assurance Recall. That order replaces the one of
this page's backlog, where items 8 and 9 came before anything else: what of them the loop does not
need waits. What NX-6 has
not shown where it is hosted stays open until each is shown as its [§16.11](NX6_GENESIS.md) says: neither the merge
nor the start of NX-7 closes it. Nothing
here is a dependency, a permission to reach a target, or a feature of this release.

## The continuous loop: what stands, and what was measured

**Scans by a push or a schedule** ([ADR-123](../ARCHITECTURE_DECISIONS.md), migration 056). An owner
turns them on for one selected repository, for ninety days at most. A signed push brings a look at
the branch, and the look decides; a push that never came is found by the look made about once an
hour. Nothing is on by default, an operator can switch it off for a whole deployment
(`NV_AUTOMATIC_SCANS=0` on the control plane; scans already queued finish), and nothing of it is deployed.

**Shown locally**, against the simulator and with the processes a deployment runs
(`node native/slice/vertical-slice.cjs`): a push delivered twice and an earlier one delivered last bring
one scan, of where the branch is; the finding that was mended is no longer found and the one put in is
new; a move no push told of is found; the control plane killed right after it answered for a push
scans it once it is started again; a day on, a schedule scans the same commit again; disconnecting ends
it. The page left open shows all of it. The hour, the day and the five minutes between two scans are not
waited for: the run moves its own database's times back.

**Measured on 24 December 2026** (`NV_SLICE_MEASURE=12` before the same command), on one machine of four cores with
PostgreSQL 17 beside it, one scanner, 12 repositories of one small file each, and three pushes for
each repository, every one delivered twice:

| | |
|---|---|
| Pushes delivered, kept, kept twice, left unanswered | 72, 36, 0, 0 |
| Scans made of them | 12, one for each repository |
| From delivery to its answer | 18 ms at the middle, 37 ms at the 95th of a hundred |
| From the push to its scan in the queue | 16 s at the middle, 26 s at the most: three seconds wait for more pushes, and then a workspace's repositories are looked at one every two seconds, which is about what one scanner needs for each. A single push takes three to five |
| From the queue to the result | 1.7 s at the middle, 2.2 s at the most |
| Kept for each push | about 1.6 KB, its indexes included, for ninety days |
| Processor time of the control plane: ten idle seconds, and the whole burst | 20 ms, and 0.2 s |
| Memory of the control plane, the server and the scanner | 13, 218 and 141 MB |

One run each, of tiny repositories, and a simulator that answers at once: this is what the loop adds, and says
nothing of GitHub's own delay or of a large repository. Nor do these repositories meet a bound: a
workspace that is pushed to all day waits for the five minutes, the 24 scans and the hour's files of ADR-123.

**What only the owner can do, once a deployment runs 056, 057 or 058:** run the native grants again, then
subscribe the App to GitHub's **Push** event ([NX0_RECONCILIATION](NX0_RECONCILIATION.md) 12.6). It adds no permission. Without
it the hourly look does the same work later.

**Activity as it is recorded** ([ADR-124](../ARCHITECTURE_DECISIONS.md), no migration). The Activity page
follows what the control plane records, and Code Security reads again as soon as something of a repository
is. A published result says how many findings are new and how many are no longer found since the
result before it, or that the two scans did not look at the same things. The same run has both accounts
follow through the server while the plane is killed, and the server with it, confirms one session while it
follows, and then compares them with the database. Of 138 records, those of the measured burst among them,
none was lost and none of another workspace was told. From one run to the next, none to three came twice, which
the page shows once. A record reached the page after 1.3 s
at the middle, 2.9 s at the 95th of a hundred and 6.8 s at the most. With four pages following, the control
plane took 40 ms of processor time in ten idle seconds.

**One loop, either provider.** The journey from an authority to a move told twice and one told late, a scan
pinned while its branch moves on, and access that ends is written once, in the provider contract's own words
(`native/apps/nv-control-plane/tests/synthetic_provider.rs`). It runs over GitHub's adapter against its
simulator and over a synthetic provider. That shows the contract carries over. It is no support for any real second provider.

**A dependency judged again when what is known of it changes** ([ADR-125](../ARCHITECTURE_DECISIONS.md), migration
057). An operator names one local file of advisories. When it changes, or when a scan brings another
inventory, the control plane judges the packages the latest scan listed, and reads no code for it. The
Dependencies page shows what stands, what may, and what no longer does and why. Off unless
`NV_ADVISORY_FEED_FILE` is set; no deployment file sets it, and nothing fetches advisories.

Shown in the same run, on a page left open: an advisory put in place, two more published after the scan,
one corrected and one withdrawn, a file cut short, an older one, and none. The number of scans and of files read
stays the same through all of it. Measured on the same machine on 24 December 2026:

| | |
|---|---|
| From a file in place to a repository judged, over three changes | 8 to 13 s: the file is looked at every 15 s, and what is due is asked for every 5 |
| From there to the open page | under 2 s here, and at most the stream's own step of 3 |
| The largest file, 10,000 advisories in 7.5 MB, for 12 repositories of 400 packages each | taken at the first look, 12 s after it was in place; all judged 0.4 s later, 31 ms each at the middle |
| Processor time and memory of the control plane for it | 0.3 s; from 20 to 39 MB |
| Kept in the database for it | 13 MB |

Every advisory here is made up. This says nothing of how good or complete a real feed is.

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

## Our own incident, as Recall's first real scenario

Recall says which earlier results a change makes doubtful. In NX-6 it met only cases its own
author invented (NX6 §7). This one happened, to us, and its truth was settled by others.

| When (UTC) | What was known | What our gates said |
|---|---|---|
| 17 December 2026 | Node publishes CVE-2026-143945 and 26.15.1. Every pin here is 26.15.0 | nothing |
| 17 to 22 December | The deployed build runs 26.15.0 | nothing: no gate knows what is deployed |
| 21 December | nothing new | CI passes on 26.15.0. `npm audit` reads a lockfile, and no lockfile names Node |
| 22 December | The owner asks about it | patched, and the service suspended |

**What Recall has to do with it**, as a requirement and an inert fixture. Nothing runs a
vulnerable Node, and no payload is kept.

1. *Input:* an inventory with four separate facts about one component: declared (`.nvmrc`),
   resolved (the image digest), installed (`node -v` in the built image) and deployed (the
   running revision). An advisory with a source, a range and the time it was published.
2. *Expected:* from the advisory's own time on, each qualification that ran on the affected
   version is stale and names the advisory. So is the deployment. A result on 26.15.1 stays.
3. *The passes of 21 December* become "passed, with a runtime since known to be affected". They do
   not become failures, and they are not removed.
4. *Unknown stays unknown:* with the source unreachable, half an answer or no deployed revision, the
   state is unknown and says which. A source is first asked about a version known to be affected.
5. *Recall is targeted:* results that the runtime cannot have touched (the Rust crates' own tests)
   stay current.
6. *Not claimed:* that an affected component was reachable, or exploited. Declared, resolved,
   installed, reachable and exploited are five questions.
7. *Without any model* the answer is the same.

What existed before: the daily question and its matrix ([SELF_AUDIT](../../operations/SELF_AUDIT.md)),
which is prepared and not active.

**What there is of it since 24 December**, on a branch and never deployed (ADR-127). A build's record
keeps the four facts apart, and `scripts/qualification-record.js` writes one of this repository. The
slice takes it through points 1 to 3 and 5 to 7 with real processes, on an advisory made for it, which
is not Node's own. Of point 4 there is all but the last sentence: a feed that is missing, old or not
read is said so, and none is asked first about a version known to be affected, so a feed that has
simply left the advisory out says nothing. Whoever keeps the feed answers for that. Two sets of held-out
cases were written and judged by others than the code's author (`tests/assurance_held_out.rs`): 27 long
ones with 118 results, and then 54 short ones with 81, because the first had missed a fault. On the first
every answer was the judges'. On the second three of 81 were not: one result was recalled that no change
had touched, and two were said to be unknown that stood. None was said to hold that did not. The code was
changed, and all 199 are the judges' now. Authors and judges were model agents, and the question was put
in words by whoever wrote the code: it is not yet the measure of a stranger.

What is missing: a record of what is deployed that somebody other than the owner makes.

## Register of 23 December 2026

Given by the owner's mission of that day. **None of these was opened for this register** unless
the last column says so: the descriptions are the owner's review, kept as that. A link is not an
endorsement, a licence or a dependency. Before any use: read the source, its licence and its exact
revision. Nothing here is run, installed or copied.

**A. Continuous intelligence and assurance** (proposed first, if the owner opens NX-7)

| Source | Type | What it is for here | A safe test | Limits, and what comes first |
|---|---|---|---|---|
| Node.js, `nodejs.org/en/blog/vulnerability/december-2026-json-parse-vulnerability` (CVE-2026-143945; GHSA-x786-6gw9-p85p in npm's registry) | Vendor's advisory | The scenario above | The fixture above | Read here on 22 December. First: a record of deployments |
| `github.com/piomin/repo-index` | Project | Dependency upkeep for many repositories, with CI fixes helped by a model. It is no code index | An inert lockfile with one old package: a proposal appears, and nothing merges | Licence not checked. First: who may propose a change |
| NIST SP 800-218, `csrc.nist.gov/Pubs/sp/800/218/Final` | Standard | Practices to compare ours with | none | Not a certification |
| CycloneDX, `cyclonedx.org/specification/overview/`, `/capabilities/cbom/` | Standard | An inventory of cryptography, later | A synthetic manifest | We make 1.5 of components only, and no CBOM |
| VulnBench 2.0, `vulnbench.com/releases/2.0` (methodology, data, explore) | A vendor's benchmark | How to measure ourselves | Pinned inert sources, answers kept from the scan | 108 chosen vulnerabilities in 20 applications. It reports Snyk Code at 89, Claude Code at 85, and 101 together: one run and one configuration each, strict matching. It is no measure of accuracy in general and none of ours |
| `realsec.vercel.app/security/scorecard`, `github.com/harperaa/RealSec`, `github.com/kOaDT/oss-oopssec-store` | Projects | Pairs of a weak and a protected program | Both halves as inert files | The scorecard could not be opened by the owner's review. Licences not checked. Never test a public deployment |
| `github.com/ferlosec/kvant-scanner` | Project | Exposure of cryptography | none yet | Could not be opened. Known from package metadata only |
| `github.com/D3v4nshPat3l/ReconTitan` | Project | How others watch assets | none yet | Documentation and licence not checked |

*Uranus 3.0.1, for the same measure.* On 50 cases kept out of its making, it wrongly reports 9 of
24 correct programs where 3.0.0 reports 14, and finds 23 of 26 weak ones where 3.0.0 finds 20. On
Juice Shop's 17 published places it gains none: 8 located, 7 classified, 4 confirmed, 9 missed by
our own accounting. Whatever else it reports there has not been judged, which is not the same as
false. It waits for real cases the owner approves, an independent judge, and that approval.

**B. Agents, and a boundary to run things in** (before any powerful agent)

| Source | Type | What it is for here | A safe test | Limits, and what comes first |
|---|---|---|---|---|
| SANS, "Unplug the model" (three parts), `sans.org/blog/unplug-model-offensive-autonomous-frameworks-three-part-series` | Research | Our decisions must hold when a model is absent, late or wrong | Take the model away: every authority answers the same | Not a specification |
| CodeAnt on CVE-2026-138002, `codeant.ai/security-research/syncjack-daytona-sysbox-container-escape` | Vendor's report | Why one kernel shared by strangers is not a boundary | none here: no exploit is made | A vendor's account of one product. First: a separate machine for each run, least credentials, no way out by default, limits and a stop |
| `github.com/muellerberndt/awesome-ai-security`, `github.com/NVIDIA/garak` | List, tool | Cases to choose from | Inert prompts against a stub | Tools not run |
| `github.com/0xaExe/claude-pentest-agent`, `BitterSecurity/Decepticon`, `openhackai/OpenHack`, `JoasASantos/Offensive-AI-Agent-Prompts`, `JoasASantos/NeuroSploit`, `R3DRUN3/loop` | Offensive projects | Threat models only | none | Never run, installed, copied, or taken as prompts |

AI Hulud, TrojanPony, LeaderboardCoup and the four pillars are above. To hold in common: where a
skill, hook or server came from and all it contains; a new question when it changes; content kept
apart from instructions; memory with its origin; one permission for one action; evidence that shows
tampering. A star, a signature or another model's confidence is not trust. Protecting agents is a
capability of its own and not a filter on prompts.

**C. Defence and investigation** (later)

| Source | Type | What it is for here | A safe test | Limits, and what comes first |
|---|---|---|---|---|
| `github.com/beenuar/AiSOC` | Project, AGPL-3.0 | An investigation that can be replayed: what was observed, inferred, authorized, done, judged, by which model and at what cost, and who approved | A synthetic incident, replayed twice to the same record | Its licence keeps its code out of ours |
| `github.com/BLuef0x27/artex-detection-kit`, `github.com/Aegrah/PANIX` | Projects | What detection has to see | Benign synthetic events | Nothing that persists or attacks is run |
| Proofpoint, "Emerging Threats ARTEX signatures", `proofpoint.com/us/blog/threat-insight/security-brief-emerging-threats-artex-signatures-available-community` | Vendor | Signatures, and what they do not say | An authorized assessment that must not raise an alarm | Detections are not attacks. A generic signature attributes nothing |
| Unit 42, `unit42.paloaltonetworks.com/defense-against-agentic-offensive-frameworks/`; Microsoft, 21 December 2026, "Beyond ARTEX" | Vendors | Deception, and integrity of our own infrastructure | A decoy in an isolated lab | Vendors on threats their products address |

**Links for the names kept above**, from the owner's missions of 20 to 22 December, not opened:
Strix `github.com/usestrix/strix`; Shannon `github.com/KeygraphHQ/shannon`; ARES
`github.com/Mafifrizi/ARES`; ARTEX-Killa `github.com/thinkst/artex-killa` and
`blog.thinkst.com/2026/12/ask-artex-to-shut-itself-down.html`; Baldur on ARTEX
`baldur.dk/blog/artex-go-hack-yourself/`, given with GHSA-9fqx-7xv3-gj58; AboutARTEX `aboutartex.ai`; AntiFox
`github.com/zooyeon/antifox`; Agentic IR `agenticir.si`; Hunt.io
`hunt.io/blog/hunting-ai-offensive-frameworks`; LASR `github.com/Nextron-Labs/LASR`; Vigil
`github.com/Vigil-soc/vigil`; Superagent Site Guard `superagent.sh/products/site-guard`; BrutJS
`github.com/Brut-Security/brutjs`; Devox `d3voo.com/articles/devox-ai-security-research-harness/`;
Anthropic's `github.com/anthropics/defending-code-reference-harness`. PentAGI and Canarytokens
came with no link.

**The proposed outcome**, for the owner to approve or change: first, continuous intelligence about
what is already connected, with events that keep their order, observations with an age, an
inventory of what is deployed, live Recall and an independent measure, and our own service as its
first user. Then the foundations for agents and for investigation. Nothing in this register blocks
NX-6, and none of it is a promise.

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
5. Security Assurance Recall on live results (proposed, a first slice: ADR-127). After it: a collector of
   what is deployed, and records of builds made by the pipeline that built them.
6. Carried over from NX-6: scans started by a schedule or a push (proposed: the section above);
   restore from a preview;
   snapshots of tags; organization installations; approvals and a merge gate; signed exports and
   outbound webhooks; findings in nested archives; and tracing languages other than TypeScript
   through path guards. (The second press of Back on a phone was corrected on 23 December.)
7. Known gaps found on 23 December, each to be closed before what it belongs to is switched on or
   offered. What a stranger or one account could use on the current build was closed the same day
   ([NX6_GENESIS](NX6_GENESIS.md) 16.1):
   - *before the public prober:* the host does not look for the prober's kernel rules, nor hold its
     program to a digest; a sealed ask can be repeated within its life; a changed approval file is
     read again only at a restart (an operator's stop acts at once);
   - *with the engine's next version*, whose digest covers them: five expressions that read
     manifests take cubic time (`ecosystems.ts`: a version and a property in `pom.xml`, a group in a
     Gemfile, an open array in TOML, a version in `*.csproj`), a property in `pom.xml` can grow
     without a bound, and two that read YAML and Dockerfiles take quadratic time. Since 23 December
     such a file costs its own scan and at most some minutes of the others'. The same version can close
     what its inventory leaves out, found on 24 December (ADR-125, Limits): lockfiles it has no reader
     for (`uv.lock`, `pdm.lock`, `pylock.toml` and `bun.lock` are read by the 3.1.0 candidate, measured on
     25 December: the last two hold, the first two do not yet, and it is not proposed as it is,
     [URANUS_3.1.0_CANDIDATE](URANUS_3.1.0_CANDIDATE.md)), the forms its own readers
     do not know (aliases of Yarn's and npm 6, pnpm's keys with a host or with peers, Pipenv's own categories,
     `requirements/base.txt`: the scan says since 25 December that such an inventory is not whole), a package of npm named
     for development that the project also needs through another, a range whose start it does not read (`<2.0`, `>1.0`,
     `^3.0 || ^4.0`, any of Maven, Gradle or NuGet), the pre-release a range is written on, that one
     version is both installed and declared, and a lockfile past the 600 files that are traced, which
     is read and not inventoried;
   - *before the credential pass is switched on:* `CLOSING` in `scan-exposure.ts` takes quadratic
     time on a long run of closing brackets;
   - *before dependency lookups are switched on:* in the plane, a project's version in `pom.xml` is
     kept at any length and copied into each dependency, and a file's text is copied once for each
     path it stands at: a small repository could take gigabytes, and the plane with it;
   - *before the GitHub-session profile is offered again:* a pattern with many wildcards in a
     CODEOWNERS file or a protection rule can take long, and TypeScript and Rust have to change
     together; its code audit reads waiver lines with no bound; and a body is read up to 30 MB.
     All three are closed where accounts sign in;
   - *before the site opens:* the server writes no line for a webhook delivery, nor for a request
     refused late in a minute, and no record says which revision runs. That is what left two hours of
     18 December unexplained (NX6 16.3);
   - *before customers:* many networks sending whole webhook bodies at once can keep the provider's
     deliveries out, which is for the platform's edge; and on the VPS profile nobody has tested
     what address the app sees for a visitor over IPv6.
8. **Consolidation, before new milestones build on it.** The cleanup set aside by the owner on
   23 December, each a small pull request of its own once NX-6 is merged: the earlier frontend; the 177 routes refused where accounts sign in, and their
   handlers; the image's broad copy of the checkout; the generated documents that still name NX-3;
   the README's inventory of the earlier profile; and the tests and packaging that only hold the
   earlier implementation in place. With the first change of the browser's build: the sign-in page
   still says that no integration is connected and that accounts are synthetic, on a wide screen.
9. **One baseline for the database, and fewer migrations** (asked for by the owner on 24 December).
   *Made, ADR-126, proposed:* a new database is made by one file that leaves what 001 to 055 leave,
   shown by comparing the two catalogs. A database that has some of the 55 goes on with them, so they
   stay, and so does every backup's way back. What is left of it:
   - *Tables nobody writes any more* leave in a migration of their own, after a backup and after the
     routes of item 8 are decided. Each of the 91 is still named by some program today.
   - *When no database is at 042 any more* and no backup from before is kept, the 55 files can go to
     an archive. That is the owner's to decide, and nothing waits for it.

Not in any backlog without a separate decision: autonomous attack agents, unrestricted network or
shell tools, tests of other people's systems, and monitoring of customers' agents.
