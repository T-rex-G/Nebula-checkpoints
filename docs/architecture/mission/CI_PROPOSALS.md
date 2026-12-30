# CI proposals: the measured critical path and what could shorten it

Status, 22 December 2026: items 1 and 3 of "Changes that need no policy decision" are done,
and item 2's proof that every test runs in exactly one slice. Balancing the slices by
time, item 4, and everything under "Changes that need the owner" are proposals. No
trigger, job, check name or gate has changed. What changed after that, and newer figures,
are in the last section. Every number in "Measured" comes from the
repository's own records: the job and step timestamps that NX-6 read from the Actions API
([NX6 §3](NX6_GENESIS.md)). Nothing was measured anew for it. Figures under "Expected"
are estimates. Each one says what it rests on, and none counts as evidence until a run
after the change records it.

## Measured

**Developer feedback, `ci.yml`: 25 min 25 s** (push run 49921514987; 26 min 31 s after
the action pins, run 49954073348). The critical path:

| Step | Time | Note |
| --- | --- | --- |
| `verify` | 11 min 08 s | `npm test` 4:54, `test:multi-instance` 1:36, `test:database-resilience` 1:00, `test:composition-postgres` 0:42 |
| `browser`, slowest of 12 shards | 13 min 36 s | shard 1, `test:e2e` 12:53. It holds `dom-contract.spec.js` (about 128 s) and `command-palette.spec.js` (about 104 s). The fastest shard, 10, takes 6:53 |
| `release` | 25 s | `needs: [verify, browser]` |
| `ci-gate` | 6 s | needs all seven jobs |

`browser` starts only after `verify` (`needs: verify`, pinned by `test/ci-local.test.js`).
`native` (5:54), `native-slice` (6:12), `server-compiled` (5:12) and `integration` (3:35)
run beside `verify` and are not on the path. `ci.yml` runs on every push to every branch
and on every pull request, with no concurrency group. A push to a pull request's branch
therefore runs the whole workflow twice: on the head and on the merge commit.

**Release qualification, `public-alpha-alpha17.yml`: 2 h 01 min** (run 49921525345).
`automated` takes 2 h 00 min 58 s. Of that, 6541 s (1 h 49 min) is one step: it builds
the candidate twice, compares the bytes, then runs the whole browser suite against the
extracted candidate one slice after another on a single runner
(`scripts/qualify-candidate-archive.js`). `test:runtime:matrix` takes 533 s. `automated`
sets no job timeout, so a hung run holds its runner for GitHub's default of 360 minutes.
The workflow runs on every pull request push. Its `browser-matrix` runs
`npx playwright test --shard=N/12`, the same suite under the same configuration as
`ci.yml`'s `browser`, on the same merge commit.

## Changes that need no policy decision

None of these changes a trigger, a required check's name, a test or what is built. The
same jobs run the same tests, and every gate keeps its inputs.

1. **Cancel superseded runs of the same branch. Done.** A top-level `concurrency` in
   `ci.yml`, keyed on the event and the ref, with `cancel-in-progress` true except on
   `main` and except for a run started again by hand, which waits instead: it is of an
   older commit, and would end the newest one's.
   *Assurance.* The newest run of a ref still runs every job and the gate, and that run
   is the one a required check reads. Push and pull request runs have different keys, so
   neither cancels the other. Every run on `main` finishes.
   *Expected.* No change to the critical path. Runners stop spending up to 25 minutes on
   a commit that is no longer the head, so the next run queues less.
   *Test.* `test/ci-local.test.js` asserts that the key includes the event and the ref,
   and that `main` is never cancelled.
2. **Balance the browser shards by recorded duration. Proposed; its first half is done:**
   `test/browser-slice-budget.test.js` holds, by test name, that every test runs in exactly
   one slice, and that none has more than 200. Commit the per-file durations
   from a green run's JSON report. A small script places the longest remaining spec on
   the least-loaded shard, and each shard runs its own file list.
   *Assurance.* The same specs run under the same configuration, in the same 12 jobs
   with the same names. A test asserts that every spec is in exactly one shard, so none
   is dropped, and that the predicted slowest shard stays under its 18-minute step
   timeout.
   *Expected.* NX6 §3.5 puts the slowest shard at about 9 minutes, against 13:36 now.
   That would bring the path to about 21 minutes, before item 1 of the next list.
   *Risk.* The duration file goes stale as specs change. A stale file only unbalances
   the shards; it drops no spec.
3. **Give `automated` a job timeout. Done**, of 180 minutes: 150 was proposed, and the
   suite has grown since.
   *Assurance.* The longest recorded run took 121 minutes, and one that passes today
   still passes. The timeout only ends a hung run 180 minutes sooner, and it ends it as a
   failure, so the gate fails closed.
4. **Cache the Playwright browser binaries** in `ci.yml`'s browser shards, keyed on the
   exact Playwright version and the browser list. This has the lowest value of the four:
   about 21 s per shard, as measured in the comment on `browser-matrix`.
   *Assurance.* The key names the exact version, so the cache restores the bytes that
   version would download. Nothing built is cached: `target/` stays uncached, under the
   rule that a cache may not change what is built.

## Changes that need the owner

Each of these changes when a check runs, which checks exist, or how evidence is
produced. They wait for the owner's decision ([NX6 §3.5](NX6_GENESIS.md)).

1. **Run `browser` beside `verify`.** Drop `needs: verify`, and the assertion in
   `test/ci-local.test.js` that pins it.
   *Expected.* The path becomes the longer of `verify` (11:08) and the slowest shard,
   plus `release`: about 14 minutes now, about 12 with balanced shards.
   *Assurance.* `ci-gate` still needs every job, so nothing merges unless `verify`
   passes. The cost is twelve browser runners spent when `verify` fails.
2. **Spread candidate qualification across runners.** `automated` keeps the double build
   and the byte comparison, and publishes the archive's sha256 as a job output. N slice
   jobs download the archive (download-artifact v8 fails on a digest mismatch), check
   the sha256 against that output before extracting, run their slice and upload a blob
   report. A merge job runs `playwright merge-reports` and writes the report that
   qualification reads now. `alpha17-gate` needs every slice and the merge, and keeps its
   name.
   *Expected.* The 1 h 49 min step becomes about 15 minutes (NX6 §3.5).
   *Assurance.* The bytes and the assertions stay the same. The digest is checked twice
   before any test runs.
   *Why the owner decides.* The evidence then comes from many runners merged, not from
   one. The candidate artifact is kept for one day, so every slice must run within the
   same workflow run.
3. **Run release qualification on ready-for-review or a label**, not on every push.
   *Assurance.* While `alpha17-gate` stays a required check, a pull request without it
   cannot merge, so this blocks rather than skips.
   *Cost.* Qualification problems are found later in a pull request's life.
4. **Run `push` only on `main`.** Pull request runs test the merge commit, which is what
   merges.
   *Assurance.* `main` still runs on every push.
   *Cost.* `ci-gate (push)` no longer appears on branch heads, and branch protection names
   checks, so the owner must agree.
5. **Remove `browser-matrix` from release qualification.** It runs the suite that
   `ci.yml`'s `browser` runs, on the same merge commit, and candidate qualification runs
   it again against the archive.
   *Assurance.* No spec stops running on any pull request. Only a check disappears,
   which is why the owner decides.
6. **Run the audit every day**, by a schedule on `main`. **Prepared on 23 December 2026, not
   active:** `.github/workflows/self-audit.yml` and `scripts/self-audit.js` are on the NX-6
   branch, and GitHub runs a schedule from the default branch only. CI asks about the
   packages and the runtime only when something is pushed. An advisory that appears in a
   quiet week is seen at the next push, and what is deployed meanwhile is not asked about
   at all.
   *Assurance.* It adds a run and takes none away. It can read the repository and nothing
   else, holds no secret and is no required check.
   *Why the owner decides.* It is a new trigger, and somebody has to receive its failure.
   Merging the branch turns it on. To merge without it, leave the file out.
   *After the merge.* [SELF_AUDIT.md](../../operations/SELF_AUDIT.md) says who is told, how to
   prove the first run, and what to do when a run is missing.

What stays in every case: the Uranus 3.0.0 ruleset digest
`fe8424185bbd58c6ce6a2f390823911941eb9e15d88cf551da3c297d32de48c4`, every test, the
release job after `browser`, and `ci-gate` over every job.

## Read again on 27 December 2026 (NX-8)

**Measured.** Every pull request run of 24 to 26 December that passed at the first attempt,
all under the workflow files of `c003d92b`: 21 of `ci.yml`, 20 of the qualification. A
percentile is the nearest rank.

| From the push, in minutes | p50 | p90 | Longest |
| --- | --- | --- | --- |
| `ci-gate` | 36:15 | 107:44 | 116:13 |
| of it, waiting for a runner | 8:27 | 83:16 | 91:27 |
| `alpha17-gate` | 126:48 | 150:35 | 175:20 |

The long end of `ci-gate` is one moment. Four branches were pushed within five seconds on 25
December, and each of those runs waited 77 to 91 minutes for runners. Over the other 17 its
p90 is 40:31.

Main requires both, so the last line is the path. `automated` is 122:55 of it (p50): some 90
minutes are the browser suite against the extracted candidate, one slice after another, and
10:04 are `test:runtime:matrix`. One push to a pull request's branch starts 52 jobs, of about
567 runner minutes together. `verify` took more than 15 minutes in 7 of the 21 runs, and is
cut off at 20.

**Done, with no test, check name or trigger taken away.** The figures of items 1 and 2 are
what the recorded runs spent, and no run after the change is in them. Those of item 6 were
taken on one machine, before the change and after it.

1. A pull request's newer head ends the qualification of the one before, as in `ci.yml`. A
   dispatched run is never ended once it has begun. Of those that wait for it GitHub keeps
   the newest alone, so have one wait at a time. Ten heads on record had waited for a run
   that nobody needed any more: 49:37 at p50, 108:34 at most.
2. `verify` ran the programs of `test:staging:gate` and `test:release` twice. `npm test`, in
   the same job, has them all. That is 0:31 of the job (p50).
3. The crates come from their registry each time. Cargo compares a crate with `Cargo.lock`
   when it downloads it and not afterwards, so a cache had to be believed; and all of them
   take about a second.
4. A browser package that the cache puts back is compared with the signed index by its
   digest. apt itself asks for the name and the size only.
5. A dispatched run takes nothing out of a cache but the ledger of spent approvals, which has
   nowhere else to be kept. Unpacking a cache may write any file of a runner, so
   `authorize-live` unpacks the ledger first, and checks out the source after it. What an
   earlier run of the same branch put into the ledger is still unpacked there. Each live job
   has a time limit and gets its inputs as variables. The hosted jobs check out the commit
   that GitHub names. `github-live` has no checkout: it runs the archive that `automated`
   froze, by the digest that `automated` gave. `authorize-live` compares the commit and the
   parent that `automated` reported with the run's own before it authorizes anything. That
   sees a commit that was moved, and not a tree that an install script changed.
6. Two causes of failures that come and go, found and watched on one machine. The package
   test broke the checkout on purpose and put it back, while other programs read it: a
   tracked file was missing in 377 of 6,639 looks. It works in a copy now, and none was in
   7,480. CI runs one program at a time, so there the other half of it counts: a run that was
   ended in the middle left the checkout broken for the programs after it. And every program
   under `test/` that needs a port takes it from one helper: from below the range that the
   kernel gives to outgoing connections, free when it is handed out, and never twice in one
   process. `scripts/genesis-host.js` still draws its own where none is set.

**For the owner.** Items 2, 4 and 5 of the list above stand, with these figures:

- *Item 5, `browser-matrix`:* 118 runner minutes and 12 jobs a push. The rule on `main` names
  the two gates and no slice.
- *Item 4, `ci.yml` on a push to a pull request's branch:* 163 runner minutes and 19 jobs. With
  item 5, a push asks for 286 runner minutes instead of 567.
- *New: `test:runtime:matrix` in `automated`.* On a pull request `verify` runs the same programs
  on the same merge commit, and the candidate's own qualification runs them again. Without it
  the path is 10:04 shorter (p50). A dispatched run has no `verify` and no merge commit beside
  it: there the push run of the same commit is the only other one that runs the checkout's
  programs, and item 4 takes that away. So take one of the two, or keep the step for
  `workflow_dispatch`. `alpha17-gate` would still speak of the checkout's lint, types, secrets
  and audit, and of its pages while `browser-matrix` stays; of its programs it would know from
  the packaged candidate alone.
- *Item 2, the candidate's browser suite on more runners,* is the only one that shortens the
  path by much.
