# Uranus 3.0 integration qualification

Uranus 3.0 came from PR #84 at `03d132e27db2bb0071fbcbeef776263546d8ad3a`. It was merged into the architecture mission's branch at `fc63150`, with both histories kept, and then changed once more (ADR-097). This record compares three versions on one machine:

- PR #84's head, as qualified in [URANUS_3_0.md](URANUS_3_0.md);
- the merge;
- the integration.

The comparison covers the engine's findings on every replay its qualification used, and what the production worker costs.

## The versions

| | Commit | Ruleset digest |
|---|---|---|
| PR #84's head | `03d132e` | `20e9e556ef39ad413028d34975b9810c13f4dde8896f7eabc8c12c23d97ac427` |
| The merge | `fc63150` | `746f0629ba17602fd4d7b18c03f1d64d1785a00c9047bfda466725cb81e6d575` |
| The integration | `008914d` | `8af79d45f1b4740281af31b5c067b8b2309f47c05bd17fb4f4e3884c93daac9d` |

Uranus stays 3.0.0. Migration 033 is unchanged and has been applied to isolated test databases only. Every finding id and verdict that PR #84 recorded is held: 262 findings in 337 cases (`test/oracles/uranus-finding-ids.json`).

## What the integration changed, and why

Measured on the merge:

- **The worker's load.** The analysis worker loaded 206 files, 2.89 MB of source. That was the engine and, through three imports of other modules' indexes, every route, session, store and provider client of five modules.
- **The worker's environment.** The worker was started with a copy of the server's environment.
- **The digest's drift.** The ruleset digest moved with any route, the product version, a comment and every lockfile change.

The integration made three changes, for the reasons in ADR-097:

- **The worker's load.** The worker loads 99 files, 1.52 MB of source, with no route, session, store or provider client.
- **The worker's environment.** The worker starts with an empty environment.
- **The digest.** It covers the analyzer's 112 sources as the compiler prints them without comments, `.nvmrc`, and TypeScript's lock entry.

## Findings: identical

Each replay ran in fresh processes against each version. Its output, less timings, commit and digest, was compared by SHA-256. All three versions produced the same output on every replay.

| Replay | Corpus | Result |
|---|---|---|
| Internal corpus | own, 337 cases | 262 findings, every id and verdict as recorded; 208 alerts expected and found, none missed, 17 on safe cases |
| OWASP Benchmark Java | `a452b3a`, 2,038 scored cases | all verdicts: 527 TP, 109 FP, 504 FN, 898 TN; confirmed only: 84, 4, 947, 1,003 |
| OWASP Benchmark Python | `f129148`, 827 scored cases | all verdicts: 115 TP, 56 FP, 181 FN, 475 TN; confirmed only: 83, 36, 213, 495 |
| Juice Shop, preregistered intervals | `266448a`, 12 cases | all verdicts: 5 TP, 1 FP, 1 FN, 5 TN; confirmed only: 2, 0, 4, 6 |
| DOM policy | `7eb1c8a`, 61 cases | all verdicts: 21 TP, 0 FP, 9 FN, 31 TN; confirmed only: 0, 0, 30, 31 |
| Whole repository, through the production reader and workers | Juice Shop `266448a` | 139 findings (28 confirmed, 111 to validate); 999 of 1,000 eligible files read; analysis incomplete; each of the four labelled sites matched in its file |
| Compositional panels | nine, own | the same findings, traces and semantic coverage, with no fallback |

### Against the 3.0 record

The `evaluations` section of [uranus-3.0-results.json](uranus-3.0-results.json) was recorded at `96ba464`, the 3.0 candidate of 21 November. Replayed here, `96ba464` reproduces it exactly:

- Java: 527/309/504/698, and confirmed only 165/67/866/940;
- Juice Shop: 3/1/3/5;
- DOM policy: 3/0/27/31;
- the whole repository: 131 findings, 28 of them confirmed;
- the internal corpus: 208 expected alerts found, 17 on safe cases.

PR #84 developed the engine further after that commit, and four of these results moved by its head:

- **Java.** False positives fell from 309 to 109, and confirmed true positives from 165 to 84. `uranus-java-before-after.tsv` records this.
- **Juice Shop.** True positives across all verdicts rose from 3 to 5.
- **DOM policy.** True positives across all verdicts rose from 3 to 21.
- **The whole repository.** Findings rose from 131 to 139, every one of the eight added left to validate.

Confirmed counts did not move on Juice Shop, on DOM policy or on the whole repository. Python and the internal corpus did not move. Both cohorts were opened at the first freeze, so the gains on Juice Shop and DOM policy after `96ba464` are not independent evidence.

## What the production worker costs

Fresh processes alternated between the versions, on one shared 4-vCPU Linux x64 container with Node 22.23.5. Each cell gives the median wall time, the median CPU time, and the median of each process's peak resident memory from `wait4`, its worker threads included.

| Measurement | Processes per version | PR #84's head | The merge | The integration |
|---|---|---|---|---|
| A worker run on a small input | 15 | 1.04 s, 1.44 s CPU, 204.0 MiB | 1.00 s, 1.38 s CPU, 204.2 MiB | 0.74 s, 1.06 s CPU, 189.8 MiB |
| Repeated-call panel | 9 | 1.03 s, 1.38 s CPU, 215.1 MiB | 1.02 s, 1.40 s CPU, 215.0 MiB | 0.74 s, 1.07 s CPU, 196.2 MiB |
| Cold panel | 9 | 1.22 s, 1.78 s CPU, 220.0 MiB | 1.13 s, 1.69 s CPU, 222.0 MiB | 0.88 s, 1.40 s CPU, 206.3 MiB |
| Capacity panel | 9 | 1.21 s, 1.80 s CPU, 231.0 MiB | 1.26 s, 1.87 s CPU, 231.3 MiB | 0.95 s, 1.50 s CPU, 217.6 MiB |
| Whole repository, production reader and workers | 5 | 8.21 s, 11.42 s CPU, 399.3 MiB | 8.51 s, 11.73 s CPU, 402.2 MiB | 8.63 s, 11.83 s CPU, 372.5 MiB |

The saving is the worker's start: it loads half the source it did. On a whole repository, analysing a thousand files outweighs the start, and the wall-time medians are within 1.5% of each other.

On every worker path, each process of the integration peaked lower than every process of the merge. On the whole repository, the integration's five runs peaked between 371 and 396 MiB, against 401 to 404 MiB for the merge's.

**Without the worker.** The scorers' direct mode, which has no worker, behaves differently:

- **Internal corpus.** It peaks a little higher: a median of 218.8 MiB against 209.6.
- **The Uranus unit suite.** Also higher: 275.2 MiB against 258.7.
- **Java.** Its peak splits:
  - The integration peaked at 170 to 175 MiB in five of eight runs, and 229 to 233 MiB in three.
  - The merge peaked at 187 to 191 MiB in all seven.

The memory still live after a full collection is no higher: 15.8 to 20.8 MiB against 21.0. With the Quasar modules that the integration no longer loads preloaded:

- the Java peak returns to the merge's level, 184 MiB;
- the internal corpus's returns to 208.4 MiB, against 209.3 for the merge.

The higher peaks follow from how V8 sizes its heap after a smaller start, not from more work or more retained memory. Production runs the analysis on the worker.

## Reproduction

```sh
node scripts/uranus-ruleset.js
node test/uranus-ruleset.test.js
node test/module-boundaries.test.js
node test/code-audit-worker.test.js
node test/uranus-finding-ids.test.js
node scripts/uranus-owasp-benchmark.js <BenchmarkJava at a452b3a> --json
node scripts/uranus-owasp-benchmark.js <BenchmarkPython at f129148> --json
node scripts/uranus-framework-benchmark.js juice-shop <juice-shop at 266448a>
node scripts/uranus-framework-benchmark.js dom-policy <eslint-plugin-no-unsanitized at 7eb1c8a>
node scripts/uranus-repository-benchmark.js <juice-shop at 266448a> [--trusted-engine <engine checkout>]
node test/helpers/uranus-semantic-sample.mts <engine checkout> summary-<panel> --check
```

The public corpora are read as data, and nothing in them is run. Each replay's output digest and measurements, for every version, are in [uranus-3.0-integration-results.json](uranus-3.0-integration-results.json).

## Limits

- **No new independent evidence.** These are the 3.0 qualification's own corpora. The integration was designed to change no finding, and on these corpora it changed none.
- **The timings.** They come from a shared container. They compare the versions with each other, not with production.
