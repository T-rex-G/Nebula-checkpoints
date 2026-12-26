# Uranus 3.2.0 candidate: values followed through a program's own code, and what is development's

Status: **measured, holds, and waits for the owner.** On the set of programs that decides it finds 52 of 64 weaknesses, where 3.0.0
finds 26, and says less that is wrong. On the set of lockfiles that decides, all four new formats hold. Two earlier sets of programs
were missed, and sections 3 and 4 say so. The release stays on 3.0.0 (`fe842418…`), and nothing here activates anything.

The candidate is one patch, `uranus-3.2.0.patch`, with its record in `docs/qualification/uranus-3.2.0-candidate.json`
(ruleset `221e83c4…`). It holds 3.0.1 and 3.1.0, each of which waited for a decision of its own, and what this page adds.

```
node scripts/uranus-program-candidate.js check                    # stages it outside the repository and holds it to its record
node scripts/uranus-program-candidate.js compare <juice-shop>     # everything below, with both engines
```

## 1. Why

Three things that 3.0.0 gets wrong, each reproduced before anything was changed:

- **It loses a value at the first function, and believes the first test.** A value that goes through a small function, a class or
  another file is no longer followed. A test that proves nothing (`if (name) …`, an allow-list that another file changes) is taken for
  a proof. NoSQL filters that hold a request's value as it came are not reported at all.
- **It calls packages development's that the program needs.** It goes by names: `requirements-dev.txt`, an extra called `docs`, a
  package that is listed for development and needed by another of the program's packages. A finding for such a package then weighs
  less than it should. Section 8 of the 3.1.0 page found this and left it open.
- **One file can hold the scan worker.** A `pom.xml` of 64 KiB, a `Gemfile` or a `Dockerfile`, written for it, takes longer than any
  limit allows, since the limits are looked at between files.

## 2. Decided before it was measured

*Programs.* Small server programs in pairs, one with a weakness and one that is right, written by authors who are told nothing of the
engine, in seven classes: CWE-22, 78, 79, 89, 601, 918 and 943. A judge who does not see the labels says of each program whether it is
weak. A program is reported where a finding of its class stands within two lines of the place where the harm is done, and is more than
a warning (a redirect never is, and counts). The rule was written down before the first set was opened, and is the same for all three:

| | |
|---|---|
| Found | At least 15 points more of the weak programs than 3.0.0 finds in the same set |
| Right | Precision no lower than 3.0.0's there; no more right programs reported, and none more confirmed, than by 3.0.0 |
| Lost | No weak program that 3.0.0 finds; no class with a lower recall; one class at least 20 points better |
| Evidence | Nine of ten traces begin where the request is read |
| Cost | p95 within twice 3.0.0's, peak memory within one and a half times |
| A miss | Is reported as such. The engine is not changed to meet the gate on that set; a new set decides |

*Lockfiles.* As in section 1 of the 3.1.0 page: 98 of 100 packages found and 99 of 100 that are listed right, for each format, and what
is refused said. To that comes: **no package that the project needs is called development's**, and what a scan says of its inventory
being whole is true for every project.

*Everything else.* No labelled finding is lost, and every other difference is explained.

## 3. The two sets that were missed

| Set | 3.0.0 finds | The candidate of that hour | Asked for | |
|---|---|---|---|---|
| 1, frozen 26 December 16:07 UTC | 22 of 64 | 28 of 64 | 32 | **missed** on what is found; every other line held |
| 2, frozen 17:04 UTC | 25 of 64 | 47 of 64, 1 lost | 35, none lost | **missed** on the one that was lost; every other line held |

Both were opened after their run and used as development data from then on. The candidate of this page finds 61 and 63 of 64 in them.
That says nothing of how it does on programs it was not made with.

## 4. The set that decides

128 programs, 64 pairs, by four authors, sealed as sha256 `bf258c87…2918f40` before the run, every label agreed by the judge.

| | 3.0.0 | 3.2.0 | Gate |
|---|---|---|---|
| Weak programs found | 26 of 64 (41 %) | **52 of 64 (81 %)** | 36 |
| Right programs reported | 19 of 64 | **17 of 64** | 19 |
| Right programs confirmed | 6 | **5** | 6 |
| Precision | 57.8 % | **75.4 %** | 57.8 % |
| Found by 3.0.0 and lost | | **0** | 0 |
| Traces that begin where the request is read | 26 of 26 | **52 of 52** | 9 of 10 |

| Class | Found by 3.0.0 | by 3.2.0 | Right and reported, 3.0.0 | 3.2.0 |
|---|---|---|---|---|
| CWE-22, path | 7 of 10 | 9 of 10 | 7 | 4 |
| CWE-78, command | 1 of 9 | 7 of 9 | 1 | 2 |
| CWE-79, page | 5 of 9 | 7 of 9 | 5 | 3 |
| CWE-89, SQL | 5 of 9 | 9 of 9 | 1 | 1 |
| CWE-601, redirect | 6 of 9 | 8 of 9 | 4 | 2 |
| CWE-918, address | 2 of 9 | 6 of 9 | 1 | 2 |
| CWE-943, NoSQL filter | 0 of 9 | 6 of 9 | 0 | 3 |

**It was run twice, and here is why.** The first run was at 17:33 UTC, on ruleset `ba8e23dc…`. It held on every line. After it, two
faults of the candidate were found by other means than this set:

1. *Memory.* On a whole repository (600 files, 5 MB of programs: this one) the analysis ran out of the memory that one audit has, and
   fell back to rules alone. Every traced finding was lost, and the 20 leads of open endpoints. The gate had measured small programs only.
2. *A list that changes elsewhere.* A list of allowed names that another file changes, or that is changed under another name, was still
   taken for a proof. In 17 of 20 ways of writing that, a weak program was silent.

Both are fixed, each with tests that failed first. The engine was frozen again at 18:51:36 UTC (`221e83c4…`), and the set was run once
more: **all 128 answers are the same.** Nobody read the programs in between; only counts were seen.

*Slips, stated.* Before the second freeze a log showed the implementer two sentences of the judge. Before the last freeze one record of
the third set (its id, why it is weak, and one sentence of the judge) was printed while its format was checked for publishing. Neither
was used.

*How sure this is.* 64 weak programs are few: with 52 found, between 70 and 89 of 100 such programs would be. The authors and
the judge are model agents and not people. The programs are small and made up: they say whether a way of writing a program is followed, not
how often it is met.

## 5. The lockfiles that decide

72 lockfiles of a fifth set, by other authors, locked by the package managers themselves on 26 December.

| Format | Lockfiles | Found | Right of what is listed | Needed and called development's | Development's told | Said whole, rightly |
|---|---|---|---|---|---|---|
| `uv.lock` | 16 | 643 of 643 | 643 of 643 | **0** | 39 of 209 | 16 of 16 |
| `pylock.toml` | 28 | 1,106 of 1,106 | 1,106 of 1,106 | 0 | it does not say | 28 of 28 |
| `pdm.lock` | 12 | 464 of 464 | 464 of 464 | **0** | 15 of 164 | 12 of 12 |
| `bun.lock` | 16 | 777 of 777 | 777 of 777 | **0** | 334 of 353 | 16 of 16 |

On the fourth set 21 packages were called development's and were not. What is told now is less, and right: a finding for a package that is
not told weighs as one for a package that is needed. The 105 broken and whole files of 3.1.0 are read as another parser reads them. The
54 texts made to be slow take at most 279 ms, where a second is allowed, and 62 MiB more than 3.0.0, where 64 are. The largest file of each format
takes 81 to 87 ms, where 250 are.

## 6. What decides that a package is development's

By what the package manager says, and by nothing else:

| | |
|---|---|
| npm, Yarn, pnpm, Bun | `devDependencies`, and what only those bring in. One that production also needs, by whatever way, is not. An alias counts as the package it is |
| uv, PEP 735 | The group `dev`, which `uv sync` leaves out with `--no-dev`. Other groups are not discounted, since nothing says when they are installed |
| Poetry, Pipenv, PDM | A group other than `main`; `develop`; PDM's `dev-dependencies`. A package that production has too is not |
| Maven, Gradle, NuGet, Cargo, Bundler | Scope `test`; `testImplementation` and its kin; what NuGet marks as used by nothing at run time; `dev-dependencies` and `build-dependencies`; the groups `development` and `test` |
| **Never by a name** | `requirements-dev.txt`, `requirements/test.txt`, an extra called `docs` |

**This reverses a decision** (`LEDGER.md`, "Development requirements"): a requirements file named for development used to soften its packages'
advisories. A name says what somebody meant, not what is installed. The owner decides on it with the digest.

Also read since: requirement files that include others (`-r`, `-c`), pins with hashes, tables of one dependency in `Cargo.toml`, intervals
and prereleases as floors, the right one of several versions in a lockfile. A manifest that cannot be read, or that is held back for its cost, makes
the inventory incomplete, and the scan says so.

## 7. What one repository may cost

| Written to be slow, up to 512 KiB | 3.0.0 | 3.2.0 |
|---|---|---|
| `pom.xml`: blanks in a version, a property or a coordinate | not ended after 6 s | 17 ms |
| `pom.xml`: properties that stand for one another | the process fails, `Invalid string length` | 30 ms |
| `pom.xml`: comments or sections that never close | not ended after 6 s | 25 to 31 ms |
| `Gemfile`, one group; `.csproj`, a version of blanks | not ended after 6 s | 17 ms |
| `Dockerfile`; `pyproject.toml` with an open list | not ended after 6 s | 18 and 67 ms |

A form of the programs is made before they are traced (`uranus-ts-plain.ts`), and that costs memory: a syntax tree takes up to 90 times its
text. So a repository of more than 1 MiB of programs is gone through in parts, on a thread of its own, and at most 4 MiB in all: the files
that read a request first, the same files each time. Of the others the coverage says: "in N files values were followed without what
called functions and tests do to them". If that thread meets its limit of time or memory, the scan is not complete, and says which.

| Whole repositories | 3.0.0 | 3.2.0 |
|---|---|---|
| This one: 600 traced files of 2,272 | 5.3 s, 156 MiB of heap | 11 to 13 s, 142 MiB |
| Juice Shop: 410 traced files of 999 | 8.7 s | 11.2 s |

**It is slower**: 1.3 to 2.4 times on these two. The analysis has 45 seconds, and 224 MiB of heap.

On the small programs of section 4 the gate was 38 ms for the 95th of 100, twice what 3.0.0 took when the gate was written. Each engine is measured
three times and the middle counts: one comparison, measured once, called 35 ms a miss, since 3.0.0 had happened to take 15 ms that time.

*Two comparisons that missed for the machine's sake, stated.* That one, and another in which the largest `uv.lock` took 267 ms, where it may take
250, while other programs ran beside it. Measured alone in ten processes, the slowest of five readings was 82 to 102 ms in each. The results kept
here are of a whole comparison made afterwards with nothing beside it.

## 8. What changes in the trees that are known

| | |
|---|---|
| The internal corpus, 337 programs | 208 of 208 found, as before. One false positive that the corpus knew of is gone: 17 become 16 |
| The 12 paired published programs | The same |
| Juice Shop at `266448a` | 139 findings become 157: 19 more, 1 less. Its 17 published places: the same 8 are found |
| This repository | 29 findings become 28 |

Each difference in Juice Shop was read. One is gone since its author had fixed it (`noSqlReviewsChallenge_3_correct.ts` tests the type). Of the 19:

- `HYG-003` and `SCR-001`, one each, are 3.0.1's.
- `SEC-010` at `b2bOrder.ts:23` (confirmed), `fileUpload.ts:114` and `xml.ts:38`, and `SEC-020` at `redirect.ts:18`: weaknesses it is known for.
  3.0.0 does not follow a request that is taken apart in the parameters, `({ body }) =>`.
- `SEC-022` at `fileUpload.ts:34` is its known way out of an archive's directory. At `keyServer.ts:14`, `logfileServer.ts:14` and
  `quarantineServer.ts:14` the test is that the name has no `/`, which proves nothing on Windows: leads, to be read.
- `SEC-029`, nine leads: a request's value goes into a filter as it came. In `basketItems.ts` a type says that it is a number, which nothing checks.

In this repository one lead is gone: `identity-directory.ts:374` puts one of the program's own constants into a statement.

## 9. Known limits

- **Not found, of the 64:** 12. What they are is not known, since the set stays closed. In the opened ones what is missed is a value that is
  checked after the path was joined from it, and a page whose template a function of another library fills.
- **Right and still reported,** on purpose: a file that is sent after a right test of its directory is serious, as in 3.0.0. A number that a
  Nest service gets, a loop that picks fields, and a registry that is asked with `.some` are leads.
- **Not followed:** middleware that a factory makes with rest parameters, Nest pipes of one's own, a helper whose callers are not seen.
- **Not read, and said so:** `deno.lock`, `paket.lock`, `bun.lockb`, Gradle's `dependency-locks`, `go.mod` before 1.17, ranges with `||` or
  without a floor. A bare `a = "1.0.0"` of Poetry or Pipenv without a lockfile is no pin, as in 3.0.0.
- **Not told:** a package that `dependencyManagement` alone gives the scope `test`, and Poetry's own `[dependency-groups]` other than `dev`.
- **Only JavaScript and TypeScript** gain by section 4. Python, Go, Java and PHP are traced as in 3.0.0.

## 10. Mutants

Of 6,102 possible changes of one word in the code that is new, 230 were drawn at random and tried, each against the engine's own tests. The
unchanged engine passes. 139 were noticed. Tests were then written for what the other 91 showed, without a change to the engine, and 14 more
are noticed: **153 of 230 (67 %). 77 survive.** Each of them was read:

| | |
|---|---|
| 30 change no answer, or can only add a report | A limit moved by one, a cache, the wording of a trace, a value that is always written over |
| 4 are not settled | `uranus-ts-address.ts:20` and `:81`, `uranus-ts-plain.ts:76` (two) |
| **43 are tests that are missing** | The ends of patterns that name a method or an object (`frameworks:228`, `address:66`, `escape:17`); how deep a request that is taken apart is followed (`apart:54`, `:84`); in `settle`, `inline`, `modules`, `receivers`, `schemas` and `frameworks` 21 branches; in the readers of manifests 14 |

So the tests hold the engine less well than its numbers in section 4 suggest. That is a reason to write them before the next candidate, and
none to change this one.

Reading them showed two faults that **both engines have**, and that this candidate does not mend:

- What undoes an escape passes for one: `validator.unescape(x)`, `he.decode(x)` or `_.unescape(x)`, sent as a page, is not reported.
- Where the database is declared nowhere in what is read, a test against a list is trusted although the list grows.

## 11. The owner's decision

**Asked for:** approve ruleset `221e83c47b431eb8dc6d46ddea4145e5b03f626be1dd61e08faeebfb86fba15e`, or do not. Until then nothing changes.

If it is approved, a pull request of its own applies the patch, and with it:

1. `node test/native-manifests.test.js --write`, and the Rust crate `nv-manifests` follows, since the control plane reads the same manifests.
2. The corpus takes `javascript/path-basename` as right, and the pin in `test/uranus-candidate.test.js` and its two siblings moves.
3. Every repository is scanned anew. A comparison between scans of two rulesets says that the rules changed, and calls nothing new or gone.

To go back is to go back to the release before it: no table and no stored form changes.
