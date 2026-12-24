# Uranus 3.1.0 candidate: lockfiles that had no reader

Status: written on 24 December 2026, **before the held-out measure was made**. The release stays on 3.0.0
(`fe842418…`). Nothing here activates anything, and section 1 is not changed after the first held-out run: what
was found, and whether it is enough, is added below it.

## 1. Decided before it was measured

**The blind spot.** What is known of a dependency is judged by the inventory a scan lists (ADR-125), and an earlier result
is recalled by it (ADR-127). Uranus 3.0.0 has no reader for the lockfiles of uv, PDM, Bun (text) and Python's own standard
(`pylock.toml`, PEP 751). Of a repository that is locked by one of them it lists only what the manifests declare, each at
the lowest version its range allows, and nothing of what those bring in. An advisory for an installed package is then not
seen, or seen for a version that nobody installed. The page says that the inventory is not whole. It cannot say more.

**What the candidate may do.** Read these four, and nothing else. No rule of the code changes, and no severity.

**What it is held to.** One family for each of the four formats: *a package from the registry, at a version, is in the
lockfile*. A positive is a name and a version that the package manager itself lists for that lockfile. A false positive is
one that it does not list.

| | |
|---|---|
| Held-out projects | 32 at the most, eight for each of four authors who are told nothing of the reader and do not see it. They write manifests; the package manager makes the lockfile |
| Truth | The package manager's own listing of that lockfile (`uv export`, `pdm export`, `bun pm ls --all`), and for `pylock.toml` the listing of the `uv.lock` it was exported from |
| Broken and hostile files | Made by hand before the run. Truth is another parser's word: Python's `tomllib`, and Bun itself |
| Compared | 3.0.0 as pinned and the candidate, on the same files, by the inventory each gives |

**It is good enough only if all of these hold:**

1. For each format on the held-out projects: at least 98 of 100 packages found (recall), and at least 99 of 100 that it
   lists are right (precision). Rounded down, and with the counts beside them.
2. A file that the other parser refuses gives nothing at all, and the scan says that its inventory is not whole.
3. No finding on the corpora of 3.0.0 changes: the 337 internal programs, the paired published weaknesses, and this
   repository itself, whose locks are npm's and Cargo's.
4. The largest file the engine takes (512 KiB) is read in 250 ms, and no hostile file of that size takes more than a
   second. Resident memory grows by no more than 64 MiB over 3.0.0 on the same file.
5. Whatever fails is reported as it is, with its cause. If one of these does not hold for a format, that format is not
   proposed.

**What will not be claimed.** Projects made up for a test are not a sample of real repositories: the numbers say whether a
format is read rightly, not how often it is met or how many advisories it brings. What a package manager lists is what its
lockfile holds, not what anybody installed.
