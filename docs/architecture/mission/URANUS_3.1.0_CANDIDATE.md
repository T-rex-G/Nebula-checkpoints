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

## 2. The first blind run

24 December 2026, 23:01 UTC. The readers were committed at 22:56, before any of the projects was locked, and were not
changed for it. Two of the four authors' manifests for Python had passed under the author of the readers' eyes by then,
as manifests; no lockfile of theirs had. One project could not be locked by PDM, and two of uv's own kind were not given
to it.

| Format | Projects | 3.0.0 finds | The candidate finds | Of what the candidate lists, right | Held to |
|---|---|---|---|---|---|
| `uv.lock` | 16 | 22 of 571 | 571 of 571 | 571 of 574, 99 of 100 | holds |
| `pylock.toml` | 16 | 22 of 571 | 571 of 571 | 571 of 574, 99 of 100 | holds |
| `pdm.lock` | 13 | 22 of 523 | 523 of 523 | 523 of 524, 99 of 100 | holds |
| `bun.lock` | 16 | 61 of 562 | 549 of 562, 97 of 100 | 549 of 559, 98 of 100 | **does not hold** |

*What the candidate lists and the lockfile does not.* But for Bun's aliases, packages that a manifest declares and nobody
installs: one whose marker is never true, two of a local library's own development group, and two optional peers. 3.0.0 lists
them too, at the start of their range and marked so. The readers are not what brings them.

*Why Bun's does not hold.* Bun lists a package under its alias: `old-lodash@3.10.1` for what is `lodash` 3.10.1. The reader names
the package that is there, which is the name an advisory uses. So the truth of section 1 was the wrong one for this format.
That is not a reason to call the run a success. Bun's reader is not proposed on this run.

## 3. Decided before the second blind run, for Bun alone

Two other authors, who are told nothing of the reader or of this page, write 16 more projects, aliases among them. The reader stays as
it was committed. The truth is again what Bun lists, each package named as the registry names it: the package and version whose
published checksum, asked of the registry, is the one that the lockfile holds for it. Bun's own parser reads the lockfile for
that. The bar is that of section 1: 98 of 100 found, 99 of 100 right, where what only a manifest declares (`source: range` or `pin`) is
counted apart, since no reader of a lockfile brings it. If it does not hold, Bun is left out of the candidate.
