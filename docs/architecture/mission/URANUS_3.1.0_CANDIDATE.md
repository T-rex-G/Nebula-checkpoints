# Uranus 3.1.0 candidate: lockfiles that had no reader

Status: **measured, and holds what it is held to** (sections 5 and 6), on small samples. The release stays on 3.0.0
(`fe842418…`), and nothing here activates anything. Section 1 was written on 24 December 2026, before the first held-out
run, and is not changed since: what was found, and what was decided before each later run, is added below it, a run that did not hold included.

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

*The run.* 24 December 2026, 23:08 UTC, with the readers as committed: 709 of 709 found, 709 of 709 right, and one package
that a manifest alone declares. 3.0.0 finds 47. The checksum of the registry proved 741 names. That holds.

## 4. What a review found, and what is decided before the third blind run

Two readers who had not written it went over the readers and the measure on 25 December, and two others tried to refute
what they found. Of 22 findings 21 stood and one stayed open. None is left as it was. The three that matter most:

- **Criterion 2 did not hold, and the tool said that it did.** It had handed the scan's rule a number that the engine never
  gives. In a real scan a broken `uv.lock`, `pdm.lock` or `pylock.toml` beside a `pyproject.toml` that names no versions, or
  alone, passed for an inventory that is whole. The release has the same gap for the lockfiles it reads.
- **`pylock.toml` in the form that pip may write it**, with a heading for each download, was refused whole. Every one in
  the first run was made by uv, so the measure could not see it.
- **Bun's reader took a file that Bun refuses**: with one place twice, which a merge leaves, it kept the last and said nothing.

*What changed.* The scan now watches each lockfile's text on its way to the engine, and says itself which one gives nothing
whole, whatever stands beside it. That is the worker's, so it is there for 3.0.0 as well. In the candidate the tables of TOML
follow its own rules. Each reader says whether it read the file whole. What the project needs through a package from git or a
path is no longer called development's. Of two lockfiles side by side, the one that gave something is taken. The list of what
each package needs is made once for each name, where it was made once for each version.

*So the first two sets decide nothing any more.* The readers changed after they were seen. They stay as a check that nothing
is lost.

**The third set decides, for all four formats.** Four new authors, told nothing of the readers or of this page, eight
projects each. uv, PDM and Bun lock them as before, and pip as a second maker of `pylock.toml`, whose truth is pip's own
report of what it would install. Bun's truth is that of section 3. The readers are committed before any of these projects is
locked. Parts of some of the Python manifests passed under the eyes of the author of the readers before that, when the
authors' answer was announced; the readers were not changed for them.

The bars are those of section 1, and these are added or made exact:

1. Found, and right, count only what the reader brings. What a manifest alone declares is told apart, and counts for nobody.
2. **Every** lockfile of the set is said to be whole by a scan of it, and every broken file, or one that has a registry's
   package without a version, is said not to be: by the engine and the worker together, with nothing handed to them.
3. **No** package that the project itself needs is called development's, where the package manager tells the two apart (uv).
   A finding for a development package weighs less, so that mistake would hide something.
4. The analysis of each text of criterion 4 takes at most one second longer than 3.0.0 takes for the same text.
5. A format for which one of these was not measured has not passed.

## 5. The third blind run

25 December 2026, 00:47 UTC. The readers were committed at 00:38, before any of the projects was locked, and are the ones in the
patch now. **All four formats hold.**

| Format | Projects | 3.0.0 finds | The candidate finds | Right of what it lists | Said to be whole |
|---|---|---|---|---|---|
| `uv.lock` | 16 | 0 of 576 | 576 of 576 | 576 of 576 | 16 of 16 |
| `pylock.toml` | 28: 16 by uv, 12 by pip | 0 of 1,011 | 1,011 of 1,011 | 1,011 of 1,011 | 28 of 28 |
| `pdm.lock` | 12 | 0 of 470 | 470 of 470 | 470 of 470 | 12 of 12 |
| `bun.lock` | 16 | 0 of 772 | 772 of 772 | 772 of 772 | 16 of 16 |

No package that a project needs is called development's. 3.0.0 calls none of these inventories whole, which is right: it lists
718 packages of theirs from the manifests, at the start of a range or as pinned, and none from a lockfile. Beside the candidate's own, 13
come from a manifest alone. pip does write a heading for each download: the readers of the first run would have
refused all 12 of its files.

*How it was run.* Bun's projects were judged first and alone, since a script of the measure had dropped the rows of the others.
uv, PDM and pip were asked again for their listings of the same lockfiles, whose checksums had not changed, and all four formats
were judged once more, by the same readers.

*How sure this is.* Packages of one lockfile stand or fall together, so projects count, and there are few. With no miss in 16, up to 17
of 100 such projects could still hold one (at 95 in 100); in 28, 10; in 12, 22. They are made up, by model agents and not by people.

## 6. The rest of what it is held to

[proof: `node scripts/uranus-lock-candidate.js compare <juice-shop at 266448a> --write`, exit 0, nothing that does not
hold.] Every figure is in `docs/qualification/uranus-3.1.0-candidate-results.json`.

| | |
|---|---|
| Hand-made files | 94, of which another parser refuses 56 and 6 name a package without a version. All are read as that parser reads them. A scan says of those 62 that the inventory is not whole, alone, beside a manifest with versions or without, and beside another lockfile; and of none of the others |
| The largest lockfile, 512 KiB | Read in 38 to 52 ms (250 allowed), 37 to 39 MiB more than 3.0.0 (64 allowed), analysed in at most 98 ms where 3.0.0 takes 30 |
| 44 hostile texts of that size | The slowest is read in 58 ms (1,000 allowed); the most memory is 45 MiB more; the longest analysis is 87 ms |
| Findings of the code | Unchanged: 337 internal programs, 12 paired published ones, Juice Shop (139 findings), this repository (29) |
| Damaged lockfiles | 40,000 made by chance from three real ones: no difference from Python's `tomllib`. Not in the repository; a check while the readers were written |

Before the readers were frozen, five hostile texts cost more than 64 MiB. The number of tables in a file and the depth of
Bun's are bounded since.

## 7. What it does not read, and what comes next

- **Not read, and said so:** `deno.lock`, Bun's old binary `bun.lockb`, a `pylock.<name>.toml`, a lockfile past 512 KiB, one with
  more than 40,000 tables or deeper than 16 levels.
- **Left out by design:** packages from git, an address or a path. An advisory names versions of a registry's packages.
- **Development.** PDM's file names groups and not their kind, and `pylock.toml` says nothing of it. Such a package weighs as one the project
  needs, but for PDM's group `dev`. *And in npm's lockfile*, in 3.0.0 as here, a package that a manifest names for development and
  the project also needs through another is called development's, so a finding for it weighs less than it should. The candidate mends that for uv
  and Bun alone, since no finding of the other formats may change here. **It is the next blind spot to measure.**
- **The control plane does not know the four formats.** It reads by itself which packages a repository names before it asks
  anybody outside about them (ADR-114, 051). Those lookups are off. What a scan publishes is judged by the operator's own feed
  all the same (ADR-125). Its readers have to follow before lookups are switched on.
- **A lockfile holds what may be installed, for every system it was made for.** A package for Windows alone is listed for a service that
  runs on Linux. pip's files were made for one system, Linux.

## 8. The owner's decision

None is needed now. The release stays on 3.0.0, and the scan's own word about a lockfile that gave nothing (section 4) comes
with it. To adopt the candidate is to approve one digest, `3e0ba8827447fb3dfbe0738390646221461558b9c435247c4077e3fcf8341b04`,
as 3.0.0 was. 3.0.1 is another patch of 3.0.0. Taking both makes a third engine, with a digest and a measure of its own.
