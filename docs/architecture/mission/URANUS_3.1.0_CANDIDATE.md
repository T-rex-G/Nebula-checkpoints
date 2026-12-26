# Uranus 3.1.0 candidate: lockfiles that had no reader

Status: **measured, and not proposed as it is.** On the set that decides, the readers of `pylock.toml` and `bun.lock` hold. Those of `uv.lock`
and `pdm.lock` find every package and do not hold, for what they call development's (section 8). The release stays on 3.0.0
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

25 December 2026, 00:47 UTC. The readers were committed at 00:38 (`f8c87c9a`), before any of the projects was locked. **All four
formats held what section 4 asks, as it was measured then.** What was not measured then is in section 7, and for it this version is not
the one proposed.

| Format | Files | 3.0.0 names, from the manifests | The candidate finds | Right of what it lists | Said to be whole |
|---|---|---|---|---|---|
| `uv.lock` | 16 | 13 of 576 | 576 of 576 | 576 of 576 | 16 of 16 |
| `pylock.toml` | 28: 16 by uv, 12 by pip | 21 of 1,011 | 1,011 of 1,011 | 1,011 of 1,011 | 28 of 28 |
| `pdm.lock` | 12 | 11 of 470 | 470 of 470 | 470 of 470 | 12 of 12 |
| `bun.lock` | 16 | 76 of 772 | 772 of 772 | 772 of 772 | 16 of 16 |

No package that a project needs was called development's **by uv's word**, the only one that was asked. 3.0.0 calls none of these
inventories whole, which is right: it lists 718 packages of theirs from the manifests, at the start of a range or as pinned, of which the
121 above are at the version that is installed. Beside the candidate's own, 13 come from a manifest alone. pip does write a heading for
each download: the readers of the first run would have refused all 12 of its files.

*How it was run.* Bun's projects were judged first and alone, since a script of the measure had dropped the rows of the others.
uv, PDM and pip were asked again for their listings of the same lockfiles, whose checksums had not changed, and all four formats
were judged once more, by the same readers.

*How sure this is.* Packages of one lockfile stand or fall together, and so may two lockfiles of one project, so projects count, and
there are few. With no miss in 16, up to 17 of 100 such projects could still hold one (at 95 in 100); in 12, 22. The 28 files of
`pylock.toml` are of 16 projects. They are made up, by model agents and not by people.

## 6. The rest of what that version was held to

Measured on `d2378f96`; what holds for the version in the patch now is in section 9.

| | |
|---|---|
| Hand-made files | 94, of which another parser refuses 56 and 6 name a package without a version. All were read as that parser reads them. 31 of the 94 were made from what the first review found, so they show that it was mended and no more. A scan said of those 62 that the inventory is not whole, alone, beside a manifest with versions or without, and beside another lockfile; and of none of the others, but that a file that names no package was asked about alone |
| The largest lockfile, 512 KiB | Read in 38 to 52 ms (250 allowed), 37 to 39 MiB more than 3.0.0 (64 allowed), analysed in at most 98 ms where 3.0.0 takes 30: each the middle of several runs |
| 44 hostile texts of that size | The slowest was read in 58 ms (1,000 allowed); the most memory was 45 MiB more; the longest analysis was 87 ms |
| Findings of the code | Unchanged: 337 internal programs, 12 paired published ones, Juice Shop (139 findings), this repository (29) |
| Damaged lockfiles | 40,000 made by chance from three real ones: no difference from Python's `tomllib`. Not in the repository; a check while the readers were written |

Before those readers were frozen, five hostile texts cost more than 64 MiB. The number of tables in a file and the depth of
Bun's are bounded since.

## 7. What a second review found, and what is decided before the fourth blind run

Three who had not written it went over the version of section 5, its measure and this page on 25 December, and three others
tried to refute what they found. Of 33 findings 32 stood and one stayed open. What matters most:

- **What the project needs was called development's.** Section 4 asked uv alone whether a package is. PDM and Bun tell the two
  apart too. Asked for the third set afterwards, they say that the version of section 5 called 59 packages of Bun's projects and 2 of PDM's
  development's that the project needs: a project's peers, a version that stands in two places, a group that a manifest calls so.
  A finding for those would have weighed less than it should. **So criterion 3 of section 4 did not hold for those two.**
- **A pin was lost.** Where a `requirements.txt` that pins `jinja2==2.11.0` stands beside a `uv.lock` with 3.1.6, 3.0.0 lists
  the first, and the candidate listed the second in its place.
- **Bun's reader took more files that Bun refuses:** where a package that another needs is not there, or a version is a word.
- **The readers of 3.0.0 leave packages out too, and nothing said so:** a package under an alias of Yarn's or npm 6's, a very long key of
  Yarn's, one of pnpm's with a registry's host, a category of Pipenv's with a name of its own, `requirements/base.txt`.
- **This page said more than was measured,** in five places. They are put right above, where they stood.

The lists of what is development's are in the data beside this page, for every set. Two of the first set's are not the readers' fault but the
names of section 2.

*A third review* went over the changes made for the second one, before anything was frozen: two readers, and two who tried to
refute them. Of 16 findings 15 stood. Two more ways to call what the project needs development's were in them, three texts that
cost far more than their size, and one that had been there since section 4: **where two lockfiles of kinds that 3.0.0 reads stand side by side,
the candidate read them differently**, and lost a pin by it. Section 1 allows it four formats and nothing else. So that is
measured now (4, below): in 5,000 small trees made by chance, the version of section 5 says something else than 3.0.0 in 899.

*What changed.* The scan now says that an inventory is not whole for each of those forms of 3.0.0's own, by the file itself. That is the
worker's, so it is there for the release. In the candidate: each package a manifest names is taken from the first lockfile beside
it that has it; a pin of a list of requirements stands beside a lockfile that has another version; what an extra brings in goes with who asks for
the extra; a group or an extra is development's where a whole word of its name says so (`dev`, `unit-tests`, `docs`; not `docker`); and
Bun's and uv's files are only whole where nothing that is needed is missing.

*So the third set decides nothing any more either.*

**The fourth set decides, for all four formats.** Four new authors, eight projects each, told nothing of the readers or of this page.
They wrote while the readers were being changed, and what they wrote was not read by the author of the readers. The
readers are committed with this section before any of these projects is locked. The set is judged once. A format that does not hold is not
proposed, and no fifth set is made for this version.

The bars are those of sections 1 and 4, and these are added or made exact:

1. **Development's** is asked of uv, PDM and Bun: what is left out of the lockfile once nothing for development is asked for. The
   groups and the extras of the set are sorted by hand for that, by their names and what is in them, before the readers' answer is seen. No package that the
   project needs may be called development's, in any of the three. `pylock.toml` says nothing of it, so its reader calls nothing so.
2. How much of development's is told, and what a scan lists by whatever source, are reported beside, and held to nothing.
3. What reading costs is the slowest of five runs, and the most memory of three, against the middle of 3.0.0's. The largest file
   counts only where at least 2,000 packages of it are listed.
4. In 5,000 small trees of the manifests and lockfiles that 3.0.0 reads, made by chance from a fixed seed, both engines say the
   same of every dependency.
5. Projects are counted, not files.

## 8. The fourth blind run

25 December 2026, 08:55 UTC. The readers were committed at 08:49 (`c6e8896e`), before any of the projects was locked, and are the
ones in the patch. PDM could not lock one project, pip could not lock another, and four are for uv alone. Two sorters who knew
nothing of the readers said of each group and extra whether it is development's. They agreed on every one.

| Format | Files, of projects | 3.0.0 names, from the manifests | The candidate finds | Right of what it lists | Said to be whole | Called development's and is not | Held to |
|---|---|---|---|---|---|---|---|
| `uv.lock` | 16 of 16 | 5 of 504 | 504 of 504 | 504 of 504 | 16 of 16 | **21** | **does not hold** |
| `pylock.toml` | 27 of 16 | 7 of 847 | 847 of 847 | 847 of 847 | 27 of 27 | says nothing of it | holds |
| `pdm.lock` | 11 of 11 | 4 of 362 | 362 of 362 | 362 of 362 | 11 of 11 | **21** | **does not hold** |
| `bun.lock` | 16 of 16 | 52 of 552 | 552 of 552 | 552 of 552 | 16 of 16 | 0 | holds |

*Why uv's and PDM's do not hold.* In two of the projects the documentation is the product: a handbook that is published, and a guide to a
house style. What builds it stands in groups named `docs` and `api-docs`, and the readers take such a name for development's. So 17
packages of the one and 4 of the other would weigh less than they should. It is the rule by which 3.0.0 takes a manifest's groups, and in a lockfile it
reaches everything that those bring in. The lockfile does not say what a project is for. A name cannot either.

**So the readers of `uv.lock` and `pdm.lock` are not proposed,** though they find every package. No fifth set is made for this
version, as section 7 says.

*Of what is development's* the readers tell 154 of 205 for uv, 114 of 160 for PDM and 274 of 309 for Bun. What they do not tell weighs as what the project needs.
*Of all that a scan lists,* by whatever source, 95 to 99 of 100 are what is installed; the rest are what only a manifest or a list of requirements declares.

*How sure this is.* With no miss in 16 projects, up to 17 of 100 such projects could still hold one; in 11, 24. The authors, the sorters and the
reviewers were model agents and not people, and the projects are made up.

## 9. The rest of what it is held to

[proof: `node scripts/uranus-lock-candidate.js compare <juice-shop at 266448a> --write`, exit 1 for the two failures of section 8, and
nothing else that does not hold.] Every figure is in `docs/qualification/uranus-3.1.0-candidate-results.json`. All of this holds.

| | |
|---|---|
| Hand-made files | 105, of which another parser refuses 60, and 10 lack a version or a package that is needed. All are read as that parser reads them. A scan says of those 70 that the inventory is not whole, alone, beside a manifest with versions or without, and beside another lockfile, and of none of the others. 42 of the 105 were made from what the reviews found |
| The largest lockfile, 512 KiB, 3,436 to 6,423 packages | Read in 65 to 81 ms (250 allowed), 38 to 41 MiB more than 3.0.0 (64 allowed), analysed in at most 136 ms where 3.0.0 takes 33: each the slowest of five runs, or the most of three |
| 50 hostile texts of that size | The slowest is read in 109 ms (1,000 allowed); the most memory is 60 MiB more, which is close to what is allowed; the longest analysis is 136 ms |
| Findings of the code | Unchanged: 337 internal programs, 12 paired published ones, Juice Shop (139 findings), this repository (29) |
| The kinds that 3.0.0 reads | 5,000 small trees by chance: both engines say the same of every dependency |
| Damaged lockfiles | 14,000 of the 40,000 of section 6 again: no difference from Python's `tomllib`. Not in the repository |

## 10. What it does not read, and what comes next

- **Not read, and said so:** `deno.lock`, `paket.lock`, Bun's old binary `bun.lockb`, a `pylock.<name>.toml`, `requirements/base.txt` and
  the like, a lockfile past 512 KiB, one with more than 40,000 tables or deeper than 16 levels, and Bun's packages more than 16 deep.
- **Not told:** a package that PDM's lockfile or a `pylock.toml` lacks and another needs. Neither says of a name that it does not hold whether it is
  left out on purpose, for another system. For uv's and Bun's the scan says so.
- **Left out by design:** packages from git, an address or a path. An advisory names versions of a registry's packages.
- **Development, in uv's and PDM's.** It goes by a word of a group's or an extra's name, and section 8 shows where that fails. What has to
  be decided for a next version is which names say it safely, or whether none does and all of it weighs as what the project needs, as with
  `pylock.toml`. Then a new set decides, for those two alone.
- **The next blind spots to measure, in 3.0.0 as here,** since no finding of the other formats may change in this candidate. A package of npm
  that a manifest names for development and the project also needs through another is called development's, so a finding for it weighs less than it
  should. And the forms of lockfiles in section 7 that its readers do not know: npm's, Yarn's, pnpm's, Pipenv's. The scan
  says since 25 December that such an inventory is not whole; reading them is another candidate's.
- **The control plane does not know the four formats.** It reads by itself which packages a repository names before it asks
  anybody outside about them (ADR-114, 051). Those lookups are off. What a scan publishes is judged by the operator's own feed
  all the same (ADR-125). Its readers have to follow before lookups are switched on.
- **A lockfile holds what may be installed, for every system it was made for.** A package for Windows alone is listed for a service that
  runs on Linux. pip's files were made for one system, Linux.

## 11. The owner's decision

None is asked for now. The release stays on 3.0.0, and the scan's own word about a lockfile that does not give all (sections 4 and 7)
comes with it. **This candidate is not proposed for adoption:** two of its four readers do not hold, and an engine is adopted by one digest, whole.
Two ways lead on from it, and either ends in a digest of its own to approve:

- the readers of `pylock.toml` and `bun.lock` alone, which hold as they are;
- all four, once uv's and PDM's have held on a new set.

3.0.1 is another patch of 3.0.0. Taking both makes one more engine, with a measure of its own.
