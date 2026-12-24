# Uranus 3.0.1 candidate

Status: **candidate only, not applied.** The release runs Uranus 3.0.0, ruleset
`fe8424185bbd58c6ce6a2f390823911941eb9e15d88cf551da3c297d32de48c4`. Only the owner may adopt another (section 7).
Both digests moved on 22 December 2026 with Node 26.15.1, which each records; neither engine changed a line, and section 4
was run again.

| | |
| --- | --- |
| Version | 3.0.1 |
| Ruleset | `000fcd57b82ee04a1ec1c2036fa30bde67081aa2bf9cafdb6ebf546f0d1d7f91` |
| Patch | `docs/architecture/mission/uranus-3.0.1.patch` |
| Record | `docs/qualification/uranus-3.0.1-candidate.json`: the patch's SHA-256, its base commit, both digests |
| Results | `docs/qualification/uranus-3.0.1-candidate-results.json` |
| Held-out programs | `docs/qualification/uranus-3.0.1-heldout-cases.json` |

`node scripts/uranus-candidate.js check` unpacks the commit into a temporary directory, applies the patch there and
refuses unless the result is the engine recorded. `test/uranus-candidate.test.js` runs the same check in the unit suite,
so the candidate cannot drift from its record, nor the release from its pin. `compare <juice-shop>` repeats section 4.
Neither runs a scanned repository's code nor asks a network for anything.

This replaces the first proposal of 20 December (digest `1c8c5529…`), which is in this file's history.

## 1. What it is for

The first hosted scan of a real repository was adjudicated by hand (NX6_GENESIS.md 13.9). Three of its serious findings
were wrong. Two HYG rules were wrong or silent on ordinary layouts, and committed key stores were not seen at all.

The three were rebuilt as small programs from the recorded verdicts, without a line of that repository. A program that
passes shows that the *shape* is handled. It does not show that the repository was read again.

## 2. What changes

Evidence stays in its families. Hygiene (`HYG-*`), vulnerable dependencies (`DEP-*`) and static evidence keep separate
rules, and nothing here turns a hygiene finding into a vulnerability.

| Rule | 3.0.0 | 3.0.1 |
| --- | --- | --- |
| SEC-022, path traversal | A guard counts only when the directory is a constant. `__dirname`, `import.meta` and `process.cwd()` made a correct server look open. | A guard on a directory known at run time is read. A proven one lowers the finding to a **warning that needs validation**: links and permissions still decide what is opened. |
| SEC-002, markup | A document written into a sandboxed frame is reported as if it were the page. | A frame whose sandbox keeps script from the page is not reported. What the page's address says stays as a warning. |
| HYG-003, lockfile | The first manifest alone, and only its own folder and the root. | Every manifest. An npm lock says which directories it installs; another tool's lock covers a project below it unless the manifest beside the lock was read and makes no workspace. |
| HYG-009, no tests | HTML counts as source. `tests.py`, `*.Tests`, Rust `#[cfg(test)]` and `testing/` do not count as tests. | They do, and markup does not. |
| SCR-001, credentials | Text only. | A committed key store or password database is named by its extension, never opened, and needs validation. |
| Waiver comments | One expression that a line of 800 spaces held for 12 seconds. | Read by hand, in time a line cannot set. |

3.0.0 as released is protected from the slow waiver by the scan worker, which rewrites such lines before the engine reads
them. A build older than that change is not (NX6_GENESIS.md section 15).

### 2.1 When a path guard counts

All of these must hold:

- The path is built with `join` or `resolve` from the directory, once, and is not reassigned.
- The directory is named by a constant, or by a constant *below* the program's own directory. The program's own directory
  does not count, since it holds its settings and source. Nor does one above it, which may be the whole disk, nor the
  working directory in a file that mentions `chdir`.
- The check compares with a separator, or refuses absolute, parent and higher relative paths together.
- The branch that opens the file is reached only when the check holds.
- Every path of the call is contained. A copy is not contained by its source alone.
- For `rm`, `rmdir`, `rename` and `cp`, the directory itself is refused too.

### 2.2 When a frame counts as sandboxed

All of these must hold:

- The frame is created with `createElement`, held in a `const` and not exported.
- Every sandbox written to it is a constant that forbids scripts, or allows them without the page's origin, and allows
  neither top navigation nor popups outside the sandbox.
- One is written before the document, in a block that contains the write.
- Nothing else can reach the frame first. Its members are an allow-list; a handler, an alias, a return, an export or any
  other call counts as handing it on. That is accepted only once the document is written and the frame is on the page, in
  code that cannot come round again.

## 3. Found by attacking it

An independent reader was given the patch and asked to defeat it. It named twelve weaknesses in the first version of
these rules. Ten were made into 22 programs for the path and frame rules, and that version got all 22 wrong as they were
first written; two were reworded since. They are permanent cases (`test/helpers/uranus-candidate-cases.js`, groups
"attack on …"). The last three rows are held by `test/code-audit-hygiene.test.js`, inside the patch.

| Weakness in the first version | Now |
| --- | --- |
| A guard on the source of a copy hid an open destination | Every path of a call must be contained |
| A frame handed to other code after the write in the text, but before it in time | An escape is read in order of time, not of text |
| `const live = body.appendChild(frame)` was an unseen second name | An insertion counts only when its result is unused, and the project does not declare the method |
| A sandboxed write made another write on its line safe | Each write is judged for itself |
| The program's own directory was accepted as a safe root | A constant below it is required |
| A `load` handler or `getAttributeNode` could remove the sandbox | Members are an allow-list |
| `file === root` passed for a recursive delete | Refused for calls that take a directory |
| `../..` above the program was accepted as a root | Refused |
| One warning hid a serious finding on the same line | A held-back finding gives way |
| 131,000 workspace patterns over 6,000 manifests: minutes of work, by the reader's estimate | Bounded; past the bound a manifest is judged by itself |
| A lock beside a manifest without workspaces covered what is below | It does not |
| A waiver ending at its colon was honoured | It is not |

## 4. Measured

Both engines, same inputs, one run: [proof: `node scripts/uranus-candidate.js compare <juice-shop at 266448a> --write`,
exit 0, no regression]. Every figure is in the results file.

| Cohort | Size | 3.0.0 | 3.0.1 |
| --- | --- | --- | --- |
| Held out, right programs reported | 24 programs | 14 | 9 |
| Held out, weak programs reported | 26 programs | 20 | 23 |
| Written cases, right, reported as serious | 16 programs | 16 | 0 |
| Written cases, weak, reported as serious | 46 programs | 46 | 46 |
| Internal corpus | 337 programs | 208 true, 17 false, 0 missed | the same |
| Six published weaknesses and their fixes | 12 programs | 5 true and 1 false; confirmed: 2 true and 0 false | the same |
| Juice Shop, published weaknesses | 17 places, 16 distinct | 8 located, 7 classified, 4 confirmed | the same |
| Juice Shop, all findings | 999 of 1,000 eligible files read | 139 | 141 |
| This repository, all findings | 2,186 files read | 26 | 26 |

**How far each cohort can be trusted.**

- *Held out* is the only blind one. Two readers wrote 50 programs from a description of each rule, with no access to the
  engine, its tests or its cases, and labelled them first. None was changed or left out. The author of this patch read
  them after the first run; the later fixes changed none of their results. Fifty programs over three rules show a
  direction, not a rate.
- *Written cases* were made for this patch. They show intent, not accuracy.
- *Internal corpus* and *published weaknesses* have been open to whoever writes a rule since 3.0.
- *Juice Shop* findings that lie on no published entry (132 for 3.0.0, 134 for 3.0.1) are judged by nobody. They are not
  called false, so no precision is given for that repository.

**The two new findings on Juice Shop.** `package.json` has no lock (HYG-003; the project commits none), and
`ftp/incident-support.kdbx` is named as a KeePass file (SCR-001).

**No published weakness was gained.** The changes make the engine say less where it was wrong. They add reach only in
HYG-003 and SCR-001. No improvement of a percentage is claimed or promised.

## 5. What it still gets wrong

On right programs, the held-out set shows what the path rule does not follow. These stay serious, as in 3.0.0:

- a guard inside a helper: `if (!isInside(root, file)) return;`, or a function that returns the path or `null`;
- a root written with a trailing separator, or taken from a fixed map;
- `indexOf(root)`, a comparison of the relative path's first segment, or a second check after `realpath`.

For frames: a sandbox built with `sandbox.add`, or written in both branches of an `if`.

On weak programs, neither engine reports three of the 26: a prefix check without a separator in a Fastify wildcard route,
a sandbox removed before the write, and one that allows top navigation.

Of Juice Shop's published weaknesses, nine places are missed by both:

| Entry | CWE | Why |
| --- | --- | --- |
| open-redirect | 601 | The allow-list is there and wrong: whether it compares a substring or a host is not judged |
| directory-listing, log-disclosure | 548, 538 | No rule says that serving an index or a log directory without signing in is a weakness |
| exposed-metrics | 200 | No rule knows the route is meant for operators |
| rate-limit-key | 348 | A rate limit is found; what it is keyed on is not read |
| change-product | 862 | The check is commented out; only the intended authorization would show it is missing |
| register-admin | 915 | A library makes the route from a model, so no code shows which fields it takes |
| weak-password-hash | 916 | The digest is reached through a helper, and its input is not known to be a password there |
| vulnerable-image | 1104 | It needs an advisory lookup for a container image, which no engine here makes |

Proof that a path stays in a directory is read for JavaScript and TypeScript only.

## 6. Checks run on the candidate itself

On a clean checkout of the base commit with the patch: types and lint clean; the engine, scan and posture test programs
pass (32), two of them against PostgreSQL 17. The whole unit suite's result is in NX6_GENESIS.md section 15. Not run: the
browser suite and a hosted scan. The patch changes no Rust and no SQL.

## 7. The owner's decision

**To decline.** Do nothing. The release does not change. The patch, its record and its test may stay or be removed in one
commit.

**To adopt**, in one commit on this branch, before any deployment that should carry it:

1. `node scripts/uranus-candidate.js check`, and compare the digest it prints with the one approved.
2. `git apply docs/architecture/mission/uranus-3.0.1.patch`.
3. In `native/apps/nv-control-plane/src/scans.rs`, set `ENGINE_VERSION` to `3.0.1` and the label `uranus-3.0.0` beside
   `engine_version` to `uranus-3.0.1`. The broker refuses a worker of another version, so a deployment with only one half
   stops scanning instead of mixing engines.
4. Set `NV_SCAN_RULESET_DIGEST` to the new digest where a deployment pins it, together with the code: with the old digest
   every claim is refused.
5. Write the 3.0.1 qualification record beside the 3.0 one, and retire the candidate's record, test and patch.
6. Run the full gate, then rescan one repository and read the difference before announcing anything.

**What users would see.** Old scans keep their version and digest. The store compares two scans only when they ran the
same ruleset, so the first scan after the change calls nothing fixed. Findings whose place moves (an unlocked workspace
member is reported at its root) are new ones. The lockfile control drops when any manifest has no lock.

**To go back.** Revert the commit and the digest setting together. No migration is involved, and scans made by 3.0.1 stay
readable under their own version.
