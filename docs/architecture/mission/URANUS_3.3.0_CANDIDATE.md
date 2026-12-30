# Uranus 3.3.0 candidate: what an escape is worth once it is undone, and what a list proves that others may add to

Status: **in force since 30 December 2026 as the baseline of development, by the owner's decision, though it misses its gate on two lines.**
It was not proposed for use, and its gate was not changed (section 7). On a set of programs that nobody had opened it
finds 58 of 64 weaknesses, where 3.0.0 finds 30 and 3.2.0 finds 56. It reports 19 programs that are right, where 3.0.0 reports 18, and
confirms 9 of them, where 3.0.0 confirms 5. The gate allows no more than 3.0.0 on both. 3.0.0 (`fe842418…`), 3.2.0
and their evidence are as they were. Sections 1 to 6 are as they were written before the decision.

The engine is 3.0.0 and one patch, `uranus-3.3.0.patch`, with its record in `docs/qualification/uranus-3.3.0-candidate.json`
(ruleset `42c184e3…`). It holds 3.2.0 and what this page adds, and is staged from the commit that it was made for, 7635a76f.

```
node scripts/uranus-program-candidate.js check --of=3.3.0                    # stages it outside the repository and holds it to its record
node scripts/uranus-program-candidate.js compare <juice-shop> --of=3.3.0     # everything below, with both engines
```

## 1. Why

Two faults that 3.0.0 and 3.2.0 share were known when 3.2.0 was handed over, with 43 behaviours of 3.2.0 that no test held and four
changes of its code whose effect nobody could say:

- **An escape that is undone was still taken for one.** A text that was escaped for a page and then decoded, by a function whose name the
  engine knew or not, was silent. So was the same in Python, Go, Java and PHP.
- **A list of allowed names that something adds to was taken for a proof.** 3.2.0 saw it where another file changes the list, and not in
  many other ways of writing that.

## 2. What changed

- *What undoes an escape* is a closed table of what the known libraries call it, and of what the languages have. A name alone, such as
  `decodeEntities`, gives "needs validation". After it nothing holds that was known of the value but that it is a text, through functions,
  other files, and a page that is decoded as a whole.
- *A list is judged by what is put into it,* and not by whether it grows. A constant, or what a test has found, leaves it a proof. A
  setting or a row of the database leaves it the program's own. What is sent ends it. That every list which grows is no proof was tried
  first: of 4,428 small programs it reported 2,077 that are right. As it is, 269 are, all of which 3.2.0 reports too, and none of the weak
  ones is silent, where 903 were.
- *pnpm 6, one package twice:* it is development's only if every block of it says so.
- Two tests were taken out of the engine, since no answer changed without them.

## 3. The 43 and the four

Of the 43 behaviours, 32 are held by a test now, five are gone with their line, and six are the same for every input. Of the four changes
whose effect nobody could say, two are noticed (`uranus-ts-address.ts:20` and `:81`) and two are gone with their line (both of
`uranus-ts-plain.ts:76`). `docs/qualification/uranus-3.3.0-mutants.json` lists every change that was tried, and does not mark which were
among the 43. Section 10 of the page of 3.2.0 names five of their places by file and line, and the rest by file and number only. So the
split into 32, five and six was counted by hand, and cannot be checked from what is kept here. Of the 77 changes to 3.2.0 that no test
noticed, 41 are noticed now, 10 are gone with their line, 6 are the same for every input, and **20 are not shown by any input that was
tried.** Of a new sample of 177, over the 2,204 possible changes in the lines that 3.3.0 changed, 135 are noticed, 7 are gone, and **35 are
not.**

## 4. The set that decides

Decided before it was made: the rule of 3.2.0 (its page, section 2), against 3.0.0. 128 programs in 64 pairs, seven classes, by four authors
who were told nothing of the engine. Judges who did not see the labels decided each again. The engine was fixed at 12:05 UTC on 28 December
2026, the set was sealed at 12:57 (sha256 `2eacb3b9…c41d1634`), and it was run once, at 13:01.

| | 3.0.0 | 3.2.0 | 3.3.0 | Gate |
|---|---|---|---|---|
| Weak programs found | 30 of 64 | 56 of 64 | **58 of 64** | 40 |
| Right programs reported | 18 of 64 | 20 of 64 | **19 of 64** | 18, **missed** |
| Right programs confirmed | 5 | 10 | **9** | 5, **missed** |
| Precision | 62.5 % | 73.7 % | **75.3 %** | 62.5 % |
| Found by 3.0.0 and lost | | 1 | **0** | 0 |
| Traces that begin where the request is read | 27 of 30 | 54 of 56 | **56 of 58** | 9 of 10 |

| Class | Found by 3.0.0 | by 3.3.0 | Right and reported, 3.0.0 | 3.3.0 |
|---|---|---|---|---|
| CWE-22, path | 7 of 10 | 9 of 10 | 4 | 2 |
| CWE-78, command | 3 of 9 | 9 of 9 | 1 | 1 |
| CWE-79, page | 4 of 9 | 7 of 9 | 3 | 3 |
| CWE-89, SQL | 8 of 9 | 9 of 9 | 5 | 5 |
| CWE-601, redirect | 5 of 9 | 8 of 9 | 3 | 2 |
| CWE-918, address | 3 of 9 | 8 of 9 | 2 | 3 |
| CWE-943, NoSQL filter | 0 of 9 | 8 of 9 | 0 | 3 |

**What the two misses are.** The engine says more that is right than 3.0.0 does, by one, since it speaks of NoSQL filters at all, where 3.0.0
is silent on weak and right alike. 3.2.0, which held on its own set, would have missed the same two lines here, by two and by five, **and a
third**: it no longer finds `orchard-feeds-quince`, a request to an address (CWE-918) that 3.0.0 finds. Whoever weighs 3.2.0 has to know that.
Against 3.2.0 no line is worse. The set is opened now and decides nothing any more, and the engine was not changed to meet it. No fifth set
was made: an engine that is tried on set after set until one lets it through has been fitted to the trying. What would have to change is
known by its kind, the filters and the addresses, and a next candidate has to be fixed before a new set is written.

*How sure this is.* 64 weak programs are few. The authors and the judges are model agents and not people. The programs are small and made
up: they say whether a way of writing a program is followed, and not how often it is met.

## 5. What does not decide, and holds

- **The three sets of 3.2.0,** all opened before this was made: found 61, 63 and 53 (3.2.0: 61, 63 and 52), right and reported 3, 12 and 18
  (3, 12 and 17). Nothing that 3.0.0 or 3.2.0 finds is lost.
- **The lockfiles** of the fifth set and the 105 broken ones: as 3.2.0, no needed package is called development's.
- **What reading a lockfile costs** is within the bounds that 3.2.0 was given, and near one of them: a `bun.lock` made to be hard takes 63 MiB
  more than 3.0.0 takes, of 64. Both engines are measured in a tree of the commit that the patch was made for. Before that 3.0.0 was measured in the
  present tree, which loads about 12 MiB less beside any engine since the earlier product is gone, and the same file read as 72 MiB more. The bound was not touched.
- **The internal corpus:** 208 of 208 found, 16 false (3.0.0: 17). **Juice Shop** at `266448a`: 158 findings, one more than 3.2.0, at
  `fileServer.ts:32`, a place it is known for.
- **Time:** 3.5 % more than 3.2.0 on Juice Shop, by the middle of four pairs of runs, and 4.3 % on this repository, which is no more than the
  runs differ among themselves. The slowest of 58 texts made to be slow takes 1.9 s, where 3.2.0's took 12.

## 6. Known limits

- **Weak and silent,** as in 3.2.0: a host that is put together after a text (`"https://" + host`; the template is reported),
  `JSON.parse(String(x))` in a filter, fields of a class instance, `new NextResponse(html)`, pages of Nest with `@Header`.
- **Right and reported,** as in 3.2.0: the options of `sanitize-html`, DOMPurify made by hand, `mysql.escape`, `shell-quote`, a list that only
  its class can change, a list filled by settings where a database is declared.
- A list from a file that is not read is taken for the program's own. In PHP and Java only the functions of the table undo an escape.
- pnpm itself was not run, and no outside corpus was tried beyond Juice Shop and the twelve published pairs.

## 7. Adopted, and what that does not say

On 30 December 2026 the owner asked for 3.3.0 to be put in force "as our new development baseline", with 3.0.0, the evidence and the
thresholds kept, and the lines that it misses said. It is not a pass: **19 right programs are reported where 18 were allowed, and 9 are
confirmed where 5 were.** `test/uranus-mended-candidate.test.js` holds both failures, and that the engine in force is the one that was
measured, to the byte. No deployment runs it.

*What moved with it.* The control plane takes scans of 3.3.0 only. Its own reader of manifests (`native/crates/nv-manifests`) knows a
package under an alias, and a version of pnpm 5 without its peers, as this engine does. The trial of slow manifests is tried on a thread
that never answers, since this engine reads at once the texts that 3.0.0 took hours over. No threshold of the engine and no time limit changed.

*One rule about the source was loosened for it, by the owner's word of the same day.* `uranus-flow.ts` has 2,632 lines, and its recorded
length was 2,521, which had only ever gone down (`test/oracles/source-sizes.json`). Dividing the file would have made another engine than
the one that was measured. It is still to be divided, with the next candidate. One type assertion more is recorded as well.

*What does not follow it yet.* The plane's reader does not know `uv.lock`, `pylock.toml`, `pdm.lock` and `bun.lock`, which this engine
reads. A lookup, where those are ever allowed, asks nothing about a package that stands in these alone, and the scan says that it was not
checked.

*What a workspace sees.* Findings are read by another ruleset from the next scan on, and results that rest on the old one are asked about
again (ADR-127). A deployment names the digest in `NV_SCAN_RULESET_DIGEST`: with the old one there, every scan is refused.

*The way back* is the revert of that one pull request. 3.0.0 is what is left when the patch is taken out again, and the same test makes it
so and compares its digest each time it runs.
