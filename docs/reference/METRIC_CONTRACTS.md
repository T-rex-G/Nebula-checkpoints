# Metric contracts of the workspace's first page

What each figure on the Overview is, what it is counted from, out of what, over which time, and what it does not say
(ADR-128). The page shows a short form of this under "How these figures are counted"
(`apps/web/src/features/overview/posture-model.ts`, `METRICS`); `test/posture-model.test.js` holds the two together.

## What holds for all of them

- **One moment.** All figures come from one answer, `GET /api/code-security/v1/posture`
  (`native/crates/nv-authority-pg/src/posture.rs`), read in one repeatable-read snapshot. `asOf` is its clock. No two
  figures speak of different moments.
- **Whose.** The caller's session names the workspace. The database transaction sets that scope first, and row-level
  security applies to every table read, so nothing of another workspace is there to be counted. A repository that the
  workspace does not hold is refused (404) before anything is counted. Someone who is not the owner is refused (403).
- **Which repositories.** Those that are selected and that their installation still lists. One that was given up keeps
  its history and is in no figure; how many had results in the days shown and are counted no more is said (`leftOut`).
- **Days.** 7, 30 or 90, each a day of UTC, today included. Times on the page are in the reader's own time zone, which
  the page names. Figures of what stands now do not depend on the days chosen.
- **Not known is not nought.** A repository without a result has no counts. A day without a result has no bar. A feed that
  was never taken gives no advisory figure. Each is said in words.
- **No score.** How grave a finding would be, how sure the engine is, what was decided, how much was read and how old the
  answer is are told apart. Nothing adds them up.
- **Bounds.** At most 1,000 repositories, the earlier results of 50 of them, 10 findings to look at first, and the kinds
  of change of the latest 500 results that changed something, as far as those hold 50,000 findings together. Whether a
  finding is new or came back is looked for in every earlier result of its repository, and so is how long one has been
  known that the result of before its day does not have: each for at most 250,000 pairs of a finding and a result. Where
  a bound was met the answer says so, and the page says "at least", or "not told here" of a repository that is left out.

## Open findings

| | |
| --- | --- |
| Counts | Findings of each repository's latest result that no decision holds aside. A decision holds one aside while it is "accepted risk" or "false positive" and has not run out. |
| Source | `nv_code_scan_findings` of the latest `nv_code_scans` row that succeeded, and the latest `nv_code_finding_decisions` row of each finding. |
| Out of | All findings of those results. Each finding has one id in a repository, so scanning again does not count it twice. |
| Time | As of `asOf`. The days chosen do not change it. |
| Freshness | The result's own time, on each repository's row. A repository is "not current" when a newer scan did not finish or is under way, the branch has moved, or the result is over 30 days old. |
| Coverage | A result that read part of a repository counts for what it read; the row says that it was a part. |
| Does not say | How likely it is that a finding is used. Severity is how grave it would be; confirmed or to be confirmed is how sure the engine is. |

## Past due

| | |
| --- | --- |
| Counts | Open findings whose first sighting is longer ago than the repository gives to act on their severity. Near is the last quarter of those days, a week at most and a day at least. |
| Source | `coverage.sla` of the latest result, which is the repository's own audit policy file or the default days, and the first result that has the finding. |
| Out of | Open findings of repositories whose latest result names its days. |
| Time | As of `asOf`. |
| Freshness | As for open findings. |
| Coverage | Findings without known days are counted apart (`undated`), never as on time, and so are those whose history was too long to be looked through (see Bounds). Where that is all of them the figure is "not known", not 0. |
| Does not say | Whether anyone has started on a finding. |

## Read in full

| | |
| --- | --- |
| Counts | Repositories whose latest scan finished with a result that read every eligible file. |
| Source | The latest `nv_code_scans` row of each repository, whatever became of it, and the `coverage` of the latest that succeeded. |
| Out of | Repositories that are selected and listed. Each is in one part: read in full, read in part, last scan did not finish, waiting or running, never scanned. |
| Time | The latest scan of each. |
| Freshness | How many of the results shown may not be current is counted beside it. |
| Coverage | It is the coverage. |
| Does not say | Anything of files that no rule reads. |

## New, back and no longer found

| | |
| --- | --- |
| Counts | "New": a result has it and no earlier one had. "Back": a result has it, the one before had not, and an earlier one had. "No longer found": the one before had it. A finding that comes and goes is counted each time. |
| Source | `coverage.change` of each result, which is written when it is published, and the findings of the two results. |
| Out of | Results in these days that can be compared with the one before: both read everything, under the same rules, with the same sources asked. First results and those that cannot be compared are counted beside it. |
| Time | The days chosen, by the day on which a result was finished. |
| Freshness | Today is one of the days and is not over. |
| Coverage | A failed or partial scan takes nothing away: it is not compared, so what was known before it stays. |
| Does not say | That a finding was repaired. A renamed file or a changed line gives a finding another id. Decisions are counted apart, and a decision is not a repair. |

## Followed automatically

| | |
| --- | --- |
| Counts | Repositories whose owner turned automatic scans on, while that approval stands and is not paused. |
| Source | `nv_asset_watches`, the approval that stands or else the last there was, and `nv_asset_events` that wait. |
| Out of | Repositories that are selected and listed. Paused, ended and never turned on are told apart; one that ended on its own is not counted with those its owner turned off. |
| Time | As of `asOf`. |
| Freshness | When the one asked about longest ago was last asked about (`lookedAt`). |
| Coverage | One that could not be asked about the last time is counted (`failing`), since a push to it may not be known here. Whether this service asks about any of them at all is said (`looks`): where it does not, none is told as followed. |
| Does not say | That the service was reachable all the time. No uptime is claimed. |

## Scan time

| | |
| --- | --- |
| Counts | Seconds from when a scan was asked for to its result: the most that half of them took, and the most that 95 of 100 took. |
| Source | `requested_at` and `finished_at` of `nv_code_scans`. |
| Out of | Scans that finished with a result in these days. How many there were is said with it. |
| Time | The days chosen. |
| Freshness | As of `asOf`. |
| Coverage | Failed and stopped scans are counted beside it and are not in the times. |
| Does not say | How long the next scan will take. |

## Known advisories

| | |
| --- | --- |
| Counts | Advisories of this deployment's own feed that name a version which a repository states, each once, however many versions and repositories it names; how many repositories those are is said beside it. "May be affected" is kept apart: a range alone names the version, or it cannot be read. |
| Source | `nv_asset_advisories` that have not ended, and `nv_advisories` for the severity its database gives. |
| Out of | Packages that each repository's latest scan listed (`nv_code_scan_components`). |
| Time | What stands is as of `asOf`. What began and what ended is in the days chosen, with why it ended: one began when it first named any of the repositories, and ended when it names none of them any more. |
| Freshness | The feed's own date, whether it is over a week old, and whether anything still reads it. |
| Coverage | How many repositories have been compared with the feed as it is now, as of their latest scan. Where none was ever compared with one there is no figure. |
| Does not say | That a package without an advisory is safe, or that the fault can be reached. Critical, high, moderate and low are the database's words and are not turned into our severities. |

## Results that stand

| | |
| --- | --- |
| Counts | The newest result of each check that passed and that nothing known has since put in doubt. How many of those rest on an owner's record, and were not checked here, is said beside it. |
| Source | `nv_assurance_claims` and what became of them (ADR-127), as the Assurance page tallies them. |
| Out of | The newest result of every check. One that something took the place of is in no count. |
| Time | As it was last decided. |
| Freshness | When each repository's results were last asked about (`reviewedAt`). While something has changed and they have not been asked about again, none is said to stand. |
| Coverage | Results that are not known or not asked about are counted as open. |
| Does not say | That what was not checked is well. |
