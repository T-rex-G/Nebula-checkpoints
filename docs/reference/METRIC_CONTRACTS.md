# Metric contracts of the workspace's first page

What each figure on the Overview is, what it is counted from, out of what, over which time, and what it does not say
(ADR-128). The page explains each figure in short behind the "About" button beside it
(`apps/web/src/features/overview/posture-model.ts`, `METRICS`). Those words stand here word for word, as the first
paragraph under each heading, and `test/posture-model.test.js` compares the two.

## What holds for all of them

- **Two answers, each of one moment.** What stands now comes from `GET /api/code-security/v1/posture`
  (`native/crates/nv-authority-pg/src/posture.rs`), read in one repeatable-read snapshot. `asOf` is its clock, and no two
  figures of it speak of different moments. What is of a period comes from a second answer, described below, with a
  moment of its own: "New in period", the finding lifecycle, each change and small chart beside a figure, what was
  recalled, and how scans ended and how long they took. Where that one could not be read, the page says so, and tells of
  new, reappeared and advisory matches what the first answer knows of the same days.
- **Whose.** The caller's session names the workspace. The database transaction sets that scope first, and row-level
  security applies to every table read, so nothing of another workspace is there to be counted. A repository that the
  workspace does not hold is refused (404) before anything is counted. Someone who is not the owner is refused (403).
- **Which repositories.** Those that are selected and that their installation still lists. One that was given up keeps
  its history and is in no figure; how many had results in the days shown and are counted no more is said (`leftOut`).
  The Assurance page counts the same ones (`counted`), and tells of the others below its figures.
- **Days.** The last 7, 30 or 90, today included, or days named one by one. The first answer counts its last days as days
  of UTC, the second as days of the reader's own time zone, which the page names. Figures of what stands now do not
  depend on the days chosen.
- **Not known is not nought.** A repository without a result has no counts. A day without a result has no bar. A feed that
  was never taken gives no advisory figure. Each is said in words.
- **No score.** How grave a finding would be, how sure the engine is, what was decided, how much was read and how old the
  answer is are told apart. Nothing adds them up.
- **Bounds.** At most 1,000 repositories, the earlier results of 50 of them, 10 findings to look at first, and the kinds
  of change of the latest 500 results that changed something, as far as those hold 50,000 findings together. Whether a
  finding is new or came back is looked for in every earlier result of its repository, and so is how long one has been
  known that the result of before its day does not have: each for at most 250,000 pairs of a finding and a result, and
  each in the time that is left of the three seconds an answer has. Where there is not time enough for all of it, no day
  is known of any finding that would have to be looked for (`undated`), or no kind of change is told. Where a bound was
  met the answer says so, and the page says "at least", or "not told here" of a repository that is left out.
- **Where a figure leads.** A figure of what is open leads to the list that it counts, narrowed to the same, and that list
  is as long as the figure says. The others lead to the page that tells of them, for the same repository: Dependencies,
  Assurance or Code review. A figure of what changed has no list of its own: Activity tells of the scans.

## Open findings

**On the page:** Findings of each repository's latest result with no decision that still holds them aside.
**Out of:** All findings of those results.
**When:** As last updated, whatever period is chosen.
**Does not say:** How likely a finding is to be used. Severity says how grave it would be, confirmed says how sure the engine is.

| | |
| --- | --- |
| Counts | Findings of each repository's latest result that no decision holds aside. A decision holds one aside while it is "accepted risk" or "false positive" and has not run out. |
| Source | `nv_code_scan_findings` of the latest `nv_code_scans` row that succeeded, and the latest `nv_code_finding_decisions` row of each finding. |
| Out of | All findings of those results. Each finding has one id in a repository, so scanning again does not count it twice. |
| Time | As of `asOf`. The days chosen do not change it. |
| Freshness | The result's own time, on each repository's row. A repository is "not current" when a newer scan did not finish or is under way, the branch has moved, the result is over 30 days old, or it is from before scans listed the findings that the repository itself waives (`coverage.waived`). |
| Coverage | A result that read part of a repository counts for what it read. The row says how many of the eligible files that were, and that what it did not reach is not counted. |
| Does not say | How likely it is that a finding is used. Severity is how grave it would be; confirmed or needing validation is how sure the engine is. |

## Overdue

**On the page:** Open findings first observed longer ago than their repository gives to act on their severity.
**Out of:** Open findings whose repository names its days.
**When:** As last updated.
**Does not say:** Anything of a finding whose days are not known. Those are counted apart.

| | |
| --- | --- |
| Counts | Open findings whose first sighting is longer ago than the repository gives to act on their severity. Near is the last quarter of those days, a week at most and a day at least. |
| Source | `coverage.sla` of the latest result, which is the repository's own audit policy file or the default days, and the first result that has the finding. |
| Out of | Open findings of repositories whose latest result names its days. |
| Time | As of `asOf`. |
| Freshness | As for open findings. |
| Coverage | Findings without known days are counted apart (`undated`), never as on time, and so are those whose history was too long to be looked through (see Bounds). One with no result old enough is on time without a search. Where the days of none are known the figure is "not known", not 0. |
| Does not say | Whether anyone has started on a finding. |

## Repositories covered

**On the page:** Selected repositories whose latest scan read every eligible file.
**Out of:** Repositories that are selected and still listed.
**When:** At the latest scan of each. One that is over 30 days old, older than its branch, or from before waived findings were listed is counted as not current.
**Does not say:** Files that no rule reads, and what a repository does not hold.

| | |
| --- | --- |
| Counts | Repositories whose latest scan finished with a result that read every eligible file. |
| Source | The latest `nv_code_scans` row of each repository, whatever became of it, and the `coverage` of the latest that succeeded. |
| Out of | Repositories that are selected and listed. Each is in one part: read in full, read in part, last scan did not finish, waiting or running, never scanned. |
| Time | The latest scan of each. |
| Freshness | How many of the results shown may not be current is counted beside it. |
| Coverage | It is the coverage. The files beside it are of the results that say how many of each kind there were (`files.of`): in how many repositories is said where that is fewer than have a result, and where none says so they are "unknown". |
| Does not say | Anything of files that no rule reads. |

## Finding lifecycle

**On the page:** New: in a result, and in none before it. Reappeared: found again after a result without it. Verified resolved: in one result, and not in the next that can be compared. One that comes and goes is counted each time.
**Out of:** Results in the period that can be compared with the one before: both read everything and list what is waived, under the same rules, with credentials named by the same key and the same sources, each of which answered in full.
**When:** By the day on which the result was finished.
**Does not say:** Why a finding went, or that anybody repaired it. A renamed file or a changed line gives a finding another name.

| | |
| --- | --- |
| Counts | "New": a result has it and no earlier one had. "Reappeared": a result has it, the one before had not, and an earlier one had. "Verified resolved": the one before had it, and this one has it no more. A finding that comes and goes is counted each time. |
| Source | `coverage.change` of each result, which is written when it is published, and the findings of the two results. |
| Out of | Results in these days that can be compared with the one before: both read everything, under the same rules, with credentials named by the same key, with the same sources asked and none of them left without a whole answer, both list what the repository waives, and both already kept what they changed. A result that is silent of waived findings can be compared with none, not even with another such one. First results and those that cannot be compared are counted beside it. |
| Time | The days chosen, by the day on which a result was finished. |
| Freshness | Today is one of the days and is not over. |
| Coverage | A failed scan has no result, so the one before it is still the one that is counted. A result that read a part is the newest one, and is not compared: a finding that an earlier result had, in what this one did not reach, is then neither open nor verified resolved. The repository's row says so, and its findings list it as not seen. Where no result in these days can be compared, what came and went is "not known", not 0; nor is a 0 told where not every result that changed something was looked at (`changesCut`): not in the figure, and not for a day. A day of which no result was looked at is then "not known", and is not said to have had none. |
| Does not say | That a finding was repaired. A renamed file or a changed line gives a finding another id. Decisions are counted apart, and a decision is not a repair. |

## Monitored repositories

**On the page:** Repositories whose owner turned automatic scans on, while that approval stands and is not paused.
**Out of:** Repositories that are selected and still listed.
**When:** As last updated; when each was last observed is said beside it.
**Does not say:** That a branch has not moved since it was last observed.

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

**On the page:** How long scans waited before they began, and ran until their result: the median, which half of them did not exceed, and p95, which 95 of 100 did not.
**Out of:** Scans that finished with a result in the period, with how many there were.
**When:** In the period chosen.
**Does not say:** Scans that failed or were stopped, which are counted beside it.

| | |
| --- | --- |
| Counts | Seconds from when a scan was asked for to when it was first started ("Queued"), and from then to its result ("Running"): of each the most that half of them took, and the most that 95 of 100 took. |
| Source | `scanTimes` of the second answer: `requested_at`, `started_at` and `finished_at` of `nv_code_scans`. The first answer has the seconds from asking to result as well (`p50Seconds`, `p95Seconds`), which no page shows. |
| Out of | Scans that finished with a result in these days. How many there were is said with it. |
| Time | The days chosen. |
| Freshness | As of the second answer's `asOf`. |
| Coverage | Failed and stopped scans are counted beside it and are not in the times. |
| Does not say | How long the next scan will take. |

## Advisory matches

**On the page:** Advisories of this deployment's feed that name a version in use, each once, however many repositories it names. What an earlier feed stated counts until it is taken back.
**Out of:** Packages listed by each repository's latest scan that the feed covers, and those of which an earlier feed stated an advisory.
**When:** By the date of what the feed was made from for these repositories, and each repository's latest scan.
**Does not say:** Whether the fault can be reached, and anything that the feed does not hold.

| | |
| --- | --- |
| Counts | Advisories of this deployment's own feed that name a version which a repository states, each once, however many versions and repositories it names. "May be affected" is kept apart: a range alone names the version, or it cannot be read. One that an earlier feed stated counts as well while it stands: it is of another source, or about a package that the feed as it is now does not cover (ADR-125, addendum, point 4). |
| Source | `nv_asset_advisories` that have not ended, and `nv_workspace_advisories` for the severity that its database gave it when the workspace was last told of it. The feed itself is read by no page (ADR-125, second addendum). |
| Out of | Packages that each repository's latest scan listed (`nv_code_scan_components`), less those that the feed does not cover (`nv_asset_advisory_judgements.uncovered`) and of which no earlier feed stated an advisory that stands. A feed that does not say what it covers may name any of them, and is not known to have been asked about one that it does not name. |
| Time | What stands is as of `asOf`. What began and what ended is in the days chosen; why each ended is in the first answer (`advisories.ended`) and not on the page. One began when it first named any of the repositories, and ended when it names none of them any more. One that is only no longer kept, since graver ones took its place, is not told as ended for as long as more is found there than is kept: it may name what it did. Withdrawn, it has ended. |
| Freshness | The oldest date of the sources that had something of these repositories' packages, whether that is over a week ago, whether anything still reads the feed, and where a later file was not taken, why. The feed's own date is of what others use as well, and is not told. |
| Coverage | Of how many repositories packages of the latest scan were compared with the feed as it is now, or with the one taken last where nobody reads it any more, and of how many of those not every package was ("in part"): the feed does not cover it, or the inventory is not whole. One of which no package is known to have been compared is in neither. A comparison by an earlier scan's packages is not one of the latest scan's (`known.ofLatest`), and is told as such. Where no package is known to have been compared and none is named there is no figure, and neither is there one of what began and ended. An inventory without a package (`known.packages`) leaves nothing to compare, and is told beside them ("with no package"): that makes a 0 only where every repository with a result has a whole one that lists none, and says nothing of the others. Where more was found in a repository than is kept, the figure, its panel and the repository's row say "at least". |
| Does not say | That a package without an advisory is safe, or that the fault can be reached. Critical, high, moderate and low are the database's words and are not turned into our severities. |

## Current assurance

**On the page:** The newest result of each check that passed, with nothing it rests on known to have changed. One whose ground has changed requires requalification.
**Out of:** The newest result of every check.
**When:** As it was last decided. What is pending reassessment is counted as unknown.
**Does not say:** That a result of a record was checked here, whether a trusted builder signed it or it is only stated.

| | |
| --- | --- |
| Counts | The newest result of each check that passed and that nothing known has since put in doubt. How many of those rest on a record, and were not checked here, is said beside it: those that a trusted builder signed apart from those that are only stated. |
| Source | `nv_assurance_claims` and what became of them (ADR-127), as the Assurance page tallies them. |
| Out of | The newest result of every check. One that something took the place of is in no count, whether or not it was asked about since. |
| Time | As it was last decided. |
| Freshness | When each repository's results were last asked about (`reviewedAt`). While something has changed and they have not been asked about again, none is said to stand, and the page asks again by itself. |
| Coverage | Results that are not known or not asked about are counted as not known. Until any is asked about again, how many require requalification is "not known", not 0. A failure is counted whether it was found here or a record states it: this answer does not tell the two apart, and the Assurance page does. |
| Does not say | That what was not checked is well. |

# Metric contracts of the figures over time

What a workspace was like before now, by day or by week (NX-9). `GET /api/code-security/v1/trends` answers `nv.trends/1`
(`native/crates/nv-authority-pg/src/trends.rs`). The figures that `nv.posture/1`, the sites and the activity gained with it
follow at the end.

### What holds for all of the figures over time

- **One moment, and whose.** As for the first page: one repeatable-read snapshot as of `asOf`, of the session's workspace alone,
  for its owner. Every statement names the workspace beside row-level security. A repository or a connection that the workspace
  does not hold is refused as one that nobody has (404).
- **Which repositories.** Those that the first page counts, as they are now. Which were selected on an earlier day is kept
  nowhere. So a count of then is of the repositories of now, and never of those there were. `scope.leftOut` says how many had
  a result in the period and are counted no more. A repository given up yesterday takes its history out of every bucket.
- **Period and time zone.** At most 92 calendar days, both ends included, in the reader's own IANA time zone, UTC where none is
  named. A day begins when the zone's clocks say so: one on which they are changed has 23 or 25 hours. Without days it is the
  last 30, with today.
- **Buckets.** Up to 31 days there is one for each day. More are told by seven together, counted back from the end, so that the
  last is whole and the first may have fewer. An instant is in one bucket, and the end of a bucket is not in it. The last one
  is not over while today is in it: its figures are as of `asOf`.
- **Not known is not nought.** An entry of which nothing can be known is `null`. A period in which nothing happened has zeros.
- **Bounds.** Each part has its own, and what is over one is told as cut and never as a smaller number: `openCut`, `changesCut`,
  `lastingCut`. For the open findings an answer looks at 100,000 results in force, findings and decisions, the latest bucket
  first; a bucket with more behind it is `null`. For what changed it looks through repositories with 25,000 results and
  100,000 findings together, those with the least history first and each of them whole; the counts are then at least what is
  told.
- **Freshness.** Counted when it is asked. Nothing is kept beforehand, so a decision that runs out or a repository that is given
  up shows at the next question.
- **Where a figure leads.** What was open leads to the Findings page, which lists what is open now. What changed, scans and
  answers about earlier results lead to Activity, narrowed to the bucket. Advisories lead to Investigations.

### Verified resolved

The word of the finding lifecycle, and of the activity for what one result changed. Of two results of one repository, one
after the other, that can be compared, the first has the finding and the second does not. Two results can be compared when
both read every eligible file, under the same rules, with credentials named by the same key, with the same sources asked and
each of them answered in full (`coverage.change.alike`), and both list what the repository waives, as every one does since NX-9.
One from before can be compared with none, whatever the digest of its rules says (ADR-130): not with one that lists it, and not
with another that is silent of it, since a finding that is missing there may only have been waived.

It says that a scan looked for the finding again in the same way and did not find it. It does not say that anybody repaired it:
a file that was renamed, a line that was changed, or code that was removed gives the same. It does not say that it stays away:
one that returns is counted as "reappeared".

A finding that is missing in a scan that failed, was stopped, read a part, or ran under other rules is never counted as verified
resolved, neither by that scan nor by the next one, which has nothing to be compared with. A decision is not a resolution.

### No longer found

The word of the Findings page and of Investigations, and a wider rule (`native/crates/nv-authority-pg/src/findings.rs`, `gone`).
The latest result of a repository does not have the finding, and one of the 20 results before it had. Since the last that had
it, a result read every eligible file under the rules of that one, with credentials named by the same key where the finding is
one, and with a whole answer of the source that the finding rests on, and did not have it.

It need not be the next result. Where a scan read everything and found it, the next read a part, and the one after read
everything under the same rules without it, the finding is no longer found, and is not verified resolved: the last of the three
cannot be compared with the one before it. So the Findings page can count more than the lifecycle does. It is a state of now
and of no period. One whose latest result ran other rules, or did not look for it in full, is told apart (`rules_changed`,
`not_seen`). Nor does it say that anybody repaired it.

### Open findings over time

| | |
| --- | --- |
| Field | `open`, `openCut`; `openSame` for the same repositories at both ends |
| Purpose | Whether what is open grows or shrinks. |
| Counts | At the end of each bucket, of the result in force then of each repository, the findings that no decision held aside then. By severity and by verdict. |
| Unit and grain | Findings, one for each id in a repository; one entry for each bucket. |
| Out of | The repositories with a result by then, `withResult`. The others say nothing, and a rise can be a repository that was first read. So `openSame` counts only those that had a result as the period began (`then`) and what is open of the same as it ends (`now`). |
| Source | `nv_code_scans` that succeeded, `nv_code_scan_findings`, `nv_code_finding_decisions`. |
| Left out | A finding in what a result did not read. A result that read a part is in force like any other, and its count can be lower for that. |
| Does not say | How it was between two ends of buckets. |

### What changed over time

| | |
| --- | --- |
| Field | `changes`, `changesCut`; `changesSame` against as many calendar days before |
| Purpose | How many findings come, return and are verified resolved. |
| Counts | `new`, `back` and `gone`: new, reappeared and verified resolved, as under "Finding lifecycle" and "Verified resolved" above, in the bucket in which the later of the two results was finished. |
| Unit and grain | Times that a finding came or went, by severity and verdict; one entry for each bucket. A finding that comes and goes is counted each time. |
| Out of | `compared` of the `results` of the bucket. `first` had none before them. |
| Source | `coverage.change` of each result, and the findings of those that changed something. |
| Left out | Results that cannot be compared: they are in `results`, and in no other count. Where `changesCut` is true a history was not looked through: that of a repository with too many results, which are then not in `results` either, or with too many findings, whose results are counted and what they changed is not. `changesSame` is of the repositories with a compared result in both periods, and `null` where a repository's history was not looked through. |
| Does not say | Why a finding went. Summed over 7, 30 or 90 days of UTC it is what the first page says of them; where the first page stops at 500 results, this goes on. |

### How long findings were there

| | |
| --- | --- |
| Field | `lasting`, `lastingCut` |
| Purpose | How long a finding stays from when a scan first has it until one no longer does. |
| Counts | Of the findings that were verified resolved in the period, the hours from the first of the results in a row that had one to the result that no longer did: the most that half of them took (`p50Hours`) and nine of ten (`p90Hours`). `open` are those that the latest result up to the end of the period still has, whatever was decided of them, and of which the beginning is known alike: the page calls them "still found". |
| Unit and grain | Hours, a part of one counted as a whole; one row for each severity, of the whole period. |
| Out of | `count`. Only findings whose first result could be compared with one before it, and whose last with the one after. |
| Source | As for what changed. |
| Left out | A finding of a repository's first result: how old it is nobody knows. One that was there at a result that cannot be compared with the one before it, where it began. |
| Does not say | How long a repair takes. The time runs between scans: where nobody scans for a week, a finding lasts a week. It is of what went, so while graver ones stay it looks shorter than it is. |

### Scans over time

| | |
| --- | --- |
| Field | `scans`, `scanReasons`, `scanTimes`, `triggers` |
| Purpose | Whether scans end with a result, why not, how long they wait and run, and what asked for them. |
| Counts | Scans by how they ended (`succeeded`, `failed`, `cancelled`, `fenced`), in the bucket in which they did. The 20 most frequent reasons of those without a result, with the stage they had reached (`null` where that was not kept). Seconds from when one was asked for to when it was first started, and from then to its result. `triggers` are `person`, `push`, `schedule` or `catch_up`. |
| Unit and grain | Scans; seconds, a part of one counted as a whole. Reasons, times and triggers are of the whole period. |
| Out of | Scans that ended in the period. Times are of `scanTimes.count`, those that succeeded, and `null` where there are none. |
| Source | `nv_code_scans`. |
| Left out | Scans that wait or run. |
| Does not say | How long the next scan will take, or that the service was reachable all the time. |

### What was learned of followed branches

| | |
| --- | --- |
| Field | `learned` |
| Purpose | Whether pushes arrive and how soon they are settled. |
| Counts | `pushes` that GitHub delivered; `found`, moves that a look found and no delivery had named; `superseded`, pushes whose commit was no longer the branch's when it was looked at. Seconds from when a push was received to when it was settled. |
| Unit and grain | Events; seconds; of the whole period. |
| Out of | Events received in the period. The times are of `pushes` that are settled. |
| Source | `nv_asset_events`, and the scan that answered each. |
| Left out | What is older than 90 days, which is not kept. `keptFrom` says since when it is, where that is later than the period began. The whole is `null` where nothing of the period is kept. |
| Does not say | How many pushes there were on GitHub. One that was neither delivered nor found is not known here. |

### Advisories over time

| | |
| --- | --- |
| Field | `advisories`, `advisoriesFrom` |
| Purpose | How many known advisories named a version in use. |
| Counts | At the end of each bucket, advisories that named a version which a repository states, each once however many it names: `affected` by at least one, or only `possible`. `began` and `ended` in the bucket, as the first page counts them. Every ending is one, whatever its reason: also that the source says nothing of an advisory any more, which is neither a correction nor a withdrawal. The first answer counts them by reason, which the Overview does not show; Dependencies names the reason of each match that ended. |
| Unit and grain | Advisories, by the severity that the advisory's own database gives it now (`null` where it gives none); one entry for each bucket. |
| Out of | Nothing: how many packages were compared on an earlier day is not kept. |
| Source | `nv_asset_advisories`, `nv_workspace_advisories`, `nv_asset_advisory_judgements`. |
| Left out | Everything before `advisoriesFrom`, the first that is known of any judgement: an entry before it is `null`. |
| Does not say | What a severity was on an earlier day. A rise can be a feed that came to know more, and no change of the code. |

### Answers about earlier results over time

| | |
| --- | --- |
| Field | `assurance` |
| Purpose | How often something that a result rested on changed. |
| Counts | `recalled`, results that stood and were said to stand no more; `restored`, checks said to stand as passed again; `revoked`, policies taken back by which one of the counted repositories has a record; `written`, every answer that was written down about a result, and of those `signed` and `stated`, about a result that a record states and nobody here checked: somebody signed the record, or nobody did. The rest of `written` are about results that were checked here. |
| Unit and grain | Answers; one entry for each bucket. |
| Out of | Nothing: they are events. |
| Source | `nv_asset_audit` (`claims_recalled`, `claims_restored`), `nv_assurance_revocations`, `nv_assurance_changes`. |
| Left out | Results of repositories that are counted no more. |
| Does not say | How many results stood on an earlier day. Nor, of `recalled` and `restored`, which were checked here, signed or only stated: the record of a review keeps their number alone. |

### Coverage, inventory and components in one answer

| | |
| --- | --- |
| Field | `coverage`, `inventory`, `components` of `nv.posture/1` |
| Purpose | How much of the code the figures rest on, and how old it is. |
| Counts | Each counted repository in one part, by its latest scan: `complete`, `partial`, `unsuccessful`, `running`, `never`. Of those with a result, `current` and `notCurrent`: not current where its access ended, a newer scan did not finish or is under way, the branch was seen at another commit since, the result is over 30 days old, or it is from before scans listed what the repository waives. Files of the latest results. The ages of those results, each in the first band that holds it: 1, 7, 30 days, and older. Packages that the latest inventories list and keep. Versions that a standing advisory names, each once for a repository: `affected`, or `possible` only; and of both together those a manifest asks for itself (`direct`) and those for development alone (`dev`); `fixable` are the affected ones of which every advisory that affects them names a version that mends it. |
| Unit and grain | Repositories; files; packages; versions in a repository. |
| Out of | `coverage.repositories`; `coverage.files.of`, the repositories whose result says how many files of each kind there were; `inventory.of`, those with an inventory. |
| Time | As of `asOf`. The days chosen do not change it. |
| Source | `coverage` of the latest result, `nv_code_scan_inventories`, `nv_asset_advisories` that have not ended. |
| Left out | Of a workspace with more than 1,000 repositories `coverage` is of the first 1,000 (`assetsTruncated`). |
| Leads to | Repositories, Dependencies. |
| Does not say | Anything of files of a kind that is not read. A version that mends one advisory can be named by another. |

### Sites together

| | |
| --- | --- |
| Field | `totals` of `GET /api/assets/v1/sites` |
| Purpose | How much of the registered sites is proven and watched. |
| Counts | Each site once: `proven`, `pending`, or `ended` where the proof ran out. Of the proven ones, each kind of check that a policy in force allows, once: `checksCurrent`, `checksOld` with an answer that is not of now, `checksNever`. The findings of the current checks by severity. |
| Unit and grain | Sites; kinds of check on a site; findings. |
| Out of | `sites`, and `checksAllowed`. |
| Time | As of the answer. |
| Source | The sites of the same answer, added up. |
| Left out | Checks of a site whose proof or policy ended. Nothing of a site is ever added to what is read of a repository. |
| Leads to | Sites. |
| Does not say | That a check without a finding found the site safe. |

### Activity by day

| | |
| --- | --- |
| Field | `counts` of `GET /api/assets/v1/activity/days` (`nv.activity-days/1`) |
| Purpose | When something was decided or refused. |
| Counts | Records of the activity, by decision: `allow`, `deny`, `record`. They are those that a page of the activity gives which is narrowed to the same. |
| Unit and grain | Records; one entry for each bucket. Days, zone and buckets as above. |
| Out of | Nothing: they are events. |
| Source | `nv_asset_audit` of the workspace. |
| Left out | Where the period has more than 100,000 records, whatever it is narrowed to, `cut` is true and there are no counts. |
| Leads to | The page of the activity from the bucket's beginning to its end (`from`, `to`), narrowed to the same. |
| Does not say | How grave a refusal was. |
