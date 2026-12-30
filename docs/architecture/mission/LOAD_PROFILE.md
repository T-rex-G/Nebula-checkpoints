# One server under a mixed crowd: the profile and what it measured

**A profile to test by, for 4 vCPU and 16 GiB.** No server was bought, no host was asked, and nothing here says what a
bought one can carry. It ran on a shared four-core machine of that size, with the database, the simulator of GitHub, the
crowd and the browser on it as well. The programs are not optimised builds. All data is made.

`native/slice/one-server.cjs` starts the product as a deployment does (`scripts/genesis-host.js`), makes four workspaces
of different sizes with 137 repositories, 6,398 results and 127,382 findings, and asks. Its head says how to run it. Its
gates stand in it and were written before the first run. None was changed because of one.

## What was measured

Two whole runs on 28 and 29 December 2026, the first at `77759448` and the second at `2b80aeb9`. A gate under "before" is what NX-8 measured
(ADR-128). A gate under "proposed" is a limit that the product sets itself already, and waits for the owner.

| | Gate | First run | Second run |
|---|---|---|---|
| Overview, 7 days: 95th percentile, ms | 203, before | 170 | 189 |
| Overview, 30 days | 254, before | 233 | **273** |
| Overview, 90 days | 289, before | 286 | **305** |
| Overview, one repository | 47, before | 32 | 36 |
| First figures on the page, nothing stored: middle, ms | 374, before | **487** | **430** |
| Slowest kind of read in the crowd: 95th percentile, ms | 2,000, proposed | 729 | 709 |
| Longest answer in the crowd, ms | 10,000, proposed | 1,048 | 721 |
| Refused in the crowd, % | 1, proposed | **1.37** | 0 |
| A record told to an open page: 95th percentile, ms | 6,000, proposed | 2,944 | 2,968 |
| A new feed compared everywhere, ms | 30,000, proposed | 8,916 | 9,164 |
| Scans of the large workspace begun while another waits | 1, proposed | 0 | 0 |
| Cancelled while it waits, and while it runs, ms | 3,000 and 23,000, proposed | 58, 2,454 | 11, 2,454 |
| Another worker begins after one was killed, ms | 10,000, proposed | 1,371 | 1,362 |
| A lapsed scan begun again, ms | 5,000, proposed | 2,024 | 2,030 |
| Answers again after a flood, ms | 3,000, proposed | 239 | 237 |

Neither run had a wrong answer, one of another workspace, or a scan or a record lost or doubled. Of 720 questions asked at
once past what may wait, 561 were refused with 503 in the second run, and the service answered the next one 0.24 s after.

**The numbers of the overview are not settled.** Two more runs of that part alone gave 174, 232 and 281 ms, and then
195, 287 and 288. So the gate for 30 days was kept in two of four runs. Each number rests on forty calls, and the middle
of them moved between 194 and 229 ms with nothing changed. Whether the overview became slower than NX-8 cannot be told
from this. That it became much slower can be excluded.

**The first figures are missed in every run** of the page as it is, six of them: 430 to 887 ms at the middle, and 430 and
436 where the machine did nothing else. The service's own answer takes about 220 ms of that, as before; where the rest of
the difference comes from is not known. Asking for the figures before the rest of the page was tried, came to 418 and 458
ms, bought nothing by that, and was taken out again.

**A new feed is compared within one look and what the comparing takes.** Each run puts one feed in place, and the plane
looks for one every 15 seconds. So the figure says above all how long before the next look that was: with a memory limit
that was never reached, two more runs took 18,050 and 17,779 ms. All four are within the gate.

## What it takes

The server's own processes needed 526 MiB when each one's peak is added up, and the database 314. As a container counts,
with what they share counted once, it was 285 to 318 MiB with the crowd and the scans:

| Limit | What happened |
|---|---|
| 768 MiB | Every gate of the crowd and the scans was kept. Never at the limit. |
| 320 MiB | The same. The most in use was 285 MiB. |
| 224 MiB | The kernel killed the scan worker, again and again, and no scan was finished within two minutes. Nothing else was killed. |
| 160 MiB | The same. |

The worker is the largest of them: at its peak it takes 226 MiB before it has read a commit, and 265 while it scans. So it
is what a small limit hits first. The host starts another each time, and a scan is tried three times before it counts as
failed. `deploy/vps/compose.yaml` gives the service 4 GiB, which is far above all of this.

## What it does not say

- Nothing about a bought server, a real network, GitHub itself or a real phone.
- Nothing past four workspaces, forty open pages and seventeen questions a second. It does not look for the point at which
  the service gives way.
- The lease of a killed worker is put back in its row, so that a run ends. One small run waited for the real one.
- The memory limit needs a kernel with cgroup v1.

## Whether it would notice

Each of these faults was put in once, on the small fixture, and the run failed because of it: a figure that is wrong by
one row, an answer of another workspace, a scan that is lost, one that is published twice, a record that no open page is
told, a worker that ends by itself, and every measure too large (`--plant`).
