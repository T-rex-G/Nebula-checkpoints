# Self-audit: what is publicly known of our own stack

`node scripts/self-audit.js` (or `npm run audit:self`) asks, for every component we pin,
whether something is publicly known against it, and says which components it cannot ask
about. It changes nothing. It needs Node, npm, curl, git and, for the crates, the
repository's Rust with `cargo deny` (`ci/install-rust.sh`). It takes about a minute.

CVE-2026-143945, in Node 26.0.0 to 26.15.0, stood four days in December 2026 while CI passed:
nothing asked about Node. CI asks now, on every push (`scripts/audit-production.js`,
`cargo deny`). An advisory that appears while nothing is pushed would still be seen by nobody
until the next push, and that is what this is for.

## State, 24 December 2026

- **The daily run starts when this file is on `main`**, and not before: GitHub runs a schedule
  (`.github/workflows/self-audit.yml`) from the default branch only. Merging pull request #92 is
  the owner's approval of item 6 of
  [CI_PROPOSALS.md](../architecture/mission/CI_PROPOSALS.md). No scheduled run is recorded here yet.
- **By hand as well**, by the owner or an operator they name: always just before a deployment,
  and, until a scheduled run and its notice have been seen, at least every two days while anything
  is deployed. While nothing is, once a week is enough.
- **Last run by hand:** 23 December 2026, 11:42 UTC, from the NX-6 branch. Exit 0: nothing
  blocking for Node 26.15.1, the npm packages (12 moderate, all in development tools) and the
  Rust crates. The six components under "Unknown" below were not asked about.
- **A real scheduled run and the arrival of its notice: pending.** Neither can be shown before
  the merge.

## How to read the answer

The exit, the first line and the JSON (`--json`) come from one judgement, and
`test/self-audit.test.js` holds them together.

| Exit | First line | What it means |
| --- | --- | --- |
| 0 | The required questions were answered, with nothing blocking | Nothing high or critical is known of what was asked, today. It is not a clean bill for the rest |
| 1 | FAILED. Affected: … | A component has an advisory that blocks. Its row names it and the next step |
| 2 | NOT KNOWN, which is not a pass | A source could not be read, gave half an answer or an old one, or our pins disagree. Run it again. If it stays, treat the component as affected until a source answers |

Two sources are first asked about a version that is certainly vulnerable: Node 26.15.0, and the
crate `time` 0.1.43. If they do not know of that one, their silence about ours is not believed.

## Components

| Component | Source, and how fresh it must be | Covered | Who acts, and how |
| --- | --- | --- | --- |
| Node runtime | npm registry advisories, and the release index of nodejs.org with a release of the last 60 days | Yes | The owner approves the new image digest by name: `.nvmrc` is part of the engine's own digest. Then every pin moves together |
| npm packages, production and development | npm registry advisories, asked at that moment | Yes, high and critical block | A pull request that updates the lock file |
| Rust crates | RustSec database, changed in the last 30 days, by `cargo deny` | Yes, as `deny.toml` says. Whether a crate was **withdrawn** is read from this machine's copy of Cargo's index, whose age is not known | A pull request that updates `Cargo.lock` |
| Rust toolchain | Its security announcements | **Unknown** | Read them when the toolchain is changed |
| Packages inside the base images | Debian's security tracker | **Unknown** | Before a deployment, resolve each tag again: a newer digest carries Debian's fixes |
| Caddy | Its GitHub advisories | **Unknown**; VPS profile only, a tag until a machine pins it | Read them when a machine is set up, then monthly |
| PostgreSQL | postgresql.org/support/security | **Unknown**; the hosted one is patched by its provider | Read it at each quarterly minor release |
| GitHub Actions | GitHub advisories, ecosystem Actions | **Unknown**; each is pinned by commit | Read them when a pin is changed |
| Editions of standards | Each publisher's own page, read by a person: `config/standards.json` has the day and how often | **Unknown**: how long ago a page was read is told, not whether another edition is out | Read the pages that are due, then write down the day and what is current |
| What is deployed | The deployment's own commit and image digest | **Unknown** here: the audit reads pins, not machines | Compare them with the pins. A new pin does not repair an old deployment |

## Who is told, and who looks

- **Recipient: the owner.** GitHub sends the notice of a failed scheduled run to whoever last
  changed the workflow's cron line or last re-enabled the workflow, and the commits of this
  branch are not the owner's. So, once the file is on `main`: Actions, Self-audit, the menu,
  Disable workflow and then Enable workflow. Keep notices of failed workflows on (Settings,
  Notifications, System, Actions).
- **Prove it once.** Run the workflow by hand (Actions, Self-audit, Run workflow) and read the
  table on the run's page. Then wait for the first scheduled run and write its number here. That
  a notice arrives is proven by a run that fails, so note the first one that does.
- **A run that never happened tells nobody.** GitHub can delay or drop a run under load, and
  disables the schedule of a public repository after 60 days without activity. No alert means
  only that no run failed. Each Monday, and before every deployment, look at the last success:

  ```
  gh api 'repos/<owner>/<repository>/actions/workflows/self-audit.yml/runs?branch=main&status=success&per_page=1' \
    --jq '.workflow_runs[0] | [.updated_at, .html_url] | @tsv'
  ```

  **Older than 48 hours, or empty:** the state of the stack is not known. Run the audit by hand
  the same day, re-enable the workflow if it was disabled, and deploy nothing until the audit has
  answered.

GitHub's rules for schedules and their notices were read on 23 December 2026 at
<https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#schedule>.

## When a component is affected

1. Read the advisory at its source. Find out whether what is deployed has that version: the audit
   does not know.
2. If a deployment has it and can be reached, decide with the owner whether to suspend it. A pin
   changed in the repository protects nothing that already runs.
3. Preserve the deployment's logs before anything is restarted. Render's smallest plan keeps them
   seven days (<https://render.com/docs/logging>, read 23 December 2026).
4. Make the change in a pull request. Nothing here updates, merges or deploys by itself.
