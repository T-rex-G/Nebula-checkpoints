# Changelog

## Unreleased

### The earlier product is gone from the code (ADR-130)

- **One profile.** `NV_IDENTITY_PROVIDER` must be `clerk` and a database must
  be named, in every environment. A server without either stops at start and
  names the setting. Before, one in production without a provider started the
  GitHub workbench, and asked for no staging boundary.
- **What it answered is refused.** Twenty-three address prefixes answer
  `410 ROUTE_RETIRED` before a body, a session or the database is touched. A
  webhook that an earlier release made at GitHub gets that too, until somebody
  removes it there.
- **Deleted:** the workbench's page, its server handlers, workers, provider
  clients, settings, tools and tests, and 13 packages that only they used.
- **Kept:** the 57 tables, whole, until the owner decides how long; the rules
  of the engine, byte for byte.
- **No role that runs may touch those tables (migration 062).** The server's
  role holds rights on eleven tables, where it held them on 69, and on no
  sequence. A server whose role still has the old rights is not ready and
  names them. Migrate first and run the grants after it: the VPS guide says
  what each wrong order looks like.
- **The server no longer deletes the earlier product's rows by their age.**
  `NV_EVENT_RETENTION_DAYS` and `NV_SESSION_RETENTION_DAYS` are gone.
- **A note in the scanned code hides no finding.** What `nv-audit-ignore` or
  the repository's licence policy waives used to be left out without a word. It
  is published, open, and says who waives it.
- **For the owner's decision:** `scripts/alpha-db.js retired` exports what is
  evidence, sealed, and says whether its signatures hold. The migration that
  would drop the tables waits in `db/candidates/`, and nothing applies it.

### What is retired is gone everywhere, and the workspace says so plainly

- **The capability document tells the truth (ADR-110).** `/api/capabilities`
  no longer offers what this release has retired: 17 features and the held
  recovery writes are served as Unavailable. In account mode every feature is
  Unavailable, and `/api/config` reports no OAuth and no GitHub App. Each route
  still refuses on its own; the document only stops promising it.
- **Retired routes answer 410 in every profile.** The 25 routes of the
  retirement ledger answer `ROUTE_RETIRED` on the GitHub profile too, not only
  in account mode. The webhook intake stays, read-only, on the GitHub profile
  until its retirement point; `NX2_RETIREMENT_DELTA.json` records it.
- **The held recovery writes refuse before they start.** Restore, restore by path, reset,
  restore-refs and revert answer 409 `PROVIDER_CAPABILITY_UNAVAILABLE` before
  any mutation or provider call.
- **An earlier browser is moved off the old application.** Its service worker
  is replaced by one that removes itself and the application's caches. Queued
  commits, kept repositories and drafts stay in the browser, unread and unsent,
  and the account page says how many there are. Nothing is replayed or deleted.
- **The workspace navigation is quieter.** A page that is not open here is
  dimmed instead of badged, one note says why, and its state is in its link's
  name for a screen reader. The overview says what is not available once per
  family, each page still a link. Families carry a small monochrome mark.

### The product is cased Nebulavisory

- **The owner's casing (ADR-109).** Everything that says the product's name
  now says Nebulavisory: the interface, the release archive, the user agents,
  the commit messages the product writes and the present documents. The
  product contract is at version 2. No identifier depends on the casing.
  The entry below records the rename under the casing of its time.
- **IBM Plex Mono is no longer distributed.** Its faces, its package and its
  place among the editor fonts are gone. A reader's kept choice of it falls
  back to the default editor font.

### The product is NebulaVisory

- **One name, read from one place.** The interface, its messages, the release
  archive, the package, the user agents the product sends, the commit messages
  it writes and the present documents say NebulaVisory. The name is written once,
  in `packages/contracts/src/product.ts` (ADR-098).
- **What a reader already holds keeps working.** The earlier name stays on
  what something outside the product depends on:
  - snapshots and exports, and the signatures and chains that verify them;
  - webhook headers and policy paths in a repository;
  - GitHub code scanning's alert identity;
  - the offline commit queue;
  - the installed app's identity.

  `docs/reference/NAMING_INVENTORY.md` lists each one, and why.
- **The site check.** It now announces itself as NebulaVisory-SiteCheck, and
  still obeys a robots.txt group written for its earlier name.

### Without a database, what is kept offline stays kept

- **A session kept in its cookie alone never kept anything offline.** The
  browser files the API answers it keeps under a scope the account is told,
  bound to its session and its identity. A session the database keeps is
  named by its id. Without a database, the session lives in its cookie, and
  the scope was bound to the cookie itself. The cookie is sealed afresh every
  time the session is written, and the first answer after signing in writes
  it. So the scope the account was told stopped matching at once, and no
  answer was ever bound for the browser to keep.
- **The fix.** Such a session is named by its security nonce, which lasts
  exactly as long as the session does. A session with neither an id nor a
  nonce has no scope, and nothing of it is kept offline; it used to be bound
  by the digest of an empty cookie. Deployments with a database are
  unchanged. The production baseline has the same defect where it runs
  without one.
- Pinned in `test/session-security.test.js`, the binding for both kinds of
  session, and in `test/composition.test.js`, on the composed server without
  a database: the scope the account is told still binds after the first
  answer and after a step-up grant, each of which writes the session again.

### A governance webhook to a name that does not resolve is refused as such

- **Adding or changing a governance webhook whose destination does not
  resolve** -- a mistyped host, a name since removed -- answered
  `500 Governance operation failed`, and logged it as the service failing. The
  destination's name is looked up before the webhook is kept, and a lookup that
  finds nothing was already refused as the destination's
  (`422 GOVERNANCE_WEBHOOK_DNS_INVALID`); a lookup that failed outright was not.
  It now gets the same answer. The production baseline does the same.
- Pinned in `test/governance-delivery-api.test.js`, for adding and changing a
  webhook, before the store is asked, and in
  `test/composition-postgres.test.js`, on the composed server: refused, and
  nothing kept.

### Connecting the GitHub App on a database completes

- **The App's setup finds the account it added.** On a deployment with a
  database and without invitations, connecting the GitHub App added the
  installation's account to the stored session. The request still held the
  session as first read, so the setup could not find the account it had just
  added:
  - it answered with an error, though the account was connected;
  - and neither the installation's record nor its `installation.connected`
    audit was written.

  Writing a session to the database now leaves the request holding the session
  as stored, as the other two ways of keeping a session already did. The
  hosted alpha, which runs invite-only, was not affected.
- Pinned in `test/provider-sessions.test.js` and in
  `test/composition-postgres.test.js`, on the composed server: the App's
  connection completes, and the installation and its connection are recorded.

### A tester's disconnect removes the webhooks it should

- **Disconnecting GitHub in the invite-only alpha now completes.** Signing
  out, removing an account, disconnecting GitHub or the App, and deleting
  alpha data all run the central disconnect. It removes the webhooks the
  account registered for live events, then ends the provider session. Each
  removal was made outside the mutation gateway, which refuses every provider
  write made outside a mutation, so nothing reached GitHub:
  - the webhook stayed on the repository;
  - the cleanup was left pending for the operator;
  - and the tester stayed connected.

  Each removal now runs inside the gateway as that repository's
  `webhook.disconnect`, authorized for the account and put to policy like any
  other change. A removal GitHub refuses still leaves the cleanup pending, as
  before.
- **The privacy store asks one question at a time.** Checking whether a
  tester's cleanup is complete handed one database client five queries at
  once. pg 8 queues them with a deprecation warning, and pg 9 refuses them.
  They now run one after another.
- Pinned in `test/composition-alpha.test.js`, on the composed invite-only
  server: a connected tester disconnects, the webhook is deleted and read back
  gone, the removal is put to policy, the provider session ends, the access
  session stays, and no database client is handed overlapping queries. Also in
  `test/mutation-context.test.js` and `test/account-lifecycle.test.js`.

### A protected folder written with its slash protects it

- **`docs/` now protects what `docs` does.** Safeguards take "a file, folder
  or wildcard pattern". A folder written with its trailing slash covered only
  the literal `docs/`, which no file is. Writes beneath it went through, a
  pushed change beneath it scored no `PROTECTED_PATH_CHANGED`, and the page
  showed nothing beneath it as protected. The server and the page now both read
  a pattern ending in `/` as a folder: `docs/` covers the folder and everything
  beneath it, and `src/*/` each folder one level down and its contents. Stored
  protections are unchanged; those written with a slash now take effect as
  written. The page also reads doubled slashes as the server does.
- Pinned in `test/protected-path-patterns.test.js`: one table put to the
  server's matcher and the page's, and the write guard refusing what a folder
  protection covers, written either way.

### The scale-to-zero drill reads Neon's record, not a moment

- **A compute the deployment wakes again at once still counts as suspended.**
  The drill suspended the staging database compute and then waited to read it
  idle. Staging's own workers reconnect within seconds and wake it, so it can
  be idle between two reads and never at one: the drills on `64bcb29` polled
  for ninety seconds and stopped with "the cohort compute did not suspend",
  after passing on `daeeaeb` by timing alone. The drill now also accepts Neon's
  record that the suspend operation finished, and reports which proof it saw.
  A suspend that never finishes still fails.
- Pinned in `test/alpha17-hosted-drills.test.js`: a compute woken again at once,
  and a suspend operation that never finishes.

### Repository creation and deletion, notifications and live events are Supported

- **Four capabilities are promoted on evidence, not by a switch.** The live
  provider harness proved `repository.create`, `repository.delete` and
  `notifications` against a real GitHub sandbox, and the hosted gate proved
  `live-events` on the staging deployment. Each is now `Supported` and
  `Provider-verified` in `config/public-alpha-capabilities.json`, and the
  registry is 39 Supported, 0 Experimental, 0 Unavailable.
- **Hosted proof is its own requirement.** Live events cannot be proven by the
  harness alone, so `HOSTED_CAPABILITY_REQUIREMENTS` names the hosted check
  that backs them (`live-events-delivery`). The qualification catalog accepts
  a hosted-backed capability only as `Supported`, `Provider-verified` and
  outside the harness requirements, and the advertised set must equal both
  lists together.
- **The staging switch is retired.** `NV_QUALIFICATION_CAPABILITIES` served
  capabilities ahead of their hosted proof. None awaits it now, so a server
  that still sets it refuses to start and says to remove it, rather than
  carrying a switch nothing should use. Staging drops the variable before this
  build is deployed (`docs/operations/DEPLOY_RENDER_NEON.md` §5).
- **The test-only promotion fixture is gone.** Browser and server tests served
  the four as Supported through `test/fixtures/capability-promotion.js` and a
  `promote` option; they now read the registry as it is. Tests that need an
  Experimental capability hold one back on a cloned registry.
- **"Only what is Supported is offered" is still proven, from both sides.**
  `test/e2e/supported-only.spec.js` drew its proof from the registry's own
  unproven capabilities, and there are none left. It now checks that the real
  registry is all Supported and offers what was promoted (creation and
  notifications on the repositories screen, deletion in the palette), and
  that a projection holding those four back draws, names and reaches none of
  them.

### A phone message is solid

- **The opaque rule for phone toasts now applies.** On a phone a toast lies
  over content at the top of the screen, and was meant to be opaque there. Its
  rule sat before the translucent panel at the same weight and lost, so every
  phone toast stayed see-through: the Neural gesture hint showed the header's
  text through its own. It now follows the panel and carries the light theme's
  selector too, in both presets and both themes.
- **It drops from the top it lives at**, rather than sliding in from a right
  edge it no longer touches, and does not move at all for a reader who turned
  motion off or asked the system for less.
- Pinned in `test/e2e/shell-chrome.spec.js`: full opacity, no backdrop blur
  and the drop animation in Nebula and Obsidian, dark and light; no animation
  under reduced motion.

### A smoke wakes the service it measures

- **A sleeping restore application is woken, not reported as aborted.** The
  hosted gate restores the staging backup and then smoke-tests the
  application serving the restored database. That service is on a free plan,
  spins down when idle, and its first answer outlasts a smoke request's twenty
  seconds; the gate stopped with `20: This operation was aborted`, a message
  that named neither the request nor the cause. The smoke now asks
  `/healthz` until it answers, each probe and the whole wait bounded (four
  minutes), before it runs and times its plan; a service that never wakes is
  refused as `ALPHA_SMOKE_UNREACHABLE` with its origin.
- **A smoke request that runs out of time names itself**:
  `ALPHA_SMOKE_TIMEOUT: GET /readyz did not answer within 20s`.
- Pinned in `test/alpha-smoke.test.js`: a service asleep, starting and then
  up; one that never wakes; a request that never answers; and the smoke's
  order, one wake probe and then the plan.

### The read-only refusal is proven by the credential, not the repository's visibility

- **A public sandbox no longer fails `issue-write`.** The sandbox repository
  was made public so its fixture workflow runs without paid minutes. GitHub
  lets anyone who can read a public repository open an issue in it, so the
  read-only credential's issue was accepted, and `issue-write` failed on
  `readOnlyRefused` although the credential was still refused every write it
  was scoped out of. That issue proved the repository's visibility, not the
  credential's scope.
- **The refusal it now requires holds on every target.** The read-only
  credential must be refused creating a label, which no reader may do on any
  repository; on a private target its issue must be refused as well. On a
  public one that issue is opened by GitHub's design, closed, and counts for
  nothing either way. The probe reads the target's visibility from GitHub
  rather than assuming it.
- Pinned in `test/capability-probes.test.js`: a public target that passes, a
  read-only credential that can create a label, and a private target whose
  read-only credential can open an issue, each against the fixture provider,
  which now models visibility and labels.

### A disconnected session stays disconnected, and says so

- **A copy of the old cookie is signed out, not a server fault.** After
  "Disconnect from Nebulaverse-X" the browser's cookie is cleared, but another
  tab, a saved request or a stolen header can still send it. The store reported
  that ended session as an ownership dispute, and every route answered `500`.
  It now answers `401 AUTH_REQUIRED`, as for no session at all. The hosted
  disconnect drill found it: its replay answered `500`.
- **Another tester's copy is refused by name.** A provider session presented
  under a different invitation answers `403
  ALPHA_PROVIDER_SESSION_OWNERSHIP_CONFLICT`. A revoked or deleting tester's
  session answers `401` and `409` with their own codes, rather than `500`.
- **Signing in again says why it cannot, and what can.** A disconnected GitHub
  account keeps its cleanup evidence under that invitation and is not bound to
  it again. Signing in with it answered `500` and "Retry once"; it now answers
  `409 ALPHA_PROVIDER_IDENTITY_RETIRED`, says nothing was connected, and names
  the way forward: another GitHub account, or a new invitation. A sign-in from
  a browser still holding the ended session's cookie starts a new session
  instead of failing on the old one, and a session already holding its most
  accounts answers `409` instead of `500`.
- Pinned by `test/alpha-disconnect-replay-server.test.js`, against the real
  server and a real PostgreSQL store, which failed first with `500
  ALPHA_PROVIDER_SESSION_OWNERSHIP_CONFLICT`. It runs in `test:multi-instance`.

### A drill that fails reads as failed

- **Each drill's status is its claims.** Every check was written with `status:
  "pass"` whatever it found, so the job log printed `pass` beside
  `browserStatePurged: false`. The run's verdict was right; the line was not.
  A check now passes only when every claim it makes holds.
- **The staging origin reads as the target verifier reads it.** One trailing
  slash on `NV_ALPHA_BASE_URL` stopped the drills and the tester provisioner
  as "malformed" after the target had already been verified with it. Both now
  read one trailing slash as the same origin; a path is still refused.
- The dispatch guide now says the hosted target variables are **repository**
  variables, since `authorize-live` binds the target outside the live
  environment.

### A chart drawn while its card is hidden no longer jumps when it appears

- **The activity charts wait for a real width.** A reading could land while
  the overview was still hidden behind the screen before it. The chart then
  had no width to take, played its arrival at a 380-pixel guess, and was
  replaced at its real width a frame after the card appeared, so the reader
  saw the line arrive small and snap to size. It now keeps its place and is
  drawn once, at the card's first real width; a card hidden later is no
  longer redrawn at the guess either.
- Found from a red `browser (2)` run in which the hover test held the chart
  as it was replaced. A browser test that hides the card while the feed is
  read failed first, drawing `[380, 891]` on desktop and `[380, 318]` on a
  phone, and now draws once.

### The sign-in field says what to grant before anything is typed

- **The token guidance is the token field's description.** It sits after the
  field and the "Enter orbit" button on screen, so a screen reader moving
  forward reached the credential field, and could submit, before hearing which
  permissions to grant. The field now names the guidance as its description,
  read on arrival. Found while writing the manual pass script, and pinned by
  the keyboard-only browser test, which failed first.
- **The manual accessibility record says how to run its passes.** Step by
  step for VoiceOver on an iPhone and for VoiceOver on a Mac or NVDA: the
  gestures and keys, where each checked control lives, and what should be
  heard. The record stays `Not executed` until a person runs it.

### The hosted drills run themselves, and a person signs what they saw

- **Nine operational drills, performed rather than described.** The hosted
  gate has always trusted a signed operator record for the observations a
  runner cannot make about itself, and nothing produced one. A `run_drills`
  dispatch now performs each of them against staging: a push to the sandbox
  repository arriving on the live-events stream, a GitHub rate limit, a
  revoked session refused, a disconnected provider purged, a restart that
  keeps the session, a scale-to-zero wake, a database interruption that fails
  closed and recovers, a rollback to the parent deployment and back, and a
  tester purge read back in the database.
- **It refuses a target it should not touch.** A service that deploys on its
  own, one that is not serving live events or one whose fingerprint is not the
  candidate's is refused before any restart, suspension or redeploy. Every
  disruptive step undoes itself in a `finally`, and the run fails unless its
  cleanup reads back clean.
- **Nothing in the job signs.** The report, free of invitations, cookies,
  tokens, database addresses and peppers, goes to the job log;
  `scripts/alpha17-operator-record.js` signs it on the operator's machine,
  refuses a failed or uncleaned run and checks its own output with the gate's
  validator.
- **The backup key is drawn for the run, not stored.** The restore drill's
  backup is written and restored inside one step, so the job now draws its
  key there, masks it and drops it before the testers and the gate run.
  `ALPHA17_BACKUP_KEY_BASE64` is no longer read, and a backup a cancelled job
  left behind cannot be decrypted once the job ends.
- **The hosted gate makes its own testers.** Its five load sessions and the
  bounded mutation used to be secrets minted by hand from a browser. The job
  now issues them by invitation through the deployment under test and
  releases them on every exit, so no live cookie passes through a settings
  page.

### A database outage no longer signs a tester out for good

- **The access cookie survives the database.** While the access store could
  not be read, every tester's request answered 500 and the server cleared the
  access cookie. An invitation is redeemed once, so a scale-to-zero wake that
  failed, or a minute of database maintenance, locked every tester out until
  someone issued them a new invitation. It now answers 503
  `ALPHA_ACCESS_UNAVAILABLE` with a `Retry-After` and keeps the cookie; the
  same cookie is the same session once the database answers. Only a session
  that is genuinely over -- expired, revoked, never there -- is cleared.
  `/api/alpha/status` behaves the same way.
- **A redemption that could not be recorded is not spent.** It answers the
  same 503, and the invitation redeems once the database is back.
- **The landing asks again.** A page that met the waking store waits for
  readiness and asks once more, rather than leaving the reader on
  "Temporarily unavailable" until they reload.
- Found by designing the hosted database-interruption drill, which expects
  exactly this, and fixed from a real-PostgreSQL test that failed first.

### A GitHub rate limit is a rate limit, and says how long

- **GitHub answers most of its limits with 403, and the server read that as
  "forbidden".** An exhausted primary limit and every secondary limit came back
  to the reader as a refusal of their credential, the repository-deletion and
  live-events routes offered permission advice for it, and nothing said when to
  try again. A 403 that carries a `retry-after`, an exhausted
  `x-ratelimit-remaining` or GitHub's own "rate limit" now answers 429
  `PROVIDER_RATE_LIMITED`, and the response carries `Retry-After` with the wait
  GitHub gave: its `retry-after`, else its reset, else a minute. A 403 without
  any of those is still a refusal. The server asks GitHub once per request and
  leaves the retrying to the client it has told when to retry.
- **The pull-request board says it was limited, and for how long.** A
  repository GitHub limited is no longer counted among those that "could not
  be read just now": the board names them and says "Read again in 3 minutes",
  the longest wait GitHub gave.

### The browser suite fits its bounds on a slow runner

- **The same tests, 40% slower, on a different runner.** Shard 2 ran 202
  identical tests in 655 s on 8dec400 and 937 s on b1a61d9; locally the
  slowest of them took the same time on both commits. The heaviest of four CI
  slices reached its 20-minute bound on c9410a3 and b1a61d9, and the trusted
  candidate suite, run whole on one worker, its 50-minute bound.
- **Six slices in CI and in the checkout matrix**, so the heaviest has room
  under its bound on the slow runners as well as the fast ones.
- **The trusted candidate suite runs in four slices of its own**, one after
  another from the same extracted bytes, each bounded at 25 minutes. Their
  Playwright blob reports are merged into the one JSON report the gate has
  always validated: every browser case still runs against the candidate, and
  no single bound has to grow with the suite again.
- **One test, one journey.** The phone-navigation test walked all six
  primary destinations, each from a freshly loaded repository, inside one
  30-second bound: 20 s on a fast runner, past 30 s on a runner 1.6 times
  slower, with every destination arriving. Each destination is now its own
  test with its own bound, and a failure names the one that did not arrive.

### Live events can be qualified on staging, and nowhere else

- **One exception to "only what is Supported is served", named and bounded.**
  Live events need a deployment GitHub can deliver webhooks to, so they can
  only be proven on one. `NV_QUALIFICATION_CAPABILITIES=live-events` lets a
  qualification deployment serve them while they are still Experimental; they
  are still described as Experimental, and every other capability's gate is
  unchanged. The variable accepts no other name, and a server whose live
  events are already Supported refuses to start while it is set, so it cannot
  outlive the promotion it exists for.
- **A deployment says when it is serving ahead of proof.** `/api/config`
  reports `qualification.capabilities`, and the cohort readiness check fails a
  deployment that reports any, so a staging setting cannot reach a cohort
  unnoticed.
- **`/healthz` names the process that answered.** A `bootId`, drawn once per
  start, lets a restart drill tell a restarted server from one that was never
  down.

### Independent review of the hardening, fixed from tests that failed first

- **Signing in with GitHub over a retired account is the choice it asked for.**
  The "choose an account" flag that a session holding a retired provider
  account computes on each read was saved with the session when a GitHub
  sign-in selected the new account, so every provider route went on answering
  409 until sign-out. The flag is never stored now, and a GitHub App callback
  refuses a retired selection instead of acting as another account.
- **Removing an account keeps the same identity acting.** Removing an account
  listed before the selected one used to hand the session to whichever account
  slid into its place. The selected identity stays selected; if it is the one
  removed, a GitHub account is chosen, never a retired one.
- **A session store that cannot be read is unavailable, not empty.** A failed
  read during a sign-in was taken for "no session", and the existing session
  row was deleted. It now answers 503 and keeps the session.
- **The audit gate says what kind of incomplete an audit is.** An exact but
  incomplete audit was shown as "the kept audits could not be read". The pull
  request now says "Audit incomplete": an audit kept before audits recorded
  their completeness asks to be run again (with "Audit this head"), and a
  recorded gap says the merge waits on an approval. What an incomplete audit
  did find still holds the merge, with a note that there may be more.
- **The pull-request board says when a list is a page.** The list route
  answers 30 per repository, most recently updated first. A repository that
  fills the page now makes the count "at least", the longest wait "the longest
  shown", and is named in the card's notes.
- **The board no longer hangs on "Reading".** A reading overtaken by a change of
  identity or interface epoch used to keep its in-flight flag; it now lets go
  and reads again.
- **A live verdict does not put a removed credential back in the tree.** A
  credential that had left the tree, then been rejected, then verified live
  again returned as open. It returns as removed-from-tree when the same
  evidence that concluded the removal still holds, and open otherwise.
- **The findings inbox has one order.** Two findings without a first-seen
  date both claimed to be the older, so their order depended on the input;
  they now tie and fall through to their key.
- **One reading of the repository inventory.** The security posture card and
  the pull-request board share `public/repo-inventory.js` instead of two copies
  of the same parsing.

### The landing's scene gives a slow device its page back

- **The vortex's budget answers to the clock.** It used to count frames --
  forty-five to settle, then thirty slow ones before it stepped down a tier --
  so a renderer that needed a second a frame held the full scene for more than
  a minute, and the page's own work queued behind every frame. "Get started"
  was on screen and could not be pressed. Now a device that cannot hold the
  frame for a second and a half drops a tier; one that is grossly behind goes
  straight to the lightest.
- **A scene that cannot keep moving rests.** When even the lightest tier draws
  fewer than ten frames a second for two seconds, or two frames in a row each
  take a second, the scene keeps the frame it has, still, for the rest of the
  visit -- the same picture a reader who asked for less motion is given -- and
  is not started again by scrolling back to it or by the motion switch. One
  long frame among good ones is forgiven. The canvas reports its state
  (`data-scene-state`: running, still or resting).
- This was the WebKit real-server journey that intermittently could not press
  "Get started" on CI: the passing runs took 45 s against Chromium's 13 s.
- **It was not the whole answer, and the journey no longer depends on it.**
  The pacer acts between frames, and on c9410a3 WebKit drew no frame at all
  for the fifteen seconds the click waited, then hung its own teardown. A
  runner without a GPU draws WebGL on the CPU; Chromium names its software
  rasteriser and the scene goes lite, but WebKit reports a generic renderer
  and the scene cannot tell. The real-server journey proves the server and
  PostgreSQL, not the artwork, so in WebKit it is now handed no WebGL context
  -- a browser the landing already serves completely, the vortex declining
  and the stage keeping its ground -- and it records any late frame or held
  main thread, printed with the failure if a stall ever returns.

### Open pull requests across the workspace, on the Overview

- **A board at the foot of the Overview.** Open pull requests from the
  repositories most recently pushed to, in three columns: waiting on review
  (longest wait first), open with nobody asked to review (oldest first), and
  drafts (most recently updated first). The first line says how many are open,
  in how many repositories, and how long the longest has waited; a pull
  request untouched for two weeks is marked idle; labels are shown, three to a
  card.
- **A card opens its pull request** in its own repository, on the open list,
  under its row -- where reviewing, the merge gate and merging already live.
- **Read only when it is looked at.** Nothing is asked of the provider until
  the card comes into view; then the twelve most recently pushed repositories
  are read four at a time through the existing `pulls.read` list route, kept
  for five minutes and shared with the workbench's own list, and "Read again"
  bypasses that. The card says how many repositories it read when the
  inventory is larger, and names any outside the session's scope or that
  could not be read rather than drawing them as empty.
- **Last on the page, so it moves nothing.** The board grows when its lists
  arrive; placed after the activity feed, that growth no longer pushes the
  feed out from under a reader who has scrolled to it.
- The list route now also returns when a pull request was opened, how many
  reviewers and teams it asked for (counted, not named) and its label names,
  all from GitHub's list response; no further request is made for them.
- **The Trust core names its authority whole.** On a narrow card its state now
  moves under the title instead of cutting the provider's name short.

### A findings inbox for the whole workspace

- **Every open finding in one list.** A new Findings page, in the rail and
  linked from the Overview's posture card, lists what the audits and exposure
  scans have kept across your repositories, most severe and oldest first:
  findings that came back after a fix ("Seen again", with when they were
  fixed), what is new this week, what is open, and what a team decided.
- **Filters in the address.** Open work, seen again, new, decided or
  everything; severity, kind, repository and a search over titles, paths,
  packages and CVEs. A filtered list survives a reload and can be sent to
  someone.
- **Owners from CODEOWNERS.** Each row names the owner the repository's own
  CODEOWNERS file gives its path, matched as GitHub documents it -- last line
  wins, anchored and unanchored patterns, shallow `docs/*` -- and read once
  per repository, only for the repositories on screen.
- **Decide in bulk, through the same door.** Select audit findings and accept
  the risk or mark them false positives with one of the listed reasons; each
  decision goes through that repository's own triage route with the audit
  screen's permissions, the progress is announced, and the list reads itself
  again. The decision bar stays in view while the selection grows down a long
  list. A decision you made applies at once on the Overview and in the inbox.
- **Each finding's record opens in place**: first seen, fixed and seen again,
  the decision in force, the package and its fixed version, and the team's
  decisions with who made them.
- **The rail keeps its foot on a laptop.** With a third workspace entry the
  rail ran past a 720- or 768-pixel frame; below 780 pixels its rhythm now
  tightens again, each entry still a 44-pixel target, and the phone drawer
  brings the new entry in on its own beat.
- **An opened table stays open.** The Overview's "Show the numbers" tables,
  and a finding's record in the inbox, kept the reader's choice only when the
  toggle event landed, a task after the press; a reading that arrived in
  between redrew them shut. The choice is now kept on the press itself.
- `GET /api/workspace/findings` is gated by its own capability,
  `findings.inbox` (Supported, Deterministic), fetches nothing from the
  provider and masks credential-shaped paths on the server.
  `GET /api/repo/:owner/:repo/codeowners` reads one file through the qualified
  file read. The store reads are tested against PostgreSQL, the states, order,
  filters and CODEOWNERS matching in isolation, and the page in the browser at
  320px in both presets and both themes, with an axe pass.

### The workspace's security posture on the Overview

- **How the code stands, beside how the session stands.** A new card between
  the trust cards and the recent-activity feed reads what the audit history,
  the exposure scans and governance already hold for the signed-in identity:
  open findings by severity, what teams decided (accepted risks and false
  positives), median time to fix over 90 days, how many repositories in the
  inventory have been read, a twelve-week chart of findings opened and fixed,
  where the open findings are by repository and by kind, and one sentence for
  the week -- new findings, fixes and the merges governance gated.
- **Nothing is fetched to draw it.** `GET /api/workspace/security-posture` is
  gated by its own capability, `workspace.posture` (Supported,
  Deterministic), never reads the session's credential and calls no provider.
  Each repository is its latest audit, on whichever branch that was; a team
  decision counts where the audit itself recorded it or where you made it
  yourself, a teammate's later decision waits for the next audit, and an
  expired or reopened one leaves the finding open. A leaked credential is fixed only once
  its provider rejected it -- removed from the tree is not fixed.
- **Unmeasured is never clean.** A store that does not answer leaves its part
  unmeasured and says so; no database says so; a deployment that does not
  offer the posture draws none of it and never asks.
- **Every repository it names leads to its audit**, and the repositories the
  inventory holds that neither system has read are named as such.
- The chart can be read by hover, by its legend and by a table; opened and
  fixed are two validated lightness steps per preset and theme. The store
  reads are tested against PostgreSQL, the figures in isolation, and the card
  in the browser at 320px in both presets and both themes, with an axe pass.

### Only what is Supported is offered

- **No opt-in for anything less.** The 78 route opt-ins and every interface
  opt-in for Experimental capabilities are gone. The server refuses whatever is
  not Supported with its typed error, and once it has answered, the interface
  draws no control, badge or palette entry for it. A capability projection that
  could not be loaded is shown as an outage: its controls stay in place,
  refused and explained, until it loads.
- **Every route names what it uses.** Branch reads name `branches.read`, an
  explicit Git LFS upload is checked before its body is read, and the evidence
  and intelligence-event reads name `governance`. A contract fails if any
  registry capability is named by no route, or if any route carries an opt-in.
- **The beta profile cannot carry Experimental.** The registry rejects an
  Experimental entry under `hosted-beta`.
- **The workspace pulse describes only what is offered**, by the evidence
  behind each capability, and the landing copy says that anything unbacked is
  not offered. Governance has no view-only middle state any more.
- **Until the live run qualifies them**, repository creation and deletion,
  notifications and live events are not offered.

### Live probes for the four capabilities awaiting qualification

- **Repository create and delete** are proved through the product's own code
  on one private disposable repository in a dedicated qualification account:
  created after the identity check, read back by name and identity, refused to
  the repository-confined credential, deleted only once proved to be that
  repository, then absent by name and identity. A repository the run could not
  prove it removed is named, never deleted on a guess.
- **Notifications** are read through the product's reader with a classic
  credential, inbox and target-scoped, and GitHub's refusal of the
  fine-grained credential is checked against the product's own refusal.
- **Live events** join the hosted run as a signed operational check, because
  only a deployment GitHub can reach can prove them: the webhook registered
  through the product, a signed push delivery verified, the event streamed,
  and the webhook removed at GitHub on disconnect.
- Every new condition is falsified on purpose in the probe tests. The live job
  takes two new secrets, `ALPHA17_GITHUB_REPOSITORY_ADMIN_CREDENTIAL` and
  `ALPHA17_GITHUB_NOTIFICATIONS_CREDENTIAL`, described in the dispatch runbook
  with the remedy for a denied credential. The registry promotes these
  capabilities only after a live run passes.

### Second review round on the six-system hardening

- **The merge gate denies on what it already knows.** A critical, secret,
  exploited or overdue finding still denies the merge when the audit's evidence
  is incomplete; only a gate with nothing blocking becomes "unavailable".
- **A fix is counted only where its detector looked.** Resolved findings and
  time-to-fix are proved per detector family (files, code, dependencies,
  licences), and a finding that was never storable no longer counts as missing.
- **A retired account never acts in place of a GitHub one.** A selected GitLab
  or Gitea account is refused with "choose an account" instead of being
  silently swapped; it stays listed as retired so it can be removed. Removing
  it records the operator's cleanup task and takes its stored credential out of
  the session; removing the last GitHub account ends the session, retired
  accounts included; signing in again deletes a session that held only retired
  accounts. Sign-out tells the person to revoke the old provider tokens.
- **A committed safety change keeps its evidence.** Safeguard changes and
  Emergency Shield write their evidence as soon as the controls commit, and
  containment finishes even if the session ends meanwhile. A database that
  cannot be reached makes the controls "unavailable", never an unexplained
  server error.
- **A rendered audit's real failure is shown.** A failure the server reported
  for the run is no longer retried into "no longer available"; only an
  uncoded edge or network hiccup is retried. The page's own signed assets and
  sign-in redirects are loaded as any visitor's browser would, and only the
  address a person enters is refused for carrying credentials.
- **Policy activation simulates before it locks.** The impact simulation runs
  from an unlocked read, and under the locks the activation requires that the
  documents it compared are still the proposed and active ones.

### Review fixes on the six-system hardening

- **Monorepos keep their locked versions.** A manifest below the root used the
  root lock only when npm listed it as a workspace, so yarn, pnpm, poetry and
  other monorepos fell back to the floor of each declared range and could raise
  advisories the installed version does not have. A lock that does not record
  its workspaces answers again for the manifests beneath it, unless a manifest
  pins an exact version that lock did not install.
- **One unnameable advisory id no longer hides the others.** The package stays
  counted as not fully checked, so the merge gate still holds it, but the
  well-formed advisories beside the odd id are reported, and the watch still
  announces a new one.
- **An unknown resolved count is said to be unknown.** When an audit lacked the
  evidence to prove a fix, the screen read "N new findings, 0 resolved"; it now
  says that nothing is counted as resolved and why.
- **A finished Quasar report pages to the end** while newer scans move a
  shared finding's last-seen time. A decision made between pages still asks
  for a refresh.
- **The Pulsar Map reads its topology without a selected branch**, and Refresh
  reloads the map after event history has stopped retrying instead of retrying
  it forever.
- **Readable page slugs stay readable in site findings.** Long lowercase word
  slugs are shown, so two pages are never merged into one finding; tokens,
  identifiers, encoded segments and JWTs are still hidden.
- **Smaller corrections:** a malformed DMARC record is reported as malformed
  rather than as "p=invalid"; each crawled page is read for debug signatures
  once; concurrent history reads share one access check, and none starts before
  it passes.

### GitHub-only product and golden qualification

- Remove GitLab and Gitea repository connections, account selections, provider
  API transports, capability entries and live-qualification jobs. GitHub PAT,
  OAuth and optional configured App connections remain. Unsupported and legacy
  provider inputs fail closed before credential use or outbound requests.
- Existing retired-provider credentials must be revoked manually in their
  original provider settings; local connection removal does not revoke them.
  Historical audit records retain their existing retention and cleanup rules.
- Align provider and operator documentation with the GitHub-only scope. Keep
  historical qualification records separate from current support and retain
  blocked gates until exact-candidate evidence exists. This PR is left open and
  unmerged for another AI review; no launch or live dispatch is claimed.

### Security: proxy-addr 2.0.8

- **A forwarded address can no longer pass as a trusted proxy by wearing an
  IPv4-mapped IPv6 form.** GHSA-jqcg-44mw-7w3h (critical, CWE-290/348) was
  published against `proxy-addr` up to 2.0.7, which Express uses to decide which
  hop in `X-Forwarded-For` is the client. This service sets `trust proxy` from
  `NV_TRUSTED_PROXIES` and keys rate limits on the address it yields, so the
  advisory reached it. Express 4.22.3 already accepts 2.0.8; the lockfile now
  pins it. The production and development audits pass again.

### Plan: qualify the alpha as 0.0.1-beta.1

- **One plan to take the product that exists today to a recorded GO.**
  `docs/superpowers/plans/2026-10-06-beta-0-0-1-qualification.md` replaces the
  broader 1.0.0 draft. It qualifies the current product as an open public beta,
  `0.0.1-beta.1`, only after its gates and release blockers close, and
  leaves Clerk, the AI layer, billing and the competitive comparison to later
  plans. The original 6 October baseline recorded observations against the
  running system, code, Actions history, Render and Neon. Those dated notes are
  not a fresh qualification check of this GitHub-only PR. That baseline review
  found drift the documents did not show: the live service overrides
  `render.yaml` (invitations off; 95/95/100 MB limits against a published
  16/16/25 MB), 108 route guards still accept Experimental, live-provider
  qualification last ran in September and hosted qualification never has. An
  existence audit traces every capability from registry to route, interface,
  tests and live probe, and the owner's prototype architecture is mapped against
  what exists. The plan is not evidence: no gate changes until its task passes
  for the exact candidate.
- **Three workspace views join the 0.0.1 scope (Phase P).** A security posture
  on the Overview, one findings inbox across repositories (Uranus and Quasar,
  with In progress, Accepted until, Fixed, Not a problem and Regressed states,
  a suggested owner from `CODEOWNERS`, and a per-finding timeline), and a
  read-only board of pull requests and their merge gates. They read only the
  records the product already keeps and the GitHub readers already verified,
  start Unavailable, and are shown only once Supported. Scheduled audits, email,
  integrations, API tokens and posting checks to GitHub stay after the beta.

### Uranus 2.4: the grade never says less than the findings do

- **Confirmed serious findings hold the grade.** The grade is a weighted mean
  of seven categories, so serious findings gathered in one place were spread
  thin: one rule firing nine times scored as one problem in its category, and
  the audit read Grade A, 90/100, under a headline of "9 serious issues to
  fix". Now one or two confirmed serious findings hold the grade to B at best,
  three to five to C, and six or more to D. A confirmed critical finding or a
  vulnerability exploited in the wild still holds it below 50. Leads to confirm
  hold nothing, and licences, which the grade never weighs, never count.
- **The reason is printed beside the number** in the report and both exports
  ("held to C at best while 4 confirmed serious findings are open"). A kept
  audit keeps the held score and its counts, which agree on their own.
- The engine is versioned 2.4, so history compares like with like.

### CI: the browser suite in four parallel slices

- **The browser suite no longer outgrows its job.** It ran on one worker at the
  end of `verify`, and at 846 tests it took 40 of the job's 45 minutes; the job
  was cancelled mid-suite on main and on a pull request with no test failing.
  It now runs in a `browser` job split four ways (`NV_E2E_SHARD=n/4`, read by
  `playwright.config.js`; unset, a local run is the whole suite), after the
  fast gates pass. Packaging moved to a `release` job that waits for every
  slice. A contract test holds the slices to the whole suite and refuses a
  malformed slice rather than running all of it or none.

### The bento, the first screen and the inventory, composed

- **One repository, read honestly, as a bento.** Four cards on one anatomy --
  a working picture in a well, a kicker, a title and a sentence -- laid
  wide-narrow over narrow-wide on a six-column grid whose cards are subgrids,
  so pictures in a row share a height and titles a baseline. The pictures are
  the product's own surfaces in miniature: a diff with its gutter and the head
  it was reviewed against, a policy list whose refused path shows its Safe
  Passage route, a provider matrix with each provider's mark and a key, and
  the signals as a ledger beside twelve weeks of bars on one baseline. A light
  follows the pointer across the whole grid where there is a pointer. The
  area chart whose line stopped short of its fill is gone.
- **The first screen, composed.** The readings at the vortex's edge are
  callouts with a hairline leading to a lit point on the scene; the small
  print carries a sign; in a narrow column the three promises form a trust
  strip of equal cells instead of a tall list. A desktop-width screen that is
  much taller than it is wide -- a tablet upright, a phone showing the desktop
  site -- stacks the copy, a full-width vortex and the path, instead of a
  small vortex between two bands of empty night.
- **The tornado reaches the top of the screen.** On a desk the vortex's stage
  runs from the top of the window, behind the clear bar, to the path, and the
  column is drawn to fill it: the crown opens at the top of the screen, the
  waist sits level with the copy and the base spreads into the path. The bar's
  links and state chip stand on a ground of the page's own colour so they stay
  legible over it.
- **Obsidian, darker and cleaner.** The dark preset's page, shell, cards and
  raised surfaces sit a step deeper in neutral black. The light preset's page
  and shell lost the mint and rose washes that read as a green layer, its card
  edge light is pearl rather than violet, its status pill and checks are inked
  in stone rather than teal, and the vortex's loose dust is thinner on stone.
- **How it works fills to the end.** The timeline's line and its stops play on
  the track's own scroll timeline; the line had clipped itself into a scroll
  container and stopped half way between the second and third stop.
- **No lights ride the map's orbits**, only what a signal does.
- **The six systems on a phone** run their rows edge to edge inside the
  panel's corner, so the first row's lit wash no longer leaves a notch.
- **The Galaxies summary as one panel, sized to what it holds.** The set,
  its private part and its public part form a ledger down the panel's left
  edge; the languages take the rest, the radar for the estate's shape beside
  each language ranked with its count and share. It was three tall tiles of
  one number each, an empty slot and a radar alone in a box three times its
  height; the radar's own box is cut to what it draws. Where the live galaxy
  cannot run, the header draws a still one in the same place.

### The landing, rebuilt from the first screen to the footer

- **Two ways forward.** With entry open, the hero offers a filled *Get
  started* and an outlined *See how it works* that scrolls to the played
  audit, the way product sites set a primary and a secondary action; the
  readiness state and its note sit on one line beneath them. The closing call
  repeats the same pair; with entry open its *Get started* is the same way
  through, not a scroll back to the card's.
- **One fluid frame.** The landing's width, gutter and reading measure are
  three numbers rather than breakpoints: content grows to 1600px, the gutter
  scales from 16px to 80px with the screen, reading sections stop at 1280px,
  and the galaxy bleeds to the window's edge. The hero is as tall as the
  screen leaves room for and no taller, so a tall window no longer opens a
  band of empty dark under it; at tablet widths the galaxy keeps its size.
- **One edge on the horizon.** The black hole's glow is brightest at its
  rim and fades outward, so the arc is one crisp line with a soft light
  rather than three rings stacked over one another, and it sits close under
  the hero instead of a fifth of a screen below it. On a phone the six
  systems read as one panel of rows.
- **A rail that keeps up.** The played audit's rail and its dot move with
  the page itself where the browser can tie an animation to the scroll, so
  they no longer trail it by a frame; the dot meets each number as its card
  is centred. The held frame centres on the screen, the moves are spaced at
  under half a screen, and the seven family tiles stand four over three
  rather than cut a name short.
- **The map's lights stay on their strands** on Safari: the moving layer is
  sized from the frame's layout, not from its box mid-tilt.
- **After the map, shapes instead of paragraphs.** Coverage is four cards,
  each a figure, a line and what it covers as chips; the bento balances two
  wide cards with two tall ones; the comparison is one table with its answer
  column lit, each *usually* crossed and each *here* ticked; how it works is
  a three-stop timeline; the alpha's limits are three cards; the questions
  are cards that light when open, beside a heading that holds; the close
  rises from the horizon the page opened on; and the footer maps the page.
- **A tornado that moves like one.** The hero's vortex now turns one way
  everywhere, and faster toward its axis: what it carries drifts slowly over
  the wide base, races through the waist and slows again as the crown opens,
  the way a real vortex keeps its flux. The strands are its streamlines, all
  of one hand -- the crossed, woven lattice is gone -- and the light pulsing
  along them keeps the same pace as the motes. The comets ride the same
  streamlines, so their tails curve with the form and stretch through the
  waist instead of slashing across it; the dust around the form wheels in
  the same sense; and the motes shimmer rather than blink.
- **No light bubbles behind the hero.** The three soft fields of colour that
  drifted behind the first screen -- one under the copy, one over the
  galaxy's shoulder -- are gone in both presets; the galaxy is the hero's
  light.
- **The workspace's security pages** -- Audit, Exposure, Safeguards --
  run edge to edge with the tab bar above them instead of floating in a
  narrower centred column.

### The landing, shown rather than told

- **Six systems around one repository.** Under the hero a new section holds a
  black hole drawn on the GPU -- star field, lensed plasma ring, corona and a
  drifting dust disk in the theme's colours -- and banks it as the reader
  scrolls through, while the six systems light one by one beside it, each
  named for what it is: *Pulsar Map*, *Kepler Twin*, *Quasar Scanner*,
  *Uranus Engine*, *Parallax Probe* and *Corona Guard*, each with what it is
  for in a few words. The scene loads only when the section comes near,
  pauses off screen and in a hidden tab, and is skipped on software
  renderers, where a CSS horizon stands in. With motion off every system is
  lit at once and nothing moves.
- **A gate at the end.** The section closes on an "Enter" reticle that dives
  into the horizon and lands on the access card, the same jump as the bar's
  Enter. The bar gains a *Systems* link that goes to the section.
- **Out of the hero's own arc.** The arc that closes the hero is now the
  black hole's rim: the scene opens on a long-lens shot whose horizon sits
  exactly on that arc -- the CSS circle and the scene take the same measured
  numbers -- then lets its disc and stars in and banks into the full view as
  the reader scrolls on. Its progress is eased rather than stepped, so a
  flicked scroll glides instead of jumping, and the light theme no longer
  shows a grey band before the disc arrives.
- **A first screen redrawn.** The hero leads with a live pill, a shorter
  promise and an entry bar ringed by a moving beam of light; three readings
  float at the galaxy's edge -- the Uranus grade, the Quasar history check,
  the Kepler merge policy -- and the path under it is three glass steps, one
  column on a phone with each number above its title. Soft light drifts
  behind it, moved only by transform.
- **The audit as cards on a rail.** The four moves of the played audit are
  cards hung from a numbered rail that lights down to the reading line; the
  move being shown is raised and lit, and the moves passed keep their number
  lit. The frame carries the moves as tabs -- Read, Grade, Fix, Verify --
  with an ink that slides to the one being played, a band of light passes
  down it while it reads, and its glow takes the colour of the result. The
  mechanism is the same: the move nearest the reading line is the one the
  frame shows, and a phone keeps one snapshot per move.
- **A map that moves on a phone too.** The Neural map's motion is drawn on
  one canvas over the picture: a signal leaves its node, runs the strand into
  the hub and lands as a ring, the hub's arcs turn and a light rides each
  orbit. A canvas repaints only itself, so the map now moves on touch screens,
  where the SVG dashes had to stand still. It runs only while the map is on
  screen and the tab is visible, never with motion off, and a device that
  cannot hold about seventeen frames a second gets the still map back.
- **No glass over moving light.** The hero's readings, the systems and the
  entry bar are near-opaque rather than blurred, so nothing re-samples the
  galaxy, the black hole or the drifting light under it on every frame, and a
  test keeps it that way. Obsidian's light theme loses the last violet dots
  in the frame bars.
- **Ambient motion is earned.** The hero's never-ending motion -- the
  drifting light, the beam, the floating readings, the title's sheen -- runs
  only once the page has measured the device keeping a steady frame rate
  without it, and stands down for the session if the frames fall. Drawn on a
  CPU it had taken a WebKit build from thirteen frames a second to four and
  then frozen it before its sign-in button could be pressed; WebKit hides its
  renderer's name, so the frames themselves are the test.
- **The scene answers to the page.** It loads when its section comes on
  screen rather than with the page, so nothing heavy competes with the entry
  card. A device that would draw it on the CPU is turned away twice over: the
  probe asks the browser to refuse a software context, and a mounted scene is
  held to a frame budget -- a frame of a second, or under about twenty frames
  a second, takes it down for the session and gives the stage back to the CSS
  horizon. WebKit hides its renderer's name, and a WebKit build drawing in
  software once froze the landing so long its sign-in button could not be
  pressed. The Galaxies artwork is held to the same budget.
- **Counted from the code.** The coverage figures said they were "the
  engine's own"; they come from several systems' rule sets, and now say they
  are counted from the code that runs.
- **Where you are.** A hairline at the screen's right edge fills as the
  landing is read.
- **Detail that drifts in.** The story steps, the providers, the questions
  and the closing card rise a few pixels into place as they are scrolled to,
  tied to the scroll by the browser rather than to a timer. Never by fading,
  so nothing is ever hidden, never with motion off, and never a heading the
  bar's links land on.
- **Fewer words.** The walkthrough is four short steps instead of six long
  ones, and the play and story introductions are a sentence each.

### The rail, named and lit evenly

- **Each system named for what it is, purpose beneath.** Calling all six
  "engines" overstated five of them. Only Uranus parses code and traces
  values through it, so only Uranus is an engine; the others are named for
  what they are: *Pulsar Map* -- Neural · how code connects; *Kepler
  Twin* -- Governance · policy rules; *Quasar Scanner* -- Exposure
  · leaked secrets; *Uranus Engine* -- Audit · code and packages; *Parallax
  Probe* -- Website · live site check; *Corona Guard* -- Safeguards ·
  lockdown. Each page's kicker uses the same name. The line beneath begins
  with the name the tabs and the phone menu use, so the two always meet.
- **Each page says where the rest is.** Exposure said the deployed site was
  checked on the Audit tab, and Audit that it read the live site itself;
  the site is checked on the Website page, by Parallax, and both now say so.
- **The current entry's glow is whole.** Under Magnetar Sec the list clipped
  its contents at rest, so the current tool's glow ended in a hard-edged box
  that Galaxies, above the heading, never had. The list clips only while it
  folds; a window shorter than the rail scrolls the rail as one, as the phone
  drawer does, instead of scrolling the list inside it.
- **A message waits under the drawer.** A toast that arrived while the phone
  drawer was out lay across its first entries; it now sits under the drawer's
  scrim until the drawer is put away.

### The overview keeps what you opened

- **The numbers stay open.** Each overview card is rebuilt whenever a reading
  it shows arrives, and its *Show the numbers* table was rebuilt closed, so a
  reader who had just opened it lost it the moment the next signal landed. An
  opened table now stays open through every repaint for as long as the page
  is open.

### Neural on a desk, explorer open or closed

- **The graph leads.** With the file tree open beside a laptop-width pane the
  Neural columns stack, and the rail used to come first, so the graph began
  a thousand pixels down, past the bottom of the window. It now comes first,
  with the modes after it in two columns.
- **One header row.** The line under the title may take two lines, so the
  three controls keep their place beside it instead of dropping under the
  copy and costing the graph a row.
- **No more ellipses.** Mode descriptions and the readings' captions wrap to
  two lines instead of ending in "…".

### Governance lists you can work through

- **The evidence ledger, one list at a time.** Runtime decisions and
  activations were two timelines running the length of the page, every
  activation with its own full-width rollback button under it. They are now
  tabs over one compact ledger: a row per entry (tone, what happened, state,
  how long ago), eight at a time with *Show 8 more*, filtered by outcome
  (blocked, warned, allowed) or by kind (activated, switched off, rolled
  back), and *Load older decisions* when the server holds more.
- **Rollback where it means something.** The version that is running is
  marked *Current*; an earlier one offers a small control named in full
  ("Roll back to alpha version 3000…").
- **Clear from view.** A list can be cleared up to its newest entry and stays
  cleared on the next visit; the ledger is immutable, so cleared entries stay
  in exports and chain verification, the page says so, and *Show N cleared*
  brings them back. Only the sequence number is kept, per repository, and the
  account purge removes it.
- **Notifications as an inbox.** Unread first, six at a time; *Clear N* marks
  them read on the server and puts them away; read ones are one press away.
  Signed exports show the latest four, the rest unfold, each on two lines
  instead of a name squeezed to a letter a line.

### The galaxy, whole and in view

- **On a phone it sits beside the copy.** The Galaxies hero drew its spiral
  behind the headline at a third of its strength, so it read as a faint ring
  across "repository" with a straight top where the hero clipped it. It now
  sits to the right of the headline, inside the hero top to bottom, at
  nearly full strength and sharper (drawn at up to twice the pixel density);
  the headline and the sentence keep to the left three fifths, so only the
  mask's fading edge meets them. A phone that cannot draw it keeps the full
  measure for the copy.
- **No pale plate on paper.** In the light themes the shader inks the whole
  quad, and the mask was still at a fifth of its strength at the box's edge,
  which left a pale panel with a straight side beside the copy. The mask now
  fades to nothing exactly at the box's own sides, whatever its shape.
- **On a desk it has a column.** The artwork was a box taller than the hero
  and offset above it, so the hero cut its aura into a band with straight top
  and bottom edges, and the disc filled a third of its width. It now sits in
  its own column inside a hero tall enough to hold it, the disc scaled to
  fill it, and leans a few degrees toward the pointer.
- **It arrives.** The spiral turns into place once it has drawn its first
  frame; with motion off it is simply there.

### Every kept audit exports on its own

- **History exports.** An opened entry under *History* has its own *Export*:
  the developer brief, CSV and SARIF of that audit, from what it kept -- each
  finding's rule, place and package, with the rule's explanation, fix and a
  prompt written by the engine, never any code. The entry says how many
  findings were kept, and every export says so too when fewer were kept than
  found (the most severe are kept first).
- **Kept findings speak for themselves.** Reading a kept audit now returns
  each finding with its rule's words and standards (CWE, OWASP, Top 25), so
  the record can be understood without the audit that produced it.

### One home for website analysis

- **Site checks run on the Website page alone.** The Audit tab carried a
  second copy of the Parallax probe under *Deployed site*, with its own
  form, progress and results. It now shows the repository's address (the one
  last checked for it, else its homepage), the latest Website-page check of
  that address -- grade, verdict, counts and when -- and two ways over:
  *Check in Parallax* (or *Check again*) and *Open in Parallax*. That check
  still joins the audit's brief, CSV and SARIF.
- **The Website page knows who sent it.** Opened from an audit it says which
  repository the check is for and offers *Back to the audit*; a check made
  that way becomes the repository's address. Reached from the rail it is for
  any address and names no repository.

### Uranus 2.3, truthful about itself

Audited against this repository, Uranus 2.2 graded it F 49 on six findings,
and none of them were real. Each was a reading mistake, now corrected for
every repository:

- **A path is not a read.** *Local credentials read and sent out* fired on a
  website scanner's list of paths it asks a site for (`/.aws/credentials`).
  It now needs the code to read the file from this machine: a file API on
  the line, or the user's home directory named in the file (`os.homedir()`,
  `expanduser`, `~/`, `$HOME`). Shell scripts need the home directory in the
  path itself.
- **The code's own SQL is not interpolation.** A statement that splices a
  module-level constant written as text (`const SCOPE = 'owner=$1 AND ...'`,
  a Python `SCOPE = "..."`, a Go `const`) is settled, as long as the name is
  declared once, never reassigned and never a parameter. A `let`, a value
  built from input, a template that splices, or a parameter that shadows the
  constant still fires.
- **A comment is not code.** Rules about code no longer read a comment that
  follows code on the same line or opens with `/*`; a credential in a comment
  is still a credential.
- **Fixtures are not the application.** Manifests and lockfiles under tests,
  `fixtures`, `__fixtures__` or `testdata` are set aside: they add nothing to
  the inventory, the bill of materials, the advisories or the grade, and no
  longer borrow the root lockfile. The coverage line says how many were set
  aside.

The benchmark is unchanged: 100% precision, 98% recall over 138 cases.

### The constellation, named

- **Names.** Repositories are *Galaxies* (your repositories); the security
  tools sit under **Magnetar Sec**, each named for the system behind it:
  Neural on *Pulsar*, Governance on *Kepler*, Exposure on *Quasar*, Audit on
  *Uranus*, Website on *Parallax* and Safeguards on *Corona*. The rail names
  each tool's system with it, a narrowed rail shows both on hover, and each
  tool's page carries its system above its title.
- **Magnetar Sec opens and closes like a menu.** Its heading folds the six
  tools away with the chevron turning, shows how many it holds while folded,
  keeps the choice for the next visit, and opens by itself when the screen in
  front of the reader is one of its tools; folded tools leave the tab order.
- **The rail moves as one.** The drawer brings every block in turn, top to
  bottom -- Safeguards used to arrive first, the second list beside the first,
  and the brand, the close control and the foot did not move at all. The
  collapse control turns its chevrons round as the rail narrows and leans the
  way it will move; the menu button's lines cross into a close mark while the
  drawer is out.
- **The frame holds its contents.** The top bar's Safeguards button, a third
  way into a section the rail and tabs open, is gone. At a laptop's height the
  rail's foot stays inside the frame; the workbench sits a gutter in from every
  edge instead of against the rail and through the frame's rounded corner; the
  section tabs, the Neural header, Exposure's facts and Compare's pickers fit
  the pane they are in rather than the window.

### Uranus, Governed

Phase 4 of the audit engine: what a team does after the audit.

- **Triage.** A reviewer marks a finding a false positive, or accepts its risk
  for 30, 90 or 180 days (7 to 365 by the API), with a reason chosen from a
  list of ten -- never typed, so no line of code can be pasted into a record.
  The finding leaves the grade, the fix-first list and the merge gate, and is
  listed under *Triaged by the team* with who decided, when, until when and
  why. Every decision and every reopening is kept in order and read back from
  the finding; a reader sees the decisions and is offered no way to make one.
  An acceptance that lapses opens the finding again and says so on the row.
- **Clocks.** Every open finding is due a number of days after it was first
  seen: 7 for critical, 30 for serious, 90 for warnings, or the branch's own
  days in `.nebulaverse/audit.json` (`high` and `medium` read as serious and
  warning; a value outside 1 to 365 is refused and named, never echoed). A
  vulnerability exploited in the wild runs on the critical clock. A row says
  *Due soon* or *N days overdue*; the clock carries across engine versions and
  through a waiver, so a finding is never made new by either.
- **Remediation.** A card reads the clocks: overdue, due soon and on track,
  by severity, and the median time to fix over ninety days -- measured only
  between two audits of the same branch, by the same engine, that read every
  eligible file, so a narrower audit never counts as a fix.
- **The merge gate.** A pull request shows what the latest audit of its head
  says after the team's decisions -- *Passes*, *N reasons to hold*, *Not
  audited* or out of date -- and every governed `pull.merge` carries it. The
  *Audit merge gate* governance template refuses a head with an open
  confirmed critical, a credential, an exploited vulnerability or an overdue
  finding, and holds one nobody audited at the commit being merged; an active
  policy's answer is shown beside the gate.
- **Exports** carry all of it: SARIF marks a decision as an accepted external
  suppression with its justification and every result's due date; CSV lists a
  decided finding as *false positive* or *risk accepted* with the decision in
  words and a *Due by* column; the brief lists the team's decisions and each
  finding's deadline.
- Kept with migration `030_code_audit_triage.sql`, additive only: three new
  tables and nullable columns. A decision is a finding id, a rule, a
  disposition and a reason id; a clock is a number of days; a resolution is two
  instants. The account purge removes a tester's resolutions, decisions and
  every event recording them deciding or reopening; the findings their
  decisions covered read as open again.

### Uranus, Linear

- A crafted JavaScript, Python or SQL file can no longer make the tracer or
  the SQL reader quadratic: brackets left open by the thousand, calls, arrows,
  literals and templates nested thousands deep, and a statement that never
  ends now read in linear time (a 200 KB file well under a second, where they
  took from four seconds to over a minute). Brackets are paired once per file;
  nesting past a hundred levels is not followed, and the coverage ledger says
  how many files that left partially traced.

### Uranus, Measured

Phase 3 of the audit engine, third part: a benchmark the engine is held to.

- **A corpus of 138 small applications** in JavaScript, TypeScript, Python,
  Go, Java and PHP (`test/fixtures/uranus-benchmark/`), 51 of them safe code.
  Each file says in its own comments what must be found and on which line
  (`expect: SEC-001`, with an optional verdict), and records honestly what the
  engine does not do yet (`known-miss:`, `known-fp:`).
- **A scorer** (`node scripts/uranus-benchmark.js`) runs every case through
  the whole audit and reports precision and recall by language and by rule:
  today 100% precision and 98% recall, the one miss a function whose name the
  caller chooses. The unit suite fails on any missed expectation, any finding
  where none is expected, any verdict that changed, and any known miss or
  false positive that no longer holds; the documentation and the landing page
  state the corpus's own figures, and their tests compute them.
- **What the corpus found, fixed in the engine:**
  - a Java method with a nested generic return type (`List<Map<K, V>> find(`)
    was not read as a method at all;
  - a helper of a helper whose inner call needs a built string now carries
    that need to the caller, so Spring's controller, lookup and run chain is
    followed;
  - calls through a typed field resolve to its class, or to the one class
    implementing its interface (an injected Spring service, a Laravel
    controller's promoted service), and a Go method through an interface
    resolves when one type defines that name; Go package-qualified calls
    (`store.FindByEmail`) resolve to that package;
  - a Laravel model's `update($request->all())` is mass assignment, not a
    query;
  - the browser's URL read through a call (`location.hash.slice(1)`) is a
    source, Hono's `c.redirect` a sink, and the whole parsed query string a
    query object for NoSQL injection;
  - `Number.isInteger`, `isUUID` and anchored `/^…$/.test` settle a value as
    an allow-list does;
  - a line-pattern lead whose every spliced name a check has settled, or that
    was parsed as a number, is dropped -- the trace already saw it made safe;
  - the SQL pattern now reads a statement holding the other quote
    (`"... name = '" + x`);
  - a Python `.execute(` is no longer a write (SELECTs run through it), nor a
    set's `.add(` or a dict's `.update(`; and a POST handler the read sees
    whole, that calls nothing that could write, is not reported as an open
    write.

### Go, Java and PHP, Traced

Phase 3 of the audit engine, second part: Uranus follows values in three more
languages, with the same rule as before -- a flow is reported only when the
whole path from the request to the call is seen.

- **Sources**: net/http, Gin, Echo, Fiber, gorilla/mux and chi requests, and
  bodies decoded into structs; Spring's `@RequestParam`, `@PathVariable`,
  `@RequestBody` and friends, JAX-RS parameters and the servlet request; PHP's
  superglobals, `php://input`, Laravel's and Symfony's request objects, and
  the route parameters of a Laravel closure or controller.
- **Sinks**: SQL (database/sql, sqlx, gorm, JDBC, JdbcTemplate, JPA, PDO,
  mysqli, Laravel's raw queries, Doctrine DBAL), shells, file paths, outbound
  requests, redirects, HTML responses, evaluated code and included files,
  deserializers, server-side templates, mass assignment and -- new, as
  SEC-034 (CWE-611) -- XML parsed with external entities allowed, in Java,
  PHP, and in JavaScript (libxmljs) and Python (lxml) too. 84 rules in all.
- **Across functions**: a helper that passes a parameter to a sink, a helper
  of a helper, a method of the class a controller extends, and a function in
  another file when its name is unambiguous. Java's try-with-resources
  declarations are read as the assignments they are.
- **Validation**: a number test, an anchored pattern, an allow-list or
  equality with literals quiets a flow inside the block it guards, and its
  negation before an early exit quiets the rest of the function; values
  built from the checked one are settled with it. An unanchored pattern or a
  partial check makes a flow one to confirm, naming the check.
- **Endpoints**: every framework above, with Go 1.22's method patterns, Gin
  and Echo groups, gorilla's `.Methods()`, Spring class prefixes, Laravel
  groups, prefixes, `Route::match` and controller groups, and Symfony's
  `#[Route]` attributes. A handler written elsewhere is read where it is:
  a Laravel controller by the `use` the routes file names, a Go handler in
  another package, with the controller's own `middleware()` (and its `only`
  and `except`) applied. Guards are read in each language's words
  (`@PreAuthorize`, `#[IsGranted]`, `auth` middleware, `Auth::check()`,
  `$this->authorize()`, `http.StatusUnauthorized`, a parsed JWT), and a
  Spring Security filter chain, a request filter, Symfony's access control or
  a Go router's `Use(auth)` in another file make an open write one to
  confirm.
- **Reach**: a flow is tied to the route whose handler holds it, the
  narrowest first, so a handler written below the routes is no longer
  credited to the route registered before it.
- **Precision against real code**: spring-petclinic, Laravel's skeleton, koel
  and a Gin RealWorld app give no flows; DVWA's and WebGoat's deliberate flaws
  are found, and their "impossible" levels and pinned URLs stay quiet.
- **Hardening**: every table the tracers read by a name taken from code is now
  without a prototype, so `req.constructor`, a method called `toString` or a
  file named `__proto__` are ordinary names.
- **UI**: the attack surface names each framework; a route answering two verbs
  shows one a line (`POST/PUT` where it is written in a sentence); on a phone
  the verb column is fixed so every path starts on the same line.

### Every Dependency's Licence, Judged

Phase 3 of the audit engine, first part: a licence policy.

- **Every version's licence is read.** A lockfile's own statement (npm,
  Composer) is taken first; the rest are asked of deps.dev, anonymously,
  through a new guarded-transport profile that is GET only, anonymous and
  bound to `api.deps.dev`: the ecosystem, name and version, nothing else.
  The project's own dependencies are asked about first, at most 600 an audit.
  An unanswered lookup is unknown, never permissive.
- **SPDX read properly**: expressions with AND, OR, WITH and brackets; retired
  GNU identifiers; the free-text names manifests use ("Apache 2.0", "MIT
  License", "GNU General Public License v3 (GPLv3)"); Composer's lists as a
  choice. A choice asks the least of its options, a combination the most, and
  a linking exception (Classpath, GCC runtime, LLVM) softens copyleft.
- **The project's own licence** from its root manifest (package.json,
  Cargo.toml, pyproject.toml, composer.json) or licence file, recognised by
  its text. A project that states none is judged as proprietary code.
- **Seven rules (83 in all)**: network copyleft in what ships (AGPL, SSPL,
  OSL); strong copyleft in a project that is not copyleft itself; a
  restriction on use (non-commercial, source-available, field-of-use); a
  direct dependency with no licence that can be read; a licence the
  repository's policy refuses; the settled GNU incompatibilities; and a policy
  file that cannot be read. A tool only developers install never ships its
  copyleft and is not reported for it.
- **A repository's own policy** in `.nebulaverse/licences.json`: licences or
  families to allow and to refuse, and packages cleared by name with a
  reason, which stay in the report as waived.
- **Compliance, not security.** Licence findings are a family of their own,
  shown as "Not graded", weighed at nothing in the grade, never in Fix first,
  filed under no CWE, and exported to SARIF tagged `compliance` without a
  security severity.
- **On screen**: a Licences section with a chip per family, what the
  dependencies were judged against, and every package that is not permissive,
  the most demanding first, leading to its finding; each licence finding
  lists the licence, the package, where the licence was read and what it was
  judged against. The brief carries a Licences section, the coverage line how
  many licences were read, and the bill of materials the licences deps.dev
  answered.
- The families grid keeps its rows full for eight families, four and four,
  or one row on a wide pane.

### A Site Check That Looks Like an Attacker Would

Asked for: a deployed-site scan by URL that is not weak.

- **Any address, on its own page.** A new Website entry in the rail checks any
  site without a repository; the repository's Audit tab keeps its card. Both
  run the check as a job with its steps shown -- connect, probe, read, look up
  -- instead of one silent request.
- **Seventeen new rules (36 in all)**, each fixture-tested firing and quiet:
  - the connection: plain HTTP served without a redirect; a certificate
    within two weeks or a month of expiry; an outdated TLS version;
  - cross-origin reads: an origin reflected back with credentials;
  - files that must never be served, now about twenty: `.env` variants, Git,
    Subversion and Mercurial metadata, `.aws/credentials`, `.npmrc`,
    Docker registry logins, WordPress config backups, and diagnostics pages
    (Apache server-status, phpinfo, Spring Actuator env, Go pprof, Symfony
    profiler, ELMAH);
  - what an error page gives away: Django, Werkzeug, Laravel, Rails,
    ASP.NET, PHP, Python, Java and Node.js debug output on a missing page,
    and a framework's own debug page on any page read (a bare stack trace
    quoted in documentation is not one); directory listings;
  - the JavaScript a visitor downloads: server-side secrets shipped in the
    site's own scripts or pages (the same detectors as Exposure, named by
    kind, never shown; Supabase anon and Google browser keys are public by
    design and not reported), public source maps, and library versions --
    from a build's banner, a CDN address or WordPress's `?ver=` -- with
    published advisories asked of OSV;
  - forms that post over plain HTTP; a CSP whose script-src allows anywhere;
    a security.txt with no valid expiry;
  - email spoofing: a missing SPF record or one ending in +all, and a missing
    DMARC policy or `p=none`, looked up at the registrable domain and skipped
    on shared platforms such as onrender.com or vercel.app.
- **What was checked, beside what was found.** Fifteen rows -- certificate,
  TLS, plain HTTP, HSTS, headers, cookies, cross-origin reads, exposed files,
  error pages, pages read, JavaScript, source maps, libraries, security
  contact, email -- each passed, failed, worth a look, skipped or not
  answered, so a short findings list is never read as a clean site. The
  libraries found are listed with their advisories and fix, and both go into
  the developer brief.
- **Still a visitor, not an attack.** GET requests only, at most sixty in
  forty-five seconds, nothing submitted, guessed or tried; up to five linked
  pages, never one `robots.txt` closes or a sign-out; third-party scripts
  are recognised by address, never fetched. One plain-HTTP request on port 80
  is the only exception the transport allows, and its body is never read. Any
  one site is checked at most every thirty seconds, whoever asks.
- **Tested live:** this deployment in 37 requests and under four seconds.

### Any Public Repository, Read-Only

Asked for: an audit of any public repository, not only the account's own.

- **Paste a repository and it opens.** A GitHub address -- the repository,
  or any file, branch, pull request or issue inside it -- a clone address or
  `owner/name`, typed in the inventory's filter or in the picker a security
  tool raises, opens that repository. An address on another host says which
  host this session reads.
- **Somebody else's repository opens read-only.** A "Read only" badge sits
  beside the name, the editor does not accept typing, and every control that
  would change the repository -- new file, commit, branch, push, delete -- is
  put away on the desk and on a phone, together with Governance and
  Safeguards, which belong to its collaborators. Governance and Safeguards
  from the rail ask which of your own repositories instead.
- **Audit, kept audits, the watch and Exposure scans work on it.** GitHub
  answers who may do what only to people who can push, so a public
  repository now grants the reader level everyone has on it, marked as public
  reading. Only the routes whose data is the reader's own accept it; its
  governance refuses it (tested route by route). Checking whether a
  credential works, probing readability and accepting an exception stay with
  the repository's administrators.
- The name is the provider's spelling, so a pasted `Owner/Repo` and a listed
  `owner/repo` are one repository, and a visited repository is remembered as
  such rather than offered among your own.
- The candidate qualifier's unsharded browser run may take 50 minutes (was
  30, which the growing suite had reached); no candidate command may run
  longer than an hour.

### The Whole Branch, Not Its First 600 Files

Asked for: an audit as complete on a large repository as on a small one.

- **Every eligible file of a branch is now checked against the rules**, up
  to 6,000 beyond the traced set and 64 MB of text.
  - The prioritised files (manifests, lockfiles, configuration, then server
    code) are still traced, as before, within the old budget.
  - The rest are read up to a hundred at a time through GitHub's GraphQL
    API, where the REST API needed a request per file, and checked against
    every per-file rule on the analysis worker a few megabytes at a time.
    Each batch's text is dropped before the next is read.
  - The split finds exactly what one pass over the whole branch finds for
    every rule that does not need a trace: same places, same finding
    identities, same waivers (tested).
  - Mastodon: 5,022 of 5,027 files read (4,422 against the rules alone) in
    46 requests, where it stopped at 600.
- **A new guarded-transport profile, `provider-query`**: POST, only to
  `api.github.com/graphql`, with the reader's credential. Each file path is
  a query variable, never part of the query text. A batch whose answer
  fails is asked again in halves before its files count as unread.
- **Advisories for up to 5,000 package versions** (was 1,200): Mastodon's
  1,682 are now all checked against OSV.
- **The progress, the coverage line and the engine line** say how much was
  traced and how much was checked against the rules alone. The ledger
  names the files beyond the traced set, and endpoints there as not mapped.
- **Fixed: six patterns that could never match.** A `\b` had been written
  as a backspace character, so the controls for security headers, CSRF
  protection, password hashing, schema validation and ORMs, and the
  detection of model SDK imports, were blind. A test now fails on any
  stray control byte in shipped code.
- **Fixed: a weak-randomness false positive.** `SEC-005` read any name
  beginning with "reset" or "invite" as a secret; a React key such as
  `resetFileKey` is not one.

### Audits Kept, and a Watch for New CVEs

Asked for: staying current after the audit, the way enterprise scanners do,
without re-auditing by hand.

- **Every audit is kept for the account that ran it**, per branch, and the
  page opens on the last kept grade until it runs an audit of its own.
  - What is kept is the grade, the score, the counts, and for each finding
    its rule, severity, verdict, file and line, or its package, version,
    fix, advisory ids, CVEs, CVSS, EPSS, risk and reach. Never the code: no
    trace, no prompt, no advisory summary, no waiver reason, no list of
    importing files.
  - `db/migrations/029_code_audit_history.sql` constrains every text column
    to an enumeration, a pattern or a bounded path, and has no json column.
  - The 30 latest audits of each branch, for up to 400 days. The account
    purge removes them, and **Clear history** (a governed action,
    `code-audit.history.clear`, in control catalog 1.6.0) removes one
    repository's on a second press.
- **The server compares each audit with the last kept one of its branch**,
  so "new" and "resolved" no longer depend on which browser ran the last
  audit. Without a database, the browser's own comparison still applies.
- **History**: the score over the kept audits as a chart with grade bands,
  and the list that is its table. Each audit opens to what it found.
- **Since the last audit**: the latest audit's package versions are asked
  about again every six hours, or on request.
  - Advisories OSV has published since, with their severity and fix.
  - CVEs the audit reported that CISA has since listed as exploited in the
    wild, with the dates.
  - An advisory the audit already reported, under any alias, is never
    announced again, and an unanswered question is never read as nothing
    new.
  - Only package names, versions and CVE ids leave, anonymously, through the
    guarded transport's advisory and threat-intel profiles.
  - The audit counts as the first check, so nothing is asked twice.
  - Checked live against java-goof (28 components) and OWASP Juice Shop
    (170) in under a second.

### Advisories in Eight Ecosystems, and a Bill of Materials

Asked for: an audit as strong on any repository as on this one.

- **Dependency advisories now cover Go, Maven and Gradle, Composer, Bundler,
  Cargo and NuGet, beside npm and PyPI.** Before, a Java, Go, PHP, Ruby,
  Rust or .NET repository had no dependency coverage at all.
  - go.mod, which is its own lockfile: requirements marked indirect are
    transitive, replacements are followed, local paths are left out.
  - pom.xml, with versions resolved from its properties and dependency
    management; build plugins are not dependencies. build.gradle(.kts) and
    gradle.lockfile.
  - composer.json and composer.lock, with each package's autoloaded
    namespaces. Gemfile groups and Gemfile.lock (platform builds are one
    version).
  - Cargo.toml and Cargo.lock, with the workspace's own crates set apart.
  - PackageReference, Directory.Packages.props, packages.config, legacy
    packages-folder references and packages.lock.json.
  - pyproject.toml (PEP 621 and Poetry) and Pipfile, beside requirements
    files.
  - A version the file does not write down is left out, never guessed.
    Exact pins and range floors follow each ecosystem's own rules: a bare
    Cargo version is a caret range, Bundler's `~>` and Composer's `~` are
    pessimistic.
- **Reach in every one of those languages.**
  - Go by module path, Rust by crate, Ruby by require, PHP by the namespaces
    a package autoloads, Java and Kotlin by package, C# by namespace.
  - A gem the Gemfile lists for production, in an application that calls
    `Bundler.require`, is loaded at boot and says so.
  - Transitive packages are traced to what brought them in through the
    Cargo, Composer, Bundler and NuGet lockfiles' requirement graphs.
- **A bill of materials, exported as CycloneDX 1.5 or SPDX 2.3.**
  - Every component the manifests and lockfiles name, once, by package URL.
  - What each depends on, and the licence where the lockfile states one.
  - Whether the project asked for it or only develops with it.
  - In CycloneDX, every vulnerability the audit found, with its CVSS, EPSS,
    CISA KEV listing, risk and reach.
  - Both formats validate against their official JSON schemas, including on
    real projects: OWASP Juice Shop, RailsGoat and java-goof.
- **The risk list shows a package version once**, however many manifests
  declare it, and each row says its reach in a few words; the finding
  carries the whole sentence.
- **"A committed lockfile"** is recognised for every ecosystem, not only npm.
- The coverage line counts the bill of materials, and the risk section says
  when EPSS has not yet scored a CVE rather than implying it failed.

### Exploit-Aware Dependency Risk: EPSS, CISA KEV and Reach

Asked for: prioritisation that predicts exploitation (EPSS), not only
severity (CVSS), the way enterprise scanners do.

- **Every CVE an audit finds is checked against two public sources.**
  - FIRST's EPSS: the chance it is exploited in the next 30 days, and its
    rank among every scored CVE.
  - CISA's Known Exploited Vulnerabilities catalog: whether it is exploited
    in the wild, when it was listed, the date US federal agencies had to fix
    it by, and whether ransomware campaigns use it.
  - Only CVE identifiers leave, anonymously, through a new guarded-transport
    profile that reaches `api.first.org` and `www.cisa.gov` and nothing
    else. Both answers are public and cached in the process (the catalog for
    twelve hours, a score for a day); a failed catalog refresh uses the copy
    it has for up to a week and says so.
  - A source that cannot be read leaves its answers unknown, never "not
    exploited", and the coverage note says which source was missing.
- **Each vulnerable package is placed by how close it sits to the running
  code.**
  - Imported by the code, or named where a framework loads it by name (a
    database dialect, a view engine, a Django app), with the files.
  - Bundled: handed to a bundler by a build script, named as a build's entry
    or provided global, or served from `node_modules`. What a build ships
    reaches users; only the tool itself (the command, a loader, a plugin, a
    preset) is build tooling.
  - Brought in by a dependency the code imports: the lockfile's requirement
    graph (npm, yarn classic and berry, pnpm 5 to 9, Poetry) names which
    dependency, and the chain from it.
  - Build tooling, tests or development only, from positive evidence: a
    development dependency, or a package only configuration and build
    scripts reference. `start` counts as production unless it starts a
    development server.
  - A production dependency with no import found is "installed", never
    "unused": frameworks load packages by convention. When source files
    went unread, or the lockfile records no requirements, reach is
    "unknown".
- **One risk number per vulnerable package, 0 to 100:** (40 × CVSS impact +
  60 × threat) × reach. Threat is 1 for an exploited CVE and otherwise EPSS
  on a log scale. An exploited vulnerability in anything that ships is never
  below 80 (urgent); a known-malicious package is 100.
- **What is exploited leads.**
  - A vulnerability CISA lists as exploited, in a package that ships, holds
    the grade below 50 like a confirmed critical finding, and the summary
    says which held it.
  - Fix first puts it with the confirmed criticals, ahead of severity; among
    dependency findings, the riskier one first.
  - A declared range that already admits the fixed version never holds the
    grade: what installs may be fixed.
- **A Dependency risk section** after Fix first ranks every vulnerable
  package, with its risk, band, fix, reach in one sentence, and chips for
  Exploited, Ransomware, EPSS and reach. Counts of exploited packages and of
  each band sit above it; the exploited count filters the findings. It folds
  like the other sections.
- **Each dependency finding shows the evidence:** the risk and what it rests
  on, the catalog entry with a link to CISA, the EPSS score with its date,
  the files that import the package, and the chain that brought it in. Each
  advisory shows its CVSS, KEV and EPSS.
- **Findings filter by exploitation** beside severity and verdict, and search
  finds "kev", "exploited", "ransomware", "epss", a risk band or a reach.
- **Exports carry the same facts.**
  - The brief gains a Dependency risk table and, per finding, risk, exploited,
    EPSS and reach lines.
  - SARIF results gain risk, known-exploited, KEV, EPSS and reach properties,
    and a dependency's own CVSS as its `security-severity`.
  - CSV gains Detail (the package, version and fix), Risk, Known exploited,
    EPSS and Dependency reach columns.
  - Fix prompts name an exploited CVE and the dependency that brought a
    transitive package in.
- **The audit's progress** shows the new exploit-intelligence stage under
  Check.
- **A version declared in two manifests is counted once.** The coverage line
  could read "174 of 170 package versions checked".
- Tested end to end against public, deliberately vulnerable projects (npm and
  Python, up to 960 files) with live OSV, EPSS and CISA answers.

### Repository Switches That Start Clean, Folding Audit Sections, and a Calmer Phone Bar

Reported:
- After switching repositories, the Audit and other security sections
  sometimes still showed the previous repository's data.
- The sections under the audit summary were too long to scroll past.
- With read-only mode on, the phone's top bar left no room next to Private.
- The floating action button offered more than Settings and the command
  palette.

- **Opening a repository clears every section before it asks for
  anything.**
  - The cause: the new name went up at once, but the workbench kept the
    last repository until the new one answered. Anything painted or clicked
    in between belonged to the old one: its audit under the new name, an
    audit poll or scan status landing late, a Neural graph finishing its
    load.
  - Now Audit, the site check, Exposure, Governance, Safeguards and Neural
    are cleared first. No repository is open until the new one answers, so
    nothing can act on the old one.
  - An open overtaken by a later one gives way, and a tool chosen while a
    repository opens lands once it does.
  - Neural drops a load or live catch-up that arrives for a repository no
    longer open, and maps a new repository from nothing instead of
    refreshing the old map in place.
  - Signing out abandons an open still in flight.
- **An address followed while the page is still starting waits for
  sign-in.** A reload followed at once by a link used to open the
  repository before capabilities had loaded. The tab was refused, the
  address fell back to the editor, and start-up restored the editor.
- **Every section under the audit summary folds to its heading:** Fix
  first, Families (now titled), Attack surface, Coverage, Already in place,
  OWASP Top 10, Findings and Deployed site.
  - The fold animates, and a folded body leaves the tab order and the
    accessibility tree.
  - Which sections are folded is remembered for the browser by section name
    only.
  - The findings list opens by itself when a family, an OWASP category or
    a Fix-first item is about to show something in it.
- **The phone's workbench bar puts the name first.**
  - Below 700px the owner is dropped from the name (the full name is its
    title), and Private becomes its shield alone, with the word kept for
    screen readers.
  - The branch picker loses its decorative mark.
  - The brand clips, so nothing in it can draw over the refresh control.
  - Below 340px the shield steps aside for the name.
- **The floating action carries Settings and the command palette, in that
  order, and nothing else.**

### An Audit That Never Takes the Server Down With It

Reported: after two audits of a real project on the hosted alpha, the Audit
card showed "Request failed (502)", then "Request failed (429)", then a
Cloudflare challenge; on a phone the error line was drawn over the list of
what the audit checks. The Render logs showed the cause: each audit restarted
the service about seventy seconds in, and no audit request ever finished.

The audit uses no external scanner. Uranus is this repository's own engine;
the only outside services it asks are the npm and PyPI registries (does a
package exist) and OSV (does a version have advisories), through the
guarded transport. The analysis ran on the thread that answers requests. On
the free instance's 0.15 CPU it held that thread for most of a minute, the
platform's health check went unanswered, and Render restarted the service
mid-audit. The edge then answered for the missing server with a 502, limited
the retries with a 429, and put a challenge in front of the browser.

- **The analysis runs on a worker thread** (`src/code-audit-worker.js`). The
  thread that answers requests and the health check stays free.
  - The worker's heap is capped at 224 MB and watched from the main thread,
    because a process-wide `--max-old-space-size` overrides a worker's own
    limit.
  - Tracing stops starting new files after 45 seconds or at 70% of that heap,
    server code first. The ledger and the engine line say how many files were
    left to the rules and which limit stopped them.
  - A worker stopped by its heap or by the two-minute hard limit is followed
    by a rules-only run that checks every file without tracing. Only if that
    fails too is the audit refused, in words.
  - One analysis runs at a time, with a short queue that tells a waiting
    audit it is waiting.
  - A worker's error never quotes the code it was reading.
- **An audit is a job the page follows** (`src/code-audit-jobs.js`). The
  first request starts it and answers 202 with a run id; the page asks again
  with the id, backing off from 1.2 to 5 seconds.
  - No request stays open long enough for the edge to cut it off.
  - Asking again for the same branch resumes the running audit.
  - A job lives only in memory, belongs to the identity that started it, is
    dropped two minutes after it finishes and goes when the account signs
    out.
  - A poll lost to the network or the edge is asked again while the audit
    carries on. A run the server no longer holds is started once more.
- **The loader shows where the audit is:** Resolve, Read, Check, Trace, with
  the file count as it reads and a bar that fills.
  - The card is updated in place between polls, so the Uranus loader keeps
    turning.
  - Only a change of step is announced to a screen reader.
- **Errors from the edge are told in words.** A 502, 503, 504 or Cloudflare
  5xx without the server's JSON reads "The server did not answer in time: it
  may be waking up or restarting". A bare 429 reads "The hosting edge is
  limiting requests from this connection". Everywhere in the app, not only
  the Audit.
- **The error line has its own row on a phone.** The error and the scope list
  were placed in the same grid cell, so one was drawn over the other.
- **A faster engine, with the same findings.** Measured on this repository
  (446 files, 7.1 MB) by comparing output against the previous engine:
  analysis went from 3.7 s to 2.3 s.
  - Rule patterns are compiled once instead of per line.
  - Each line is classed once for all the rules that read it.
  - "use client" and "use server" are found by a walk instead of a
    backtracking expression.
  - Finding ordinals are counted in a map instead of rescanning the list.

### Uranus, and the Security Screens in One Status Language

Reported: Audit, Exposure and Safeguards still used filled red, amber and
green buttons that sat badly on the Nebula and Obsidian presets; Obsidian
kept Nebula's violet behind the sign-in mark, on the provider switch and on
the phone's bottom bar; the security items in the sidebar refused with "Open
a repository first"; and repository cards wore filled Private and Public
pills. The audit engine was to be named Uranus and strengthened past pattern
matching, after the Cloudflare vulnerability-harness write-up and its
security-audit skill.

- **Uranus, the audit engine.** `src/uranus-lex.js`, `src/uranus-flow.js` and
  `src/uranus-surface.js` follow values through JavaScript, TypeScript, JSX
  and Python:
  - sources are route parameters, request bodies, form and search values,
    browser messages and language-model replies;
  - it follows them across closures, helpers, relative and aliased imports
    and Python modules;
  - sinks are SQL, commands, `eval`, outbound requests, file paths,
    redirects, markup, templates, regular expressions, NoSQL filters, merges,
    record writes, deserialisers and prompts;
  - it knows Express, Fastify, Koa, Hono, NestJS, Next.js (route handlers,
    pages API, server actions), SvelteKit, Remix, Supabase edge functions,
    Lambda, Flask, FastAPI and Django.

  Sanitisers and allow-list checks end a path. A weak test on the way leaves
  it to confirm.
- **Verdicts, as the harness keeps them.** Every finding is `confirmed` when
  the file states it or the whole path was traced, or `to confirm` when one
  decisive fact is out of reach.
  - A lead says what is unknown and the local check that settles it. It
    weighs half.
  - Only a confirmed critical holds the grade below 50.
  - A traced finding carries its path (enters, passes, reaches) and the route
    and guard that reach it, as places and words only, never code.
- **Access control, as its own family.** Every endpoint and server action is
  mapped with the guard in front of it: middleware, decorators, global guards
  (`middleware.ts`, mounted routers, Django `MIDDLEWARE`, FastAPI
  dependencies, NestJS global guards) and Supabase `verify_jwt`. Sixteen new
  rules bring the total to 76:
  - open writes, records fetched by the caller's id, and open admin endpoints;
  - server actions and edge functions without a verified caller;
  - model output reaching code, markup or queries, user text in system
    prompts, and model keys in the browser;
  - ReDoS, prototype pollution, mass assignment, NoSQL operators, template
    injection, leaked stack traces, security TODOs and responses that render
    as HTML.
- **The report.** The summary now shows:
  - the verdict split and an engine line;
  - an endpoint count in the evidence strip;
  - the Uranus mark in the hero, the rail and the menu.

  New cards:
  - Attack surface: every endpoint, the open writes first.
  - Coverage: each class of attack traced, pattern-checked, absent, or out of
    reach for rules. Business logic is said to be not assessed, never clear.
  - Already in place: the defences the read recognised, each with where it was
    seen.

  Findings filter by verdict as well as severity. An opened finding stays
  open while a filter hides it.

  Exports now carry the new detail:
  - the brief carries verdict, route, traced path and how to confirm;
  - SARIF carries traced paths as code flows and leads as notes to review
    that never fail a build;
  - CSV gains Verdict, Reached through and How to confirm.
- **One status language: Orbit.** Statuses are outlined chips with a glyph and
  a word, toned per preset from `--st-*` tokens. The few the eye should go to
  first carry a beam of light round their edge, held still without motion.
  The filled pills and tiles are gone from:
  - Audit;
  - Exposure: severity, status, place, tally and scan state, and the
    provider's and project's answers as hairline notes;
  - Safeguards: the posture, branch rules, switches and tools.
- **Loaders.** While Uranus reads, a dot-matrix planet lit from one side
  turns under its ring of dots. While Exposure scans, a radar lights each dot
  as its sweep passes.
- **Choose a repository.** A security tool picked from the sidebar before a
  repository is open now asks which one:
  - recent repositories first, then a search;
  - arrow keys, Home, End and Enter to choose;
  - it lands in the tool that was chosen.

  The recent list is names only, under the `nv_recent:` prefix the account
  boundary purge removes.
- **Repository cards.** Who can see a repository is a sigil in the card's
  corner, a keyhole shield or an orbit, in the preset's own tones. The
  workspace's "private" badge follows.
- **Obsidian, without violet.** A probe of every element's computed colours on
  each screen found the remaining violet, and all of it is gone. Selection,
  focus and glow now use a ghost of the preset's own ink:
  - the sign-in mark's halo and the provider switch;
  - the active tab and the bottom bar's current item;
  - the palette, sheets and dialogs;
  - the Neural modes and tools;
  - the Quartz card edges and the repository sigils.

### A Vortex for the Landing, and a First Screen Without Defects

Reported: the landing's drag-to-turn plasma sphere was to be replaced by a
particle tornado, with variants that can be tuned, used the way the best
examples use it. On the first version: it did not make the most of the
variants' design and motion; a green bubble of light from the old design
was still behind it; and the "01 Connect / 02 Understand / 03 Prove" row was
misplaced.

- **The scene, particle-first.** `public/vortex.js` replaces
  `public/plasma-ring.js`, written for this page. A surface of revolution --
  crown, waist and base, each with its own radius -- is made visible by up to
  16,000 motes riding its spiral up the form, packed tight at the waist and
  scattering into a cloud as it flares. Faint strands of both hands give it
  a lattice. A few comets with halos and fading tails race the strands, and
  the motes they pass flare and ripple outward before settling. A sparse
  field of dust drifts around the whole form. Every few seconds a band of
  light passes from base to crown, the way an audit passes over a
  repository.
- **Large, and it bleeds.** The scene reaches up behind the fixed bar, out
  toward the page's edge and down into the horizon, and it runs past its
  box, with the canvas feathered on every side. Its left edge stays on the
  art column, so nothing of it reaches under the entry. On a phone it spans
  the screen's width and keeps clear of the small print above it.
- **It answers the reader.** A pointer over the form parts the motes. A drag
  turns and tilts it with inertia, and a vertical swipe on a phone still
  scrolls. Reaching for the invitation draws the waist in, speeds the spin
  and keeps the pass running. With motion off, reduced motion, a metered
  connection, a hidden tab or the scene off screen, it is held as one frame.
- **Variants.** Five shapes are chosen by `data-vortex` on the canvas:
  - `column` (the landing's): a tall column pinched above a base that
    flares into a ground of light;
  - `hourglass`: two cones meeting at a point;
  - `spire`;
  - `funnel`;
  - `chalice`.

  Every field of a shape -- radii, where the waist sits, flare, twist, how
  many strands run the other way, spin, flow, direction, sway, tilt, zoom,
  rise -- can be passed to `NebulaVortex.create()` or `setShape()`. Anything
  out of range is clamped. Each theme has its own palette:
  - Nebula dark: teal to violet, with warm comets.
  - Nebula light: an ink stipple.
  - Obsidian: platinum.
  - Quartz: graphite.
- **The old light is gone.** The pointer-following cyan and violet disc
  behind the sphere, its script, its rules and the cyan ellipse the landing
  painted behind the art column have all been removed. One soft light falls
  from above the crown instead.
- **Light on any machine.** Where WebGL would be drawn in software -- a
  blocklisted driver, no GPU, a headless runner -- the scene runs lite:
  - no multisampling;
  - one device pixel per CSS pixel;
  - the lightest mesh;
  - thirty frames a second.

  The browser refusing `failIfMajorPerformanceCaveat` is one signal. Since
  headless Chromium does not refuse, the renderer's own name is read as
  well. A GPU that cannot hold the frame rate is stepped down one tier at a
  time, and never back up in the same visit. The canvas's edges fade in the
  shader rather than through a CSS mask, which made the compositor blend the
  canvas a second time every frame. In a software renderer the page now
  keeps its full frame rate beside the scene, where the ring it replaced held
  it at about 17 frames a second.
- **The row under the hero.** The horizon's rim was drawn through the steps
  row: across "01" and "03" on a desktop, and into the dividers on a phone.
  The body now keeps room below the row from the same two numbers the rim is
  drawn from, so the rim passes 36px under it at every width. Each number
  sits on its title's baseline, with its line under the title. The art is
  held to the height the screen leaves room for, so at 1280x800, 1366x768,
  1440x900, 1536x864 and 1920x1080 the whole row is on the first screen,
  and the art's right edge lines up with the bar's. The hero's column rules
  no longer run through the headline and lede. On a phone the field is
  dots alone.
- **Tests.**
  - The unit guards run the module:
    - every tier is under the 65,536-vertex `UNSIGNED_SHORT` index limit;
    - every preset and palette is complete;
    - a wild shape is clamped;
    - the markup's shape reaches the factory;
    - the old ring and the old light are gone, with no pointer-driven work
      left on the page.
  - The browser specs drive the vortex, and they check:
    - nothing is painted behind the scene and no mask sits over it;
    - the outermost pixels on every side of the canvas carry nothing;
    - the horizon passes under the steps with each number on its title's
      baseline.

### Safeguards Is a Section; Standards of 2025; A Landing Worth Its First Screen

Reported: Safeguards should be a section rather than a pop-up; the audit
cited the OWASP Top 10 of 2021 when the 2025 edition is current; the
landing page's top bar was too big, its theme switch did not belong on a
modern page, and the page as a whole was to reach the level of the best
security products' sites.

- **Safeguards is a section.** It has its own tab in the Security group,
  its own address (`#/owner/repo@branch/safeguards`) that Back returns to,
  and the sidebar, the phone menu, the top bar and the palette all go
  there. A lock, a preset or an unlock redraws it in place and keeps focus
  where it was; the provider's rules can be read again on demand. The
  floating actions come back whenever a dialog closes, so an action
  started from the foot of a long section does not leave them withdrawn.
- **OWASP Top 10:2025 and the 2025 CWE Top 25.** Every audit and site rule
  is filed under the 2025 edition, and each placement can be checked: a
  rule filed by OWASP's own mapping has its CWE on that category's
  published list (the lists are in `src/security-standards.js`, and a
  test proves every placement against them); missing or weak security
  headers are filed under A02 because A02's text names them; the few CWEs
  on no 2025 list are filed by the category's scope and say so. Server-side
  request forgery now sits under Broken Access Control and published
  vulnerabilities under Software Supply Chain Failures, as 2025 has them.
  Row level security switched off is Missing Authorization (CWE-862), a
  policy that lets everyone through is Incorrect Authorization (CWE-863).
  A finding whose weakness is in the 2025 CWE Top 25 carries its rank; the
  map, the links, the brief, SARIF (`cwe-top25-2025` tag, rank and basis
  as properties) and CSV (a rank column) all use 2025. Results saved
  before this still link to their 2021 pages.
- **The landing bar.** One short row -- 68px on a desktop, 58px on a
  phone, the status-bar inset added on top -- with the page's sections
  (Audit, Map, Coverage, Proof, FAQ) as links that land each heading
  below the bar and mark the one being read with a sliding pill; the
  theme as a single icon that turns into the other; and the way in as a
  button that returns the reader to the entry and puts them in it.
- **The landing's look.** Display headings set lighter and larger in a
  metallic gradient (each keeps a real colour, the gradient's darker end,
  so contrast is measured on its worst part); eyebrows between hairlines;
  a dot field and column rules behind the hero with a horizon of light
  rising under the fold; arrows that lean in on the buttons; and a single
  sentence under the providers that lights a word at a time as it is
  read, and is simply there with motion off. Studied against the best
  security products' pages for their principles, not their branding.
- **The editor on a phone.** A cursor sent down the file -- a search hit,
  a jump to a line, typing on the last row -- landed behind the bottom
  navigation, because the editor only knows its own box and that box runs
  under the navigation until the page is scrolled to its end. After any
  cursor move, a cursor under the navigation is now scrolled clear of it.
- **Tests.** `test/security-standards.test.js` (new) proves every
  placement against OWASP's lists; `test/e2e/landing-nav.spec.js` (new)
  covers the bar, the section links, the theme icon and the lit sentence;
  the contrast guard now also blanks gradient-painted headings and covers
  the new copy; the Safeguards and shell specs expect a section.

### Revalidation Through the Host's Proxy; a Contact Line That Is Always a URI

Found on the live deployment after the last release.

- **Assets revalidate.** Render's proxy compresses responses and weakens
  their ETag, so a browser asked again with `W/"..."` and the server, which
  compared tags strictly, sent the whole asset every time. `If-None-Match`
  now uses the weak comparison RFC 9110 requires, lists and `*` included,
  and answers `304`.
- **security.txt.** `NV_SECURITY_CONTACT` accepts a plain email address and
  publishes it as a `mailto:` URI, as RFC 9116 requires. A value that is
  neither an address, `mailto:` nor `https:` -- or that would write a
  second line into the file -- falls back to the repository's private
  advisory form.

### Standards, Waivers and Exports; Safeguards Read the Provider; a Harder Host

Reported: Safeguards showed three dots, sat under Repository rather than
Security and had left the sidebar; the sidebar had no way to close it; the
Audit's severity cards broke on a phone; Audit, Exposure, Safeguards and
Governance were not yet at the level of the tools they compete with; and
the hosted deployment was to be checked for security at every scale.

- **Navigation.** Safeguards is back in the sidebar and the phone's menu,
  under Security, with no ellipsis. The drawer closes from the same « control,
  in the same place, as the desktop sidebar's collapse button, or on a swipe
  or Escape, and opens and closes on a spring. Back and Forward
  move between tabs; an address pasted or edited while a repository is open
  is followed in place. The tab strip wraps as two groups, so the security
  tools move to a second row together instead of stranding one tab.
- **Audit engine: 60 rules in six families.** New **Infrastructure** family:
  Dockerfiles that run as root, fetch with `ADD` and no checksum, or bake a
  secret into `ENV`/`ARG`; Terraform buckets with public ACLs, security
  groups open to the internet on administration and database ports,
  encryption switched off and databases published to the internet;
  Kubernetes and Compose workloads that are privileged, share the host's
  network or process space, or run as root; and workflow tokens granted
  `write-all`. Also new: fast hashes used for passwords, unsafe
  deserialization (`pickle`, `yaml.load` without a safe loader and their
  kin) and signing keys written into code. Every finding is filed under its
  **CWE** and **OWASP Top 10 (2021)** category. A finding can be waived in
  the code with `nv-audit-ignore RULE -- reason` on its line or the one
  above; the waiver must name the rule, is listed with its reason and is not
  scored.
- **Audit screen.** An OWASP Top 10 map beside the families, each tile a
  filter; CWE and OWASP links on every finding; a search over rule, file and
  weakness that keeps its focus while typing; long lists shown a page at a
  time; waivers listed with their reasons. **Export** offers the Markdown
  brief, **SARIF 2.1.0** for GitHub code scanning and other dashboards
  (waivers as in-source suppressions, rules tagged with their CWE and a
  security severity) and **CSV**, with any cell a spreadsheet would run as a
  formula defused. On a phone the severity tally is three equal cells and
  the site card lays out like the summary.
- **Site check: 19 rules.** New: no cross-origin opener isolation; a CSP
  without `base-uri` or a closed `object-src`; `http://` resources on an
  HTTPS page; third-party scripts loaded without Subresource Integrity. The
  header tiles cover eight headers, say what each does, and show when CSP
  `frame-ancestors` does the job of a missing `X-Frame-Options`.
- **Exposure.** Findings narrow by severity, status (open, no longer works,
  accepted, removed) and place (tree, history only, archive, encoded), and
  by words; export as CSV or SARIF carries the displayable path and the
  status, never the credential or the raw path.
- **Safeguards.** A wide panel: the posture in three figures; this app's
  read-only and sync-freeze switches beside **the rules the provider
  enforces** on the branch -- pull-request review, required checks, force
  pushes, deletion, signed commits, linear history, conversation resolution
  and administrator bypass -- read from GitHub classic protection and
  rulesets, GitLab and Gitea (`GET /api/repo/:owner/:repo/branch-protection`,
  read-only; a detail the reader cannot see is shown as unknown, never as
  on); locked paths with presets that count the files each would cover; and
  the recovery tools as tiles. In the hosted alpha the global switches are
  shown as the deployment's rather than bouncing, and a safety change
  answers with the same repository-filtered view as the read. The browser
  now reads `**/` as the server does, so `**/.env*` covers a root `.env`.
- **Governance.** The lifecycle as a pipeline -- drafts, in review,
  approved, active -- with the stage holding work lit; enforcement by mode
  and recent decisions by outcome as proportions, each in words as well.
- **Hosted deployment.** Added `X-Frame-Options: DENY`,
  `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy`,
  `Origin-Agent-Cluster`, `X-Permitted-Cross-Domain-Policies`, a complete
  `Permissions-Policy`, and `frame-src`, `manifest-src` and (in production)
  `upgrade-insecure-requests` in the CSP. `/.well-known/security.txt`
  (RFC 9116, contact from `NV_SECURITY_CONTACT` or the repository's
  advisory form) and `robots.txt` keeping the API out of indexes. Dotfiles
  and file-shaped paths now answer 404 instead of the app shell, so a probe
  for `/.env` or `/.git/HEAD` no longer reads as a hit.
- **Dialogs.** A reused dialog opens at its top; a panel with nothing to
  confirm has only Done and does not raise a phone's keyboard.

### What the Host Serves; Reading a Medium Repository

Reported: the deployment's served JavaScript, CSS and HTML were to be read
as an attacker would, for defects and for comments that should not be
there; and a medium repository, like this one, was to be read end to end,
the editor, a workflow's CI and every long list, on a desktop and a phone.

- **Served assets carry no comments.** The page, stylesheet and every
  first-party script are served without their source comments, which
  explained how defences work and which test guards what -- about 270 KB of
  every first load. Nothing else changes: the unit suite tokenises each
  script before and after with a real parser and requires the two streams
  to be identical, and a classic script that would not compile is served as
  written. Stripped assets carry a strong ETag and answer `304`.
- **Provider text is inert.** Every field a provider sends into markup --
  run events, commit ids, file statuses, counts, states and numbers -- is
  escaped or coerced to a number. Pull request and issue descriptions,
  comments and release notes are rendered as Markdown and sanitised: no
  script, frame, form, `<style>` or inline style survives, and links open
  in a new tab without an opener. A Markdown file's preview follows the
  same rules, so a file's `<style>` cannot restyle the workbench.
- **GitLab.** A file with any character outside Latin-1 failed to open:
  the server decoded it and the editor decoded it again. It now answers in
  Base64, as GitHub and Gitea do. Commits page like the other providers.
- **Actions.** A run opens from its header only, so a tap on a step, a
  selection or a scroll no longer closes it under the reader. Jobs are
  disclosures: the failed or running ones open, the rest fold to one line
  with their step count and failures, and each step says its state in
  words. Opening a run brings it into view, and a run opened once is not
  fetched again.
- **Commits.** Tapping or selecting inside a diff no longer closes it; a
  long patch scrolls inside its own box.
- **Pull requests and issues.** The detail opens directly under the row
  that asked for it and scrolls into view below the top bar, instead of
  above a long list and out of sight.
- **Command palette.** Files are ranked by how well they match -- the
  name, then its start, then a folder, then letters in order -- and a query
  lists thirty rather than fourteen, so `app` finds `public/app.js` first
  in a repository of hundreds of files.
- **Phone.** The editor's last lines scroll clear of the bottom navigation
  and the action button. Each tab keeps its own place in a long list, as
  the panes already did on a wider screen, instead of opening mid-list at
  the last tab's offset.
- **Continuous integration.** The single-worker browser suite now has 45
  minutes rather than 30; it was being cancelled while still passing.

### An Audit That Finds What Scanners Miss; Reports That Speak in Shapes

Reported: the scanner was missing from the phone's Security menu and had no
mark of its own; its report and Exposure's read as walls of text and were
not advanced enough to beat the scanners compared; the repository trust
card still took room above every tool; Safeguards sat in the sidebar as if
it were a page; the file list could not be put away on a desktop; the logo
and Create repository button kept Nebula's violet in Obsidian; the landing's
played audit opened on half a screen of nothing.

- **Audit engine: 47 rules in five families.** New: **Secrets** -- every
  credential the Exposure detectors recognise, named by kind and line and
  never kept, local and CI-service connection strings aside. **Published
  vulnerabilities** -- installed versions read from `package-lock.json`,
  `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml`, `poetry.lock` and
  `Pipfile.lock` (transitive ones included), asked of OSV in batches through
  a new guarded profile bound to `api.osv.dev`, each finding carrying its
  advisories, CVEs, a severity from GitHub's rating or the CVSS v3 score, and
  the version that clears them all; development-only tooling is one step less
  severe, and a range whose floor is affected is a warning unless no version
  it accepts is fixed. **Malicious packages** from OSV's `MAL-` records.
  **Typosquats** -- a name one keystroke or a moved separator from a popular
  npm or PyPI package. **Supabase** -- row level security switched off, a
  public table never protected, and insert/update/delete policies that are
  simply `true`, judged on each table's final state across migrations.
  **Firebase** -- rules that let anyone write, test-mode rules, and reads open
  on the whole database. **SSRF, open redirects and path traversal** handed
  straight from the request, and the Supabase service-role key referenced in
  browser code. Every audit names the three jobs to do first. This
  repository's own audit found `qs 6.15.3` under Express, now 6.16.0.
- **Reports.** The Audit opens with its mark, a score ring, the verdict in
  a line, a severity tally and the evidence as four figures; then Fix first,
  five family tiles with their own marks, and findings with a severity
  filter, the credential's kind or the package's upgrade on the row, and
  advisories linked to OSV inside. The site check draws the same ring and
  headers as tiles. Exposure speaks the same language: its mark, evidence
  as tiles, the history depth as a switch, severity stripes and dots. The
  developer brief carries Fix first, credentials' kinds and advisories.
- **Navigation.** Audit sits in Security in the rail and the phone menu, with
  its mark. Safeguards is a repository option -- the menu's Repository group
  and a top-bar button on a desktop -- and opens as the dialog it is. The
  repository trust card shows only in the editor.
- **Files.** On a desktop the file list folds away from its header, the top
  bar or Ctrl/⌘+B, the editor takes the room, and the choice is remembered.
- **Obsidian.** The logo and the Create repository button take the preset's
  ivory and stone.
- **Landing.** The played audit's first move starts level with its frame,
  the frame draws the product's ring and five families, and the counts say
  47 audit rules.

### Claims the Server Can Back; an Audit and a Site Check

Reported: the overview stated things it had not read; the Experimental list
needed approving or finishing; six vibe-code scanners did things this one
did not.

- **Overview.** Scored from what the server read, not what the browser
  assumed. `/api/workspace/posture` reports the credential's kind, scopes
  and expiry as the provider sent them, which repositories have a signed or
  local snapshot, the open Exposure findings per repository from the latest
  scan, and whether the database and maintenance mode are what the boundary
  says. Six weighted components, a letter grade, and a cap at 49 while a
  critical leak is open -- stated beside the score. "Live signals" is now
  "Capabilities", counted from the registry; the sidebar boundary starts at
  "Checking" and only says "online" after the server has answered.
- **Capabilities earned.** Eleven GitHub capabilities and two GitLab ones
  that were Experimental "because the harness had not exercised them" now
  have probes that send the product's own requests and check the outcome
  against an independent read: the exposure reader, rename, folder move,
  issue, pull-request and release writes, stars, bounded and global search,
  workflow re-run; GitLab issue and merge-request writes. Each probe
  condition is falsified on its own. What the harness cannot reach stays
  Experimental and says why.
- **Found on the way.** Rename and folder move refuse an occupied
  destination and land on the head they read; a merge carries the head the
  reviewer saw and refuses a moved one; per-repository search refuses
  scope-widening qualifiers; GitLab reviews are notes or approvals and
  "request changes" is refused by name; workflow run ids must be numbers.
- **Audit.** A new tab grades the branch A–F from four families -- supply
  chain (install scripts that fetch or evaluate code, remote scripts piped
  to a shell, decoded payloads executed, credential stores read and sent,
  privileged workflows that check out pull-request code, untrusted event
  text spliced into workflow scripts, third-party actions not pinned to a
  commit), code security (SQL and command injection, scripting sinks fed
  untrusted values, secrets shipped to the browser, unsigned webhooks,
  credentialed wildcard CORS, disabled TLS checks, unverified tokens),
  dependencies (packages that do not exist on npm or PyPI, asked through the
  guarded transport; an unanswered lookup is unknown, never missing) and
  hygiene. A call named inside a string is text, not code -- unless it sits
  in a template's `${…}` or an f-string's `{…}`, which run -- so the audit
  does not flag a message, a fixture or its own rules: this repository
  audits A with every file read. It says how much of the branch it read;
  every finding opens into its reason, its fix, the file at its line and a
  prompt to hand to an assistant; the whole audit exports as a Markdown
  developer brief; and the next audit names what is new and what was
  resolved. Findings never quote the code.
- **Deployed site.** The same tab checks the live site anonymously: at most
  ten requests to the origin named (the repository's homepage is offered),
  following up to three HTTPS redirects to the page a visitor lands on,
  HTTPS on 443 to a public address, no credential and no cookie. Security
  headers and their strength, cookie flags, credentialed CORS, version
  banners, a security contact, and a served `.env`, `.git` or `.DS_Store` --
  reported only when the body has the shape that file must have, so a
  single-page app's catch-all page is not a leak, and never quoted. An
  unreachable site is an error, not a clean report. GitLab and Gitea get the
  site check; their repository audit says plainly that no reader exists yet.
- **Landing.** Built to be worth the scroll, and every claim on it held
  to the engine. The audit plays as the reader scrolls: a held frame shows
  the branch being read, what an attacker would find with the grade held
  at F 49, the fix handed over, and the next audit at A 100 -- the engine's
  own figures for the project it depicts, and on a phone each move carries
  its own snapshot. "Everything it checks, counted" gives 99 secret
  detectors, 43 live verifiers, 33 audit rules and 15 site checks, with the
  rules themselves passing beneath; a comparison row by row with what a scan
  usually does; and the questions a careful reader asks before connecting
  anything. `test/landing-claims.test.js` fails the build when a count, a
  quoted rule title or the played audit drifts from the engine, and the
  pixel-contrast guard now covers every new run of copy.

### One Hue per Instrument; a Landing Bar That Holds

Reported: the overview's charts in green and yellow; the Trust core should
be the Obsidian instrument in Nebula's violet, with its node on the arc; the
landing's top bar glitching and freezing while scrolling; the entry drawn as
a card; the repository trust bar and a tall header crowding the Neural view.

- **Overview charts.** Gauges, the capability ring, meters, the area charts
  and the radar draw in one hue per preset -- violet in Nebula, ivory on the
  near-black and stone on the quartz in Obsidian -- stepped in lightness
  where they show an order, each ramp run through the palette validator for
  both themes. State stays on the glyph and the word beside each reading;
  the headline state is a quiet pill. The small dials fit "100" inside
  their ring. The activity and commit charts are drawn at the width they
  are shown and refit on resize, so labels, dots and strokes keep their real
  size on a wide card, and a pointer over either names the day and its
  count. Gradient stops are classed, so a preset switch repaints them.
- **Trust core.** The same SVG instrument in both presets: framed stage, the
  stone mark floating with its specular sweep, the dial turning, and the
  orbit's node riding the leading end of its arc. Nebula draws it in violet.
  The WebGL mark is retired -- its module, loader entry, styles and audit
  line are gone -- so no preset can draw the other's centre.
- **Obsidian.** The accent tokens are Obsidian's own ink: the theme switch,
  avatar, step numbers, pulse icons, live dots and the Settings selection
  no longer wear Nebula's violet.
- **Landing bar.** Fixed on its own layer with an opaque ground once the
  page scrolls, and a height the page reserves, instead of a sticky bar
  re-resolved on every frame. Nothing on the landing is frosted any more,
  the map's halo is a gradient rather than a blur filter, and on touch
  screens the map holds its flows still and the frame skips its scroll tilt.
- **Entry.** One field and its button on one line under the promise, with a
  readiness pill beside "Request entry" and the terms and sandbox rule as
  small print -- no card. On a phone it follows the lede, above the scene.
- **Map.** Phones get their own portrait composition -- three groups above
  the hub and three below, wired from the edge that faces it -- instead of a
  crop of the wide one; three notes under the frame say what to read off it.
- **Neural view.** The repository trust bar stands aside on this tab. The
  header is a slim bar whose three controls share one row on a phone under
  short labels, and the four readings are one strip with a state dot by
  each label rather than four slabs with coloured, wrapping figures.
- **Overview on a phone.** The golden path is one row of three, and the
  fifth reading takes the whole row instead of standing alone.

### A Landing That Shows the Product; Presets Finished

On a phone the Obsidian preset still showed Nebula's 3D mark in the Trust
core and a violet galaxy on the repositories page; Nebula's Trust core sat
on a spinning wheel of cyan, magenta and violet; the topology hub glowed
violet in Obsidian; and Nebula's stage mixed several background colours.

- **Landing.** Below the gate the page now shows the product rather than
  describing it: the three providers named plainly; a framed miniature of
  the Neural view -- hub, group panels and live strands in each group's
  colour -- that settles flat as it scrolls into view and animates only
  while on screen; the capabilities as a bento, each with a small live
  picture (a previewed diff, held paths, the provider capability matrix, a
  live signal); how it works as three moves passing a sticky heading with a
  scroll-linked rail; the build's own numbers (99 detectors, 43 verifiers,
  3 providers, 0 unpreviewed writes) counting up once; and a closing call
  that returns to the entry card and puts the reader in its first control.
  The headline rises line by line. Every width from 320px to wide displays
  gets the whole page, both presets and both themes repaint it, and motion
  off holds all of it still.
- **Trust core.** Nebula's ground is a still pool of violet under the 3D mark
  and the turning instrument. Choosing Obsidian takes the 3D mark out of
  the page (its own inline style had kept it visible) and frees its GL
  context; it mounts again if Nebula returns.
- **Stale modules.** The galaxy and 3D mark are imported with the build
  stamp. Imported by bare path they were cached for a week, so a phone kept
  drawing last week's violet-only galaxy in Obsidian.
- **Topology.** The hub, its arcs and the spine take the preset's colours --
  graphite and silver in Obsidian. Nebula's stage and canvas palette are one
  violet family, without the indigo and cyan clouds.
- **CI.** The field keys its redraws on the geometry it depends on, so a
  font load or a resize no longer redraws a still field.

### Two Design Presets: Nebula and Obsidian

Obsidian replaced the violet Nebula look outright; the Trust core stood
still; the landing bar drew a lit band under itself and a lit strip down each
side; a grain sat over every surface; and on the graph the pager's "next"
button filled in, the hub wore blue and white layers, and a dragged panel
could not be put back from the full view.

- **Nebula is back, and the default.** Violet glass over the nebula, with the
  card system, buttons and type of this release. **Settings -> Design** offers
  Nebula or Obsidian as two cards that each paint their preset; the choice is
  remembered, restored before the first paint (no flash of the other one),
  and follows the dark/light toggle within either. A preset or theme change
  is revealed as a circle growing from the control that asked for it; with
  motion off it is simply made. The page colour a phone paints around the
  app, the light-mode waves, the landing ring and the repositories galaxy all
  follow the preset.
- **No grain.** Removed from the page, the shell and the graph's stage.
- **A living Trust core.** Nebula mounts the turning dimensional mark over a
  slow violet aura again. Obsidian's SVG instrument now moves: the dial turns,
  a node scans the orbit, the mark floats and a specular sweep crosses its
  plates. Where WebGL is unavailable Nebula shows the same instrument in
  violet. Everything stops with motion off or reduced motion.
- **Landing.** The bar has no ground at rest, so the bloom runs up behind it
  unbroken; once the page scrolls it takes a full-width backdrop with a
  hairline, so nothing reads through the brand. Obsidian's landing is lit in
  white rather than cyan and violet, with a stone entry card and a platinum
  ring.
- **Fields focus on their own edge.** The accent border and a soft halo
  replace the thick ring hung outside every text field.
- **Graph.** The pager's "next" chevron no longer vanishes into a filled disc
  (light palettes pass colours as `rgb()`, which the translucency helper
  returned solid). The hub is the app icon -- violet plates on a deep violet
  orb -- with no blue halo, white highlight or pale blue rim. A **Reset
  layout** chip appears on the stage whenever a panel has been moved. The
  node search is focused as one control.
- **A living ground under the graph.** The dot grid is now a field on its own
  canvas: it bends round the panels (and flows round one being dragged),
  sinks toward the repository hub, lights and joins into a mesh under the
  pointer, and ripples from a press or a keyboard selection. It draws nothing
  while nothing moves, and keeps only its still shape with motion off.

### Obsidian and Quartz; a Full View That Fits Any Screen; Leaked Credentials on the Graph

On an installed iPhone app the full view drew its search and status under the
clock, and the side panel's first mode was cut in half; every refresh covered
the graph with its loading screen, so the strands vanished each time; the
spine left the hub off-centre; and credentials found by an Exposure scan were
nowhere on the graph.

- **Obsidian and Quartz.** Dark is obsidian: a near-black lit once from
  above, with a fine grain, instead of the violet-black and its coloured
  clouds; light is quartz, a warm milky stone with broad soft facets of light
  and the faintest rose and aqua where it refracts. The violet stays the one
  accent. Chrome colours, the manifest and the light-mode waves follow.
- **Surfaces, not frosted glass.** Cards are solid slabs a step lighter than
  the plate, edged by a hairline that is brighter along the top; under the
  pointer the edge itself lights -- white on obsidian, pearlescent on quartz.
  Buttons are solid (ivory on obsidian, charcoal on quartz) with no glow, the
  headline is two inks rather than a colour, and the sidebar reads in
  sentence case.
- **A still Trust core.** The overview's spinning 3D mark and its animated
  colour glow are replaced by an SVG instrument: hairline rings and ticks with
  the product mark cut as a faceted stone at the centre. Nothing to download,
  sharp at any size. The repositories galaxy is drawn in silver on obsidian
  and graphite on quartz, without the haze behind it.
- **A stage that answers the hand.** A soft light follows the pointer across
  the graph's ground, with a fine grain, painted behind the canvas; the panels
  catch a highlight along their top edge.
- **Fits any screen.** The full view frames the graph in the part of the stage
  nothing covers -- measured, not assumed -- and re-frames it when the screen
  changes size, until the reader moves it. It keeps to the iPhone safe area.
- **Quiet refresh.** Only the first load shows "Mapping…"; a refresh keeps
  the graph and the reader's camera.
- **Centred spine.** On a tall stage the spine leaves the bottom of the hub on
  its centre line.
- **Leaked credentials.** Findings from Exposure scans, including those only
  in history, are a group on the graph under Access: masked path and line,
  history and introducing commit, status and the provider's answer. Critical
  when confirmed live; **Open in Exposure** goes to the report. The secret
  never reaches the browser.
- **Hardened markup.** Server counts are coerced to numbers before they reach
  HTML, and a new browser test feeds hostile names through every surface.

### Neural: One Spine, Panels You Can Move, a Page That Scrolls

On a phone the tall graph ran a ribbon of strands from below the hub, more
wires than rows; the zoom buttons showed before the full view did; held
sideways the tools ran off the stage; and on the page the graph took every
wheel and swipe, so the page could not be scrolled past it.

- **One spine.** On a tall stage one spine leaves the hub at its rim and each
  row branches from it once, with a band in each group's colour; only
  critical and selected signals run the spine to the hub. Turning a phone
  re-lays the graph and keeps it animating.
- **Move panels.** Drag a panel by its header; where it was put is remembered
  in this browser for the repository, mode and layout. **Reset layout** puts
  every panel back.
- **The page scrolls.** On the page the wheel and one finger scroll past the
  graph; Ctrl or Cmd with the wheel, a pinch or two fingers work the graph,
  and a hint says so. The zoom buttons show only in the full view.
- **Sideways and on laptops.** Held sideways the tools wrap into a second
  column inside the stage, which fits the screen, and the minimap shrinks in
  the full view and stays off the short page stage. At 1024 pixels the graph
  has the pane's width instead of the rail's column, and it is sized to the
  pane it scrolls in. On desktops up to 900 pixels tall the trust summary
  folds into its one-line rollup, as it does on smaller screens.

### Neural: A Graph You Can Read, and Cards Where You Click

The graph was glowing spheres on a starfield with letters for icons, labels
only on hover, and details in a panel that on most screens sat below the
graph, out of sight of the node that was pressed.

- **Panels around a hub.** The repository is a hub carrying the product mark;
  every group is a panel with its icon, name and count, one row per member,
  critical first. Two columns either side of the hub on a wide stage, groups
  keeping their side by meaning; one column beside a spine on a phone. A
  panel shows six rows and folds the rest behind `+ n more`.
- **Strands in the group's colour.** Each row is joined to the hub by a
  glowing strand in its group's colour; a critical node's strand turns red and
  carries a signal. Severity is also a ring colour and a rim badge on the row.
  Every change of mode, filter or search moves the graph smoothly instead of
  redrawing it.
- **Cards where you click.** Pressing a row opens its card beside the panel,
  joined to the row by a line, with its facts, connections (each one a button
  that moves there) and actions. On a phone it is a sheet. The rest of the
  graph dims to the node's neighbourhood and its links animate toward it.
  Pressing a panel's header lights and frames the group. Dragging always moves
  the stage; rows never leave their panels.
- **Groups on screen, organised.** The side panel lists the groups under
  Access, Code, Delivery, Supply chain and Protection, each with its icon,
  critical and warning counts and count; pressing one lights and frames it,
  its eye hides it from the graph (remembered in this browser), and **Open
  all**, **Fold all** and **Show all** manage every group at once. Zoom
  buttons join the tools.
- **Large repositories.** An opened group pages ten rows at a time
  (`‹ 11–20 of 60 ›`, or Page Up and Page Down), and selecting a node on
  another page turns to it. Where the repository has more than the graph
  holds, the panel says `60/312`; the branches kept are the default, working
  and protected ones first. Fits stop at a readable zoom, and a minimap shows
  the whole graph and moves the stage when pressed.
- **Lighter to run.** The graph is drawn only when it changes; a separate
  effects layer animates the signals at half rate once it rests, and nothing
  is drawn while paused, hidden or scrolled away. At rest it uses about a
  quarter of the CPU it did. The dark ground is a deeper navy with faint
  clouds and a vignette, painted once in CSS.
- **Keyboard.** Arrow keys walk the graph, Enter opens the card, Escape closes
  it, and every move is announced.

### Governance: Switch Off, Archive, Restore, Reset

A policy could be created, reviewed, activated and rolled back, and nothing
else: there was no way to switch one off, set one aside, throw away a draft,
take back a version, or clear a repository and start again. Now there is, and
the history stays append-only through all of it.

- **Switch off** stops a policy being enforced at once; **Turn v*n* back on**
  returns the version that was running, through the rollback workflow with a
  fresh simulation.
- **Archive** takes a policy out of the Digital Twin (switching it off first if
  it is running) and frees its key; **Archived policies** lists them and
  **Restore** brings one back, switched off.
- **Discard** a draft and **Withdraw** a version that never ran; authors for
  their own, administrators for anybody's.
- **Reset governance** switches off and archives every policy in one
  transaction, after step-up re-authentication and the repository name typed.
  The ledger, exports, webhooks and notification settings are kept, and every
  policy can be restored.
- Five new ledger events (`policy.deactivated`, `policy.archived`,
  `policy.restored`, `draft.discarded`, `version.withdrawn`) reach
  notifications and webhooks. Control catalog **1.5.0** maps the six new
  actions; 1.4.0 is unchanged.
- Migration **028** admits `deactivate` in the activation history, makes policy
  keys unique among live policies only, adds the append-only
  `nv_governance_version_withdrawals` table, and widens the event-type limits.
  `npm run test:governance-lifecycle` exercises all of it against PostgreSQL.
- Reference: `docs/reference/governance-lifecycle.md`.

### Security Surfaces Grouped Together

Neural, Governance, Exposure and Safeguards now sit together under
**Security** in the phone menu and the sidebar, in the same order in both.
Safeguards had been nine rows away from the other three, between "Delete
repository" and Settings. The phone menu is grouped into Repository, Security
and Workspace, and Safeguards has its own lock icon instead of Governance's
shield.

### Exposure: History, Encoded Credentials, Archives, and Many More Checks

A credential deleted in the commit after the one that added it is still in the
repository -- anyone with a clone can read it -- and Exposure could not see
that. It now can, alongside the kinds of hiding places a real scanner has to
look in.

- **History.** With **Include every commit** on (the default), a scan reads
  the current files and then every commit's changes, oldest first, up to 1,000
  commits. Only the lines a commit added are reported, so a credential is found
  once, at the commit that introduced it. A finding only in history is tagged
  and explained: which commit, when, and that deleting it did not help. The
  next history scan of the same branch starts where the last complete one
  stopped. Commit ceilings and provider throttling are partial coverage that
  names itself.
- **Encoded credentials.** Base64 runs are decoded and scanned (Kubernetes
  secrets, Docker configs, kubeconfig keys), one level deep and bounded; UTF-16
  files are read as text instead of being skipped as binary.
- **Archives.** `.zip`, `.jar`, `.war`, `.whl`, Office documents, `.tar`,
  `.tgz` and `.gz` are opened in memory and their files scanned as
  `archive!/member`, with per-member and per-archive inflation ceilings that a
  zip bomb cannot talk its way past.
- **Detectors: 68 -> 99.** Supabase management tokens, Azure Entra secrets,
  Heroku, Tailscale, 1Password, Datadog, package registries (RubyGems, NuGet,
  crates.io, Clojars, `.npmrc`), xAI, OpenRouter, Pinecone, LangSmith, Plaid,
  Discord bots, Docker config `auth` and more. Rules version 4.
- **Verifiers: 3 -> 43.** "Check whether it still works" now answers for
  OpenAI, Anthropic, Stripe, Google, SendGrid, npm, Notion, Heroku, the
  Supabase management token and 30 more, each through one read-only endpoint
  with the credential in a header, and regional or sandbox-ambiguous refusals
  reported as ambiguous rather than rejected.
- **No duplicates after an upgrade.** The findings list shows the generation
  of the newest finished scan, so findings are not listed twice once a scan
  runs under the new rules.
- Migration **027** adds the scan mode, commit and archive counts, and each
  observation's place (in the tree or only in history), introducing commit and
  decoding. It must be applied before this release is deployed.

### Exposure: File Names, Line Numbers and a Cleaner Findings Header

- **Findings name their file again.** A path was withheld whenever its file
  name held twenty letters, digits, hyphens or underscores in a row -- which is
  most test files and workflows (`anonymous-readability-probe.test.js`,
  `public-alpha-alpha17.yml`), so findings read "a file whose name is not
  shown". A path is now withheld only where a part of it is credential-shaped
  by the detection rules or by a token-shape test, and only that part:
  `secrets/‹hidden›.txt`.
- **The list says which line.** Lines live on each scan's observation, and only
  a scan's report carried them. The findings list now carries the lines from
  the newest scan that saw each finding (`latestLocations`), scoped to the
  reader's own scans.
- **Paths wrap instead of being cut.** On a phone the badge and status share
  the top row and the title and `path:line` take the full width.
- **Findings header.** A count beside the title, severity chips instead of a
  wrapping sentence (the sentence stays for screen readers), and a lighter
  Expand all control.
- **Sidebar.** Overview has a subtitle, "Workspace pulse", like every other
  entry, so the four line up.

### Exposure: Faster Scans, Broader Detection, History and a Clear Button

Exposure worked, but it was slow, recognised seven kinds of credential, forgot
every scan the moment the page reloaded, and had no way to read a report
except as a wall of text. This round addresses all four.

**Speed.** Measured on the scan loop alone with a fixed 100 ms per read, 200
files went from 23.1 s to 3.5 s, and the authorization checks from 402 to 9.
That excludes the two changes below that save most on a real network.

- **The access check was most of what a scan did.** The worker renewed its
  lease and fully re-resolved the requesting session -- several database
  queries and an unseal -- before *and* after every file. It is now due every
  25 reads or 5 seconds, whichever is first, and unconditionally before every
  write and before finishing. No read is started after a revocation is noticed,
  and nothing read under a revoked session is ever written.
- **Every file paid a DNS lookup and a TLS handshake.** The transport refused
  connection pools, because a pooled socket could be one opened to a different
  address for the same name. A scan now opens one keep-alive pool per
  *validated address* (`createGuardedSession`), so that property holds by
  construction; the transport also refuses any pool it did not mint, or one
  minted for another name or address. Provider reads only -- signed webhooks
  and credential probes keep one connection per request.
- **Reads overlap**, up to six at once, and are consumed in tree order, so the
  same inputs make the same decisions however the network orders its answers.
  Every ceiling is decided when a read starts -- the byte ceiling at the size
  the tree declares -- so it falls on the same file at every concurrency, and a
  test holds it there.
- **Binaries are recognised by name and never fetched.** Every image, font and
  archive used to cost a request only to be refused once its bytes arrived.
  Only formats that cannot be UTF-8 text are skipped this way; SVG, `.bin` and
  `.dat` are still read. Skipped files still make coverage partial.
- **A requested scan starts immediately** instead of waiting up to fifteen
  seconds for the next poll, and a queue of scans drains back to back.
- **Line numbers are computed once per file** rather than by walking from the
  top of the file for every match.

**A deliberate trade-off to review.** The review round's guarantee was that a
revocation *during* a read stops the scan before a second read -- which holds
only if reads are strictly sequential with a check between each, the very
pattern that made scans slow. The default is now the bounded guarantee above:
reads already in flight (at most five) may complete, but none is started after
the revocation is noticed and none of their results is written. The strict
guarantee is kept as a tested configuration (`readConcurrency: 1,
renewEveryFiles: 1`) and the default's bounded guarantee has its own test.

**Breadth.** 68 scan-only rules beside the release gate's seven, plus two that
recognise a file by its name -- cloud and infrastructure, CI and package
registries, AI providers, payments, messaging and webhook URLs, content
platforms, private-key formats the gate does not cover, and database
connection strings. Each is built for precision, because a findings list that
is mostly documentation placeholders is a list people stop reading:

- **A distinctive, bounded shape** -- almost every rule anchors on a prefix its
  issuer chose so tokens could be recognised.
- **A plausibility check** refuses placeholders (a key prefix followed by a run of x's, `YOUR_API_KEY`,
  `${SECRET}`) and anything under three bits of entropy per character;
  connection strings with a placeholder password are not reported.
- **Keywords** skip a rule entirely on a file that cannot contain it, which is
  what keeps seventy rules as cheap as seven. A test runs the whole corpus with
  the pre-filter on and off and requires identical answers.
- **Every rule has a positive fixture** found under exactly its own rule and no
  other, placeholders and near misses produce nothing, and a corpus of ordinary
  repository content -- lockfile hashes, UUIDs, commit ids, colours, base64
  images, session JWTs -- produces no finding.
- **Keystores and password databases** (`.p12`, `.pfx`, `.jks`, `.kdbx`, ...)
  are found from the tree by name, never fetched, with the blob as identity.
- Every new rule has its own consequence and revocation step in the narration
  table. `RULES_VERSION` moves to 3 and the scan configuration to 2, so a new
  scan is never compared with one that ran a different rule set.
- Verification is now offered only where a verifier exists. Three do; offering
  a two-press check on dozens of rules that would always answer
  "unverifiable" would teach people to ignore the control.

**History.** Every scan of a repository is listed newest first and grouped by
day ("Today", "Yesterday", then dates), each row saying when it ran, how it
ended, which branch and commit, and what it found by severity -- readable
without opening it. Opening a row fetches that scan's report once: what it read
in numbers that add up to the tree (read, binary, other, stopped by a limit),
and each finding it observed. Older scans load a page at a time, continued from
the last row seen rather than by offset. Reloading the page now restores the
newest scan, including one still running, instead of offering to start one as
though none had run. Migration 026 adds the skip counts and a history index.

**Report.** Findings are disclosures sorted worst first: a summary row with
severity as a word, the credential's kind, the file and line, and what has been
decided; opened, the full explanation and the controls. One button expands or
collapses them all. A file *named* with a credential is described in the
summary rather than printed -- the summary row was the one place the raw path
would otherwise have reached the screen.

**Clear.** *Clear history* removes every scan, finding and check result recorded
for the repository under the reader's own account. Two presses, the first
saying exactly what goes; refused while a scan is queued or running; nobody
else's record is touched. It is a governed action (`exposure.history.clear`,
control catalog **1.4.0**); revision 1.3.0 is unchanged and hashes byte-for-byte
as before, so policies approved against it still mean what they meant.

**Two things the tests caught in my own work this round.** The summary row
first printed the raw path, bypassing the credential-shaped-name guard; it now
uses a server-computed `displayPath`. And `src/supabase-key-kinds.js` from the
previous round had never been added to the typechecked set; it is now, with the
new rules module.

Ratchets moved with reasons: routes 157 → 159, exposure routes 10 → 12,
migrations 025 → 026. 17 sabotages across the transport, worker, detectors
and screen, all caught.

### Using a Finding: Verification, Acceptance, and Asking the Project

The three routes built in the previous rounds could not be reached from
anywhere. A verifier nothing calls is not a feature, so this round wires all
of them end to end — and closing the gap turned up two judgements worth
recording as reversals rather than as quiet edits.

- **The accept-risk capability gate was wrong, and it is reversed.** It was
  gated on `exposure.scan` being *Supported*, on the reasoning that accepting
  the risk of a live credential is the most consequential decision on the
  screen. What that actually produced was a reader with a false positive — a
  sample key in a fixture, a credential revoked before anybody looked — and no
  way to say so. A screen people stop reading costs more than the thing the
  gate was protecting. The route now passes `allowExperimental`; the control
  that matters is the **role**, and that stays: it is still the only exposure
  route needing a governance administrator, so a repository reader cannot wave
  away their own finding and an administrator who does has their name on it.
  The two tests that praised the old split now assert the new one and say why.
- **The verification route was never in the mutation inventory.** The
  contract test caught it as an unclassified repository-mutating route the
  moment the probe route was added beside it. Both are inventoried now, with
  their actions and execution contracts, rather than exempted — an exemption
  list only records that somebody decided not to look.
- `POST .../findings/:fingerprint/verify` and its history read, behind an
  explicit `confirm: 'use-this-credential'` that is refused **before any
  repository read happens**. The handler re-reads the blob, re-detects, matches
  by fingerprint, mints a grant bound to that candidate, commit, adapter and
  target that expires in a minute, and records the attempt whatever the answer.
  A file that changed since the scan yields no match and says so: verifying a
  credential the repository no longer contains would be using a secret nobody
  asked about.
- **The e2e suite caught a second real bug in this application's own
  conventions.** The UI passed `body: JSON.stringify(...)`, but `api()`
  serialises the body itself — the server would have seen `req.body.confirm`
  undefined and refused every verification, and the scan request would have
  silently ignored the branch. Both call sites are fixed and a case asserts the
  parsed body shape rather than that a request was made.
- **Two-press controls, and only one armed at a time.** Checking whether a
  credential is live sends somebody's leaked secret to a third party;
  accepting the risk is recorded under a name with no route that undoes it.
  The first press arms and names what the next one does — "Send this credential
  to the provider", "Record me as accepting this exposure" — rather than asking
  whether the reader is sure. Arming either disarms every other control on the
  screen, because a second armed button makes the next click ambiguous and one
  of these clicks is irreversible.
- **The list no longer forgets.** A screen that showed only what was asked in
  the current session would lose a verification from yesterday and a
  readability answer from last week — and making them reappear by asking again
  would mean using somebody's credential a second time to redisplay a fact
  already recorded. The findings read now carries the latest answer of each
  kind, fetched in two `DISTINCT ON` queries rather than two per finding. Only
  the latest, because that is what a list can show; the full sequence — which
  is what proves a revocation or a policy change landed — stays behind the
  per-finding history reads.
- A finding now leaves the server with **two** sentences: what the credential
  is, and what this repository has since decided about it. The disposition
  table was written in Task 7 and never wired; the screen printed
  `Status: accepted-risk`, which reads as machine bookkeeping rather than
  something a named person did. An accepted finding also shows who accepted it
  and when — an acceptance nobody can be asked about is not a decision, it is a
  disappearance. A refused acceptance says it needs a governance administrator,
  not "that did not work": the reader can act on the first sentence and not on
  the second.

### The Readability Probe, Made Reachable

The prober was written in Task 6 and nothing could call it — and the reason
turned out to be a real gap rather than missing plumbing. **No detection rule
produced its inputs.** Nothing matched a Supabase project URL or an anonymous
key, and neither belongs in the shared release-gate rule set: an anonymous key
is published in client bundles by design, so a gate rule for one would fail
builds for every repository that legitimately ships one.

- **The scan now has rules of its own, separate from the gate's.** The gate
  asks whether there is a secret; a scan asks what in this tree decides who can
  read the data, which is a wider question. `supabase-anon-key` is detected so
  it can be *asked about*, and its narration is the one entry in the table that
  says plainly that finding one is not a leak: *"Do not rotate it; that fixes
  nothing and breaks the app."*
- `supabase-service-role-key` is the opposite case and comes out of the same
  shape. Which rule a match belongs to is decided by **decoding the key**, not
  by where it was found: a service-role key bypasses row-level security
  entirely, and a probe with one comes back readable whatever the project
  permits — proving nothing, having used an administrator credential to do it.
  A user-session JWT is neither, because it answers as a person. An unrelated
  JWT is not a Supabase key at all, and a test asserts that too: without it the
  rule is a token-shaped wildcard that reports every session fixture in the
  repository, which is the noise that gets a screen ignored.
- The two rules are the same pattern, so the detector now **walks a shared
  shape once**. Compiling them as two passes spent two of a file's match budget
  on every key it contained — including keys neither rule wanted — so a file of
  unrelated JWTs would have reported itself truncated: a scan claiming it could
  not read everything about a file where there was nothing to read. A match
  belongs to the first rule in the pass that accepts it.
- `RULES_VERSION` moves 1 → 2 and the rule-set digest is recomputed over both
  halves. The digest test covered only the shared set, so the scan's own rules
  — the ones whose wording matters most, being the ones a reader has never seen
  — could have changed silently; it now covers both, in order.
- Added `src/supabase-key-kinds.js`. Telling an anonymous key from a
  service-role key is knowledge about **text**; the prober is knowledge about
  **contacting a service**. The scanner needs the first and must never acquire
  the second, because a scan walks somebody's whole repository and the module
  that does it should not have an outbound transport anywhere in its import
  graph. The prober re-exports it, so there is one definition rather than two
  that drift.
- Migration **024** records readability probes, append-only, beside the
  verification attempts. What it will not hold is a row: `row_count` is capped
  at 0–1 by a CHECK and constrained to agree with the state, because "a row came
  back" is the entire finding and storing the row would turn a security check
  into a second copy of somebody's data. The relation and the projection carry
  the prober's own patterns as column constraints — a table name cannot hold a
  credential if the column will not store one — and the projection is stored
  comma-joined precisely because a CHECK cannot run a subquery, so an array
  could only have been constrained by promise.
- A probe **moves no disposition**, and that is the honest behaviour rather
  than an omission. A readable table is not the credential being live and a
  denied one is not the exposure ending; inferring a disposition from either
  would be inventing a fact. A test asserts the method contains no
  `UPDATE nv_exposure_findings`.
- `POST .../findings/:fingerprint/probe-readability` and its history read. The
  operator supplies three things this route will not invent: the confirmation,
  the relation and the columns. The project reference comes from the file's own
  text through `discoverProject`, which **rebuilds** the origin from twenty
  validated letters rather than trusting a URL a repository chose — asserted by
  requiring that `server.js` never writes a provider address itself. The grant
  is signed over the project, the relation and the columns in order, under its
  own derived key: a grant to ask a provider "is this credential yours" is not
  a grant to ask a project "may the public read this table", and a shared key
  would let one signature satisfy both checks.
- The screen asks for a table and columns rather than guessing, and a press
  with nothing typed is treated as a mis-click rather than a question. What
  will and will not be asked for is the prober's decision and is not duplicated
  in the browser — duplicating it would mean two answers. Typed values live in
  state rather than in the DOM, because the list is rebuilt on every render and
  a half-typed table name would otherwise vanish.
- **The answer carries the question.** "Readable" means nothing without what
  was asked, so the result line reads *"… Asked: profiles (id, email)."* A
  denied answer is not shown in a safe tone and the narration says it is
  evidence about *that request*, not about the table: a reader told their table
  is protected stops looking. A service-role finding gets no form at all.
- The ratchets moved deliberately and with reasons written into them: route
  surface 155 → 157, exposure routes 8 → 10, migrations 023 → 024, narration
  coverage widened to both rule sets, the text-column bound check widened to
  migration 024, and the credential-search dump extended to the new table.
- Seventeen sabotages this round, all caught: a single-press accept; a missing
  acceptance provenance line; two controls armed at once; a generic message
  where the required role should be named; a disposition printed as a slug; a
  finding leaving the server undescribed; the payload dropping the disposition
  sentence; a service-role key allowed to be probed; the probe form offered for
  one; a typed question lost to a re-render; an answer shown without its
  question; an empty question sent anyway; a generic message where the missing
  project should be named; the confirmation moved after the repository read;
  the verification key reused for the probe grant; and the detector compiling
  one pass per rule instead of one per shape; and the screen dropping the
  answers already on record.

### Governable Findings, and the Screen That Shows Them

- Control catalog **1.3.0** maps six exposure actions. Revisions are
  append-only because a stored policy names a catalog version and hash: editing
  1.2.0 to add these would change what an already-approved policy covers
  without anybody approving it. A test asserts the earlier revisions report
  these actions as unmapped and that a revision may only add.
- The bindings are the distinction that matters. `exposure.scan.request` binds
  to whoever executes it — it reads a repository the caller can already read.
  `exposure.finding.accept-risk` binds to a **governance** role and is marked
  critical: deciding that an exposed credential is acceptable is a decision
  about somebody else's security, and a repository reader cannot wave away
  their own finding. Using a discovered credential (`exposure.credential.verify`,
  `exposure.readability.probe`) is `high`, which is what it is.
- Six routes, each carrying the full chain — provider session, repository
  boundary, capability gate, authentication, governance role, and a mutation
  context on the three that decide something. The identity is passed **into**
  the store on every call so the boundary lands in a WHERE clause rather than in
  a comparison somebody could forget; a scan id is a uuid a caller could hold
  without owning. The routes are inventoried rather than exempted, so route,
  action and execution contract are checked together.
- The ref is resolved to a commit **once**, on the request path, and the worker
  cannot reach the resolver at all — asserted by requiring its source not to
  mention it. That is what stops a branch moving mid-scan from producing a
  finding set assembled from two trees.
- The route-surface ratchet moved from 147 to 153, deliberately and with the
  reason it asks for: these six are registration and nothing else, each
  validating a couple of parameters and calling one method on a module that has
  its own tests. That is the shape the ratchet exists to encourage.
- `exposure.scan` is **Experimental** for GitHub — implemented and fixture-tested
  end to end, not exercised by the live-provider harness, which is exactly what
  that status means here and what `file.rename` already carries. The consequence
  is the interesting part: reading and scanning routes opt in and work, while
  **accepting the risk of a live credential does not**, because it does not pass
  `allowExperimental`. A feature being usable and its most consequential
  decision being usable are separate questions, and the capability gate is where
  they separate.
- **The screen leads with what was proven, then coverage, then the list.** That
  order is the argument: a findings list on its own invites the reading "nothing
  here, so nothing is wrong", which is precisely the conclusion a partial scan
  does not support. An empty list under partial coverage says *"No credentials
  were found in the part of the tree this scan read. That is not an all-clear."*
  Queued, running, partial, failed and canceled all render in a warning tone;
  only a complete scan with complete coverage reads as settled, and even that is
  neutral rather than a green tick.
- Added `test/e2e/exposure.spec.js`: eight cases covering the proof-before-list
  order, the empty-list-under-partial-coverage sentence, a scan in progress
  never looking settled, no credential reaching the DOM or browser storage,
  provider text inserted as text rather than markup, the keyboard path and the
  live region, both themes, 320px reflow, and findings not surviving a
  repository switch.
- **The e2e suite caught a real bug before anybody ran the feature.** The UI
  built its request URLs from `state.owner`/`state.repo`, which this application
  does not have — the repository lives on `state.work` and paths are built with
  `wPath()`. Every exposure request would have gone to `/api/repo//exposure/...`
  and failed silently, showing an empty screen that looked like a clean
  repository. It is fixed, and the loaders now return early when no repository
  is open rather than asking the server about one nobody named.
- **And a second real defect, found the same way.** The screen existed only as
  a tab, and the tab strip is hidden at phone width — so the whole destination
  was unreachable on the device this product is most used on. It now has a More
  sheet entry and a command-palette entry alongside Governance, and a case named
  for it asserts both paths exist. The browser-purge suite gained the exposure
  clear, because findings carry a placeholder, a path and bounded locations for
  somebody's credentials and must not survive into the next session.
- Thirteen sabotages across the catalog, the routes, the capability document,
  the screen and the purge path;
  all eleven caught, including a reader being allowed to accept their own risk,
  a route losing the repository boundary, a read dropping the identity, the
  caller supplying a commit instead of the ref being resolved, an error message
  returned raw, and a decision no longer being recorded.

### Anonymous Readability, and Saying What a Finding Means

- Added `src/anonymous-readability-probe.js`: establishing whether a discovered
  project is actually readable by a stranger, rather than reasoning about
  whether its configuration looks wrong. The temptation with a leaked project
  URL and public key is to infer — this key is anonymous, that table probably
  has no policy, therefore the data is exposed — and every step of that is a
  guess. The only thing that settles it is asking the way an anonymous stranger
  would.
- **What that proves is narrower than it looks, and most of the module is about
  saying so precisely.** A row came back: that projection of that relation was
  readable by the anonymous role at that moment, and nothing else. No rows came
  back: *nothing is known* — an empty table, a filter that matched nothing and a
  policy that permits the read while hiding every row are indistinguishable from
  outside. The request was refused: *that request* was refused.
- The vocabulary contains no word for "protected", and a test asserts that: no
  reason code may contain `protected` or `rls`, and the narration for an empty
  result or a refusal may not read as safety. A reader told their table is
  protected stops looking.
- **A service-role key is refused, and so is a user session.** A stronger key
  bypasses the policies the question is about, so a row would come back whatever
  the configuration is — proving nothing, using an administrator credential to
  do it. A token carrying a subject is somebody's session whatever its role
  claims; the test for that uses a token claiming `role: anon` *with* a subject,
  because a token with a non-anonymous role is already refused by its role and
  would not exercise the check.
- The origin is rebuilt from a validated twenty-letter project reference, never
  copied from the discovered text. `https://<ref>.supabase.co.evil.example` and
  `https://evil.example/<ref>.supabase.co` are both refused. Discovery itself is
  pure text and sends nothing: the whole consent model rests on it being free.
- One row, named columns only, `select=*` refused outright, no pagination ever
  requested, and the result carries a **count and no values**. Embedded
  resources, aliases, casts and function calls are refused for the same reason —
  each reaches past the columns an operator agreed to.
- **A real bug the sabotage pass found:** the relation guard refused any name
  beginning `rpc`, which was wrong in both directions. `rpc/do_thing` was already
  excluded because a table name cannot contain a slash, and a table legitimately
  called `rpc_helpers` was being refused for its prefix. Excluding by shape
  rather than by prefix is the point, and there is now a fixture asserting
  `rpc_helpers`, `rpcs` and `auth_events` are read as the ordinary table names
  they are.
- Service description reads the project's OpenAPI document under its **own**
  grant and its own operation, returns relation names only — no column names, no
  types, no values — and reduces coverage to `partial` when unavailable rather
  than inventing a list. A probe grant is not a description grant.
- Added `src/exposure-narration.js` and `docs/reference/exposure-findings.md`:
  saying what a finding means, in words, without a model. A stored finding is a
  rule name, a path, a line and four version numbers — enough to act on if you
  already know what `contextual-provider-secret` implies, and the person who
  most needs to act is the one least likely to know.
- **It is a lookup table, not a generator.** A generator would be shorter and
  would drift: the same finding would be worded differently between runs, a
  reader comparing two scans could not tell whether the wording or the world had
  changed, and nobody could review sentences nobody can enumerate. The test
  asserts one entry per rule, no orphan entries for rules that do not exist, and
  that narration is a pure function of the record — no clock, no randomness, no
  environment.
- The consequence comes first, in the reader's terms. "A GitHub personal access
  token" is what it is; "anyone who has this can act as the account that issued
  it" is what it means, and only the second tells somebody whether to stop what
  they are doing. Every entry also says what to do, and says that revoking is
  what ends an exposure because the credential stays in the repository history.
- No narration carries the credential, any prefix of it, or the fingerprint —
  a finding should be safe to paste into a ticket and show on a screen in an
  open-plan office. The one path by which a secret could reach a sentence is a
  **file whose name is itself credential-shaped**, and that is handled rather
  than reasoned about: such a name is described instead of quoted, while the
  directory is still shown so the file can be found.
- The reference document is registered in the manifest under the `current`
  lifecycle, and it is checked against the code rather than trusted. Its
  disposition and verification tables must have one row per value the code
  defines — checked at row level, because every disposition is also named in the
  summary table at the top and a word-level check passes while the row
  explaining it has been deleted. Four sentences it must never contain are
  asserted absent by pattern.
- Twenty-three sabotages, twenty-three failures across both modules and the
  document, after four survivors were corrected: two test helpers that defeated
  their own assertions with `||` defaults, a leak check aimed at column names
  rather than row values, and the `rpc` prefix bug above.

### Bounded, Restart-Safe Repository Scanning

- Added `src/exposure-reader.js` and `src/exposure-worker.js`: reading a
  repository without having a copy of it, and running that read on one free web
  service without keeping anything.
- **Every ordinary way to read a Git repository runs code.** `git clone` runs
  hooks and clean/smudge filters, a checkout turns LFS pointers into network
  fetches, a submodule is a second repository under somebody else's control, and
  installing dependencies to inspect them is running the thing you were trying
  to inspect. So this reads the provider's tree and blob APIs and nothing else —
  no subprocess, no working directory, no clone to clean up. Tests assert the
  source contains no `child_process`, no `fs`, no `spawn`, no `exec`, no
  `mkdtemp` and no bare `fetch`, with comments stripped first so the sentence
  explaining why `git clone` is unavailable does not trip the check on itself.
- Not writing anything down is also what makes recovery work. A `finally` block
  cannot run after SIGKILL, so a design whose recovery needs a disk is a design
  whose recovery does not work. There is no cursor either: a restarted scan asks
  the provider again at the same immutable commit, and what is in the database
  is all there is.
- **A Git tree is not a list of files**, and each kind is a decision this reader
  makes explicitly: a directory, a symlink whose blob content is a path, a
  submodule gitlink, a blob larger than this server will hold, a path that is
  absolute or contains a traversal or a newline or `.git` at any level, a
  malformed object id, an entry with no size. Twenty-two classification cases,
  plus five paths that merely look alarming (`dot.git.js`, `a/..b/c.js`,
  `src/.env.example`) and are correctly read as ordinary.
- Binary blobs are skipped, not scanned: running text rules over arbitrary bytes
  produces matches that are not credentials, and a reader shown one stops
  trusting the rest. NUL bytes, invalid UTF-8 and a lone surrogate all count.
  An **LFS pointer** is recognised and the object behind it is never fetched —
  that fetch is exactly the smudge a clone would have done.
- The declared size is the provider's claim; the bytes are the fact. A response
  that decodes to more than the ceiling is over the ceiling whatever its `size`
  field said.
- **A 401 stops the scan; a 403, 404 or 500 skips one file.** The session being
  gone means every remaining read would fail identically, and the scan stops
  holding the credential rather than keeping it to retry with. A single
  unreadable file must not end a scan of ten thousand.
- An unreadable tree is an error, never an empty repository. Returning zero
  entries there would produce a scan that completed, found nothing, and told
  somebody their repository was clean.
- There is a reader for GitHub and for nothing else. A guessed tree API returns
  nothing and looks successful, which for a security feature is worse than
  refusing — so `gitlab`, `gitea` and anything unknown are refused by code, and
  the capability registry says so with that reason rather than the generic one.
- **One commit, never a ref.** The worker reads the commit the scan row carries
  and never the ref name; a branch that moves between the tree read and the blob
  reads would otherwise produce a finding set assembled from two trees, with
  locations that never existed together. A row carrying a ref, a short sha or
  nothing is refused rather than read at "the current tip", which would be
  inventing consent for a tree nobody authorised. A full object id in upper case
  is normalised, and that is asserted too, because "normalise" and "accept
  whatever arrives" look identical from outside.
- **Every ceiling produces visibly partial coverage.** Files, bytes, wall clock,
  a truncated tree, and any file the reader declined — all of them mean
  `partial` with the reason named. Silently stopping at a limit and reporting
  success is the worst thing this feature could do: it tells somebody their
  repository is clean because the scan gave up. The budget floors are 1 rather
  than a comfortable minimum, because silently raising a configured ceiling
  produces a scan that read more than it was told to and nobody reading the
  configuration would know.
- **Cancellation is the lease renewal**, which is already periodic and already
  returns false exactly when the scan is no longer running-and-ours — cancelled
  by its owner, or reclaimed because this worker was thought dead. One mechanism
  for both means neither is the one nobody wired up, and a lost claim stops the
  scan mid-file rather than between jobs. A worker that lost its claim
  deliberately does not finalise: the owner already did, or somebody else holds
  it now.
- The loop yields to the event loop between files, and the test proves it with a
  timer that must tick *during* the scan. This process also answers HTTP, and a
  loop that reads two thousand blobs without yielding stops answering requests
  for as long as it runs.
- **Killed, not thrown.** The recovery test stops the first worker between a
  write and a finalise — no finalise, no `finally`, nothing — then has a second
  worker reclaim the same scan through the store's expired-lease path and read
  the same immutable commit again.
- A background job holds no credential and cannot verify anything. The session
  is resolved at execution from a live signed-in session belonging to the actor
  who asked, so a disconnect or a revocation simply stops the next read instead
  of leaving a copied token in a job row. Verifying a credential needs a
  per-candidate signed authorization only a reader can give, so the worker
  cannot reach the verifier at all — asserted by requiring its source not to
  mention it.
- Added a third guard to the transport: **a credential must never appear in a
  URL, on any profile.** The verification profile's query-string ban covers the
  profile whose whole request is sensitive; this covers the mistake it cannot
  reach, a call site on a profile that legitimately carries both a credential
  and a query string — a provider read, which sends the reader's own session
  token — interpolating the token into the address. A URL survives into access
  logs, referrer headers and every proxy in between. The floor on length keeps
  it from refusing every URL containing a short header value.
- `exposure.scan` is declared in the capability registry as `Unavailable` for
  all three providers, and **the worker starts only when the document says
  otherwise**. That is the wire being correct rather than missing: a poller
  asking for work no route can create would spend a query every fifteen seconds
  of a free service's budget for nothing. An entry that reports Unavailable is
  still an entry — the registry's default for an unknown feature is also
  Unavailable, so a feature nobody declared and a feature declared not-ready are
  otherwise indistinguishable, and one of them is a typo.
- Added the `authorization-revoked` skipped reason, distinct from a transport
  refusal because retrying will not help: somebody disconnected the provider.
- Twenty-nine sabotages, twenty-nine failures, across the reader, the worker,
  the capability document and the server wiring. Two survivors were corrected
  fixtures rather than code: a byte budget below the clamp floor, and an
  expectation that an upper-case object id should be refused when normalising it
  is right.

### Exposure Storage

- Added `db/migrations/022_exposure_scans.sql`, `src/exposure-store.js` and two
  gates. One rule decides the whole shape: the server stores what it **learned
  about** a repository and never any part of the repository itself. No file
  contents, no source excerpt, no redacted line, no probe response, no provider
  credential, no session.
- **The privacy claim is the schema's, not a serializer's.** A serializer is a
  promise in application code and the next person to add a column will not read
  it. So the locations of a credential inside a file are stored as
  `integer[]` — a caller who tried to keep a source line alongside a finding
  would be writing text into an integer column, and PostgreSQL refuses before
  any application logic is consulted. Fingerprints, identity keys, commits and
  subject digests are constrained to fixed-length hex. Every text column is
  length-bounded or shape-constrained; no `bytea` and no `jsonb` column exists
  at all. The absence of a column named `secret` proves nothing, and the
  contract test says so in as many words.
- The placeholder column is matched against `^<[a-z-]+ #[0-9]+>$`. A partial
  redaction — the usual instinct — publishes the prefix of a token, which is the
  part identifying the provider and often the account, so that mistake is a
  failed insert. The store refuses it earlier with a message that says why.
- Idempotency and execution ownership are both the database's. Repeating an
  idempotency key returns the same scan (proved with ten simultaneous requests
  resolving to one row), and a partial unique index allows exactly one live scan
  per repository. One `ON CONFLICT DO NOTHING` without a target settles both,
  which is what makes the two outcomes distinguishable afterwards: no row with a
  matching key is a replay, no row without one is a conflicting live scan.
  Naming a constraint in the conflict clause would have made the other case an
  exception instead of an answer.
- Work is claimed with a **fresh fencing token per claim**, so a worker that
  stalled through its lease and woke up finalising a job somebody else now owns
  matches zero rows. An expired lease is reclaimable, which makes a killed
  worker's job recoverable with no heartbeat to trust and no `finally` block to
  hope ran. Both are tested against a real server, including the reclaim
  fencing the original holder out.
- **What makes two workers unable to claim one scan is the predicate, not
  `SKIP LOCKED`** — and that is in the code comment because sabotaging the
  obvious candidate did not break the test. Under READ COMMITTED a second
  claimer that blocks on the row re-evaluates the qualifying conditions when the
  first commits, and by then the scan is running with a live lease. `SKIP
  LOCKED` only decides whether that claimer waits to be told no.
- Observations are append-only: written once, `ON CONFLICT DO NOTHING` so a
  retry is free, and the contract test asserts the store contains no `UPDATE` or
  `DELETE` against that table at all. Retention deletes expired **scans**, whose
  observations cascade, and leaves the findings — so what was seen where ages
  out while the fact that a credential was ever exposed does not.
- **Nothing concludes a credential is gone without the evidence.**
  `concludeRemovedFromTree` refuses, with a reason, when the scan was canceled,
  failed, truncated, finished with partial coverage, has no recorded
  predecessor, is compared against a different ref, or ran under different rule,
  engine, key or config versions. That last one is the quiet catastrophe it
  exists to prevent: rotate the fingerprint key and every fingerprint changes at
  once, so every previous finding is missing from the new scan for a reason that
  has nothing to do with the repository — and a naive diff would mark the entire
  backlog resolved. Seven refusal cases, each asserting its own reason and that
  every finding was left exactly as it was.
- **And even when it concludes, the word is not "resolved".** A credential
  absent from HEAD is still in the repository's history, reachable by anyone
  with a clone. The disposition is `removed-from-tree` and it says that much and
  no more. `credential-rejected` — the issuing provider saying the credential no
  longer works — is the only disposition that means the exposure is over, and it
  does not overturn a person's `accepted-risk`. A credential that reappears in
  the tree goes back to `open`, because the removal claim was simply wrong.
- Only a person's decision names a person: a schema CHECK makes
  `disposition_by` present exactly when the disposition is `accepted-risk`, so a
  provider's refusal or a tree comparison cannot invent an approval.
- Every read carries the identity boundary **in the WHERE clause** rather than
  checking it afterwards. A scan id is a uuid somebody could hold without
  owning, and "fetch then compare" is one forgotten comparison away from a
  cross-tenant read. The contract test extracts every statement in the store,
  requires each one touching a scan or a finding to carry an identity, a claim
  token or one of four stated exceptions, and asserts the scan found statements
  at all.
- The tester purge was **extended, not duplicated**. Two deletes alongside the
  existing ones, by the same `identity_key` every other table here uses, rather
  than a second model of who owns what. Observations are deliberately not listed
  because they cascade, and both the contract test and the real-SQL purge
  regression assert that — a cascade is exactly the kind of thing that looks
  right in a migration and does not happen.
- **The store gate needs a real PostgreSQL server and refuses without one.**
  Nearly every property here belongs to the database rather than to JavaScript,
  and a fake that decides a conflict atomically does so because it was written
  to — so a store that read and then wrote would pass against the fake and race
  against a server. Added as `npm run test:exposure-store` with its own CI step
  against the same service the migration gate uses.
- The strong form of the leak check runs there too: every value in every column
  of all three tables, dumped via `to_jsonb`, searched for a synthetic
  credential and slices of it, with the number of cells examined asserted so a
  sweep over an empty database cannot pass. The array element types are checked
  against the live catalog rather than the migration text.
- All 22 migrations applied, verified and re-applied clean against PostgreSQL
  16, and the extended purge regression passed there. Twenty-two sabotages,
  twenty-two failures — after three that initially survived were traced to bad
  sabotages of my own (`&&` binds tighter than `||`, so disabling one clause of
  a four-clause guard leaves it firing) and one genuine gap: no test produced a
  scan that finished cleanly with partial coverage, which is the case the
  coverage check exists for.

### Stable Finding Identity

- Added `src/exposure-detection.js`, which finds **every** credential in a
  file rather than proving one exists. The release gate stops at the first match
  per rule per file — correct for a gate, since one is enough to fail a build,
  and wrong for a reader triaging an exposure. A scan reporting one token in a
  file holding four has told them the repository is clean three times over.
- The rules are imported, not restated, so there is one definition of what a
  credential looks like in this repository and a rule improved for the gate
  improves the scan. `test/secret-scanner.test.js` now carries compatibility
  coverage that the two never disagree about existence: for every finding the
  gate reports, the scanner must report the same rule with the same first line,
  and the file the gate leaves alone stays quiet in both.
- **The shared-regex-state test was wrong before it was right, and the reason is
  worth recording.** A global expression carries `lastIndex` between calls, so
  sharing a compiled rule across files skips the second file's beginning. But an
  `exec` loop that runs to completion resets `lastIndex` on the way out — so the
  obvious two-file check passes whether the rules are shared or not, and it did.
  The path that actually leaves stale state is the match ceiling, which exits
  the loop early. The test now scans a file that hits the ceiling and then a
  small file whose only credential is on line one, and it fails when rules are
  shared.
- A bare `\r` is a line ending. Counting only `\n` puts every credential in a
  legacy Mac-encoded file on line 1, which sends a reader to the wrong place in
  a file they may not be able to open. CRLF and LF produce identical locations.
- Every dimension is bounded — bytes read, matches walked, candidates kept,
  locations per candidate — and a result that hit a cap says `truncated`. The
  occurrence **count** is not capped with the occurrence **list**: "found 400
  times, here are the first 20" is useful and "found 20 times" is wrong. A file
  past the size ceiling reports `scanned: false` rather than an empty candidate
  list, because an empty list reads as an all-clear.
- A placeholder is a generated label (`<github-token #1>`), never a redacted
  prefix. Showing the first characters of a token is the usual instinct and it
  publishes the part identifying the provider and often the account — most of
  what the leak was worth. A test asserts no placeholder contains any prefix of
  any credential in the file, at every length from 4 to 12.
- Added `src/exposure-findings.js`: a **keyed** fingerprint over the scope, the
  exact Git path, the rule and the credential bytes, with the key, rules and
  engine versions all part of the message and recorded on the finding. Keyed
  rather than hashed because the population of a provider's token format is
  small enough to walk offline, so an unkeyed digest published on a finding is
  the credential for anyone with hardware to spend.
- Nothing in identity is folded. `README` and `readme` are two entries in a Git
  tree even where a filesystem disagrees, and a name written with a combining
  accent is a different name from the same name composed — so two distinct paths
  never collapse into one finding. A test asserts the module source contains no
  `normalize`, `toLowerCase` or `toUpperCase` at all.
- A line number is a location, not an identity: adding imports above a
  credential changes its occurrences and not its fingerprint. Two credentials
  sharing a 30-character prefix are two findings. The same credential in two
  repositories is two findings, neither reachable from the other's record.
- **Reconciliation refuses rather than diffs across a version change.** Rotate
  the fingerprint key or edit a rule and every fingerprint changes at once; an
  ordinary diff then shows every previous finding resolved and every current one
  new, which reads to a human as "everything was fixed". `reconcileFindings`
  returns `comparable: false` with a reason and reports nothing resolved. A
  previous set written under two key versions is refused for the same reason —
  picking the majority would silently resolve the minority.
- The credential travels on a probe guarded by **two independent mechanisms**,
  and the distinction is load-bearing rather than belt-and-braces. The private
  field covers the accidents that enumerate — a spread while building a record,
  an `Object.values` in a serializer — which never consult `toJSON` at all. The
  `toJSON`, `toString` and inspect hooks cover the accidents that stringify, and
  they say `[redacted]` rather than rendering an empty object: `CandidateSecret {}`
  in a log leaves a reader unable to tell whether the value was absent, empty or
  withheld. Both are sabotage-verified, and `Symbol.toPrimitive` was **removed**
  once no test could distinguish its presence from `toString` alone.
- `revealForVerification` is the single deliberate exit, and it refuses a
  fabricated probe. That guard is what keeps the wrapper from becoming optional:
  a refactor that started passing plain objects through would drop every
  protection above without changing a single leakage assertion, because a plain
  string secret has nothing to leak *from*. It hands the verifier a candidate
  the verifier's own classifier accepts, so there is no translation layer
  between the two tasks.
- Nothing here claims a JavaScript string can be wiped. It is immutable and the
  engine copies it at will, so the stated claim is the weaker true one: as few
  copies as possible, held as briefly as possible, and never stored.
- Added the `EXPOSURE_FINDING_FINGERPRINT` key purpose.
- Twenty-two sabotages. Four initially survived and all four were defects in the
  tests rather than the code: the shared-regex premise above, two
  separator-collision fixtures that shifted a boundary instead of crossing one,
  and an assertion that a private field was unreadable when it was already
  unreadable by construction. Each is now written to fail for the stated reason.

### Credential Liveness Verification

- Added `src/credential-verification.js`: asking the provider that issued a
  discovered credential whether it is still live. The scanner already finds
  credentials; what it could not say is whether the one it found still works,
  and that is the difference between a finding to triage and a finding to act
  on this hour. Only the issuing provider knows, so the only way to find out is
  to use the credential — which is why almost all of this module is about not
  doing that.
- **A repository read is not permission to use what is inside it.** A probe
  requires a separate signed authorization bound to the actor, the repository,
  the commit, the exact candidate fingerprint, the adapter and the target,
  valid for at most ten minutes. Twelve refusal cases are tested and every one
  of them makes **zero** network calls: no authorization, an empty one, a forged
  signature, one signed under another key, an expired one, one issued in the
  future, one that outlives the ceiling, and one bound to another candidate,
  repository, commit, adapter, target or actor. The check runs before a socket
  exists, because a probe refused afterwards has already used the credential
  and no later verdict takes that back.
- The answer is three-state and deliberately asymmetric. `verified` means an
  identity endpoint confirmed it. `rejected` means a documented, unambiguous
  refusal. Everything else is `unverifiable` — because "we could not tell" and
  "it is harmless" are different sentences and only one of them is true.
- GitHub uses `/user`, not `/rate_limit`. The rate limit endpoint answers 200 to
  an unauthenticated caller, so a 200 there proves nothing at all; `/user`
  requires a user credential and returns the user it belongs to. A 200 whose
  body is not an identity — no login, a numeric login, a missing id, unparseable
  — is `malformed-identity-response`, not a pass.
- A GitHub 403 is never read as a refusal. It is primary throttling, secondary
  throttling, or an organisation policy blocking this token from this resource,
  and all three describe a credential that works. The reason and a **bounded**
  retry window are preserved; a `Retry-After` of eleven days is clamped to an
  hour, because that header is the provider's opinion and not our scheduler.
- Slack's `invalid_auth` is reported as ambiguous, which is the point of having
  the adapter. Slack returns it both for a revoked token and for a live token
  presented from an address the workspace restricts, so calling it revoked tells
  a reader the exposure is over while the credential still works. `token_revoked`,
  `token_expired`, `account_inactive` and `invalid_token` are the unambiguous
  ones; `ekm_access_denied` is policy; `ratelimited` is throttling; anything
  Slack adds later is `provider-unexpected-status` rather than a guess.
- **There is no AWS adapter, on purpose.** The rule finds an access key ID,
  which is a name and not a credential: signing needs the secret access key too,
  and a session token for a temporary one. So an access key ID is
  `incomplete-credential` and is never sent anywhere, and no combination of a
  found ID with a nearby-looking string is ever attempted — that would be
  guessing at somebody's account with their own data.
- Installation, refresh, deploy, runner, agent, app and session token classes
  are recognised and deliberately not probed: each authenticates against a
  different surface, and an unreviewed guess at the right endpoint is a verdict
  with no evidence behind it. Private keys, authenticated URLs and contextual
  secrets stay detected and unverifiable rather than being submitted to an
  unrelated authority.
- A run is bounded three ways: the same credential found in four files is one
  probe, a provider that says it is throttling is not asked again in that run,
  and a run asks at most fifty times however large the repository is. Throttling
  one provider does not stop another. Every request still gets a record — the
  bounds change what is asked, never what is accounted for.
- Nothing carries the credential back out. The module writes nothing at all, no
  transport error message reaches a record (it can quote the request it failed
  to send), and the probe target comes from the adapter's own constants so a
  candidate can never contribute an origin, a path or a query string. The leak
  sweep drives six probes whose fixtures echo the token back — in a 401 message,
  a 500 body, a Slack error object and a thrown transport error — then searches
  every record, error, stack and console write for the synthetic credential and
  for a twenty-character slice of it.
- The provider identity that comes back is recorded as a **keyed** digest under
  its own derived purpose, never the login. Two keys over the same subject
  disagree and no key produces no digest, which is what makes it a digest: a
  provider user id is a short integer, so an unkeyed hash of one is the id with
  extra steps.
- Going stale is not a verdict. An observation is good for a day and
  `verificationFreshness` reports `fresh` or `stale`; a `verified` record whose
  deadline has passed still records a credential seen live. Letting staleness
  read as `rejected` would resolve findings by waiting.
- Liveness is not severity: the record has no severity field and a test asserts
  its shape is closed, so a field added later has to be considered for leakage
  first. Records and runs are frozen — an attempt is history.
- Added the third transport profile Task 1 called for. `credential-verify` may
  POST, because which method a provider documents for its identity endpoint is
  that provider's decision and not this repository's, and it may not carry a
  query string **at all** — a query string is the part of a request that
  survives into an access log, a referrer header and every proxy in between, and
  this is the one profile whose request contains a secret. Tests assert the
  webhook profile does not acquire GET and a provider read does not acquire
  POST, so no profile borrows another's half.
- Added `EXPOSURE_VERIFICATION_AUTHORIZATION` and `EXPOSURE_VERIFICATION_SUBJECT`
  key purposes. They are separate from each other for the same reason every
  label in that file is separate: one is a MAC over a grant this server issued,
  the other a MAC over a value a provider told us.
- Eighteen sabotages, eighteen failures. The one that initially passed is
  recorded here because it was a real gap: replacing the keyed subject digest
  with an unkeyed hash was invisible to the first version of the test, which
  only matched a hex shape. The test now compares digests under two keys.

### Guarded Outbound Transport

- Added `src/guarded-fetch.js`: one outbound path for everything this server
  reaches on the public internet. The webhook worker already resolved a
  hostname, validated every answer against a public-address policy, and pinned
  the socket to the address it had checked so a second DNS answer could not
  move it. That part worked and is unchanged. What it lacked, and what an
  exposure scan needs before it sends a discovered credential anywhere, is a
  **total deadline**, a **bound on the response it reads**, and a notion of a
  caller other than a signed POST.
- Two profiles, and the point of the extraction is that the second cannot widen
  the first. `signed-webhook` is POST-only, sends no query string and reads no
  response body; `provider-read` allows GET and HEAD, a query string, and a
  bounded body. A profile is not a suggestion: the method, the query string and
  whether a body is read are all decided by the profile, so a scan cannot reach
  the webhook's policy and the webhook cannot start reading response bodies.
- The deadline is total, which a socket timeout is not: a response that delivers
  one byte inside every timeout window never times out and holds a connection
  for as long as it likes. `guardedFetch` abandons the request on its own clock
  regardless of how the bytes are paced.
- The deadline timer is deliberately **not** unref'd, and that is the bug this
  work found in its own first draft. An unreferenced timer lets Node exit while
  a request is still in flight, so the deadline never fires and nothing learns
  the request was abandoned — which showed up as a test suite leaving with a
  success code having proved nothing. The test's watchdog is not unref'd for the
  same reason: a hang is the one failure mode that looks like nothing happened.
- No message this module raises is built from caller input. A verification probe
  sends a discovered credential in a header, so an error that quotes what it was
  given is an error that writes a secret into a log. The underlying failure
  contributes its code; the message is fixed text. A test asserts no credential
  and no `Bearer` appears in the message, the stack, or the JSON form.
- Compression is refused rather than bounded on the profiles that read a body:
  `accept-encoding` is never sent, and a `content-encoding` that arrives anyway
  is refused by code. A bound on decompressed bytes is a bound you have to
  decompress to enforce, which is the wrong side of the decision.
- Repointed `sendPinnedHttpsWebhook` at the shared transport with its recorded
  error vocabulary preserved, and made the translation **total rather than
  defaulted**. `terminal` is decided from the code this file records, so a
  translation that goes missing is not cosmetic — a permanently misconfigured
  destination would be written down as a generic transport error and retried to
  the attempt ceiling instead of dead-lettered once. The transport now publishes
  its codes, the worker has a line for every one of them, and two tests check
  that both ways: a dropped line fails, and so does a translation that invents a
  code nothing reading delivery attempts has ever seen.
- The worker hands its already-validated addresses to the transport instead of
  letting it resolve again. A second lookup is a second chance for the name to
  answer differently, which is precisely the window pinning exists to close.
  Passed-in addresses are still validated.
- Added `test/guarded-fetch.test.js`: URL policy for both profiles, 21 private
  and reserved addresses including `169.254.169.254`, `100.64.0.1` and
  `::ffff:127.0.0.1`, a mixed answer set refused whole, the pin and the SNI name
  held apart, a redirect returned rather than followed, the response bound, the
  encoding refusal, the total deadline, and a refused address never reaching a
  socket. Every guard was checked by breaking the module and watching the test
  fail: eight sabotages, eight failures.
- Brought `src/guarded-fetch.js`, `src/rate-limit-store.js` and — with the first,
  since an import cannot be excluded — `src/governance-delivery.js` into the
  type-checked set, which needed two real annotations rather than a loosened
  flag: a CSV column pair that inference widened until its reader stopped being
  callable, and two store methods whose destructured options the checker could
  only see through their defaults.

### Uploads and the Neural graph

- Fixed a zip of more than a hundred files failing after all the work rather
  than before it. The browser accepted up to 500 extracted files and queued them
  as one batch; the server commits at most 100 operations at once, so every blob
  uploaded first and the commit was refused at the end. The queue is now planned
  before anything leaves the browser: a queue that fits is one commit and says
  so, a queue that does not is offered as the several atomic commits it really
  takes, and neither is started without the choice being made. A run that stops
  part-way reports which parts landed, because those commits are on the branch
  whatever happens next.
- Added `public/upload-planning.js` with the browser's copy of the batch limit,
  held equal to the server's `file.batch` contract by a test that also asserts
  the server refuses one operation beyond it — a number that merely matches
  another number is not a limit.
- The zip error no longer calls 500 the batch limit; 500 is what can be
  extracted at once.
- Verified that zip and folder uploads keep their structure: nested paths are
  normalised by the archive guard, backslashes from a Windows zip included, and
  land at the same relative path under the destination folder.
- Added an enlarge control to the Neural graph. The stage shares a row with a
  rail and an inspector, and is a few hundred pixels tall on a phone, so a graph
  of any size was read through a letterbox — 635×694 on a desktop and 370×426 on
  a phone, now the whole viewport in both. Expansion is CSS rather than the
  Fullscreen API because element fullscreen does not exist on iOS Safari. The
  shell steps aside while expanded, which is both the focused mode this wants
  and the only reliable way to do it: the bottom navigation painted over the
  stage regardless of stacking order, and raising the stage to `z-index: 999`
  did not change which element won the hit test.
- The filter checkbox is now built from the supplied reference rather than
  reinterpreted from it: a transparent glass body whose colour is entirely inset
  shadow forming a lit rim, a white shape behind it that morphs from a rounded
  square to a narrow bar, the sparkle highlight and the cast shadow. Everything
  in the reference is expressed in em, so one font-size scales the whole control
  to the 24px pointer target WCAG 2.5.8 asks for.
- One deviation, stated rather than hidden: the reference's rim colours clear
  3:1 against a dark panel and, for red, against a light one — 3.69 and 5.00 —
  but its green measures 1.83 against this app's near-white light theme. That
  single lightness drops from 45% to 34% in the light theme and nothing else
  changes. Removing that one line fails the guard by name.
- The signal filters are one control again, not three. Colouring each checkbox
  by its severity made three rows read as three different kinds of control when
  the only thing varying between them is on or off; the label and the key dot
  beside it already say which signal a row is about. One design now — a hollow
  ring when muted, a filled accent orb when live — and the severity dot is back
  beside each label, keyed to the colour the graph draws that signal in. It was
  removed in the first attempt at this, which was never something that had been
  asked for.
- Rebuilt the signal filter controls twice. The first attempt kept the sphere
  soft and low-contrast, which vanished at 24px and left the muted state as a
  muddy blob; rendering it beside the reference at matched size made that
  obvious in a way looking at it alone had not. The shipped control is a hollow
  ring in the signal's colour when muted and a filled, rim-lit orb when live —
  a silhouette difference that survives the size the control is actually used
  at.
- Fixed the muted ring failing WCAG 1.4.11. The ring is the control's visible
  boundary, so it owes 3:1 against its panel, and at the opacity it started on
  it gave 2.65, 4.01 and 4.59 in the dark theme and 2.27, 1.58 and 1.45 in the
  light one. The accessibility audit reported zero findings throughout: axe has
  no way to know a CSS ring is what marks a control. Rings are full strength
  now, with amber and cyan darkened for the light theme, and a browser test
  measures the composited colour against the painted panel in both themes.
- Rebuilt the signal filter controls. The severity swatch and the checkbox were
  two objects saying related things — a 7px dot for which signal this is, and a
  stock checkbox for whether it is on — so they are one object now: an orb in
  the signal's own colour that lights when the filter is live. A native checkbox
  at 24px is a blunt square whatever `accent-color` it is given, so the control
  is rebuilt rather than tinted. State never rests on colour alone: the centre
  mark changes shape as well as brightness, a dot while the signal is live and a
  dash once it is muted. The 24px pointer target and the focus ring both
  survive, which the accessibility audit and a browser guard now hold.
- The enlarged graph keeps the controls that decide what it shows. The modes,
  filters and response controls live in a rail beside the stage, and enlarging
  covered it, so changing intelligence mode meant collapsing, changing and
  enlarging again — three steps to do the thing the enlarged view exists for.
  The rail is now moved into the stage rather than copied into it: one set of
  controls, one set of listeners, nothing to drift. A panel control shows and
  hides it, open by default where there is room for both and closed on a phone
  where there is not, and Escape backs out one step at a time.
- Docked, the rail is a tall panel rather than the cramped strip it is above the
  graph on a phone, so it stops dropping things there: the modes get one column
  and their full labels back, and the signal filters appear, which a phone
  otherwise never gets at all.
- Fixed two of the graph's tool buttons drawing nothing in dark mode. Nothing
  styled the icons inside `.neural-tool`, so a bare `<svg><path>` fell back to
  the SVG default of a black fill and no stroke: invisible against the dark
  button, and a filled smudge instead of an outline against the light one. It
  read as a dark-mode bug because that is where it disappears, but both themes
  were wrong. Tool icons are now stroked in the button's own colour, and the one
  solid icon keeps its fill through a class the pause control also writes into
  the markup it rebuilds.
- Centred the tool icons. The buttons never centred their contents, so every
  icon sat on the text baseline 1.5px above the middle of its own button and the
  single text glyph among them centred differently again. All five now measure
  zero offset in both themes.
- Gave the enlarge control its own icon. It had been drawn as outward corner
  brackets, which is what the fit control beside it already used.
- Fixed the repository, snapshot, safety and scan nodes rendering the word
  "undefined" in the middle of the node. Those four were moved from a typed
  character to a drawn mark, and the node builder was left copying only the
  character, so they reached the canvas with neither and `fillText(undefined)`
  painted the word — on the repository itself, the largest node on screen. The
  builder now carries the mark, an absent glyph is never drawn, and a guard
  holds both halves.

### Safe Passage

- Added a `protected-paths-review` template, "Protected sensitive paths (review
  required)", beside the deny posture. The same patterns, held for review on the
  repository's default branch rather than refused everywhere, which is what
  leaves a route to a pull request open. A protected-path declaration can now
  name the branch it applies to, and the expansion states that scope as a limit:
  the same change on another branch is not gated, and that is the point rather
  than an oversight.
- The review template also holds `pull.merge` for approval. Without it the route
  out of a refusal would end at a pull request the same person could merge,
  which would make "needs approval" mean "open a pull request and merge it
  yourself". The guard asserts the merge is gated, and removing that rule fails
  it.
- Where the default branch cannot be resolved, the review template generates no
  path rules and reports `default-branch-unresolved` rather than falling back to
  an unscoped requirement. An unscoped requirement would read as stronger
  protection while quietly removing the route to review.

- A write refused because it needs approval now carries the route to approval
  instead of ending at a dead end. The gateway is the only place still holding
  the whole attempt when it refuses, so it is the only place that can hand back
  a branch, a commit and a pull request into the branch that refused the change.
  The cost of a refusal — reconstructing the compliant route by hand — is why
  enforcement gets configured and never switched on.
- A route is offered only after every step of it has been put to the same active
  policy set that refused the original, and only when the policy allows all
  three. Effective effect is checked alongside enforcement outcome, so a step is
  permitted because policy permits it rather than because enforcement happens to
  be off. A `deny` has no compliant route by definition and is never given one:
  under a blanket deny the branch write is refused too, which the guard asserts.
- Added `GovernanceStore.resolveActivePolicySetInScope`, a read-only resolver.
  Asking the runtime evaluator whether a route is permitted would append a
  decision to the hash-chained ledger for a mutation nobody performed, so the
  policy set is read in a read-only transaction and judged by the pure
  evaluator. The contract guard slices that method out of the source and asserts
  it contains no insert, update, delete, advisory lock or decision identifier.
- The offer commits to the exact bytes by hash and carries none of them:
  content in an error response is content in a log. The branch is derived from
  the base branch, the path and that hash, so the same change refused twice is
  offered the same branch rather than scattering new ones.
- Taking the route uses the ordinary governed endpoints — branch create, file
  write, pull create — rather than a new privileged path, because the safest
  version of "never a bypass" is not adding a door at all. It is offered, never
  taken automatically, and the editor is left untouched afterwards: the change
  is on another branch, and marking the file clean here would be a comfortable
  lie.
- A step that cannot be evaluated is reported as unevaluated rather than as
  refused. Both mean no route, but only one is a policy decision, and telling an
  operator their policy refused something it never saw sends them looking for a
  rule that does not exist.

### Protected Paths

- Fixed the coverage of path-scoped policy rules. A rule reaches only the paths
  a mutation reports about itself, and three actions reported one:
  `file.rename` reported `from` and `to`, `directory.move` the same,
  `commit.restore-paths` a prefix, and `file.batch` reported item counts and
  hashes but no paths at all, though `normalizeFileBatch` had the whole list in
  hand at that moment. A rule protecting `.github/workflows/**` therefore
  stopped a write and a delete and let the same file be renamed away, moved
  with its directory, or changed inside a batch — and the gateway then recorded
  an allow, correctly, for a mutation the operator believed was blocked.
- Added `src/protected-paths.js`. Every content-changing action now reports the
  complete set of paths it touches together with how completely it knows them:
  `exact` for a set that is all of them, `subtree` for a root whose members are
  not knowable when the gateway decides, and `unbounded` for `commit.revert`,
  `commit.restore` and `branch.reset`, which can rewrite anything and so
  describe themselves as such rather than claiming a narrow set. A path that
  cannot be normalised stops the set claiming to be exact instead of being
  dropped from it, and a set too large for the governance envelope is refused
  with `MUTATION_PATH_SET_TOO_LARGE` rather than trimmed to fit.
- Added a `protected-paths` policy template, "Protected sensitive paths",
  beside the existing baselines. One declared pattern expands deterministically
  into a rule for every action that can change a path, including the
  directories that hold it — a file under `.github/workflows` travels with a
  move of `.github`, so protecting the file means covering its ancestors too.
  The expansion reports what it could not narrow rather than leaving it to be
  discovered, and the generated document states that it records and does not
  block until the policy is activated in warn or block mode.
- The generated-baseline dialog now shows the policy's own description as
  prose above the JSON, with its rule count and enforcement mode. A baseline
  can run to hundreds of rules, and the sentence that matters most should not
  have to be found inside them.

### Interface Correctness and Configuration Discoverability

- Fixed a defect that emptied the workbench from a link. `switchTab` marks the
  chosen tab by toggling `active` against every tab and pane, so a name matching
  no tab did not select nothing, it deselected everything. Deep links carry that
  name straight from the URL, and `/files` — the route form this project's own
  browser tests used to enter the workbench — is one of those names, so ten
  tests had been asserting around an empty screen. Both halves are guarded.
- Replaced the workbench tab strip's horizontal scroll with a wrap. Ten
  destinations wanted 944px in an 835px box, leaving Governance showing 17px of
  its 120 underneath the 18px fade meant to advertise it; the earlier edge fade
  worked as a mechanism and did not solve the problem. The guard now asserts the
  outcome — every tab inside the strip — rather than the apparatus.
- Put the trust summary behind a disclosure below 900px. Five fields of prose
  drew 393px of an 820px screen and pushed the editor's empty state under the
  bottom navigation. The rollup keeps every evidence state on screen, counted
  and named for the weakest present; only the prose costs a tap.
- Made an empty repository stop instructing the reader to pick a file from a
  tree that has none.
- Replaced typed Unicode glyphs with drawn marks across the file tree, the five
  evidence states, six empty states, the five intelligence modes and the
  governance state orbs. A file in the tree had been U+00B7 — a period — at 15px
  in the muted colour. The evidence states became one family of circles rather
  than five unrelated shapes, which also freed the shield for Governance alone.
- Rebuilt the Emergency Shield control on the danger palette. It ran a gradient
  from rose to brand violet, the only one in the product crossing hues, and its
  rose was the literal dark-theme value, so in light mode this one control
  painted from the wrong palette.

### Accessibility Conformance

- Added `scripts/accessibility-audit.js` (`npm run a11y:audit`), which walks
  both themes, both viewports and all ten workbench destinations, keeps findings
  at every impact, and checks pointer target size, focus visibility and reflow.
  The regression suite checks seven points on the golden path at critical and
  serious impact in one theme; Neural, Governance and every destination past
  Editor had never been scanned.
- Fixed what it found: the neural signal filters were 15px targets 14px apart,
  too small for WCAG 2.5.8 and too close for its spacing exception; the replay
  slider input was four pixels tall and eight hundred wide; `.check` boxes were
  18px; and the intelligence-mode list was 774px of destinations inside a 270px
  sideways scroller. Governance did not fit a 320px screen once it had to show
  an error, because `.gov-shell` is a grid whose items keep `min-width:auto` and
  the message carries an unbreakable URL.
- The floating action retracts while the reader moves down the page and returns
  on the way up, near the top, while its menu is open, and on focus. The focus
  restore is in CSS on `:focus-within` rather than a listener, because a control
  that can be focused while invisible is a keyboard trap.

### Configuration Discoverability and Maintenance Mode

- Added `src/config-registry.js` and `scripts/doctor.js` (`npm run doctor`).
  Discovering what a deployment needed meant starting it and reading whichever
  error came first; 112 environment variables across the server, the operator
  scripts and the release-authorization gate were named in no single place. The
  doctor calls the server's own configuration loaders rather than repeating
  their rules, and never prints a value.
- `test/config-registry.test.js` checks the registry against the source in both
  directions and against `render.yaml`, so an entry cannot outlive the code that
  read it and the blueprint cannot configure something nothing reads.
- Implemented `NV_MAINTENANCE_MODE`. The blueprint had set it and a contract
  test had asserted it since it was written, while no code read it — an operator
  flipping it during an incident would have had a documented switch, a passing
  test and a fully serving application. It closes the API with 503 and drains
  readiness while keeping the health check green, because a host recycles an
  instance that fails health.
- Corrected `NV_GIT_HOST_ALLOWLIST` in the registry and the doctor. It is
  checked when a server URL is connected, not at startup, and only for
  self-hosted Git servers; reporting it as a missing production requirement sent
  a reader hunting a value they did not need.

### Continuity State and Release-Identity Correctness

- Added a static identifier-resolution gate (`eslint.config.js`, `no-undef` only)
  that declares the real cross-script global surface of the no-bundler app shell,
  and made `npm run lint` blocking in both the CI and alpha.17 qualification
  workflows.
- Fixed an unresolved identifier in the notification-preferences dialog, where
  `escapeHtml` was called outside the closure that defines it; the four sibling
  governance dialogs already used the app-shell `esc` helper.
- Closed a unit-gate inventory gap: two test programs existed but were never
  executed by the gate chain. Added them (140 to 142 programs) and added a drift
  guard that fails when any discovered `test/*.test.js` is absent from the chain.
- Made the static-asset stamp injective by construction. Deriving it from the
  release-numeric prefix collapsed every 5.3.0 prerelease onto `530`, so a
  returning tester kept a stale service-worker shell cache against a freshly
  deployed server. The stamp now encodes the version's own UTF-8 bytes as
  fixed-width decimal groups and decodes back to the exact version.
- Replaced a hardcoded shell-cache name in the browser matrix and two static
  assertions that passed regardless of the asset stamp, because `express.static`
  ignores the query string.
- Replaced continuity schema 4 with schema 5, which separates shape validation
  from stored values so the record can move as gates advance. Schema 4 accepted
  exactly one frozen position and rejected every legitimate advance as malformed,
  which is why the generated documents kept asserting a state the project had
  already left. Commit identity became a role-tagged set, so one accepted tree
  can be proven through several transport-specific commits. Added ADR-083,
  superseding ADR-071.
- Bound generated gate prose to gate status. The evidence and restriction text in
  `PROJECT_STATE.md` and `CONTINUATION_PROMPT.md` was fixed, so a passed gate
  would have rendered beside prose insisting its evidence was still missing.
- Made the exported `publicAlphaPosition` validate the continuity record before
  returning a release position, so a caller outside the module cannot be told
  `GO` by a hand-built object that never satisfied the gate schema, the run-id
  contract, or the final-release ratchet.

### API Rate Limit Identity

- Fixed the `/api` rate limit counting nothing it could rely on. The bucket key
  was `(getCookie(req, 'nv_session') || req.ip || '').slice(0, 40)` — the
  session cookie as it arrived, which is text the caller controls. Nothing
  required it to unseal, so any value at all opened a fresh 300-request bucket
  and a caller that varied it per request was never limited. A regression test
  sent 301 requests under a cookie that changed each time and received no 429
  at all.
- The same key also reset itself for legitimate callers. `seal` is AES-256-GCM
  with a random 12-byte IV, and 40 base64url characters cover 30 bytes: the IV,
  the whole 16-byte authentication tag, and two bytes of ciphertext. Both of
  those fields are drawn fresh on every seal, so the key held essentially no
  session identity, and every time the server wrote a session back the caller
  returned to zero.
- Those forged keys accumulated in a map whose overflow path deletes
  oldest-first, so unauthenticated traffic could evict the counters of
  authenticated callers as a side effect.
- Added `src/rate-limit-identity.js`, which derives the bucket key from the
  unsealed session rather than the ciphertext. A caller cannot forge a sealed
  payload without `SESSION_SECRET`, so it cannot mint identities; the fields the
  derivation reads — `sid` when a database holds the session, the
  `sessionNonce` when the cookie carries it, the active account before a nonce
  exists — are the ones that survive a reseal. A request with no session, or one
  whose cookie does not unseal, is counted against its address.
- Keys are HMACs under a `RATE_LIMIT_IDENTITY` HKDF purpose, so the bucket map
  holds no session id, nonce or login, and identity parts are length-prefixed
  before hashing so a separator inside a field cannot produce another caller's
  key. The ceiling stays 300, the window stays the same strict minute, and the
  limiter keeps its per-session meaning rather than becoming per-address.
- The webhook limiter is unchanged: it already keys on `req.ip` behind
  `trust proxy`, which a caller cannot choose.

### Overview Card Arrival

- Fixed the overview's cards being read while they were still arriving.
  `nv-arrive` holds a card at opacity 0 with a 22px downward offset until its
  scroll range begins, and the range was written as `entry 5% entry 85%`. A
  percentage of `entry` is a percentage of the card's own travel, so a card only
  finished arriving once its top edge had climbed near the top of the screen.
  Measured on a 727px viewport: a card whose top sat three quarters of the way
  down was at **0.30 opacity with 17px of its offset still applied**, and at
  the middle of the screen it was at 0.48. That is the reading position — so
  the reader was shown a half-transparent card sitting under an empty band.
- Recent activity showed it worst because three things compound there. It is
  the last card, so a reader stops at it instead of scrolling past. Expanding
  its commits makes it taller than the screen, which stretches the distance the
  range is measured against. And expanding it mid-range re-measures that range
  underneath the reader, which is the layer that appeared at the top of the
  card.
- The range is now `entry 0px entry 200px`. Arrival is a fixed distance rather
  than a fraction of the card's travel, so it cannot be stretched by a card
  that outgrows the screen. Measured after the change: the same tall card is
  fully arrived by the time its top reaches three quarters of the way down,
  against 0.30 before.
- The entrance is kept, not removed: a card is still at 0.07 opacity as it
  appears at the bottom edge. `entry` is also kept rather than reverting to
  `cover`, so the last card on the page still reaches its end state instead of
  resting invisible under a gap — the regression this range was rewritten for
  the first time. All three properties are now pinned by
  `test/e2e/overview-card-arrival.spec.js`.
- A percentage range is declared ahead of the length one as a cascade fallback.
  Scroll-driven animations reached WebKit late, and an engine that supports
  `view()` but rejects a length offset would drop the declaration and fall back
  to the initial value — the full `cover` range, which is the behaviour being
  fixed here. The fallback lands such an engine on a range that finishes around
  two thirds of the way down the screen instead. Where both parse the length
  wins; verified in the browser, where `animation-range` computes to
  `entry 0px entry 200px`.

### Step-Up Replay Guard Contract

- Made the step-up replay guard implementable by something other than a `Map`.
  `consumePendingStepUp` rejected any store that was not one — `replayStore
  instanceof Map` — which is a decision about where the guard lives rather than
  what it has to do. A `Map` is per-process, so its guarantee that a grant is
  spent held only for the process that spent it; a second instance would have
  honoured the same grant again, and nothing durable could be passed in to fix
  that.
- Widening the type check alone would not have been enough, and this is the
  part that mattered. The old shape read the guard at the top and wrote it at
  the bottom with the validation in between, which is safe only while the read
  and the write cannot be interleaved — true of a `Map` in one process, false
  of anything asked over a connection. Two requests carrying one grant would
  both get past the read before either wrote, and both would be authorized.
- The guard is now one operation, `consumeOnce({ kind, key, expiresAt, now })`,
  which claims the grant and says whether this caller is the one that claimed
  it. There is no interval to interleave, and the store supplies the
  atomicity — a table does it with an insert whose conflict means "already
  used". A regression test races two consumers of one valid grant against a
  store that takes time to answer and asserts exactly one proceeds.
- Validation now precedes consumption, so a claim naming another action,
  another scope, or no grant at all never reaches the store. Spending a guard
  entry on such a claim would have let anyone who can reach the route burn a
  grant its owner was still entitled to use; a test asserts the store is not
  called at all in those cases.
- A store that cannot answer now denies and reports `STEP_UP_STORE_UNAVAILABLE`
  with a 503, rather than reporting a replay. They are different facts: one
  says try again, the other says this grant is finished, and telling a caller
  its valid grant was spent because a database blinked is a lie it cannot
  recover from. The pending grant survives the failure unspent.
- `consumePendingStepUp` is asynchronous as a result, and its one call site in
  `server.js` awaits it. An un-awaited call assigns a Promise, and a Promise is
  truthy — the sensitive action would run and the audit record reading
  `req.stepUp.action` would write undefined for every field, leaving no trace
  at runtime. `test/security-foundation-server.test.js` pins the `await` at the
  source, and that guard was verified to fail when the `await` is removed.
- The in-memory adapter keeps the semantics the `Map` always had, eviction
  included. A guard that must never be evicted belongs with the durable store,
  which is its own task.

### Durable Single-Use Guards

- Added `nv_single_use_guards` (migration `020`) and `src/single-use-store.js`,
  the durable half of the guard contract the previous change defined. It
  answers `consumeOnce` exactly as the in-memory adapter does and differs only
  in where the answer is kept, so a second process gets the same answer as the
  first.
- One statement decides. Not a `SELECT` and then an `INSERT` — those can be
  interleaved by anything crossing a connection, and two requests carrying one
  grant would both read "unspent" before either wrote. An insert whose conflict
  clause is itself conditional does the reading, deciding and writing in one
  round trip, and PostgreSQL serialises conflicting inserts on the primary key.
  A test asserts a claim is one statement, because that is the property a fake
  database cannot prove on its own: it decides atomically because a real server
  does, so a split implementation would still race correctly against the fake.
- The comparison uses the database's clock, not the caller's. Two instances
  with drifting clocks must not disagree about whether a grant is still alive,
  and the only clock they share is the one attached to the table. The boundary
  matches the in-memory adapter exactly — a record expiring at this instant
  still refuses — because a guard and its replacement disagreeing by one
  millisecond shows up only as an unreproducible replay.
- The table stores a digest, never the grant. A grant id, an OAuth state and a
  restore authorization are each a credential while they live, and a guard
  table is the wrong place to keep a copy of one. The digest is domain
  separated by kind, so one value arriving under two kinds cannot produce one
  key, and the column `CHECK` refuses anything that is not a SHA-256 digest —
  so a caller passing a raw grant fails the insert rather than storing it.
- There is no capacity ceiling, deliberately. The Map being replaced evicted
  its oldest entry once it held ten thousand, so a live grant could be
  forgotten under load and then replayed — a guard that fails open exactly when
  it is under the most pressure. Rows leave when they expire and at no other
  time; the sweep takes a bounded slice of expired rows only, and a test holds
  twenty thousand live guards and asserts the first still refuses.
- Step-up now uses the durable guard whenever `DATABASE_URL` is set, and the
  in-process Map only in the profile allowed to run without a database. Which
  one answers is decided by configuration, never by whether the database
  happens to be reachable: falling back on failure would be the worst of both,
  since every instance would answer "unspent" for a grant another had already
  spent, letting a replay through precisely during an outage. A test pins that
  no failure path reaches the Map.
- The GitHub App OAuth state guard moved onto the same contract. It carried the
  same check-then-set shape — `USED_GITHUB_APP_STATES.has(replayKey)` and then
  `.set(...)` — and the same per-process blindness, so an OAuth state consumed
  on one instance could be redeemed again on another. It is now one claim under
  its own guard kind, and `consumeGithubAppPending` is asynchronous with both
  callback routes awaiting it. An un-awaited claim there would have been a
  truthy Promise, and the callback would have gone on to exchange the code with
  GitHub having verified nothing; a test pins the `await` at the source and was
  checked by removing it.
- A store failure on that path reports `GITHUB_APP_STATE_UNAVAILABLE` with a
  503 rather than a replay, for the same reason as step-up: one is worth
  retrying and the other never is.
- Both guards and the security foundation now share one in-process adapter,
  `memorySingleUseStore`, so the meaning of a claim cannot drift between them.
  It evicts only after the claim it was asked for, so the key being claimed is
  never the one discarded — the previous GitHub App prune ran *before* its
  check, so a capacity eviction could free the very key about to be tested.
- **Fixed the recovery authorization not being single-use at all.** Its check
  and its record sat either side of `await preflightRestoreActions(...)`, a
  series of reads against the provider. Two requests carrying one authorization
  both passed the check while the first was still on the network, both recorded
  it, and both restored the refs. Unlike the other two guards this needed no
  second instance: one process is enough, because an await is all it takes to
  interleave a read and a write. Nothing in the suite asserted the single-use
  property, so nothing noticed.
- The claim is now one operation, and where it sits is the fix: after the
  preflight, so a stale preview still leaves the authorization unspent exactly
  as before; before the first ref is written, so nothing is restored on an
  authorization that was not claimed. Both positions are pinned by tests that
  were checked by moving the claim and watching them fail.
- The guard is no longer reachable directly — a test refuses any
  `USED_RESTORE_AUTHORIZATIONS.set/has/delete` in the server — and a store
  failure reports `RESTORE_AUTHORIZATION_UNAVAILABLE` with a 503 rather than a
  replay.
- One behaviour changes: a token that is both replayed *and* whose preview has
  gone stale now reports `RESTORE_PREVIEW_STALE` rather than
  `RESTORE_AUTHORIZATION_REPLAY`, because the staleness is found first. Both
  are 409 and both tell the reader to regenerate the preview.

### Webhook Delivery Leases

- **Fixed a batch delivering rows whose lease it no longer held.** Deliveries
  are claimed ten at a time under a single sixty-second lease and then sent one
  at a time, each with a ten-second transport timeout. Ten times ten against
  sixty is arithmetic that does not close, and the rows at the back are the
  ones it fails for. `claimWebhookDeliveries` reclaims any row still marked
  `delivering` whose `lease_until` has passed, so another worker takes those
  rows and sends them while the first batch is still working through them — the
  receiver gets the same governance event twice.
- The worker now checks the lease immediately before each send and puts the row
  down instead, reporting it as `released` in the batch summary. Nothing has to
  be written to release it: an expired lease *is* the state that makes a row
  available again. The comparison is `<=`, matching the reclaim query exactly,
  because a boundary the two disagree about is a row one thinks is free while
  the other is still sending it.
- This is deliberately fixed before the send rather than after it. Database
  fencing cannot retract an HTTP request that has already left, so a lease
  check that runs at completion time would record the right thing about a
  delivery the receiver had already been sent twice.
- **Fixed a duplicate delivery on every restart that lands mid-batch.**
  `stop()` cleared the interval and nothing else, so shutdown closed the pool
  underneath a batch still running. A delivery caught that way has already sent
  its request and can no longer record the attempt, leaving its row leased
  until it expires and is sent again. `stop()` now returns the in-flight batch
  so a caller that can wait does, and the shutdown path awaits it before
  closing the pool. The existing ten-second force-exit still bounds this — a
  batch that outlasts it is cut off regardless — but the common case now
  finishes.
- A stopped worker also refuses to begin another batch, which `clearInterval`
  alone did not cover for a directly invoked `run()`.
- None of this makes delivery exactly-once, and it is not meant to. Network
  delivery is at-least-once and receivers must deduplicate on the delivery id.
  What changes is that duplicates now come from genuine retries rather than
  from a worker racing itself.

### Live Stream Backpressure

- **Fixed a stalled live-event reader growing the server's memory without
  bound.** Every SSE write went out as `try { client.write(...) } catch {}`,
  and that catch does nothing for the failure it looks like it is guarding: a
  response stream does not throw when the reader stops reading. `write()`
  returns `false` and Node buffers the payload in memory until it can be sent.
  A paused tab, a phone that lost signal, a proxy that stalls — the socket
  stays open, the writes keep being accepted, and nothing in the process ever
  finds out. The default admission ceiling is a hundred streams.
- The download path already knew this and awaits `'drain'` before its next
  chunk, but an event fan-out cannot wait: it runs inside a request that has
  its own work to finish, and one stalled reader would hold up everyone else's
  events. So a reader that has fallen past a byte bound is disconnected
  instead.
- Disconnecting is safe here precisely because it loses nothing. Intelligence
  events are persisted and the browser reconnects and resumes from its cursor —
  the same path it takes after any dropped connection. Ending the stream is
  what tells it to. Silently skipping the write would not: the client would sit
  on an open socket believing it was current, which is the outcome worth
  avoiding.
- The bound is checked before the write rather than after. After is too late —
  the payload crossing the line has already been taken into memory, and a
  single large event would be accepted however far behind the reader was.
- The keepalive is bounded too, and is what notices a stalled socket on an
  otherwise idle stream: a reader subscribed to a quiet repository takes no
  events, but still takes one keepalive every fifteen seconds.
- `write()` returning `false` is deliberately *not* the signal — that happens
  routinely on healthy connections. Accumulated bytes are.

### Type Checking Without a Build Step

- Added `npm run typecheck`: `tsc --project jsconfig.json`, with `allowJs`,
  `checkJs` and `noEmit`. Nothing is compiled and nothing is produced — the
  checker reads the JavaScript that already runs. `npm start` keeps its
  meaning, `index.html` keeps its unbundled script tags, and no file changes
  language. TypeScript is pinned exactly as a development dependency, like
  every other dependency here, so the gate cannot be a network call.
- **33 of the 51 modules in `src/` are checked from the first commit**, chosen
  because they and their imports already pass. The gate is therefore green
  immediately and any red is a regression rather than inherited debt.
- The set is listed file by file rather than globbed, and that is forced rather
  than preferred: `exclude` does not stop a file being checked when something
  in the set imports it, so a glob minus a deny-list reports errors in files it
  claims to have excluded. An explicit list is the only honest way to say what
  is covered. The remaining eighteen are not suppressed — no `any`, no
  `@ts-nocheck` — they are simply not listed yet.
- Turning it on required documenting the shape of the step-up guard's pending
  state and the single-use store's claim, since the checker could not infer
  through their default-parameter destructuring. Those are contracts worth
  writing down anyway.
- `maxNodeModuleJsDepth: 0` is set deliberately: without it, module resolution
  finds the userland `events`, `punycode` and `string_decoder` packages sitting
  in `node_modules` as transitive dependencies and type-checks *their* source,
  reporting dozens of failures in code this repository neither owns nor can
  fix. `skipLibCheck` does not cover them — it skips `.d.ts`, and those are
  `.js`.
- Both workflows run it immediately after `lint` and before anything expensive,
  and both orderings are pinned by contract tests that were checked by moving
  the step after the browser gates and watching them object. A type error found
  after fifteen minutes of Playwright has been paid for at the wrong price.
- `test/typecheck.test.js` runs the checker rather than grepping for a script
  name: it copies a checked module into a disposable fixture, injects a real
  type error, and asserts a nonzero exit **and that no file was emitted**.

### Route Surface Characterization

- Added `test/route-surface.test.js`, which pins what a caller observes from
  every `/api/security` route: the status and code an anonymous caller gets,
  and the status and code a session gets. Each expectation was taken from the
  running server rather than read off the handler, so a route that never
  behaved the way its source reads is captured as it really is.
- It is deliberately **not** an inventory of methods and paths. A list of routes
  that still exist cannot tell you that one of them lost its `auth`, its
  capability gate or its repository check — the path is still there, still
  answers, and now answers anyone. Removing `auth` from
  `/api/security/sessions` was checked against this test and it objects.
- Behaviour cannot see everything, so the middleware chain is also read as
  text. Dropping `capabilityAccess('upload-security')` from scanner-status
  changes no status any cheap fixture can produce — verified by removing it and
  watching the behavioural half stay green — so the structural half catches
  that one. Neither half is sufficient alone. The source is searched wherever
  these routes live, so moving them out of `server.js` cannot quietly turn the
  structural half into a check of an empty string.
- **Measured the extraction cost of every API route group before extracting
  anything**, and the result contradicts the plan. `/api/security` is 89 lines
  of handler requiring 22 injected dependencies — 4.0 lines per dependency,
  near the bottom of the table — and 1.3% of `server.js`, while containing the
  route that mints step-up grants. `/api/github-app` is 7.7 lines per
  dependency across 240 lines, and `/api/repo` is 20.5 across 2,028 lines, or
  29% of the file. The plan chose `/api/security` for being cohesive by name;
  cohesion by name is not cohesion by dependency. The extraction itself is
  therefore held pending that decision, while the characterization test that
  makes any extraction safe is not.
- **Declined the route-prefix extraction on the evidence, and shipped the half
  that changes the trajectory instead.** Every candidate group needs between 22
  and 99 of `server.js`'s top-level bindings passed in to work. That dependency
  count is the finding rather than an obstacle to route around: routes and
  helpers here are entangled, and moving routes behind a large injected
  dependency object relocates the entanglement across a parameter list without
  reducing it. Extracting *logic* reduces it — `src/single-use-store.js`,
  `src/live-stream.js` and `src/rate-limit-identity.js` each did, and each left
  what remained smaller and separately testable.
- Added a growth ratchet: `server.js` may not register more than the 147 routes
  it holds today, and the ceiling may not drift more than five below the real
  count without being tightened. It is a speed bump with a message rather than
  a proof, and says so — a hardcoded count proves nothing about the code it
  guards. What it does is make growing the file a deliberate act with a diff
  line attached rather than the path of least resistance. A route module under
  `src/routes/` that nothing mounts also fails, because a module that reads as
  covered and serves nothing is worse than no module.
- Closed a vacuity trap in the guards added earlier in this branch. Each one
  scans `server.js` line by line for a call that must be awaited, and a loop
  that finds nothing passes — so moving any of that code out of `server.js`
  would have left four security guards reporting success while checking an
  empty string. All four now assert they found at least one call, verified by
  renaming the call sites and watching them object.

### Shared Rate Limits

- **A limit of N now means N across every instance, not N per process.** Both
  limiters counted in module-scope Maps, so adding an instance loosened the
  ceiling — the opposite of what a limit is for. `nv_rate_limit_buckets`
  (migration `021`) and `src/rate-limit-store.js` count in one conditional
  upsert, and PostgreSQL serialises conflicting inserts on the primary key, so
  two simultaneous requests cannot both read N and both write N+1.
- **Two layers, and the local one exists to protect the shared one.**
  Consulting a shared counter is a query, and a limiter that queries once per
  request hands an attacker a way to turn a flood of cheap HTTP into a flood of
  database work — against a pool of three connections on a free plan. So once
  the shared counter refuses a caller, the process remembers until their window
  closes and refuses again without asking anything. **The caller sending the
  most requests is the one costing no queries at all.** An absolute local
  ceiling sits above that for the case the shared counter never refuses because
  it cannot answer.
- Both window boundaries are preserved rather than unified. The API window
  reopens once *more than* sixty seconds have passed; the webhook window once
  sixty seconds *have*. They differ by one millisecond a minute and only
  because both were written by hand — but silently rounding them together is
  how an unreproducible 429 gets created, so each keeps its own comparison and
  a test pins both.
- A counter that cannot answer refuses with `RATE_LIMIT_UNAVAILABLE` (503)
  rather than falling back to the local count, which would answer "well within"
  on every instance that has not seen the caller. A test refuses any failure
  path that calls `next()`.
- No capacity ceiling. The Map discarded its oldest entry past five thousand,
  so a caller near their limit could be forgotten under load and start again —
  a limit failing open exactly when the most traffic is arriving. A test holds
  twenty thousand counters and asserts the first still has its count.
- The identity is a digest and the namespaces are closed, so the API budget and
  the webhook budget can never be the same row, and a caller identity cannot
  reach the table by mistake.

### Multi-Instance Proof

- Added `test/multi-instance-contract.test.js` and the `test:multi-instance`
  gate: **two real server processes against one PostgreSQL database, one set of
  keys.** Everything else in this work is proved against a fake database or a
  source assertion. Those catch the mistakes they were written for, but none of
  them can settle the actual claim — a limit that is N *per instance* and a
  grant spendable once *per instance* pass every unit test in the repository.
- It refuses rather than skips without a server, for the same reason the
  migration gate does: a gate that quietly passes when its dependency is
  missing is the same as not having the gate.
- **Executed, not just written.** A PostgreSQL server was installed in the
  development container, and against it: all 21 migrations applied, verified
  and re-applied clean — the first real execution of `020` and `021`, which had
  until now only ever met a fake. Then all three guard kinds proved single-use
  across two connections, two simultaneous claims of one grant resolved to
  exactly one winner, a ceiling of 10 held at 10 across two connections rather
  than 20, **two real server processes shared one 300-request ceiling over
  HTTP**, and the no-database profile still booted and served.
- The run also surfaced the fail-closed path under a genuine outage. The local
  server speaks no TLS, so the first attempt saw every request answered 503 by
  the limiter and the flood stopped at the local ceiling — the shared counter
  refusing rather than permitting when it could not answer, which no unit test
  had exercised against a real connection failure.
- Added `docs/architecture/2026-09-21-multi-instance-state.md`: what is shared
  and why, what is deliberately local and why sharing it would be wrong, the
  one ceiling that is still per instance (`LIVE_CLIENTS`, so an operator
  reading the configured number is reading half the true one), the four things
  a deployment must provide, restart semantics, and an explicit statement that
  none of this claims the application has been run on two instances in
  production.

### Key Separation and Dependency Determinism

- Gave every keyed construction its own HKDF-SHA256 derived key. One
  `SESSION_SECRET` previously backed the session cookie, CSRF tokens, step-up
  grants, GitHub App OAuth state, the evidence-ledger hash chain and the
  governance audit secret, while its SHA-256 digest served simultaneously as the
  AES-256-GCM session key and as the HMAC key for offline cache scopes and for
  GitHub App state replay detection. Nothing was exploitable, because the
  message shapes are disjoint and the token codec tags its own kind inside the
  signed payload, but that safety was an unwritten invariant rather than a
  property of the design. The snapshot-signing reuse check still compares
  against the raw secret, which is what it exists to do.
- Pinned every dependency to an exact version and made the lockfile agree.
  A lockfile does not make a range safe: `npm ci` honours the lock but
  `npm install` re-resolves and silently rewrites it, and `express ^4.19.2` had
  already drifted to 4.22.2 and `pg ^8.11.5` to 8.22.0 with no deliberate
  upgrade. Added a contract guard that rejects any range and any disagreement
  between the declared version and the locked one.
- Kept existing evidence chains provable across that key rotation. The ledger is
  tamper-evident, so a record that cannot reproduce its hash is reported as
  tampering; changing the hashing key would have made every record written
  under the old one accuse itself on first deploy. Verification now tries the
  active key and then the retired one and reports which matched, the same shape
  the snapshot signatures already use, and the export states how many records
  verified under the retired key.
- Made that retired key opt-in rather than permanent. Accepting the raw session
  secret forever would have undone half the point of separating it, leaving a
  leaked `SESSION_SECRET` able to forge evidence that verifies. Production now
  accepts it only when `NV_EVIDENCE_LEGACY_SESSION_KEY=true`, matching the rule
  already applied to legacy snapshot keys, and development keeps the
  compatibility path. A deployment that declines the opt-in while still holding
  pre-separation records is told so: verification reports `legacyKeyRequired`
  rather than a bare failure, so an unmigrated chain is distinguishable from
  tampering.
- Kept evidence provable across a `SESSION_SECRET` rotation. The evidence key is
  derived from that secret, so rotating it moved the derived key and every
  record written under the old one stopped reproducing its hash — the same false
  alarm the retired key already prevented for pre-separation records, reachable
  through nothing worse than routine key hygiene. Operators now carry previous
  secrets forward in `NV_EVIDENCE_RETIRED_SESSION_SECRETS_JSON`, bounded to
  eight, and malformed input fails at startup rather than silently shrinking the
  keyring.

### Documentation Truth Architecture

- Separated current, vision, architecture, release, operations, qualification,
  reference, historical, and development records under `docs/`.
- Made `WORK_CONTINUITY.json` schema v4 the machine-readable state authority and
  generated project state and continuation instructions deterministically.
- Recorded the exact green alpha.17 automated baseline while keeping the
  documentation successor, live providers, hosted environment, manual
  accessibility, and public alpha explicitly unqualified.
- Recovered the broader founder vision with implemented, committed-roadmap,
  exploratory, and out-of-current-scope maturity labels.
- Preserved historical Task reports/specifications and imported three approved
  public-alpha plans with their original SHA-256 values.

## 5.3.0-alpha.17.0

- Began the controlled hosted public-alpha successor from the qualified alpha.16.3 archive.
- Preserved alpha.16.3 and Task 21 evidence as immutable predecessor records.
- Added explicit provider/deployment capability truth and public-alpha release gates.
- Made the continuity collector accept verified detached CI checkouts while retaining named-branch mismatch, accepted-boundary ancestry, and worktree-state enforcement.
- Added a real temporary-Git regression covering detached JSON and human-readable continuity output.
- Published that four-file correction as sandbox commit `7f721a770df8e658e00163e05ebc259502f99c09`; qualification run `31314330832` then failed safely before authorization because its two-commit checkout could not prove ancestry from the older accepted boundary.
- Required full Git history for the automated qualification job and added an explicit continuity preflight before dependency installation so a future checkout regression fails early with a direct diagnostic.
- Added real-Git negative regressions proving a wrong named branch and an unrelated detached commit remain rejected.

## 5.3.0-alpha.16.3 — Gitea File Mutation Compatibility (Phase 1 Task 21 in progress)

- Preserved alpha.16.1 and alpha.16.2 as immutable failed release candidates.
- Reproduced alpha.16.2's live Gitea HTTP 400 at the real server boundary: the shared GitHub path attempted `POST /git/blobs`, while Gitea file writes are exposed through `/contents/{filepath}`.
- Added a provider-specific Gitea file mutation adapter for create, update and delete without changing GitHub or GitLab transports.
- Creates a disposable branch from the exact expected head, mutates it through the Gitea Contents API, moves the target branch with a non-forced old/new commit compare-and-swap, verifies the resulting head and cleans the disposable branch.
- Added preflight stale-head and post-preflight compare-and-swap race regressions, plus real-server create/delete coverage that rejects every mutating `/git/*` request.
- Made normalized Gitea governance scopes idempotent so warn-mode policy-evaluation fallback does not fail before provider transport.
- Requires a new immutable alpha.16.3 archive, checksum and fresh Node 22 and live Gitea evidence before the gate can open.

## 5.3.0-alpha.16.2 — Gitea Compatibility Correction and Release Requalification (Phase 1 Task 21, release-blocked)

- Preserved immutable alpha.16.1 and its final Task 20 result of 18 passed, 1 failed and 0 unexecuted.
- Added one provider-aware repository-branch normalizer: GitHub reads `commit.sha`; GitLab and Gitea read `commit.id`.
- Routed GitHub, GitLab and Gitea repository detail responses through the same tested normalization boundary.
- Added an independent three-provider regression, including missing-commit behavior.
- Classified the reported high-severity advisory as a dev-only Archiver traversal chain; the production audit is clean and the release packager does not invoke the vulnerable glob path.
- Kept the lockfile unchanged because npm reports no available fix and no supported runtime path is reachable.
- Made release archives byte-deterministic by appending the already sorted file bytes to Archiver in order instead of allowing asynchronous file reads to reorder ZIP entries.
- Added a four-build byte-identity regression and made it part of the default test suite.
- Produced immutable candidate SHA-256 `1a83ddc3a94a42caa5c252e2a4833788c31f540ec8c21860e5aa333d22493564`.
- Passed the credential-free Node 22 candidate matrix, then failed live Gitea requalification during the bounded file write with HTTP 400 because the shared path used Gitea's read-only Git Data API.

## 5.3.0-alpha.16.1 — Candidate-Bound Staging Evidence Hardening (Phase 1 Task 20 in progress)

- Upgraded Task 20 evidence to schema `1.2.0` and bound every record to the exact candidate, catalog, prescribed command/procedure, and verified pass/fail artifact files.
- Made report hashing reproducible across verification times while evidence remains fresh.
- Added a dependency-aware independent test-matrix runner with per-program classification and hashed output.
- Replaced presence-only browser checks with behavioral keyboard, mobile Governance, Cache Storage, and offline-failure assertions.
- Added ADR-054. Task 20 remains incomplete, the staging gate remains closed, and Task 21 remains blocked.

## 5.3.0-alpha.16 — Fail-Closed Staging Validation Checkpoint (Phase 1 Task 20 in progress)

- Added immutable Task 20 validation catalog, canonical evidence schema and deterministic gate report hash.
- Added blocked evidence-plan generation and verification CLI.
- Added browser/accessibility staging specifications and CI contracts.
- Task 20 remains incomplete until live runtime, browser, Neon, provider, destructive and delivery evidence passes.

## 5.3.0-alpha.15 — Governance Notifications, Webhooks and Signed Audit Exports (Phase 1 Task 19)

- Added migration 013 with immutable governance event outbox, notification preferences, webhook configurations, delivery attempts and signed export records.
- Added versioned credential-free event schemas, HMAC-signed webhook payloads and bounded JSON/CSV evidence envelopes.
- Added SSRF-safe webhook validation, DNS revalidation, TLS address pinning, bounded retry/dead-letter behavior and one-time secret rotation.
- Added live-only notification, webhook and export workflows to the Governance interface.
- Added ADR-051 and ADR-052; Task 20 is the next alpha.16 checkpoint.
- External customer-controlled evidence storage remains Phase 5 and was not implemented.

## 5.3.0-alpha.14 — Full Mutation Coverage and Bulk Operation Governance (Phase 1 Task 18)

- Added the immutable machine-readable repository mutation route/action inventory and execution-contract catalog.
- Added provider-write ceilings and deterministic operation IDs inside the Central Mutation Gateway.
- Added bounded, target-bound file-batch normalization with ordered item IDs, batch hash, payload ceiling and required expected branch head.
- Bound recovery policy/exception evaluation to the exact sealed branch-action set and exposed per-item partial outcomes.
- Classified Git receive-pack and Git LFS batch/upload/verification side effects explicitly.
- Added static route/helper coverage, gateway execution and bulk-security regression contracts.
- Added ADR-049 and ADR-050 and set Task 19 as the next alpha.15 checkpoint.
- Added no database migration, dependency, notification/export implementation or external evidence storage.

## 5.3.0-alpha.13 — Policy Digital Twin Interface (Phase 1 Task 17)

- Added one accessible, responsive repository Governance workspace over the Task 16 repeatable-read Digital Twin.
- Added a credential-free server access projection containing only exact repository scope, verified human login, execution type, bounded capability booleans and evidence expiry.
- Added a pure XSS-safe `public/governance-ui.js` renderer for current, proposed, effective and historical policy evidence, including loading, empty, partial, stale and error states.
- Added live workflows for policy creation, server-derived baselines, drafts, immutable versions, simulation, reviewer decisions, activation/rollback, exceptions and decision-chain evidence.
- Kept all governance data network-only and memory-only; repository/account transitions and authoritative read-model changes clear stale client evidence.
- Added authorization-expiry control disabling, complete-versus-limit-bounded verification messaging, responsive layouts, reduced-motion support and labelled focus-contained dialogs.
- Added Task 17 access, renderer, client, workflow, server and UI contracts with no new dependency or database migration.
- Added ADR-048 and set Phase 1 Task 18 as the next alpha.14 checkpoint.

## 5.3.0-alpha.12 — Policy Templates, Repository Baselines and Digital Twin Read Model (Phase 1 Tasks 15–16)

- Added immutable versioned built-in policy templates with deterministic catalog, template and document hashes.
- Added observe-only repository baseline generation from bounded server-resolved facts with exact provenance and readiness warnings.
- Added explicit branch-data completeness and protected-branch truncation evidence and deterministic rules for all resolved protected branches.
- Kept exact baseline generation available in read-only safeguard mode and corrected Gitea branch pagination to prevent silent incomplete facts.
- Added a reader-authorized, credential-free Policy Digital Twin projection derived in one PostgreSQL repeatable-read read-only transaction.
- Added current, proposed, effective and historical sections with active drafts, review state, activation evidence, active-exception summaries, histories, pagination, freshness and completeness.
- Prevented evidence hashes from different activations being combined and prevented truncated history pages from defining operational totals.
- Added four no-store governance read routes without adding a database migration or final UI.
- Added ADR-046 and ADR-047 and set Phase 1 Task 17 as the next alpha.13 checkpoint.

## 5.3.0-alpha.11 — Exceptions, Waivers and Expiry Workflow (Phase 1 Task 14)

- Added immutable, exact-scope policy exception and waiver requests bound to the verified human requester and exact canonical mutation target, with separate author request and administrator approval/rejection.
- Added administrator revocation, synchronous expiry and active-policy-version supersession.
- Added migration `012_governance_exceptions.sql` with append-only request/event tables, composite policy/version constraints, bounded target JSON and deterministic target hashes.
- Added three Central Mutation Gateway actions and repository-scoped governance API routes.
- Added wrong-actor and wrong-target rejection, including verified-human binding for optional GitHub App execution.
- Applied approved records only to covered matched rules, preserving original/effective results, subject identity, target hash and exact runtime evidence.
- Added a 100-active-exception bound per repository/action with serialized approval and runtime overflow detection.
- Preserved historical alpha.10 decisions by retaining engine version 1 and control catalog `1.0.0`; Task 14 uses engine version 2 and catalog `1.1.0`.
- Fixed point-in-time approval/revocation races by evaluating both against one post-lock operation timestamp.
- Updated continuity documents and set combined Phase 1 Tasks 15–16 as the next alpha.12 checkpoint.

## 5.3.0-alpha.10.1 — Planning Records: External Evidence Retention and Provider Scope

- Inserted Phase 5 — Customer-Controlled Evidence Retention under later phases without changing Phase 1 or Task 19.
- Added ADR-041 for future S3-compatible, integrity-preserving customer-controlled evidence storage after Task 19.
- Added ADR-042 recording that Bitbucket remains intentionally unsupported pending concrete customer demand.
- Updated continuity and package contracts for 42 sequential ADRs, four later roadmap phases and the alpha.10.1 canonical package.
- Made no runtime, database, provider, enforcement or Phase 1 sequencing changes; Task 14 remains the next implementation checkpoint and alpha.11 remains reserved for it.

## 5.3.0-alpha.10 — Runtime Policy Enforcement and Control Evidence (Phase 1 Tasks 12–13)

- Hardened deployment with cursor-paginated runtime decision history, repeatable-read chunk verification, a 100-active-policy preflight/activation bound, scoped evaluator-failure logs, and accurate mixed rollout warning evidence.

- Integrated deterministic active-policy evaluation into the Central Mutation Gateway before every registered provider write.
- Added backward-compatible `observe`, bounded `warn`, and pre-provider `block` rollout modes.
- Preserved historical policy hashes by leaving absent legacy enforcement fields absent and interpreting them as observe.
- Added repository-scope shared/exclusive active-policy-set locking across runtime evaluation, activation and rollback.
- Added immutable descriptor-bound policy decisions with active version, document hash, head revision, effect and rollout evidence.
- Added migration `011_governance_policy_decisions.sql` with append-only triggers and relational/JSON consistency constraints.
- Added reader-authorized decision history and HMAC-chain verification endpoints.
- Added a versioned server-side control catalog with deterministic `supports` mappings and explicit unmapped actions.
- Added validated `NV_GOVERNANCE_RUNTIME_FAILURE_MODE=warn|block`; Render defaults to warn for initial rollout.
- Kept governance recovery/control-plane mutations non-blocking at the policy layer, including evaluator failures, while preserving existing authorization and lifecycle controls.
- Added bounded policy outcome headers and non-secret runtime failure logs.
- Updated deployment guidance, continuity artifacts and set Phase 1 Task 14 as the next alpha.11 checkpoint.

## 5.3.0-alpha.9 — Evidence-Backed Policy Activation and Rollback (Phase 1 Task 11)

- Added activator-authorized policy activation, rollback and activation-history APIs.
- Added critical Central Mutation Gateway actions for activation and rollback with verified human attribution.
- Recomputed reviewed Task 9–10 simulation evidence against the current target and active baseline before every write.
- Required final Task 8 approval, no rejection, exact policy-head revision and fresh level-50 repository authority.
- Revalidated activator evidence after policy/review lock acquisition to prevent lock-wait expiry races.
- Added immutable migration `010_governance_activation_evidence.sql` with same-policy composite provenance.
- Added atomic activation event, policy-head transition, evidence persistence, HMAC audit append and idempotent response capture.
- Required rollback targets to have prior evidence-backed activation and preserved source activation provenance.
- Added canonical no-policy baseline verification and bounded activation-specific input/error contracts.
- Preserved PAT, OAuth, optional GitHub App, GitLab, Gitea, Render Free and optional Neon compatibility.
- Updated continuity documents and set combined Phase 1 Tasks 12–13 as the next alpha.10 checkpoint.

## 5.3.0-alpha.8 — Policy Simulation and Explainable Impact (Phase 1 Tasks 9–10)

- Added a deterministic, read-only policy simulation engine using the Central Mutation Gateway action registry.
- Added bounded repository mutation scenarios with exact registered actions and credential/raw-content rejection.
- Added exact rule matching, deterministic effect precedence, conflict evidence and default-allow simulation behavior.
- Added active-policy or no-policy comparison with strengthened, relaxed and unchanged impact classifications.
- Added repository scope, scenario-set, evaluation, result and complete simulation hashes.
- Added action-class, risk-level, unsupported-action and bounded warning evidence for later activation review.
- Added a reader-authorized simulation API route with no provider, governance-store, audit or mutation-gateway write.
- Reverified stored immutable policy document hashes before simulation.
- Preserved PAT, OAuth, optional GitHub App, GitLab, Gitea, Render Free and optional Neon compatibility.
- Updated continuity documents and set Phase 1 Task 11 as the next alpha.9 checkpoint.

## 5.3.0-alpha.7 — Reviewer Assignment and Approval Workflow (Phase 1 Task 8)

- Added repository-scoped reviewer self-claim from fresh server-derived reviewer authority.
- Added immutable reviewer assignments and immutable approve/reject decisions.
- Added deterministic pending, approved, rejected, quorum, and terminal review state.
- Enforced author/reviewer separation when configured and required rationale for rejection.
- Preserved optional GitHub App installation/human identity separation and PAT/OAuth/GitLab/Gitea compatibility.
- Added Central Mutation Gateway actions `governance.reviewer.assign` and `governance.approval.decide`.
- Added optional hashed idempotency for reviewer claims and decisions.
- Added append-only migration `009_governance_reviews.sql`.
- Excluded legacy unassigned approval primitives from Task 8 review and future activation counts.
- Added bounded review input, stale-evidence, credential-text, scope, concurrency, finality, and retry protections.
- Updated continuity documents and set combined Phase 1 Tasks 9–10 as the next alpha.8 checkpoint.

## 5.3.0-alpha.6 — Governance API and Policy Draft Workflow (Phase 1 Tasks 6–7)

- Added one authenticated, repository-scoped governance API authorization boundary.
- Added durable author-owned policy drafts with optimistic revisions.
- Added atomic submission into ordered immutable policy versions and linked audit evidence.
- Added four Central Mutation Gateway governance actions with verified human attribution.
- Added optional hashed, transactionally isolated idempotency for governance writes.
- Added migration `008_governance_drafts.sql`.
- Added optional stable `NV_GOVERNANCE_AUDIT_SECRET` configuration.
- Preserved GitHub PAT/OAuth, optional GitHub App, GitLab and Gitea compatibility.
- Corrected case-sensitive self-hosted Gitea scope comparison and rejected prototype-control keys in governance JSON.
- Updated continuity documents and set Phase 1 Task 8 as the next implementation gate.

## 5.3.0-alpha.5 — Provider Permission and Governance Role Resolver (Phase 1 Task 5)

- Added deeply immutable, credential-free repository authorization snapshots.
- Added server-derived GitHub PAT/OAuth, GitLab and Gitea permission normalization.
- Kept GitHub App installation capability separate from verified human governance authority.
- Added exact GitHub App repository-selection proof before human role resolution.
- Added conservative reader, author, reviewer, activator and administrator derivation.
- Kept GitLab Maintainer distinct from Owner to prevent privilege inflation.
- Added bounded fail-closed evidence states, cache expiry, identity isolation and request coalescing.
- Added snapshot consistency, sensitive-field, repository-scope and mutation-actor validation.
- Attached authorization evidence to every Central Mutation Gateway descriptor without enabling policy enforcement yet.
- Updated continuity documents and set Phase 1 Task 6 as the next implementation gate.

## 5.3.0-alpha.4 — Central Mutation Gateway Foundation (Phase 1 Task 4)

- Added a canonical registry of 28 repository mutation actions.
- Added immutable provider-authority/repository/actor/route-bound mutation descriptors.
- Added `AsyncLocalStorage` execution context for route-to-provider propagation.
- Added fail-closed write assertions to GitHub, Gitea, GitLab, Git push, and Git LFS paths.
- Added action-to-provider-operation binding to prevent same-repository authority confusion.
- Preserved Task 1 step-up proof requirements for deletion, hard reset, and pull merge.
- Added bounded credential-free mutation metadata and minimized lifecycle events.
- Added exact route-coverage, action-binding, continuity, syntax, and package contracts.
- Added self-contained project state, 21-task roadmap, architecture decisions, and continuation prompt.
- Preserved PAT/OAuth/GitLab/Gitea connectivity and optional GitHub App authentication.

## 5.3.0-alpha.3 — Governance Persistence Foundation (Phase 1 Task 3)

- Added provider-authority/repository-scoped governance policy identities that support genuinely distinct authors, reviewers, and activators.
- Added bounded schema-v1 policy documents with deterministic canonicalization, unique rule IDs, explicit effects, and SHA-256 content hashes.
- Added immutable ordered policy versions, immutable reviewer decisions, transactional active-version heads, activation history, and rollback provenance.
- Added default separation of duties, one decision per reviewer identity, rejection gates, approval thresholds, and decision finality after activation.
- Added optimistic policy revisions plus PostgreSQL advisory/row locking for concurrent review, version, activation, rollback, and audit operations.
- Added an HMAC-linked, sequence-ordered governance audit chain with complete/partial verification status.
- Added database triggers that reject UPDATE, DELETE, and TRUNCATE on policy versions, approvals, activations, and governance audit history.
- Added sensitive-field and size rejection so credentials cannot be persisted in policy or audit JSON.
- Added governance model, migration, store, concurrency, rollback, finality, audit-chain, release, and regression tests.

## 5.3.0-alpha.2 — Optional GitHub App Foundation (Phase 1 Task 2)

- Added opt-in GitHub App configuration that fails safely when absent or incomplete.
- Added signed, session/identity-bound, expiring, single-use user-authorization and installation-claim state.
- Added authorizing-user verification and installation ownership checks before local registration.
- Added a server-only GitHub App JWT and short-lived installation-token broker with refresh margin, request coalescing, and cache invalidation.
- Added a single provider-credential boundary so stored GitHub App accounts remain tokenless while PAT, OAuth, GitLab, and Gitea behavior stays compatible.
- Added optional Neon installation metadata and non-secret lifecycle audit tables.
- Added Settings UI for installation scope, authorizer, health refresh, reauthorization, and local disconnect.
- Added configuration, broker, ownership, persistence, server, disabled-mode, UI, and regression tests.

## 5.3.0-alpha.1 — Phase 1 Security Foundation (Task 1)

- Added signed, session- and active-identity-bound CSRF tokens for authenticated unsafe API requests.
- Added Fetch Metadata and explicit Origin enforcement while retaining the existing application-request header.
- Added five-minute, action- and scope-bound, single-use step-up authorization grants.
- Added provider-backed confirmation for repository deletion, hard reset, pull-request merge, and revoking other sessions.
- Added bounded replay protection for parallel requests and cleared grants before sensitive handlers execute.
- Preserved PAT, OAuth, GitLab, and Gitea flows; GitHub App remains optional.
- Added security-foundation unit, integration-contract, and server-smoke coverage.

> Prerelease note: this is Task 1 of the approved 21-task Phase 1 plan, not the final v5.3 release.

## 5.2.2 — Phase 0 Stabilization

- Adopted **Nebulaverse-X** as the official package, UI and Render service name.
- Made `package.json` the single authored release-version source.
- Replaced the shared permanent API cache with opt-in, repository-scoped, account/session-isolated offline caches.
- Added 24-hour TTL, 100-entry, 1 MiB object and 25 MiB total private-cache limits.
- Added identity-boundary cache purging and fail-safe local logout cleanup.
- Added numbered, checksummed Neon migrations with an advisory lock.
- Added release hygiene, deterministic ZIP packaging, CI and browser-regression foundations.

## 5.2.0 — Verified Intelligence Edition

### Added

- GitHub webhook creation and HMAC-SHA256 raw-payload verification
- Neon-backed normalized intelligence-event history
- Authenticated Server-Sent Events for Neural live updates
- Deterministic repository-event risk scoring with explicit reasons
- Shortest-path “Explain this connection” graph analysis
- Shadow Access Radar for collaborators, deploy keys, webhook posture, and deterministic access risk
- Stable timestamp/event-ID event cursors with persisted SSE catch-up
- JSON/CSV/Markdown activity export including available verified intelligence events
- Upload-scanner posture nodes in the Neural Security/Dependencies views
- Snapshot comparison, restore-impact preview, typed recovery confirmation, short-lived preview authorization, replay rejection, and stale-branch preflight
- Signed server-side Emergency Shield containment manifest
- Whole-file built-in upload signature scanning and optional administrator-managed bounded YARA adapter
- Persistent read-only, synchronization-freeze, and protected-path state
- Folder and wildcard protected-path policies
- Signed reference/file-manifest snapshots with verification status
- Chained evidence records and JSON evidence export
- `/readyz` database-readiness endpoint
- Event/session retention maintenance
- Indexed session ownership for complete identity-scoped containment
- Bounded ZIP/archive preflight before decompression
- Bounded evidence-chain records in JSON export
- Explicit partial snapshot and dependency-scan availability states
- Webhook delivery abuse limiting
- Repository vulnerability alert event support

### Security
- Neutralized spreadsheet formula injection in downloaded CSV activity reports and added dedicated regression tests.

- JSON/CSV activity export neutralizes spreadsheet formula injection in provider-controlled cells

- Network-only service-worker handling for all authenticated APIs
- Markdown preview fails closed when DOMPurify is unavailable
- Stronger CSP with `object-src`, `base-uri`, and `form-action`
- Exact vendor/font proxy allowlists and bounded upstream response sizes
- Configured Neon sessions fail closed during database outages
- Parent-folder restore/move policies are evaluated against every affected child path
- Repository-local drafts, recents, snapshots, incidents, and queued writes are purged at logout/account boundaries
- Provider avatar attributes and label colors are escaped or format-constrained before HTML insertion
- Graceful SIGTERM/SIGINT shutdown closes live streams and the Neon pool
- Production webhook callback no longer trusts an arbitrary Host header
- Case-insensitive protected-repository matching
- Public npm registry lockfile URLs

### Preserved

- Render Free web service
- Existing optional Neon database
- Existing GitHub/GitLab/Gitea features
- SmartPush/Git LFS, Time Machine, safeguards, dependency audit, and Neural UI

### Known boundaries

- GitHub-only verified webhooks in v5.2
- Provider-side protected-path enforcement not yet automated
- Signed snapshots are not complete off-platform backups
- Full isolated antivirus/malware sandbox worker not included; optional local YARA adapter is disabled by default
