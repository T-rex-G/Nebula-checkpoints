# Provider Capabilities

This is the human-readable interpretation of the validated server-owned
`config/public-alpha-capabilities.json` registry for deployment
`hosted-alpha`, release `5.3.0-alpha.17.0`.

These are candidate declarations, not completed hosted-public-alpha
qualification. A `Supported` claim remains release-blocked until the exact
candidate has applicable live-provider and hosted evidence. The server is
authoritative and rejects an `Unavailable` operation before provider transport.

See the generated [project state](PROJECT_STATE.md) for the current candidate
boundary and [release gates](../release/RELEASE_SECURITY_GATES.md) for the
evidence still required.

Current-state terms are intentionally distinct: **implemented** means code is
present; **candidate-qualified** means a bounded checkpoint passed its own
gates; **alpha-supported** means a `Supported` capability whose exact hosted
release gates have passed; **experimental** means safe but limitation-labelled;
**planned** means not yet implemented; and **unsupported** is represented by the
registry status `Unavailable`.

## Provider boundary

GitHub is the only supported repository provider and the only provider accepted
by golden qualification. GitLab and Gitea connection routes, capability entries
and live jobs are removed. An old connection is filtered or invalidated locally;
its credential must not be reused as a GitHub credential or sent to its former
provider. Revoke the old credential manually in that provider's settings.
Historical provider artifacts do not qualify the current candidate.

## Vocabulary

| Status | Meaning |
| --- | --- |
| `Supported` | Intended alpha-supported surface after exact-candidate release gates pass. |
| `Experimental` | Implemented and tested, not yet qualified. Not offered: hidden in the interface and refused by the server until it is `Supported`. |
| `Unavailable` | Not offered for this provider, deployment or connection: hidden in the interface and refused by the server. |

| Evidence state | Meaning |
| --- | --- |
| `Provider-verified` | Based on applicable live-provider evidence at the registry input boundary. |
| `Deterministic` | Derived by a tested deterministic rule from available evidence. |
| `Inferred` | Explicitly uncertain because evidence is incomplete. |
| `Stale` | Outside its freshness boundary. |
| `Unavailable` | Required evidence is absent or unsupported. |

`Supported` is not a synonym for `Provider-verified`.

Only `Supported` capabilities are offered. There is no opt-in for anything
less: once the server has answered, the interface draws no control, badge or
palette entry for an `Experimental` or `Unavailable` capability, and every
route refuses it with a typed error. A capability projection that could not be
loaded is an outage, not a verdict, so its controls stay in place, refused and
explained, until it loads. Unsupported provider selections are
rejected before credential resolution or transport.

## Served now (NX-2 closure)

The GitHub section below reads the release document as alpha.17 qualified it,
and that document is kept as it was. What every deployment serves is the
release document with the features this product no longer offers withdrawn
(`apps/api/src/composition/withdrawn-capabilities.ts`, ADR-110): their routes
answer 410 `ROUTE_RETIRED` in every profile, and restoring, resetting and
reverting a repository are held under `recovery.write` until the owner decides
them.

Counted from the served document: 22 Supported, 0 Experimental, 18 Unavailable.

| Withdrawn | Why |
| --- | --- |
| branch writes; repository create/delete; file write/delete/rename; folder move; single-commit batch; native push; upload security; pull-request and issue writes; release write; workflow rerun; star read/write; notifications | Retired: every route each gates answers 410 in every profile |
| `recovery.write` | Held: restore, reset and revert write to a repository, and the NX-0 ledger defers them to the owner |

Git LFS stays offered: besides uploads, which are retired, it gates reading a
repository's LFS objects. Where accounts sign in no GitHub account is
connected, and `/api/capabilities` describes every feature withdrawn; what a
workspace offers is its contract, `/api/workspaces/current/contract`.

## GitHub — evidence-bounded alpha subset

Counted from the capability registry: 39 Supported, 0 Experimental, 0 Unavailable. Of those, 30 carry
`Provider-verified` evidence.

| Status | Capabilities |
| --- | --- |
| Supported | repository reads; branch reads and controlled writes; repository create/delete; bounded file read/write/delete; file rename; folder move; single-commit batch; native push; Git LFS; provider rate-limit and tree reads; pull-request, issue, workflow and release reads; pull-request and issue writes; release write; workflow rerun; bounded and global search; star read/write; notifications; live events; exposure scanning; repository audit; site check; access-surface analysis; dependency audit; recovery; governance; upload security; workspace security posture; findings inbox |
| Experimental | none |
| Unavailable | none at the provider level; connection permissions and invitation scopes still apply |

Repository creation/deletion and notifications are proven by the GitHub live
harness: one disposable repository created and deleted in a dedicated
qualification account, and the inbox read through a classic notification
credential, with credentials the repository-confined harness credential never
needs (see `docs/operations/ALPHA17_LIVE_DISPATCH.md`). Live events need a
deployment GitHub can deliver webhooks to, which no runner has, so they are
proven by the hosted gate instead: GitHub delivers a push to the staging
deployment, which verifies its signature and streams it to a signed-in tester.
That proof is the `live-events-delivery` check every release record requires.
Until it passed, staging alone served live events ahead of their proof through
`NV_QUALIFICATION_CAPABILITIES`; no capability awaits hosted proof now, and a
server still carrying the variable refuses to start. Creation verifies the personal account identity and reads
the resulting repository back by name and ID. An existing restricted invitation
must already authorize the exact new repository name; creation never expands
its scope. With invitations off, the normal connected account can create in its
personal namespace. Organization creation is not included in this flow.

Deletion requires the full `owner/repository` confirmation, fresh step-up,
administrator access, and provider permission. OAuth/classic connections need
`delete_repo`; ordinary OAuth sign-in still requests only `repo`, so deletion
needs a suitably authorized connection. OAuth users can explicitly choose
**Accounts → Allow repository deletion on GitHub** to request `delete_repo`;
the app never adds it to ordinary sign-in automatically. Existing safeguards
and governance apply.
An installation connection additionally needs Administration write permission
and a fresh administrator permission check for the human who connected it.

Restricted invitations search and fetch notifications through their exact
GitHub repositories, with results checked again before returning them. Search
returns up to 25 matches; notifications return up to 30 recent threads. With
invitations off, search uses GitHub's accessible code index (public and permitted
private repositories), and notifications use the connected user's inbox.
Installation connections cannot create personal repositories. GitHub
installation and fine-grained-token connections cannot read notifications.
`/api/account/capabilities` privately projects these connection restrictions;
the public `/api/capabilities` remains a provider-level description.

Repository read, branch read/write, bounded file read/write/delete, the recursive
tree and provider rate-limit reads, the pull-request, issue, workflow and
release list/detail reads, and the two push capabilities -- Git Data object
upload and single-commit batch -- use `Provider-verified` evidence. The push
pair is proven as one chain: the identity the provider returns for uploaded
bytes must be the hash git itself gives them, and that identity is then spent
in a tree whose commit descends from the head the run read, lands both of its
paths, and refuses a ref move back to its parent. The hosted size ceiling on
native push is a deployment bound, not a capability limit.

The workbench operations are proven through the product's own requests, each
checked against something read independently rather than the provider's
acknowledgement. A rename re-links the blob at its new path in one commit on
the observed head and keeps its object identity; a folder move does the same
for every file under the folder, nested ones included, and leaves nothing at
the source. Both refuse a destination that already holds something rather than
replacing it. An issue is created, commented on and closed, each read back, and
the read-only credential is refused. A pull request is opened between two
disposable branches, reviewed, refused a merge against a head it no longer has
and merged against the head it reported -- the pinned head the product now
sends so a merge confirmed against one set of commits cannot take another. A
prerelease is published with its tag at the branch head and removed with it.
The account's star is set, cleared and left as it was found. The scoped code
query finds the permanent search fixture, only in the target, and a word that
exists nowhere finds nothing; qualifiers that would widen the scope are
refused, which is also what makes the hosted-alpha global search the same
query. A dispatched workflow run is re-run once finished and reported at its
next attempt. Exposure scanning's reader -- the product's own module -- resolves
the ref, lists the tree bound to a file the run wrote, reads that blob back
exactly and walks history to the commit that added it; detection, identity,
storage and verification are deterministic.

Access-surface, dependency-audit, recovery, governance, and upload-security
decisions use `Deterministic` evidence.

The workspace security posture on the Overview is `Deterministic` as well. It
reads only what the audit history, the exposure scans and the governance
decisions already hold for the signed-in identity -- open findings by severity
and category, what each repository's latest audit counted, findings opened and
fixed per week, median time to fix, and the merges governance gated this week --
and fetches nothing from the provider. A store that cannot answer leaves its
part unmeasured rather than zero.

The findings inbox is `Deterministic` on the same terms: every open finding
across the workspace, from the same audits and scans, with its state -- new,
seen again after a fix, open, or covered by a decision -- and the owner the
repository's CODEOWNERS file names for its path. Decisions taken from the inbox
go through each repository's own triage routes, with the same permissions as
the audit screen.

The Overview's pull-request board adds no capability of its own: it is the
Provider-verified `pulls.read` list, asked for the twelve repositories most
recently pushed to, four at a time, and only once the card is in view. It
counts the reviewers a pull request asked for, which the list carries, and
claims nothing about what a reviewer decided, which the list does not. A
repository outside the session's scope, or one that could not be read, is
named on the card rather than counted as having nothing open.

The repository audit and the site check are `Deterministic` too, and every
rule is fixture-tested firing and staying quiet. The audit reads the branch
through the same Provider-verified reader as exposure scanning -- files are read,
judged and dropped, and findings name a path and a line, never the code -- and
asks the public npm and PyPI registries whether each declared package exists,
reading an unanswered lookup as unknown rather than missing. It asks OSV --
anonymously, through the guarded transport's advisory profile, which can reach
`api.osv.dev` and nothing else -- which installed versions (from the lockfile,
or a declared range's floor, marked as such) have a published or malicious-
package advisory, in npm, PyPI, Go, Maven, Composer, RubyGems, crates.io and
NuGet, reading each ecosystem's manifests and lockfiles and leaving out any
version a file does not write down. The same inventory is exported as a bill
of materials in CycloneDX 1.5 or SPDX 2.3: package URLs, versions, licences,
requirements, and the vulnerabilities found. Each version's licence is read
where its lockfile states one (npm and Composer) and otherwise asked of
deps.dev -- anonymously, through the guarded transport's licence profile,
which is GET only, carries the ecosystem, name and version in its path and
nothing else, and reaches `api.deps.dev` and nothing else -- the project's own
dependencies first, at most 600 versions an audit. Every SPDX expression is
read as a choice (OR asks the least of its options) or a combination (AND asks
the most), and placed in a family: public domain, permissive, weak, strong or
network copyleft, restricted use, no licence, or unknown. The project's own
licence comes from its root manifest or licence file, and a project that
states none is judged as proprietary code. Network copyleft in something that
ships, strong copyleft in a project that is not itself copyleft, a restriction
on use, a direct dependency with no readable licence, and the settled GNU
incompatibilities (Apache-2.0 or GPL-3.0 in a GPL-2.0-only work; the BSD
advertising clause, OpenSSL, EPL-1.0 and CDDL in any GPL work) are findings.
A repository may allow and refuse licences or families and clear packages by
name in `.nebulaverse/licences.json`; a cleared package stays in the report as
waived, with its reason. Licence findings are compliance rather than security:
they form a family weighed at nothing in the grade, never enter Fix first,
claim no CWE, and are exported to SARIF tagged `compliance` without a security
severity. An unanswered lookup is unknown, never permissive. For the CVEs those advisories carry -- and only their
identifiers -- it asks FIRST's EPSS for the probability of exploitation and
CISA's Known Exploited Vulnerabilities catalog whether each is exploited in the
wild, through the guarded transport's threat-intel profile, which is anonymous,
GET only and reaches `api.first.org` and `www.cisa.gov` and nothing else; both
answers are public and cached in the process, and a source that cannot be read
leaves its answers unknown, never negative. Each vulnerable package is then
placed by how close it sits to the code that runs -- imported, named where a
framework loads it by name, bundled or served from node_modules by the build,
brought in by a dependency the code imports (the
lockfile's requirement graph names which), installed with no import found,
build tooling, tests or development only -- and given one risk number from its
CVSS impact, that threat and that reach. No tier says "unused": a production
dependency with no import found is "installed". A vulnerability CISA lists as
exploited, in a package that ships, holds the grade below 50 and leads Fix
first. It reports credentials with the same detectors as exposure
scanning, keeping only the detector's name and the line, and reads Supabase
migrations and Firebase rules for tables and paths anyone can read or write.
Its engine, Uranus, follows values through JavaScript, TypeScript, Python, Go,
Java and PHP -- from a route parameter, a request body, a message or a model's
reply, across helpers and files, to a query, a command, a request, a path,
markup, a deserializer or an XML parser that resolves external entities -- and
maps every endpoint and server action with the guard in front of it: Express,
Fastify, Koa, Hono, NestJS, Next.js, SvelteKit, Remix, Supabase edge functions,
Flask, FastAPI and Django; net/http, Gin, Echo, Fiber, chi and gorilla/mux;
Spring and JAX-RS; Laravel and Symfony. A handler named at its route and
written elsewhere -- a Laravel controller, a Go handler in another package --
is read where it is written, with the middleware its controller applies. A
check before the call that settles a value (a number test, an anchored
pattern, an allow-list, equality with literals, or its negation before an
early exit) quiets the flow inside what it guards, and what was built from the
checked value is settled with it. Calls are followed through helpers of
helpers, a parent class's methods, a typed field's class (an injected Spring
service and the one class implementing its interface, a Laravel controller's
service), and a Go method of a name only one type defines. In JavaScript,
TypeScript and Python a call is followed to the function it names wherever the
repository defines it: a method of a class or an object, through the instance
or the injected field that names it, a module that exports an instance, a
re-export, and a module imported under an alias; a statement built in one
function and run by another is a flow where it is run, a query or a page a
function builds and returns is still built when it comes back, a response
handed to a helper is still the response, and a callback is handed the value
it is run over. The engine is
measured on a corpus of 337 cases in JavaScript, TypeScript, Python, Go, Java
and PHP: 92% precision and 100% recall. Each case is a small application whose
own comments say what must be found and where, run through the whole audit
(`node scripts/uranus-benchmark.js`); its sixteen false alarms are written down
rather than left out, and the unit suite fails if any case regresses. Every
one of the sixteen is a pattern lead to confirm, never a confirmed finding: two
on a value an allow-list replace or a shell quoter had already made safe, nine
on a statement a helper builds from a parameter that no caller in the
repository hands a request's value -- a constant, a parsed number, or no call
at all -- and five on a value every branch left constant, or a key that holds
a constant read beside one that holds the request's value; in each the trace
is quiet and the line rule cannot know it. These figures are the engine's own
corpus, labelled by the hands that wrote the engine. Labels written by others
are in [the Uranus qualification](../qualification/URANUS_QUALIFICATION.md):
the OWASP Benchmark for Java and Python, scored by its own expected results.
A guarded
endpoint that fetches a record by a caller's id is a lead to confirm unless the
handler ties the record to the caller: the caller named where the record is
asked for, in a condition, or a call that asks a policy, or a route only a role
may reach. A user id in a log line, an audit row, the reply or the data written
is not a tie. A handler that hands the caller's id to a service of the
repository (JavaScript, TypeScript or Python) is read through that service's
body, one call deep, when the name has one definition; the caller handed to the
service is a tie. A sanitiser clears a value only for the sinks its context covers:
escaped HTML still reaches SQL and the shell, a URL component still ends a SQL
string, and a function of this repository that is only named like a sanitiser
is read by its body. A finding
is `confirmed` when the file states it or the whole path was traced, and `to
confirm` when one decisive fact is out of reach; a lead names that fact and the
local check that settles it, weighs half, and is exported to SARIF as a note to
review. The grade is held below 50 while a confirmed critical finding, or
a vulnerability exploited in the wild in a package that ships, is open; confirmed
serious findings hold it too, by how many are open -- one or two to B at best,
three to five to C, six or more to D -- so the letter never says less than the
findings do. The result carries a coverage ledger -- each class of attack traced,
pattern-checked, absent or not assessed -- so a clean list is never read as a
clean repository. It states how much of the branch, how many packages and how
many versions it checked. The audit runs as a job the page follows by run id,
held in memory only, for the identity that started it, and dropped two minutes
after it finishes. What is kept afterwards, with a database, is a reduction of
it for that identity (`db/migrations/029_code_audit_history.sql`): the grade,
the counts, and each finding's rule, severity, file and line or package,
version, fix, advisory and CVE identifiers and scores -- never a trace, a
prompt, an advisory summary or any text from a file -- the 30 latest audits
of a branch for up to 400 days, removed by the account purge or on request.
The latest audit's package versions are watched: every six hours, or when
asked, OSV is asked again by name and version and CISA's catalog by CVE, through
the same two anonymous profiles, and only an advisory the audit did not
already report under any alias, or a CVE CISA has listed since, is shown as
new; an unanswered question leaves the watch partial, never clear. The analysis runs on a worker thread with a capped heap and
a time limit, so the server keeps answering while it works. A branch too large
for the instance is checked against every rule without tracing, and the ledger
names how many files were left untraced and which limit stopped them. Past the
traced set -- the prioritised files within the audit budget -- every eligible
file, up to 6,000 more, is read a hundred at a time through GitHub's GraphQL
API, by the guarded transport's provider-query profile (POST, to
`api.github.com/graphql` and nothing else, each path a query variable), and
checked against every per-file rule on the analysis worker a batch at a time,
each batch's text dropped before the next is read. Coverage states how many
files were traced and how many were checked against the rules alone.

What a team does with a finding is shared by the repository's collaborators
(`db/migrations/030_code_audit_triage.sql`). A reviewer marks it a false
positive, or accepts its risk for 7 to 365 days, with a reason chosen from a
fixed list -- there is no free-text field, because a note is where a line of
code would be pasted -- through the governed actions
`code-audit.finding.triage` and `code-audit.finding.reopen`. A decision in
force takes the finding out of the grade and out of the merge gate, and lists
it, never hides it, with who decided, when, until when and why; every decision
and every reopening is kept in order, and an acceptance that lapses opens the
finding again. Every open finding runs on a clock from the day this identity's
kept audits first saw it -- 7 days for critical, 30 for serious, 90 for
warnings, or the branch's own days in `.nebulaverse/audit.json`; a
vulnerability exploited in the wild runs on the critical clock -- and the clock
survives a waiver, so a finding whose acceptance lapses is not new. Time to fix
is measured only between two audits of the same branch by the same engine that
read every eligible file, so a narrower audit never counts as a fix. A pull
request's merge gate is worked out from the merging person's latest audit of
its head commit after the team's decisions -- current, stale, missing or
unavailable, and the reasons it holds -- and every governed `pull.merge`
carries it, so the `Audit merge gate` governance template can refuse or hold a
merge in observe, warn or block mode.

Any repository the signed-in account can read is opened, audited and scanned
the same way, not only its own: a pasted address or owner/name opens it. Where
the provider reports that the account cannot push, it opens read-only -- every
control that would change it, and everything its collaborators share, is put
away, and the provider refuses them regardless. GitHub answers the
collaborator-permission question only to people who can push; for anyone else
the resolver asks the repository itself, and a public one grants the reader
level everyone has on it, recorded with the source `github.repository.public`.
Only the routes whose data is the reader's own accept it -- their
audits, kept audits and watch, and their exposure scans, all keyed by identity
-- and everything a repository's collaborators share, its governance above
all, refuses it. Checking a credential, probing readability and accepting an
exception stay with administrators, so reading a public repository never
lends anyone else's credentials to a test.

The site check runs for any address, from a repository's Audit tab or on its
own Website page, as a job the page follows by run id and stage, like the
audit. It makes at most sixty anonymous GET requests in forty-five seconds to
the origin a user names -- following up to three HTTPS redirects to the page a
visitor actually lands on -- through the guarded transport's site profile: HTTPS on
443 to a public address, no credential and no cookie, every body cut at a
bound (two megabytes for a script). It reads the certificate's end date,
issuer and the negotiated protocol from the handshake; asks once over plain
HTTP on port 80 -- the only plain request the profile allows, whose answer body
is never read -- whether the site sends visitors on to HTTPS; asks once as
another origin whether the answer is shared with the visitor's cookies; asks
for about twenty files that must never be served (environment, Git and other
version-control files, credential files, diagnostics pages); reads a missing
page for a framework's debug output; follows up to five of the landing page's
own links, never one `robots.txt` closes to crawlers or a sign-out; and reads
the scripts those pages load from the site itself for credentials (named by
kind, never shown; keys that are public by design are not findings), public
source maps and library versions, which OSV is asked about through the
advisory profile. The domain's SPF and DMARC records are read from public DNS
by the transport's bounded TXT lookup, and skipped on a shared platform's
domain, which is not the site's to answer for. A path is reported as served
only when what came back has the shape that file must have, so a single-page
app's catch-all page is not a leaked `.env`; a question that could not be
asked is reported as not checked, never as passed; and a site that cannot be
reached is an error, not a clean report. One check per identity at a time, a
new one at most every fifteen seconds, and any one site at most every thirty
seconds, whoever asks.

## Unsupported selections

Unknown or retired providers, unknown deployments, and unknown capabilities
fail closed. They cannot supply a live-provider qualification artifact or gain
support through a legacy session, scope or browser selection.
