# Research registry

Sources outside this repository: what each is good for here, how far it was looked at, and which decision it touches.
One line for each. The list is the owner's, of 26 December 2026. What was found in some of them before is told at more
length in the [NX-7 handoff](../architecture/mission/NX7_HANDOFF.md), in its registers of 22 and 23 December.

**A line here is no recommendation, no dependency, no licence and no permission to run anything.** What a page says is
its author's word. Before one of these is used: read it at one exact version, read its licence there, and write down
what was decided.

- *Checked* says "read" with the day when the page itself was opened, and what stands beside it is from that page.
  "Named" and "not checked" mean that nobody opened it for this list. The words are then the owner's or the handoff's.
- *Licence* is what the page that was read states. "Not stated" means that this page states none. It does not mean that
  there is none, and it is no leave to copy.
- To keep it: add a line when a source is looked at, and change its day and words when it is looked at again. A line is
  not taken out. It says what became of the source.
- Which edition of a standard is current, and which one the code has, is in
  [standards.json](../../config/standards.json). A test holds that file to the code.

## How the engine is measured

| Source | Good for here | Checked | Licence | Touches | How to try it |
|---|---|---|---|---|---|
| [VulnBench 2.0](https://vulnbench.com/releases/2.0) | A method: a truth that no tool made, and a match only where class, source and sink agree. It calls its own precision a lower bound. 108 weaknesses in 20 applications | read 27 Dec 2026 | "Research artifacts are provided under Apache 2.0" | How a candidate of the engine is judged | Take the method, not the ranking, which is a vendor's. Cases as inert files, answers kept from the scan |
| [CyberPlayground](https://arxiv.org/abs/2612.18102), a preprint | How audits by agents are set up and scored: 178 tasks, 501 synthesized weaknesses, 90 projects | read 27 Dec 2026, the abstract only | arXiv's licence to distribute, for the article | Held-out sets | Read only. The whole paper comes before any claim from it |
| [OWASP Benchmark](https://owasp.org/www-project-benchmark/) | Small programs in Java and Python with known answers, version 1.2 | read 27 Dec 2026 | "GNU General Public License v2.0" | The same. `scripts/uranus-owasp-benchmark.js` scores the engine on a checkout | As data in a folder apart, never copied into this repository |
| RealSec | Pairs of a weak and a right program | named; which project and version is meant is not settled | not checked | The same | Not before that is settled |
| [kvant-scanner](https://github.com/ferlosec/kvant-scanner) | An inventory of cryptography that quantum computers would break | not checked: GitHub pages could not be read with the tools allowed | not checked | A later inventory of cryptography | Not before it was read |
| [repo-index](https://github.com/piomin/repo-index) | Upkeep of many repositories. It is no detection engine | not checked: GitHub pages could not be read with the tools allowed | not checked | Who may propose a change | An inert lockfile with one old package |
| [ReconTitan](https://github.com/D3v4nshPat3l/ReconTitan) | What others look at from outside | not checked: GitHub pages could not be read with the tools allowed | not checked | What a review of a site covers | Not to be run |

## Pages, figures and graphs

| Source | Good for here | Checked | Licence | Touches | How to try it |
|---|---|---|---|---|---|
| [Geist colours](https://vercel.com/geist/colors) | Each step of a scale has one use: ground, border, solid or text | read 27 Dec 2026 | not stated | The tokens (ADR-099) | Read only |
| [Vercel Observability](https://vercel.com/docs/observability) | A figure leads to the requests behind it, and the days and the environment stand in the address | read 27 Dec 2026 | not stated | Figures that lead to what they count | Read only |
| [GitHub security overview](https://docs.github.com/en/code-security/concepts/security-at-scale/security-overview) | It says that a past figure can change later, and that no alert may also mean not covered | read 27 Dec 2026 | not stated | What each figure does not say | Read only |
| [Microsoft, attack story](https://learn.microsoft.com/en-us/defender-xdr/investigate-attack-story) | What was observed and what might be are drawn apart, the age of the story is shown, and an empty field is not a clean one | read 27 Dec 2026, the page of 21 Dec | not stated | Neural (ADR-116) | Read only |
| [Elastic, investigate](https://www.elastic.co/docs/solutions/security/investigate) | One timeline to which events, alerts and notes are tied | read 27 Dec 2026 | not stated | Neural's timeline | Read only |
| [Wiz Security Graph](https://www.wiz.io/lp/wiz-security-graph) | Relations between code, cloud and identities. It does not say how a path was verified | read 27 Dec 2026 | not stated | Neural: a way is looked for among recorded relations alone (ADR-116, 6) | Read only |
| [OpenAEV](https://github.com/OpenAEV-Platform/openaev) | Whether controls hold, with a view for each role | not checked: GitHub pages could not be read with the tools allowed | not checked | Checks of defences, later | Not to be run |
| [daemon-swarm](https://github.com/tangemicioglu/daemon-swarm) | How processes and their channels can be drawn. Its preview is simulated | not checked: GitHub pages could not be read with the tools allowed | not checked | How relations are drawn | Not to be run |
| [hexbrainai.com](https://github.com/hackerspider1/hexbrainai.com) | How public knowledge of weaknesses can be ordered | not checked: GitHub pages could not be read with the tools allowed | not checked | The texts of the rules | Read only. Other people's reports are not collected |
| [React Flow](https://reactflow.dev/) | Drawing and moving nodes in React | read 27 Dec 2026 | "MIT-licensed", with a paid plan beside it | Whether Neural takes a library. Today it has none | On a branch, on made-up data: its weight, and its use by keyboard |
| [Eclipse Layout Kernel](https://eclipse.dev/elk/) | It works out where things stand, and draws nothing | read 27 Dec 2026 | not stated; a copyright line of the foundation | The same | The same |
| [Cytoscape.js](https://js.cytoscape.org/) | Drawing and analysis of graphs, without dependencies | read in part 27 Dec 2026 | "Permissive open source license (MIT)" | The same | The same |
| [Apache ECharts](https://echarts.apache.org/) | Charts on canvas or SVG, with a description made for each | read 27 Dec 2026 | not stated on this page | Whether charts take a library. Today they have none | The same |
| [WCAG 2.2](https://www.w3.org/TR/WCAG22/) | Colour never alone (1.4.1), reflow (1.4.10), focus not hidden (2.4.11) | read in part 27 Dec 2026, the Recommendation of 12 Dec 2024 | "W3C® liability, trademark and document use rules apply" | [UX vision](../vision/UX_VISION.md) | The axe checks of the browser tests, and a person for what they cannot see |
| [OpenTelemetry](https://opentelemetry.io/) | Common names for traces, metrics and logs | read 27 Dec 2026 | not stated on this page | What the service says of itself, apart from figures for customers | Without a collector, and with no text of a customer |

## Agents, and the defence of AI

| Source | Good for here | Checked | Licence | Touches | How to try it |
|---|---|---|---|---|---|
| Eight diagrams, given by the owner | Layers of protocols, typed envelopes, three clocks, delegation and ownership, a shared board, inbox and outbox, discovery, trust that lasts | given; no address, and not in this repository | not stated | Governed agents | They illustrate and are no norm |
| [Agent2Agent](https://a2a-protocol.org/) | How agents of different makers find each other and hand on tasks | read 27 Dec 2026; it names no version | not stated | The same | Nothing is connected. An exact version comes first |
| [Model Context Protocol](https://modelcontextprotocol.io/specification/) | How a program gives tools and data to a model. It says that a tool's own description is not to be trusted, and that the protocol cannot enforce its principles | read 27 Dec 2026, version 2026-07-28 | not stated | The same | Nothing is connected |
| [OWASP secure agent playbook](https://github.com/OWASP/secure-agent-playbook) | An assessment of agents in steps, with evidence | not checked: GitHub pages could not be read with the tools allowed | not checked | The same | Read only. No plugin is installed |
| [W3C Trace Context](https://www.w3.org/TR/trace-context/) | One request followed through several processes. No personal data goes into it, and what a caller sends is advice and no order | read 27 Dec 2026, the Recommendation of 23 Nov 2021 | "permissive document license rules apply" | Telemetry. It is a trace and no identity | On this machine, on made-up requests |
| [OpenHack](https://github.com/openhackai/OpenHack) | How a harness, a sandbox and a check of findings by somebody else fit together | not checked: GitHub pages could not be read with the tools allowed | not checked | Governed agents | Read only. Not to be run |
| [Devox](https://d3voo.com/articles/devox-ai-security-research-harness/) | The model only proposes, another program proves each finding again, and nothing reaches the network but through one approved gate | read 27 Dec 2026, an article of 13 Dec | not stated | The same | Read only. The figures are its author's |
| [defending-code-reference-harness](https://github.com/anthropics/defending-code-reference-harness) | How a harness is evaluated and contained | not checked: GitHub pages could not be read with the tools allowed | not checked | The same | Read only |
| [Harness workshop, chapter on memory](https://grahamhelton.github.io/harness-engineering-workshop-book/harness-components/memory/index.html) | What an agent keeps, and where it had it from | named | not checked | The same | Read only |
| [awesome-ai-security](https://github.com/muellerberndt/awesome-ai-security) | A list to choose cases from | not checked: GitHub pages could not be read with the tools allowed | not checked | Threats to agents | Read only |
| [garak](https://github.com/NVIDIA/garak) | Probes of a model's weaknesses | not checked: GitHub pages could not be read with the tools allowed | not checked | Tests of agents, later | Not to be run before a review, and then only against a stub on this machine |
| [AntiFox](https://github.com/zooyeon/antifox) | Named for threats to AI, how to test a defence, where a tool comes from, and text kept apart from orders | not checked: GitHub pages could not be read with the tools allowed | not checked | The same | Not to be run |
| [Vigil](https://github.com/Vigil-soc/vigil) | As AntiFox | not checked: GitHub pages could not be read with the tools allowed | not checked | The same | Not to be run |
| [LASR](https://github.com/Nextron-Labs/LASR) | As AntiFox | not checked: GitHub pages could not be read with the tools allowed | not checked | The same | Not to be run |
| [BrutJS](https://github.com/Brut-Security/brutjs) | As AntiFox | not checked: GitHub pages could not be read with the tools allowed | not checked | The same | Not to be run |
| [Superagent Site Guard](https://superagent.sh/products/site-guard) | Decoys on a site that show an agent looking for a way in. It works behind one provider's proxy only, and stops nobody who touched no decoy | read 27 Dec 2026 | not stated | Decoys, later | Not to be run here |
| [XBOW, inside ARTEX](https://xbow.com/blog/inside-artex-5525-commands) | A vendor's study of safety, which says nothing of models in general. It is a reason for a control that stands outside the model | named | not checked | Governed agents | Read only |
| [BackBox LLM 1.0](https://backbox.dev/en/blog/backbox-llm-1-0.html) | A model for one's own machine | named | not checked | Local models, later | No model is downloaded |
| [BugBunny](https://bugbunny.ai), and a [guide by somebody else](https://medium.com/@gh0stfqce/ultimate-guide-to-using-bugbunny-ai-c129c1eb8adc) | How a customer is led through an assessment | named; its claims are not verified | not checked | The way of a customer | Read only |
| Corgea, depthfirst | Other products for the security of code | named, without an address | not checked | Comparison | Read only |
| AI Hulud, TrojanPony, LeaderboardCoup, SyncJack, "Unplug the model" | Attacks on agents and their tools, and what to keep when a model fails | in the [NX-7 handoff](../architecture/mission/NX7_HANDOFF.md), with addresses, what was found, and what was not opened | not stated | Governed agents, and what this repository lets into `.claude/` | Inert files only |
| "Formal", "Runlayer", "NotHoly" | Not known | named, without an address that could be settled | not checked | None | No address is guessed |

## Defence against attacks made with AI, later

| Source | Good for here | Checked | Licence | Touches | How to try it |
|---|---|---|---|---|---|
| [Cloudflare, autonomous WAF](https://blog.cloudflare.com/autonomous-waf/) | It watches behaviour over time and recommends a rule. "It does not block or challenge any traffic by default" | read 27 Dec 2026, a post of 22 Dec | not stated | Recommend first. Act only after wrong alarms are counted and there is a way back | Read only |
| [agentwall](https://github.com/marselnenaj/agentwall) | Decoys and controls against agents. Whether they work is not shown | not checked: GitHub pages could not be read with the tools allowed | not checked | Decoys | Not to be run |
| [Rapid7 on an ARTEX operator](https://www.rapid7.com/blog/post/inside-an-artex-operator-workflow-how-automation-scales-credential-theft-and-follow-on-access/) | What follows a first access, for those who have to see it | named | not checked | Detection | Made-up events only |
| [ai-artex-detection](https://dciftci.github.io/ai-artex-detection/) | The same | named | not checked | The same | The same |
| [artex-detection-kit](https://github.com/BLuef0x27/artex-detection-kit) | The same | not checked: GitHub pages could not be read with the tools allowed | not checked | The same | The same |
| [artex-detection](https://github.com/ShanHolo/artex-detection) | The same | not checked: GitHub pages could not be read with the tools allowed | not checked | The same | The same |
| [AiSOC](https://github.com/beenuar/AiSOC) | An investigation that can be played again | not checked: GitHub pages could not be read with the tools allowed | not checked; recorded before as AGPL-3.0 | Investigations | A made-up incident. Its code stays out of ours |
| [Agentic IR, ARTEX and the Mizan chain](https://www.agenticir.si/research/artex-vs-mizan-chain#how-it-grew) | How incidents are tied together | named | not checked | The same | Read only |
| [Hunt.io, frameworks of attack](https://hunt.io/blog/hunting-ai-offensive-frameworks) | The same | named | not checked | The same | Read only |
| Thinkst, [a post](https://blog.thinkst.com/2026/12/ask-artex-to-shut-itself-down.html) and [ARTEX-Killa](https://github.com/thinkst/artex-killa) | Research on defence. By its title, such an agent was asked to end itself | the post: named. The code: not checked: GitHub pages could not be read with the tools allowed | not checked | Threats to agents | Not to be run |
| [Baldur on ARTEX](https://baldur.dk/blog/artex-go-hack-yourself/) | Research on defence | named | not checked | The same | Read only |
| [Unit 42 on attacking agents](https://unit42.paloaltonetworks.com/defense-against-agentic-offensive-frameworks/) | Decoys, and the integrity of one's own machines | named | not checked | Decoys | Read only |
| [Proofpoint, signatures for ARTEX](https://www.proofpoint.com/us/blog/threat-insight/security-brief-emerging-threats-artex-signatures-available-community) | What a signature shows, and that it attributes nothing | named | not checked | Detection | Read only |
| Microsoft, "Beyond ARTEX", 21 December 2026 | The same | named, without an address | not checked | The same | Read only |
| Canarytokens and honeytokens | A decoy that says when it was touched | named, without an address | not checked | Decoys | Never on a real host |
| [misc-splunk](https://github.com/papa-anniekey/misc-splunk/tree/main) | Ideas for telemetry | not checked: GitHub pages could not be read with the tools allowed | not checked | Detection | Not before it was read |

## Building, hosting and standards

| Source | Good for here | Checked | Licence | Touches | How to try it |
|---|---|---|---|---|---|
| [Working with coding agents](https://x.com/bcherny/status/2135821781680509089), a post of 23 Dec 2026 ([mirror](https://teapaw.org/bcherny/status/2135821781680509089)) | Outcomes instead of steps, principles that are written down, skills that verify, upkeep | not reachable on 27 Dec 2026: the mirror answered "too many requests" three times. The words are from the owner's list | not checked | [CLAUDE.md](../../CLAUDE.md) and the verify skill | Not taken over: merges by an agent alone, access without limits, hooks that nobody reviewed, routines that cost |
| Two sheets of field notes, given by the owner | The same | given; not official, and not in this repository | not stated | The same | Read only |
| [GitHub Security Lab, preventing pwn requests](https://securitylab.github.com/resources/github-actions-preventing-pwn-requests/) | A stranger's code does not run where secrets are, and what it leaves behind is not to be trusted either | read 27 Dec 2026, an article of 3 Aug 2021 | not stated | The workflows in `.github/` | Review by reading. Nothing is triggered |
| [PostgreSQL 17, NOTIFY](https://www.postgresql.org/docs/17/sql-notify.html) | It is sent at commit, equal ones in one transaction come once, a payload is under 8,000 bytes, and a full queue makes the commit fail | read 27 Dec 2026 | not stated; a copyright line | Whether a reader is woken instead of asking (ADR-124). It never carries the record itself | On a test database |
| [PostgreSQL 17, row security](https://www.postgresql.org/docs/17/ddl-rowsecurity.html) | Superusers, roles that may bypass it, and an owner who is not forced pass by it. Only a leak-proof function may run before the policy | read 27 Dec 2026 | not stated; a copyright line | Row security (ADR-111, ADR-112) | On a test database |
| [Neon, extensions](https://neon.com/docs/extensions/pg-extensions) | For PostgreSQL 17 it lists pg_stat_statements, pgvector, pg_cron, pg_partman, TimescaleDB and PostGIS. It does not list pgmq, pgAudit or Citus | read 27 Dec 2026, the page of 22 Dec | not stated | Whether an extension may be counted on | Nothing is switched on |
| What surrounds PostgreSQL, a picture given by the owner: pgvector, PostGIS, TimescaleDB, JSONB, tsvector, pg_cron, pgmq, LISTEN and NOTIFY, row security, pg_partman, Citus, PgBouncer, pg_stat_statements, pgAudit, Debezium, Patroni, pgBackRest, PostgREST | What there is once a need is shown | given; not in this repository | each has its own; not checked | What PostgreSQL alone does is enough until a measurement says otherwise | It is no list to install |
| [Cloudflare, limits of an instance](https://developers.cloudflare.com/changelog/post/2026-12-17-double-default-instance-limits/) | Another way of hosting. A limit is no free allowance | named | not checked | Hosting, later | Read only |
| [Tom's Hardware on a compact index](https://www.tomshardware.com/software/applications/new-open-source-tool-revives-searching-the-shuttered-annas-archive-swarmholler-packs-11-86-million-records-into-1-71-gib-draws-ai-coding-scrutiny) | How many records fit into a small index | named | not checked | A search over evidence, later | The design only. No data is taken from it, and it is no reason to leave PostgreSQL |
| [A post of which nothing is known here](https://x.com/onnowpurbo/status/2136088085154947448) | Not known | named; it could not be opened before | not checked | None | Nothing is concluded from it |
| [NIST SSDF](https://csrc.nist.gov/projects/ssdf) | SP 800-218, version 1.1, and 800-218A for AI models: practices to hold ours against | read 27 Dec 2026 | not stated | How this is built | Compare. No conformity is claimed |
| [OWASP ASVS](https://asvs.owasp.org/) | Version 5.0.0 of 30 May 2025. A requirement is named with its version, such as `v5.0.0-1.2.5` | read 27 Dec 2026 | a badge says CC BY-SA 4.0 | [Security principles](../current/SECURITY_PRINCIPLES.md) and reviews | Name the number. The text is not copied. How we stand against each number, by our own reading, is in [asvs-5.0.0.json](../../config/asvs-5.0.0.json) |
| [OWASP WSTG](https://owasp.org/www-project-web-security-testing-guide/) | What a test of a site asks. 4.2 is the stable version, 5.0 is being written | read 27 Dec 2026 | "Creative Commons Attribution Share Alike 4.0 International" | Reviews of our own pages | Against our own processes on this machine only |
| [SLSA](https://slsa.dev/) | Words for where a build came from, version 1.2 | read 27 Dec 2026 | "Community Specification License 1.0" | Records of a build (ADR-127) | Take the words. No level is claimed |
| [CycloneDX](https://cyclonedx.org/) | The form of our inventory files, which is version 1.7. The page still reads 1.5 from a plane of before | read 28 Dec 2026: 1.7 is current, of 21 Oct 2025. 2.0 is announced and not out | "Apache License 2.0" in two of its four schema files; the other two state none | ADR-114 (6) | `test/standards-documents.test.js` holds what we write to the publisher's own schema |
| [OSV](https://osv.dev/) | Advisories of many databases in one form, asked for by package and version | read 27 Dec 2026 | not stated for the data | Lookups and the feed (ADR-114, ADR-125) | The licence of each database behind it comes first |
| [Google, engineering practices](https://google.github.io/eng-practices/) | Small changes, and what a review looks at | read 27 Dec 2026 | "CC-By 3.0 License" | The size of a pull request | Read only |
| [DORA](https://dora.dev/) | What goes with good delivery. The first page does not name small batches | read 27 Dec 2026 | "CC BY 4.0, unless otherwise specified" | The same | Read only |
| [Docker, building images](https://docs.docker.com/build/building/best-practices/) | Build in stages, pin an image by its digest, leave out what the build does not need | read 27 Dec 2026 | not stated | `deploy/genesis/Dockerfile` | A build on this machine |
| [Cargo workspaces](https://doc.rust-lang.org/cargo/reference/workspaces.html) | One lock file, one output folder, shared lints and versions | read 27 Dec 2026 | not stated | `Cargo.toml` | Read only |
| [TypeScript project references](https://www.typescriptlang.org/docs/handbook/project-references.html) | Faster checks and borders between projects. It needs `composite` and `declaration` | read 27 Dec 2026 | not stated | Whether the five type checks become one | On a branch, with the time before and after |

## For later, and not to be run

Strix, Shannon, Decepticon, ARTEMIS, ARES, claude-pentest-agent, pentestcode, Offensive-AI-Agent-Prompts, NeuroSploit,
LOOP, PANIX, PentAGI, Hacktron, ARTEX, ARTEX Ultra and AboutARTEX attack systems, or are named with those that do. They
are kept by name, for thinking about threats. None was opened for this list. None is run, installed, copied or taken for
a prompt, and no way of attack from them is written into this repository.
