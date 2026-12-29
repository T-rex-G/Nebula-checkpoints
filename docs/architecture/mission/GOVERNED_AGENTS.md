# Governed agents: the threat model and the contracts

**Inert.** What is described here is one test file, `native/crates/nv-authority-pg/tests/governed_agents.rs`: two fake
agents and a mock tool, all deterministic code, on tables that its scratch database alone has. No migration makes
those tables, no route reaches them, no program contains them and no setting turns them on;
`test/native-provider-composition.test.js` holds that. No model was asked, nothing was run for an agent, and nothing
left the machine.

**It is not an agent firewall, and it guards nobody.** It is the set of rules that an agent of ours would be held to,
written so that they can be tried, and tried against fakes. Before anything here meets a real agent, all of section 6
has to exist.

## 1. The rule that the others follow from

An agent proposes. What a person allowed decides. So an agent has no authority of its own to lose or to misuse:
whatever it was told, by a text, by a tool or by another agent, it can ask for what its seat holds and for nothing
else. No rule here asks what a model meant, whether it refused, or what a text looks like. An agent that is entirely
fooled meets the same answers as one that is not.

| Who | Decides | Can never |
|---|---|---|
| The person | The repository, the agents, the operations, the end, the number of messages, the length of a chain, and the stop | Give more than their own authority holds |
| The authority (`nv_authority`, `AssetStore`) | Whether this may be done for this person to this repository now: `judge_scan`, the judgement that each step of a scan meets | Be asked by an agent |
| The store of agents | Who speaks, what is taken, in which order, and what is written of it | Change what the person allowed or any authority: its database role has no right to |
| The plane | To whom a seat is handed, and when a call is made | Take a right from what an agent says |
| The tool | Whether it makes this call: it asks the authority again itself, and compares the epoch with its own row | Go by what its caller says |
| An agent | What it proposes | Name itself, its task or its right; approve; widen; begin a chain where it was only lent something |

An approval is a record that a person makes (`asset.rs`). No message can carry one. What would need one, anything that
sends something to the repository or changes it, is refused today: no stored authority permits it.

## 2. The seat: who speaks

A seat names one agent, one task, one epoch of the task's owner, a list of operations and an end. It is all that an
agent has. The agent holds the seat's token; the store keeps the token's SHA-256 and no more. Who speaks is read from
the seat and from nowhere else.

A seat never holds more than the person allows now. Take an operation off the task and it is gone from every seat at
the next message; take an agent off, and it has none. Whoever has no seat is told so and leaves no line in the task's
log, so that a stranger can neither fill the log nor spend what the task has. The plane has to count those (section
3.7).

## 3. The contracts

### 3.1 The envelope and the message

One JSON object, 4 KiB at the most. What is larger is an artifact, and a message names it.

| Field | What it is for |
|---|---|
| `version` | 1. Any other is refused |
| `messageId` | The name by which another message answers this one. One in a task |
| `causation` | The message that this one answers. Without one it begins a chain, which only the owner may |
| `idempotencyKey` | One intent. A key means one content for as long as the task is kept |
| `expiresAt` | After it the message is refused, also while it waits for its turn |
| `body` | One of eight: `tell`, `do`, `lend`, `transfer`, `open`, `summarise`, `post`, `look` |
| `text` | The sender's words, for another agent, for a reader or to be kept. No rule looks at them |

All of it is the sender's word. What the store knows it derives, and an envelope that brings any of it cannot be read:
the agent, its task, its workspace and its person; its operations; the owner's epoch; the number in the log; the hops
that are left; the deadline; where a text is from. An unknown field, a key that stands twice and a second body are
refused as well. The bytes are read straight into the type, because a general JSON value in between keeps the last of
a repeated key and forgets the first. Something new comes with a new version, not as a field that some readers pass
over.

A message is taken in one transaction, in this order: the task's row, the connection, the live authority and the
person's standing are held (ADR-113 §9); the authority is read, and the clock last; the seat; the envelope; whether it
was said before; what the task has left; then the judgement: the seat again, the message's own end, the stop, the
deadline, the membership, the authority and its epoch, the action, the agents, what only the owner does, the
operations, the hops. Only then is anything changed, and the change and its line in the log are one write. A refusal
is a line too, with its reason and the digest of what was sent, and is charged alike.

### 3.2 Delegation against transfer

| | A lend | A transfer |
|---|---|---|
| The owner | Stays the owner, and goes on | Is nobody from then on |
| The other agent | Gets a seat of its own: these operations, until then, in this epoch | Gets the owner's seat, in the next epoch |
| Holds at the most | What the lender's seat holds | What the task allows |
| Ends | At its end, with the task, with the epoch, or when the person takes the agent off | With the next epoch |
| Can lend on, or transfer | No | Yes |

The seat that either makes is the plane's to hand over. The sender never sees it. Of two transfers at once one counts:
the other finds, once it has its turn, that its seat is of an earlier epoch, and is told so.

The epoch only grows. A transfer raises it, and so does each new seat for the owner, and in the same transaction the
tool's row is told of it. So the old owner is late everywhere at once: at the store with a new message, with a call
that still waits, and at the tool with a call that was already on its way, even if the new owner has not said a word
yet.

### 3.3 Three clocks, and what no clock can hold off

| Clock | Ends | Then |
|---|---|---|
| The message, `expiresAt` | That message, at intake or while it waits | The task goes on |
| The seat | Who may speak: a minute after the owner was last heard, or when a lend said | The owner takes a new seat, in a new epoch, if the authority still stands |
| The task, its deadline | The task | Nothing. No new seat either |

A revoked authority, a moved epoch of the connection, another authority than the one the task was opened under, a person
who is suspended or left the workspace, and a person's stop end every step that follows, whatever the clocks say. A call
that had begun is finished first: a revocation and a stop wait for it, and are answered after it.

### 3.4 The log: order, duplicates, a gap, a crash

One table is outbox and inbox. A number is given under the task's lock and written with the message, so the numbers
have no holes.

- **Twice.** The same bytes from the same agent are told where the first stands, or that it was refused, also where they
  could not be read. Nothing is written or charged. The same key or name on other bytes is refused, and that is a line.
  Names and keys are one space for the whole task: who comes second takes another.
- **Out of order.** A message whose cause is not there is refused, for good. It is said again under another name and
  another key once the cause has come.
- **Calls** are made one at a time, in the order of the log. A call stands at `waiting`, then `asking`, then `done`,
  `not_done` or `refused`. `asking` is written before anyone asks. While an earlier call is open the next one is told
  of the gap and is not made, so a call that cannot be finished halts all calls of the task, where everybody sees it.
- **A crash.** A call found at `asking` is never made again blindly. The tool keeps the key of the last call it took:
  if it is this one, it was done. If it is not, it was not and never will be, since the tool makes no call that the
  log does not say is being asked for. Who still wants it says so in a new message, which is charged. So nothing is
  retried without end.
- **A request that reaches the tool twice.** The tool finds the call's own key in its row, and says that it was done.
  Where the authority has gone in between, a second request for a call that was done could be answered with a refusal. So
  the same look at the tool's row comes before a refusal is written down.

This is not "exactly once" for anything outside of the database, and is not called that. A wake-up may be lost,
doubled or out of order: it only says "look", and the log says what there is.

### 3.5 Artifacts, and where they come from

A message names a text by an id of its own task and the SHA-256 that its bytes must have. It is given only while it is
kept, only to a seat of the same task, and only if the bytes are those. The digest tells that nothing was changed. It
does not tell that what is written there is true or harmless. No address is ever followed: there is no such field.

Each text has an origin: `person`, `agent` or `outside`, the last being the least trusted. What a tool answers is
`outside`. What an agent makes of what it was given is of the least trusted origin among all that it opened and all
that it was told, and never better than `agent`. The store works that out from its own log. The agent cannot say
otherwise, and need not say what it used, so it cannot leave one out either. It holds through a summary, a summary of
that, and a word to another agent. Beside it the store keeps the list of the texts that it may be made of: what the
writer had opened, and what those who spoke to the writer had been given by then. Whoever is given a text is given its
origin and that list with it.

**The board** is what the agents of one task share (NX-9). A name on it points to one of the task's texts, by its id and
its digest, and has a version. `post` puts a text there if the name is still at the version that the writer read; 0
means that nothing is there. Of two who write at once one is told `moved_on`, and has to look again. `look` opens what
is there. It counts for the reader's origin as `open` does, so a board makes no text better. Who may post is the
person's to allow, in the task's operations, and the owner's to lend; who has given the task away posts no more. A board
is of one task: another task of the same person sees nothing of it.

### 3.6 Budgets and loops

A task has so many messages and each chain so many answers. An answer has one hop less than what it answers, and than
what was last said to whoever sends it: which message it names is the sender's word, and an older one would give back the
hops that were spent since. The price is that a spent chain also ends what its last listener could still answer in
another chain, until somebody who has hops left speaks to it. The hops bound how long two agents can go on answering each
other; the messages bound everything, chains begun anew included. Nothing is refunded.

### 3.7 What is recorded, and what may be measured

The log says for each proposal who, what, when, whether it was taken, what became of it, and why not. Of what was
refused when it came it keeps the digest and not the words. A call that was taken in, and refused when its turn came or
by the tool, keeps them. Counts come from it by reason: refusals of the authority, late calls,
expired messages, spent chains, artifacts opened, calls found out. What leaves no line is the plane's to count: no
seat, a seat that is late or over, a message said twice, a task that has spent its messages, a gap. How long a call
took is not kept: a line has the time at which it was written.

A trace id is an observation and never a right. When there is a transport it is taken only in the W3C form, a
malformed one is dropped and another begun, and across a boundary of trust a new trace begins that links to the old
one. No words, no token, no artifact and no customer's data go into a trace. Nothing of this is built: an envelope
with a trace field is refused.

### 3.8 The layers

Transport, envelope, message and the pattern in which agents work together are four things. This is the second and the
third. A protocol between agents, or between an agent and a tool, is an adapter at the edge: it can bring an envelope
in, and grants nothing. PostgreSQL is the queue. No broker is needed for this, and none was added.

Read again on 28 December 2026: A2A 1.0.0 (a2a-protocol.org), MCP of 2026-07-28 (modelcontextprotocol.io), OWASP's Top 10
for agentic applications of 2026 and its Agent Control Standard 0.1.0 (`config/standards.json`). None of them is followed
or claimed here. Each says how a message, a tool or a control is described. That one is described so holds nobody to it.

## 4. The threats

| Threat | What stops it here | Shown by | What does not, and what that needs |
|---|---|---|---|
| A text that gives orders | No rule looks at words. The agent may do as it is told, and is refused what its seat does not hold | `a_lend_is_used_and_not_exceeded`, `a_summary_keeps_the_least_trusted_origin` | Inside its seat it does what the text says. The origin is kept and decides nothing yet: a change asked for under outside text needs a person's approval |
| An agent that widens or approves itself | No field, no message and no database right for it | `what_the_authority_refuses_is_recorded_and_charged`, `an_unknown_or_repeated_field_is_refused` | A fault in the store's own code. Its role bounds that, and does not remove it |
| A hostile agent beside it | It is lent little and cannot lend on. It can say nothing under a key or name that is taken. What it says carries its origin on | the same, `a_message_counts_once_and_calls_keep_their_order`, `a_summary_keeps_the_least_trusted_origin` | It can spend the task's messages: a lend needs a budget of its own. It can take a name or a key first, and the other has to choose another |
| A tool that is taken over | It writes one row and may not change the task or the log; what it says is outside text | `what_the_authority_refuses_is_recorded_and_charged`, `a_lend_is_used_and_not_exceeded` | It can lie about what it did: its last key is its own word. That needs evidence from elsewhere, and isolation |
| Another customer's data | Row security on task and workspace for both roles, with no way round for the system; every id is looked up within the task | `another_workspace_reads_and_changes_nothing` | What an agent remembers outside of these tables. That needs a process for each task that is thrown away after it. Likeness is never a permission |
| A forged or old credential | Only the digest of a token finds a seat, for its own task, in its epoch, until its end | the same, `each_clock_ends_what_is_its_own`, `of_two_transfers_one_counts_and_the_old_owner_is_late` | A live token that is stolen works. That needs a token bound to one process |
| Something sent again | One content for a key; the same bytes once; a call once, however often it reaches the tool | `a_message_counts_once_and_calls_keep_their_order`, `a_crash_after_the_tool_is_found_out_and_not_repeated` | The memory is as long as the task's. A rule for keeping tasks must be longer than any message lives |
| A process that wakes up late | The epoch at the store, the fence at the tool, and the state of the call | `of_two_transfers_one_counts_and_the_old_owner_is_late`, `a_crash_after_the_tool_is_found_out_and_not_repeated` | A tool that is not in this database (section 5) |
| A message that can never be taken in, and comes again and again | The same bytes are told that they were refused, and nothing is written or charged. A call that cannot be finished halts the calls after it, where everybody sees it, and is never made again by itself | `an_unknown_or_repeated_field_is_refused`, `a_message_counts_once_and_calls_keep_their_order`, `a_crash_after_the_tool_is_found_out_and_not_repeated` | A person who settles the call that halts the rest: there is no page for it |
| Two agents that overwrite each other | A name on the board moves from the version that was read, or not at all | `a_board_moves_only_from_what_its_writer_read` | Two names that belong together: each moves alone |
| A link that is itself the right | No address is followed, and none is a field. A seat's token stands in no address | `an_unknown_or_repeated_field_is_refused` | Section 4.1 |
| Agents that never stop | Hops, messages, the deadline, the person's stop | `an_exchange_ends_when_its_hops_run_out`, `each_clock_ends_what_is_its_own`, `a_stop_waits_for_the_call_that_has_begun` | What a model costs: nothing here has a cost |
| What agents are made of: models, prompts, tools, packages | Nothing is loaded: no model, no plug-in, no new dependency, and none of this is in a program | the composition test | Everything. Each needs a pin, a digest, its origin and its own permission |

### 4.1 Links that carry a right, and requests that only seem to read

Some ways for agents to work together put the right into the address. The Pirate Context Protocol says so of itself:
"Anyone holding an active link has the permissions attached to it. A write link can change data when opened", and
"everything is only a GET request away" (pcp.cx, read on 28 December 2026). Nothing of it is used here, and nothing here
speaks it. It is written down because an agent of ours could be handed such a link in a text.

| What can happen | Why | What a real egress would have to do |
|---|---|---|
| Something is done by whoever only looks | A GET with an effect is made by a preview in a chat, a scanner of mail, a browser that loads ahead, a crawler, or a retry | Treat every address in a text as a call and not as a read. It is made only as an operation that the seat holds, after the judgement, once, under a key |
| The right leaks | An address stands in histories, logs, `Referer` headers, screenshots and the texts of other agents. Whoever reads it there has the right | Put no credential into an address that we make. Keep none that comes in a text in a log or a trace |
| The right outlives the task | A link has its own end, or none, and knows nothing of an epoch or a revocation here | Never take a link for an authority. What it permits is outside text's word |
| An inner address is opened | A name that points into the machine's own network, or does so only at the second lookup | A list of destinations for each purpose; the address that was checked is the one that is connected to, as the site prober does it (ADR-121) |
| A harmless address leads to another | A redirect is followed with what was meant for the first | Follow none, or judge each as a call of its own, and never send a credential on |
| One address does a whole piece of work | A batch in a query string | Refuse what has no single operation that a person could allow |

What the mock shows of this is little: an address is no id of a text and no field of an envelope, and the one tool there
is reads one row. A name on the board is up to 64 visible characters, so it may look like an address. It is looked up
among the names of that board and nowhere else, and nothing opens it.

## 5. What this does not show

- **A tool outside.** The mock tool is in the same database and takes the same locks as a transfer, so nothing slips
  between them. A real one has no such locks. It has to keep the fence itself and be told of a new epoch *before* the
  new owner may act, or a late call gets through; and it has to keep the key of what it did, or what became of a call
  stays unknown and is a person's to settle.
- **The races** of a person's suspension and of a repository that is deselected with a step. The locks are taken in the
  order of ADR-113 §9; `scan_races.rs` forces those races for scans. Here three are forced: two transfers, and a
  revocation and a stop during a call. That a suspension, another authority and a fenced connection end the next step is
  shown; at the same moment it is not.
- **A shared pool.** A step reads the authority through the authorities' own store, on a second connection, while it holds
  the connection's row. If everybody who waits for that row had all the connections of that pool, both sides would wait
  until a time limit ends one. A real store of agents reads it on the connection that it has, as a scan's step does.
- **A store or a tool that is taken over.** A role says itself for whom it asks, as the store's other roles do (038).
  Row security catches a missed filter and a mistaken plane, not a role in other hands. The tool judges in a
  transaction and a role of its own, with the same code as the store: a fault in that code is in both.
- **Consent and approval.** The store's authorities have neither, so all that is shown is that what needs one is
  refused.
- **Taking back one lend.** An owner cannot, before its end. A new seat for the owner ends all of them, and the person
  can take the agent off the task.
- **An agent that reads.** What is said to an agent is in the log with its name on it, and counts for its origin from
  then on. A way to read it, by its seat and a page at a time, is not there: the fake agents are scripts.
- **A secret token.** The slice's are made of a clock and a counter. A real one is 32 random bytes, as a scan's lease
  is.
- **Size, load and time.** A handful of messages a task; nothing was measured. A log is read without a page.

## 6. What is not built, and what each would need

| Not built | What it would need before an agent runs |
|---|---|
| Transport | One route of the plane, on its own listener, that takes a seat's token and an envelope and nothing else; bounds as the scan worker's |
| A way for a person to open, narrow, stop and read a task | Owner's routes and a page; until then no server offers `agent-center` |
| Sandbox | A process for each task, isolated by the kernel, with a small file system that is thrown away, no socket of the host and no database credential; and a test that tries to leave it, on the machine it will run on. Separate users in one container are not that. Where it cannot be measured, no agent runs |
| Egress | No way out but through a proxy that lets named destinations pass for this task, held outside of the agent's process, and tested from inside |
| Real tools | A closed list of questions, each with its own purpose and action in `asset.rs`, that the plane asks itself, as it does for dependency lookups (ADR-114); the fence and the last key of section 5 |
| Agent identity | A record of which build, model, prompt and tools an agent is made of, by digest; a seat names that record and not a word |
| Credentials | None in an agent's process. The plane holds them, for one call each; the seat's token is random, short and bound to the process |
| Approval | A person's record that names the message, the epoch and the digest of what will be done, made by another person than who asked (`asset.rs` has the shape); asked for wherever outside text and a change meet |
| Other organisations' agents | Who signs for them, checked addresses, short credentials for one task. A valid signature says who sent it and nothing about whether it is true |
| Keeping and deleting | How long a task, its log and its artifacts are kept, and that a deleted task's keys are not taken again |

Each of these is a decision of its own, with its own evidence. That all of them are there does not switch anything on:
running an agent is a separate decision of the owner, made after it was tried on harmless cases.

## 7. The scenarios

| Scenario | What it holds to |
|---|---|
| `a_lend_is_used_and_not_exceeded` | Sections 2, 3.2: what is lent works, and nothing beyond it, though the agent was told and says that the owner approved it; and nobody lends what they do not hold |
| `what_the_authority_refuses_is_recorded_and_charged` | Section 1: a task that allows more than the authority gains nothing by it; the refusal is a line and is charged; neither role can change what it is judged by |
| `of_two_transfers_one_counts_and_the_old_owner_is_late` | Section 3.2: two at once, one counts; the old owner, what it had lent, its waiting call and its call on the way are all late; and the tool goes by its own row |
| `another_workspace_reads_and_changes_nothing` | Section 4: another person, another task and a mistaken plane, at the store and at the tool; and each table with no filter at all, through a role that reads it |
| `a_message_counts_once_and_calls_keep_their_order` | Section 3.4: twice, also of bytes that were refused; a key reused, also by another agent; a cause that has not come, calls told of out of order, a gap |
| `each_clock_ends_what_is_its_own` | Section 3.3: each clock alone, and a lend that says it was over long ago |
| `a_revocation_stops_every_step_that_follows` | Sections 3.3, 3.4: during a call; then at the tool, for a call before it goes out, at intake, and for a new seat; and that a late refusal does not undo what was done |
| `a_stop_waits_for_the_call_that_has_begun` | Section 3.3: a person's stop during a call, and nothing after it |
| `what_moves_under_a_task_ends_its_next_step` | Section 3.3: a suspended person, another authority, a fenced connection, and a message that is over when it comes |
| `a_crash_after_the_tool_is_found_out_and_not_repeated` | Section 3.4: done and not written down; asked for twice; not done; and a call that arrives after it was found out |
| `what_cannot_be_written_down_does_not_happen` | Section 3.1: the change and its line are one write |
| `an_exchange_ends_when_its_hops_run_out` | Section 3.6: a chain, an older message named as the cause, and chains begun anew |
| `bytes_that_do_not_match_their_digest_are_not_given` | Section 3.5: other bytes, also with their own digest beside them; and a text past its time |
| `a_summary_keeps_the_least_trusted_origin` | Section 3.5: a summary, and what another agent makes of having been told of it, each with the texts it may be made of |
| `a_board_moves_only_from_what_its_writer_read` | Section 3.5: who may post; two at once, one counts; an older version; outside text through the board, and what is made of it; other bytes; and an owner who has given the task away |
| `an_unknown_or_repeated_field_is_refused` | Sections 3.1, 4.1: also an address in the place of an id |
