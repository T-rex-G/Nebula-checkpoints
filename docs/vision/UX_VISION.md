# Nebulavisory UX Vision

This intent is bounded by the generated [project state](../current/PROJECT_STATE.md)
and [release security gates](../release/RELEASE_SECURITY_GATES.md). A designed
state is not a claim that the current successor has qualified it.

## Identity

Keep the technical look, and Neural, the map of relations. The interface is
graphite and ink, in a dark and a light appearance. Colour is kept for meaning,
on scales that never stand for one another: how grave a thing would be, how it
works, what changed, which series of a chart is meant, where the keyboard is,
and danger. How sure something is has no colour: a whole, a striped, a dotted or
an empty shape tells it. Nothing is told by colour alone
([ADR-131](../architecture/ARCHITECTURE_DECISIONS.md)). Improve clarity and
confidence without replacing the product with a generic administration template.

## Information hierarchy

Each primary workspace answers, in order:

1. Is the provider/repository connection current?
2. Is the application and evidence pipeline healthy?
3. Is a risk or governance issue present?
4. What is the recommended next action?
5. What evidence supports it?

The intended golden path reaches one evidence-backed, provider-supported,
verified and cleaned-up action within five minutes after provider access,
excluding Render/Neon wake delay.

## What a page keeps apart

A finding or a result answers five questions. A page answers each on its own. It
never folds two of them into one word, one number or one colour.

| Question | Answered with | It does not mean |
|---|---|---|
| How grave would it be? | Critical, serious, warning | That it is likely, or that anybody used it |
| How sure is the engine? | Confirmed, needs validation | That it is grave |
| What did somebody decide? | Open, accepted risk until a day, false positive | That anything was repaired |
| How old is the answer, and does it still hold? | When it was last updated; current, author-stated, requalification required, pending reassessment, unknown | That it is wrong because it is old |
| What was not read? | The files, kinds and sources left out, and why | That nothing is there |

- Unknown has a look of its own. It is never drawn as good, as 0 or as an
  empty list.
- What others say stays in their words. How grave an advisory's own database
  calls it is not turned into the three words above.
- What a record states and nobody here checked does not wear the mark of what
  was checked. One that a trusted builder signed has a third, and that builder's
  name.

In the code the first three and the last are named in
`apps/web/src/features/code-security/standing-model.ts` and `scan-model.ts`
beside it, and the fourth in `assurance-model.ts`.

## Words

One thing has one name on every page. What a word may be said of is held by the
model that says it, and by its test.

| Said | Of |
|---|---|
| New, reappeared | A finding in a result and in none before it; one found again after a result without it |
| Verified resolved | A finding in one result and not in the next that can be compared. It does not say that anybody repaired it |
| No longer found | A finding that is not in the latest result, and that a later full scan under the same rules did not find, whatever scans came between |
| Overdue, due soon | An open finding, by the days its repository gives to act |
| Partial | A scan that read a part of what it could read |
| Current, author-stated | A result that stands; one that stands by the word of a record's author |
| Requalification required | A result under which something has changed |
| Pending reassessment | A result that is about to be asked about again |
| Continuous monitoring | Following a repository's branch, with its owner's approval |
| Last updated, Refresh | When what is shown was read, and the button that reads it again |

A page never says that something is safe, secure or exploitable, and gives no
score.

## The frame

- The rail is 240 px wide, or 56 px as marks. An entry is one line: a mark and a
  name. The page in view has a mark in ink at its edge. The rail's foot has the
  workspace and who is signed in.
- The title row has the page's name, when it was last updated and Refresh.
- A card is a fill and a hairline, without a shadow. A row is 36 to 40 px high,
  and a control 32 to 36 px, 44 px under a finger.
- What moves, moves in answer to the reader or to a record that came, and not at
  all for whoever asked for less motion. Colours of a hover do not fade.

## The first page

It answers four questions, in this order and mostly without scrolling on a wide
screen: how much is open and what is new (six figures, each with a small chart
and what it is measured against), how that moved (the lifecycle by day or week),
what to do first (one list, in an order that is always the same), and how much of
it can be relied on (coverage, assurance, monitoring). Below are the
repositories, each figure sortable.

- One row of filters narrows all of it: the period, a repository or an account,
  severity, validation. They are in the address. A panel that cannot be narrowed
  by one of them says so.
- A figure of findings leads to a list as long as it says, narrowed in the same
  way, and any other to the page that tells of it. Back is the view that was
  left. A bucket of the chart opens its days.
- Every chart is reached and read by the arrow keys, by touch and as a table, and
  has one line of nought. A day of which nothing can be told is a gap with a
  ring, and no nought.
- What each figure counts, out of what, when, and what it does not say, is one
  press away, in the words of the
  [metric contracts](../reference/METRIC_CONTRACTS.md).
- What failed is named beside what did not. A figure whose history is missing
  stands without it.

## The pages behind it

Findings, Code review, Dependencies and Assurance have one form. First the
figures, drawn as on the first page; each says what it is out of and leads to
the list that it counts. Then one list, the gravest first, a line or two for
each row: what it is, how it stands, since when, and what to do. Everything
else that is known of a row opens under it, in full sentences.

- What a list lacks is told over it, not under it: repositories that were not
  read, packages that were not compared, a feed that is old.
- An empty list says why it is empty, and never that this is clean.
- Where nobody looked there is "Unknown", and no nought.
- An advisory is one row over all repositories that it names, so that the
  first page, the figure and the list say the same number.

## State and action rules

Golden-path screens must distinguish cold start, loading, empty, current, stale,
partial, degraded, recoverable error, blocked, verified success, unavailable
capability, access revoked, and session expired. Success appears only after
verification and required cleanup complete.

Capability status and evidence state are separate. Unavailable actions are
disabled before interaction with an exact reason; experimental actions are
labelled with their limitation. Provider differences are visible before
connection and inside feature surfaces.

Consequential actions show scope and preview, never imply authority from a
visible control, and return a bounded error with safe-state guidance and a
copyable correlation ID.

## Accessibility and responsive behavior

The target is WCAG 2.2 AA behavior for supported golden paths: semantic
landmarks, labelled controls, full keyboard operation, visible and restored
focus, focus-contained dialogs, screen-reader announcements, non-colour-only
states, verified contrast, reduced motion, 320 CSS-pixel/400% reflow, and mobile layouts.

Automated public-alpha accessibility qualification passes on the supported
desktop and mobile golden-path screens, including axe serious/critical checks,
keyboard completion, focus behavior, announcements, reduced motion and 200%
reflow. Manual VoiceOver on iOS and one desktop screen-reader pass remain
required before cohort opening. This is qualification evidence, not an
accessibility certification claim.
