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
| How old is the answer, and does it still hold? | When it was read; holds, to check again, being checked again, not known | That it is wrong because it is old |
| What was not read? | The files, kinds and sources left out, and why | That nothing is there |

- Not known has a look of its own. It is never drawn as good, as 0 or as an
  empty list.
- What others say stays in their words. How grave an advisory's own database
  calls it is not turned into the three words above.
- What a record states and nobody here checked does not wear the mark of what
  was checked. One that a trusted builder signed has a third, and that builder's
  name.

In the code the first three and the last are named in
`apps/web/src/features/code-security/standing-model.ts` and `scan-model.ts`
beside it, and the fourth in `assurance-model.ts`.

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
