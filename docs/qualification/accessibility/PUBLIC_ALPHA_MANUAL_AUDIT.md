# Public Alpha Manual Accessibility Audit

Status: **Not executed**

This record is intentionally incomplete until a human tester executes every item with the named assistive technology. Automated Playwright and axe checks do not replace this audit.

Do not complete or commit an executed copy of this template to the source tree.
The signed result is external release evidence and must bind to the exact frozen
candidate named below. A result for another archive or source commit is not
transferable.

The steps are those of the account workspace. The record before December 2026
walked through the earlier product, which is deleted (ADR-130).

## How to run the two passes

A pass means one person using the product only through the screen reader, eyes
off the layout, and writing down what they heard. Every checkbox below is
something heard or reached, not something seen. Allow about 45 minutes for
each pass, and use an account and repositories made for the test, with at least
one finished scan and one finding.

Before starting, open `/api/version` on the hosted candidate and keep the
response. Do the same when finished. Both go in the candidate binding.

**iPhone with VoiceOver**

1. Settings → Accessibility → VoiceOver → on. Settings → Accessibility →
   Accessibility Shortcut → VoiceOver, so a triple-click of the side button
   turns it on and off.
2. The gestures used:
   - swipe right or left with one finger to move to the next or previous item;
   - double-tap to activate the item read;
   - two-finger swipe up to read the whole page from the top;
   - rotate two fingers to choose a rotor setting, such as Headings or Form
     Controls, then swipe down or up to jump between them;
   - two-finger scrub (a quick Z) to go back or close a dialog.
3. Open the candidate URL in Safari and sign in. The form is the identity
   provider's: note what is announced for a wrong code and for the right one.
4. On the Overview, read the key figures one after another. Each should say its
   name, its number, what it is out of where it is a part of something, and where
   a double-tap leads. Where nothing is known it should say "Unknown", never
   nought.
5. Move to "Finding lifecycle". The chart should be announced once, with one day
   as its value; swipe up and down to go from day to day. Open "Show as table"
   and read a row of it: it should have the same numbers.
6. Open Findings by a figure of the Overview. The list should be narrowed to what
   the figure counted, and say so. Open a finding: "How it was found" should be
   reachable by the rotor on Headings. Close it, and note where focus lands. It
   should be back on the row that opened it.
7. Decide about that finding: choose, give a reason, save. The result should be
   announced on its own, once.
8. Open Neural and choose "List". The records should be read by what they are,
   their name and their state. Open one: the details come from below. "How it is
   known", "Relations" and "What is not known" should be headings. Close the
   details by their button, and note where focus lands.
9. In Neural open the search. The field should take the row, keep what is typed
   in view, and give the row back when it is left empty.
10. Open the menu, go to Integrations, and find the connection to GitHub. Each of
    its buttons should be announced with the account that it is of. Open
    "Disconnect" and leave its question by "Cancel".
11. Turn the phone to landscape and back, and set Safari's text size to its
    largest (aA → larger). Nothing should need horizontal scrolling except the map
    itself, and every control should stay reachable.

**Desktop (VoiceOver for macOS, or NVDA on Windows)**

1. macOS: Cmd+F5 starts VoiceOver; VO means Control+Option. VO+Right moves to
   the next item, VO+Space activates it, VO+U opens the rotor (headings, links,
   form controls), and VO+A reads from the cursor. NVDA: Insert+Down reads
   all, H jumps to the next heading, F to the next form field, and Escape
   closes a dialog.
2. Use only the keyboard (Tab, Shift+Tab, Enter, Space, Escape, arrow keys)
   from the sign-in through a scan that is asked for, its result, a decision
   about a finding, and the sign-out. Note any control focus skips or cannot
   leave.
3. In Neural choose "Map". The map is one stop of the tab key; the arrow keys go
   from record to record, and each is named with its state. Enter opens its
   details, and Escape gives the focus back to the record.
4. Open the search (Ctrl K) and the question of "Disconnect". Focus should stay
   inside, Escape should close it, and focus should return to the control that
   opened it.
5. Leave Activity open and following while a scan runs. New records should be
   announced as how many came, not one by one. A status read twice, or read on
   every keystroke, is a finding.
6. Set browser zoom to 400% and repeat steps 2 to 4. Then turn on the system's
   Reduce Motion setting and reload: the map should not glide, and nothing should
   move on its own.

Write every problem in the findings section with what was heard, where, and
how bad it is. A failure is recorded as a failure, not left blank.

## Candidate binding

- Subject: `Nebulavisory-v5.3.0-alpha.17.0`
- Source commit: ____________________
- Release archive filename: ____________________
- Release archive SHA-256: ____________________
- Qualification schema version: ____________________
- Hosted candidate URL: ____________________
- Auditor: ____________________
- Audit start and end (UTC): ____________________
- Start `/api/version` `releaseTreeSha256`: ____________________
- Start `/api/version` response external evidence reference: ____________________
- End `/api/version` `releaseTreeSha256`: ____________________
- End `/api/version` response external evidence reference: ____________________
- 320 CSS-pixel test environment: ____________________
- 400% zoom test environment: ____________________
- [ ] Both responses are retained externally; their release fingerprints are identical and equal the one that the frozen candidate gives for its image (`node scripts/image-tree.js`).

## iOS and VoiceOver

- [ ] iOS version: ____________________
- [ ] Device model: ____________________
- [ ] Browser and version: ____________________
- [ ] VoiceOver enabled and version recorded: ____________________
- [ ] Sign-in completed, with a wrong and a right answer announced, without touch-only gestures.
  - Evidence/notes: ____________________
- [ ] Each key figure of the Overview says its name, its number, what it is out of where it is a part of something, and where it leads; what is unknown is said as that.
  - Evidence/notes: ____________________
- [ ] The lifecycle chart is read by day, and its table has the same numbers.
  - Evidence/notes: ____________________
- [ ] A finding opened, read, decided about and closed, with focus returned to its row and the result announced once.
  - Evidence/notes: ____________________
- [ ] Neural's list, a record's details and the search used through; signed, checked and only stated results told apart by words, not by colour.
  - Evidence/notes: ____________________
- [ ] The buttons of a connection announced with the account that they are of, and the question before a disconnection left without an effect.
  - Evidence/notes: ____________________
- [ ] At a 320 CSS-pixel viewport (or the 400% zoom equivalent), content reflows without horizontal page scrolling and all controls remain reachable.
  - Evidence/notes: ____________________
- [ ] Primary controls and confirmations have usable mobile touch targets without overlap or gesture traps; the map can be left by a swipe.
  - Evidence/notes: ____________________

## Desktop screen reader and keyboard

- [ ] Operating system and version: ____________________
- [ ] Browser and version: ____________________
- [ ] Screen reader and version: ____________________
- [ ] Keyboard-only path completed from sign-in through a scan, a decision and the sign-out.
  - Evidence/notes: ____________________
- [ ] Neural's map used by the arrow keys alone, each record named with its state, and focus given back on Escape.
  - Evidence/notes: ____________________
- [ ] Visible focus present on every interactive control reached during the path.
  - Evidence/notes: ____________________
- [ ] Dialogs contain focus, close with Escape, and restore focus.
  - Evidence/notes: ____________________
- [ ] Status, live and error announcements are understandable and are not duplicated.
  - Evidence/notes: ____________________
- [ ] At 400% browser zoom (or a 320 CSS-pixel viewport), content reflows without horizontal page scrolling and all controls remain reachable.
  - Evidence/notes: ____________________
- [ ] Reduced-motion preference suppresses non-essential animation and transitions.
  - Evidence/notes: ____________________

## Findings and release evidence

- Issues found, severity, owner, and disposition: ____________________
- Audit date (UTC): ____________________
- Final disposition: [ ] Pass  [ ] Pass with documented exceptions  [ ] Fail
- Signature method and signer identity: ____________________
- 320 CSS-pixel evidence reference: ____________________
- 400% zoom evidence reference: ____________________
- External immutable evidence reference: ____________________
