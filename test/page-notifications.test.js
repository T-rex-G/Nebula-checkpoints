'use strict';

/*
 * The bell and its unread marker, asked directly (features/shell/
 * notifications.ts): the marker counts what the session was told, and only
 * that; an answer for another reader or an earlier screen lands on nothing,
 * and an earlier request never paints over a later one; a refresh for nobody
 * clears the marker, a refused deployment is not asked, and a failure leaves
 * the marker as it was; and the dialog lists the notifications, escaped, each
 * opening its own page.
 */

const assert = require('assert');
const { createNotifications } = require('../apps/web/src/features/shell/notifications.ts');

const checks = [];
const check = (name, run) => checks.push([name, run]);

/* An element as the page has it: hidden, text, attributes, children and listeners. */
function element(tag = 'div') {
  const listeners = {};
  const node = {
    tag, hidden: false, textContent: '', className: '', innerHTML: '', style: {}, attributes: {}, children: [], listeners,
    setAttribute(name, value) { this.attributes[name] = String(value); },
    addEventListener(type, run) { (listeners[type] = listeners[type] || []).push(run); },
    appendChild(child) { this.children.push(child); return child; },
    querySelector(selector) { if (selector !== '.comment-body') return null; return this.body || (this.body = element()); }
  };
  return node;
}

/*
 * The notifications over a stand-in page. `answers` are what the server says,
 * in order: a list, an error to throw, or a function that holds the answer
 * until the test releases it.
 */
function bell({ answers = [], me = { login: 'reader' }, blocked = false } = {}) {
  const page = { '#notifUnread': element('span'), '#notifBtn': element('button'), '#modalBody': element() };
  const session = { me, epoch: 0 };
  const asked = [];
  const opened = [];
  const dialogs = [];
  let dialog = 0;
  const notifications = createNotifications({
    find: selector => page[selector] || null,
    identity: () => session.me,
    epoch: () => session.epoch,
    api: async path => {
      asked.push(path);
      const answer = answers.shift();
      if (answer instanceof Error) throw answer;
      return typeof answer === 'function' ? answer() : answer;
    },
    blocked: () => blocked,
    modal: request => { dialog += 1; dialogs.push(request); },
    modalOwner: () => { const mine = dialog; return () => mine === dialog; },
    create: tag => element(tag),
    escape: text => String(text == null ? '' : text).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;'),
    ago: iso => (iso ? `ago(${iso})` : ''),
    open: url => opened.push(url)
  });
  const another = () => { dialog += 1; };
  return { notifications, page, session, asked, opened, dialogs, another, marker: page['#notifUnread'], button: page['#notifBtn'], body: page['#modalBody'] };
}
const unread = n => Array.from({ length: n }, () => ({ unread: true }));
const hold = () => { let release; const gate = new Promise(resolve => { release = resolve; }); return { gate, release }; };

check('the unread marker counts what the session was told', () => {
  const b = bell();
  const paint = list => b.notifications.paint(list);
  paint([]);
  assert.strictEqual(b.marker.hidden, true, 'the marker shows with nothing unread');
  paint(unread(1).concat([{ unread: false }, { unread: false }]));
  assert.strictEqual(b.marker.hidden, false, 'one unread entry lights nothing');
  assert.strictEqual(b.marker.textContent, '', 'a single unread draws a number where a dot is enough');
  assert.strictEqual(b.button.attributes['aria-label'], 'Notifications, 1 unread', 'the bell says the count out loud');
  paint(unread(4));
  assert.strictEqual(b.marker.textContent, '4');
  paint(unread(40));
  assert.strictEqual(b.marker.textContent, '9+', 'a large count is printed in full, the oversized badge this avoids');
  /* Two different real lists, two different markers: a reading, not a decoration. */
  paint(unread(2));
  const two = b.marker.textContent;
  paint(unread(7));
  assert.notStrictEqual(two, b.marker.textContent);
  paint(null);
  assert.strictEqual(b.marker.hidden, true, 'an absent list is no unread mail');
  assert.strictEqual(b.button.attributes['aria-label'], 'Notifications');
  paint([null, { unread: true }, 'x']);
  assert.strictEqual(b.marker.hidden, false, 'what is not a notification is not counted, and does not break the count');
});

check('an answer for another reader, or an earlier screen, lands on nothing; an earlier request never paints over a later one', async () => {
  const signedOut = bell({ answers: [() => { signedOut.session.me = { login: 'next' }; return unread(3); }] });
  assert.strictEqual(await signedOut.notifications.load(), null, 'the reader changed while it was asked');
  assert.strictEqual(signedOut.marker.hidden, false, 'and the marker is left as it was');
  assert.strictEqual(signedOut.marker.textContent, '');
  const moved = bell({ answers: [() => { moved.session.epoch += 1; return unread(3); }] });
  assert.strictEqual(await moved.notifications.load(), null, 'the page moved on while it was asked');
  assert.deepStrictEqual(signedOut.asked, ['/api/notifications']);

  const first = hold();
  const raced = bell({ answers: [() => first.gate, unread(2)] });
  const earlier = raced.notifications.load();
  assert.deepStrictEqual(await raced.notifications.load(), unread(2));
  assert.strictEqual(raced.marker.textContent, '2');
  first.release(unread(5));
  assert.deepStrictEqual(await earlier, unread(5), 'the earlier answer is still the reader\'s, for whoever asked for it');
  assert.strictEqual(raced.marker.textContent, '2', 'but it does not paint over the later one');
});

check('a refresh for nobody clears the marker; a refused deployment is not asked; a failure leaves the marker', async () => {
  const nobody = bell({ me: null });
  nobody.notifications.paint(unread(3));
  await nobody.notifications.refresh();
  assert.strictEqual(nobody.marker.hidden, true, 'the last reader\'s count is not left over a bell nobody can open');
  assert.deepStrictEqual(nobody.asked, []);

  const refused = bell({ blocked: true });
  refused.notifications.paint(unread(3));
  await refused.notifications.refresh();
  assert.deepStrictEqual(refused.asked, [], 'a capability the deployment refuses is not asked');
  assert.strictEqual(refused.marker.textContent, '3');

  const failing = bell({ answers: [new Error('provider down')] });
  failing.notifications.paint(unread(3));
  await failing.notifications.refresh();
  assert.strictEqual(failing.marker.textContent, '3', '"we could not ask" is not "there is nothing"');

  const reading = bell({ answers: [unread(4)] });
  await reading.notifications.refresh();
  assert.strictEqual(reading.marker.textContent, '4');
});

check('the dialog lists the notifications, escaped, each opening its own page; an empty inbox and a failure say so', async () => {
  const b = bell({ answers: [[
    { unread: true, repo: 'acme/<demo>', reason: 'mention', updated_at: '2026-12-01', type: 'Issue', title: '<b>Help</b>', web: 'https://example.test/1' },
    { unread: false, repo: 'acme/other', reason: 'review', type: 'PullRequest', title: 'Plain' }
  ]] });
  await b.notifications.show();
  assert.deepStrictEqual(b.dialogs.map(d => [d.title, d.okText]), [['Notifications', 'Close']]);
  assert.strictEqual(b.body.children.length, 2);
  const [first, second] = b.body.children;
  assert.match(first.innerHTML, /notif-unread/);
  assert.match(first.innerHTML, /acme\/&lt;demo&gt;/, 'the repository is escaped');
  assert.match(first.innerHTML, /ago\(2026-12-01\)/);
  assert.strictEqual(first.body.textContent, 'Issue: <b>Help</b>', 'the title is text, never markup');
  first.listeners.click[0]();
  assert.deepStrictEqual(b.opened, ['https://example.test/1']);
  assert.doesNotMatch(second.innerHTML, /notif-unread/);
  assert.strictEqual(second.listeners.click, undefined, 'a notification with no page of its own opens nothing');
  assert.strictEqual(b.marker.textContent, '', 'the marker is painted from the same list: one unread, a dot');

  const empty = bell({ answers: [[]] });
  await empty.notifications.show();
  assert.strictEqual(empty.body.innerHTML, '<p class="hint">Inbox zero. \u2726</p>');

  const failing = bell({ answers: [new Error('a <bad> day')] });
  await failing.notifications.show();
  assert.strictEqual(failing.body.innerHTML, '<p class="hint">\u26a0 a &lt;bad&gt; day</p>');

  /* A dialog opened over this one before the answer came is left as it is. */
  const late = hold();
  const covered = bell({ answers: [() => late.gate] });
  const showing = covered.notifications.show();
  covered.another();
  late.release([{ unread: true, title: 'Late' }]);
  await showing;
  assert.strictEqual(covered.body.children.length, 0);
  assert.strictEqual(covered.body.innerHTML, '');
});

/* A check left waiting forever ends the process with nothing failed: it fails unless every check has finished. */
process.exitCode = 1;
(async () => {
  for (const [name, run] of checks) {
    await run();
    console.log(`ok - ${name}`);
  }
  console.log(`page notifications: ${checks.length} checks passed`);
  process.exitCode = 0;
})().catch(error => { console.error(error); process.exit(1); });
