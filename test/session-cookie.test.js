'use strict';
/* How a cookie is read from a request (apps/api/src/platform/authorization/session-cookie.ts). */
const assert = require('assert');
const { readCookie } = require('../apps/api/src/platform/authorization/session-cookie.ts');

/* Reading a cookie: the first of a name, trimmed, and nothing for what is not there. */
{
  const req = cookie => ({ headers: cookie === undefined ? {} : { cookie } });
  assert.strictEqual(readCookie(req(undefined), 'nv_account'), null);
  assert.strictEqual(readCookie(req(''), 'nv_account'), null);
  assert.strictEqual(readCookie(req('theme=dark'), 'nv_account'), null);
  assert.strictEqual(readCookie(req('nv_account=abc'), 'nv_account'), 'abc');
  assert.strictEqual(readCookie(req('theme=dark;   nv_account=abc  ; x=1'), 'nv_account'), 'abc');
  assert.strictEqual(readCookie(req('nv_account=first; nv_account=second'), 'nv_account'), 'first');
  assert.strictEqual(readCookie(req('nosuchpair; =x; nv_account=v=with=equals'), 'nv_account'), 'v=with=equals');
  assert.strictEqual(readCookie(req('nv_account_other=1; xnv_account=2'), 'nv_account'), null, 'a name is matched whole');
  assert.strictEqual(readCookie(req('nv_account='), 'nv_account'), '', 'an empty value is a value');
}

console.log('cookie reading tests passed');
