'use strict';
/*
 * What the modules' code does, read from its syntax tree, where no request
 * can show it.
 *
 * Each property here sits behind a guard that already refuses what it would
 * let through, so asking the server finds the guard's answer, not this one:
 * defence in depth is invisible from outside by design. They are held over
 * the syntax tree rather than the text, so a comment or a string that only
 * names a property neither passes nor fails them.
 *
 *   - One thing is read of a request's body in this server: the identity
 *     provider's token, by the route that signs in. Who is acting, in which
 *     workspace and with what rights is never taken from one: it is the
 *     session's to say. (What the relay passes on, it does not read.)
 *   - Typefaces are this origin's: no string, template or name in the server
 *     names Google's font hosts or a proxy that fetches from them.
 *
 * The files the engine's ruleset holds byte for byte and nothing runs
 * (scripts/uranus-ruleset.js) are left out of the first.
 */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const ts = require('typescript');
const { rulesetInputs } = require('../scripts/uranus-ruleset.js');

const ROOT = path.resolve(__dirname, '..');
const sources = directory => fs.readdirSync(directory, { withFileTypes: true }).flatMap(entry => {
  const full = path.join(directory, entry.name);
  return entry.isDirectory() ? sources(full) : entry.name.endsWith('.ts') ? [full] : [];
});
const files = sources(path.join(ROOT, 'apps', 'api', 'src'));
assert(files.length > 100, 'the server\'s source must be found');
const each = (node, visit) => { visit(node); ts.forEachChild(node, child => each(child, visit)); };

/* An expression with its parentheses, casts and assertions taken off: `(req.body as Fields)!` is `req.body`. */
const bare = node => {
  let at = node;
  while (at && (ts.isParenthesizedExpression(at) || ts.isAsExpression(at) || ts.isNonNullExpression(at) || ts.isSatisfiesExpression(at))) at = at.expression;
  return at;
};
const REQUEST = /^(?:req|request|incoming)$/;
const isBody = node => { const at = bare(node); return ts.isPropertyAccessExpression(at) && at.name.text === 'body' && ts.isIdentifier(bare(at.expression)) && REQUEST.test(bare(at.expression).text); };

/* What each use of a body in one file is: the field it reads, nothing for a comparison with null or undefined, or the use itself where it is neither. */
function bodyUses(source) {
  const uses = [];
  each(source, node => {
    if (!isBody(node) || ts.isParenthesizedExpression(node) || ts.isAsExpression(node) || ts.isNonNullExpression(node)) return;
    let at = node;
    while (bare(at.parent) === node) at = at.parent;
    const parent = at.parent;
    if (ts.isBinaryExpression(parent) && [ts.SyntaxKind.EqualsEqualsEqualsToken, ts.SyntaxKind.ExclamationEqualsEqualsToken].includes(parent.operatorToken.kind)) return;
    if (ts.isCallExpression(parent) && parent.arguments[0] === at && parent.arguments[1] && ts.isStringLiteralLike(parent.arguments[1])) uses.push(parent.arguments[1].text);
    else if (ts.isPropertyAccessExpression(parent)) uses.push(parent.name.text);
    else uses.push(parent.getText(source));
  });
  return uses;
}
const held = new Set(rulesetInputs().keys());
const FONT_PROXY = /fonts\.googleapis|fonts\.gstatic|\bgfonts|GFONTS_ALLOWLIST/i;
const read = [];
const fontProxies = [];
for (const file of files) {
  const name = path.relative(ROOT, file);
  const source = ts.createSourceFile(file, fs.readFileSync(file, 'utf8'), ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  if (!held.has(name)) for (const use of bodyUses(source)) read.push(`${name}: ${use}`);
  each(source, node => {
    const said = ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node) ? node.text
      : ts.isTemplateExpression(node) ? node.getText(source) : ts.isIdentifier(node) ? node.text : null;
    if (said !== null && FONT_PROXY.test(said)) fontProxies.push(`${name}: ${said.slice(0, 80)}`);
  });
}
assert.deepEqual(read, [
  /* The relay hands on the whole of it, as JSON or as the bytes GitHub signed. */
  'apps/api/src/http/routes/native-assets.ts: req.body ?? {}',
  'apps/api/src/http/routes/native-assets.ts: Buffer.isBuffer(req.body)',
  'apps/api/src/http/routes/native-assets.ts: Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0)',
  'apps/api/src/modules/identity-access/http/account-session-routes.ts: token'
], 'the sign-in\'s token is all this server reads of a request\'s body');
assert.deepEqual(fontProxies, [], 'the server names no third-party font host and no proxy for one');

/* The rule sees a body however it is reached. */
for (const [text, seen] of [
  ['if (req.body === null) return;', []], ['const id = req.body.principalId;', ['principalId']], ['use((req.body as Fields)!.workspace);', ['workspace']],
  ['member(req.body, \'role\');', ['role']], ['const { principalId } = req.body;', ['{ principalId } = req.body']], ['const body = req.body;', ['body = req.body']], ['answer.body.code;', []]
]) assert.deepEqual(bodyUses(ts.createSourceFile('example.ts', text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)), seen, text);

console.log('module rules: ok');
