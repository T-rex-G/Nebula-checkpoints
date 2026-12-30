/*
 * What the tracer would read too much into, or too little, written shorter.
 *
 * It takes each name in a test of a list for settled, `stop` in `!WALKS.includes(walk) || !stop` as well; each name in
 * `isKnown.test(name) ? 'a' : null` for what comes out of it; a list that has been through `.filter(Boolean)` for another
 * thing; and an address that begins with `/` for one of this site, though `/${to}` may be `//elsewhere.example`.
 */
import ts from 'typescript';
import { calledOn } from './uranus-ts-address.ts';
import { onlyReads, TESTS } from './uranus-ts-inline.ts';
import { givenTo, type Module } from './uranus-ts-modules.ts';
import { CHANNELS } from './uranus-ts-request.ts';
import type { Mark } from './uranus-ts-settle.ts';
import { unwrap } from './uranus-ts-symbols.ts';
import { chainOf, each, edited, type Edit } from './uranus-ts-text.ts';

const LONGEST = 800;
/* What the tracer takes for a number whatever it is a field of. */
const COUNTS = /^(?:length|size|byteLength|count|isArray)$/;
const LISTED = /(?:\.(?:includes|has|test|some|every|indexOf|startsWith|endsWith|isInteger|isSafeInteger)|\bisFinite|\bisNaN)\s*\(/;
/* A test of who asks is read by other rules. */
const WHO = /user|session|account|auth|owner|admin|member|role|token/i;
const COMPARES: ReadonlySet<ts.SyntaxKind> = new Set([ts.SyntaxKind.EqualsEqualsToken, ts.SyntaxKind.EqualsEqualsEqualsToken, ts.SyntaxKind.ExclamationEqualsToken, ts.SyntaxKind.ExclamationEqualsEqualsToken,
  ts.SyntaxKind.LessThanToken, ts.SyntaxKind.LessThanEqualsToken, ts.SyntaxKind.GreaterThanToken, ts.SyntaxKind.GreaterThanEqualsToken]);
const isKind = (node: ts.Node, ...kinds: ts.SyntaxKind[]): boolean => kinds.includes(node.kind);
const isFixed = (node: ts.Expression): boolean => ts.isStringLiteralLike(node) || ts.isNumericLiteral(node) || isKind(node, ts.SyntaxKind.NullKeyword, ts.SyntaxKind.TrueKeyword, ts.SyntaxKind.FalseKeyword) || (ts.isIdentifier(node) && node.text === 'undefined');

/* The one value that a plain test is of: `stop` of `!stop`, `typeof stop !== "string"` and `stop.length > 9`. Null for a comparison of two things, which may say whose something is. */
function testedIn(expression: ts.Expression): string | null {
  const node = unwrap(expression);
  if (ts.isPrefixUnaryExpression(node) && node.operator === ts.SyntaxKind.ExclamationToken) return testedIn(node.operand);
  if (ts.isTypeOfExpression(node)) return testedIn(node.expression);
  if (ts.isBinaryExpression(node)) return COMPARES.has(node.operatorToken.kind) && isFixed(unwrap(node.right)) ? testedIn(node.left) : null;
  return chainOf(node)?.root ?? null;
}
/* The tests that stand beside the test of a list, of other values than those in it. */
function besides(condition: ts.Expression): { readonly tests: readonly ts.Expression[]; readonly text: string } {
  const whole = unwrap(condition);
  const kind = ts.isBinaryExpression(whole) ? whole.operatorToken.kind : ts.SyntaxKind.Unknown;
  if (kind !== ts.SyntaxKind.BarBarToken && kind !== ts.SyntaxKind.AmpersandAmpersandToken) return { tests: [], text: '' };
  const split = (one: ts.Expression): ts.Expression[] => {
    const node = unwrap(one);
    return ts.isBinaryExpression(node) && node.operatorToken.kind === kind ? [...split(node.left), ...split(node.right)] : [one];
  };
  const parts = split(whole);
  const listed = parts.filter(one => LISTED.test(one.getText()));
  const inList = listed.map(one => one.getText()).join(' ');
  const tests = listed.length ? parts.filter(one => {
    const name = listed.includes(one) ? null : testedIn(one);
    return name !== null && !WHO.test(one.getText()) && !new RegExp(String.raw`(?<![\w$])${name.replaceAll('$', String.raw`\$`)}(?![\w$])`).test(inList);
  }) : [];
  return { tests, text: kind === ts.SyntaxKind.BarBarToken ? 'false' : 'true' };
}

/* Whether nothing but the program's own can come out: `test ? "a" : null`, `isKnown && "a"`. */
function isOwn(expression: ts.Expression): boolean {
  const node = unwrap(expression);
  if (isFixed(node)) return true;
  if (ts.isConditionalExpression(node)) return isOwn(node.whenTrue) && isOwn(node.whenFalse);
  if (!ts.isBinaryExpression(node)) return false;
  const { left, right, operatorToken } = node;
  if (operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken) return isOwn(right);
  return isKind(operatorToken, ts.SyntaxKind.BarBarToken, ts.SyntaxKind.QuestionQuestionToken) && isOwn(left) && isOwn(right);
}
/* The text that an object which is given once has under a name: `"orchard"` for `filter.yard` of `{ limit: 20, yard: "orchard" }`. */
const fields = new WeakMap<ts.Node, ReadonlyMap<string, string>>();
function fieldsOf(whole: ts.ObjectLiteralExpression): ReadonlyMap<string, string> {
  const before = fields.get(whole);
  if (before) return before;
  const found = new Map(whole.properties.some(ts.isSpreadAssignment) ? [] : whole.properties.flatMap((one): [string, string][] => {
    const value = ts.isPropertyAssignment(one) && ts.isIdentifier(one.name) ? unwrap(one.initializer) : null;
    return value && ts.isIdentifier(one.name ?? value) && (ts.isStringLiteralLike(value) || ts.isNumericLiteral(value)) ? [[one.name?.getText() ?? '', value.getText()]] : [];
  }));
  fields.set(whole, found);
  return found;
}
function fieldOf(node: ts.PropertyAccessExpression, module: Module): string | null {
  const base = unwrap(node.expression);
  const given = ts.isIdentifier(base) && !module.changed.has(base.text) && !module.touches.loose.has(base.text) ? givenTo(base.text, module, base) : null;
  const whole = given && unwrap(given);
  return whole && ts.isObjectLiteralExpression(whole) ? fieldsOf(whole).get(node.name.text) ?? null : null;
}
/* `/${to}`, `"/" + to`: the one slash that an address begins with, where a value comes next. */
function slashOf(address: ts.Expression): Edit | null {
  let node = unwrap(address);
  if (ts.isTemplateExpression(node)) return node.head.text === '/' ? { from: node.head.getStart(), to: node.head.end, text: '`${' } : null;
  let first: ts.Expression | null = null;
  while (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.PlusToken) { first = node.right; node = unwrap(node.left); }
  return first && ts.isStringLiteralLike(node) && node.text === '/' && !ts.isStringLiteralLike(unwrap(first)) ? { from: node.getStart(), to: first.getStart(), text: '' } : null;
}

/* `const own = isKnown.test(id) && "a"`, `const ids = [1]`: a name that is worth one of the program's own texts wherever its block has it, where the file has no other of that name. */
function markOf(node: ts.VariableDeclaration, { path, source, declared }: Module): Mark | null {
  const value = node.initializer && unwrap(node.initializer);
  const isKept = value && ts.isIdentifier(node.name) && Boolean(ts.getCombinedNodeFlags(node) & ts.NodeFlags.Const) && declared.get(node.name.text)?.length === 1 && value.end - value.pos <= LONGEST;
  if (!isKept || !ts.isIdentifier(node.name) || !(isOwn(value) || (ts.isArrayLiteralExpression(value) && value.elements.every(isFixed)))) return null;
  let around: ts.Node = node;
  while (around.parent && !ts.isBlock(around) && !ts.isSourceFile(around)) around = around.parent;
  const lineAt = (at: number): number => source.getLineAndCharacterOfPosition(at).line + 1;
  return { path, name: node.name.text, from: lineAt(node.getStart(source)), to: lineAt(around.end) };
}

export function shortened(module: Module, marks: Mark[]): string {
  const { source } = module;
  const edits: Edit[] = [];
  const put = (node: ts.Node, text: string): void => { edits.push({ from: node.getStart(source), to: node.end, text }); };
  each(source, node => {
    const mark = ts.isVariableDeclaration(node) ? markOf(node, module) : null;
    if (mark) marks.push(mark);
    const isShort = node.end - node.pos <= LONGEST;
    if (ts.isIfStatement(node) && node.expression.end - node.expression.pos <= LONGEST && LISTED.test(node.expression.getText(source))) {
      const { tests, text } = besides(node.expression);
      tests.forEach(one => { put(one, text); });
    }
    const asks = ts.isConditionalExpression(node) ? node.condition : ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken ? node.left : null;
    if (asks && isShort && ts.isExpression(node) && isOwn(node) && TESTS.test(asks.getText(source)) && onlyReads(node)) put(node, '\'a\'');
    if (ts.isPropertyAccessExpression(node) && !(ts.isCallExpression(node.parent) && node.parent.expression === node)) {
      const text = fieldOf(node, module);
      if (text !== null) put(node, text);
      /* `req.query.size` is a text that is sent, and not how long the query is. */
      if (COUNTS.test(node.name.text) && CHANNELS.has(chainOf(node.expression)?.keys.at(-1) ?? '')) put(node.name, `${node.name.text}$`);
    }
    if (!ts.isCallExpression(node)) return;
    const list = calledOn(node, 'filter');
    if (list && node.arguments[0]?.getText(source) === 'Boolean') edits.push({ from: list.end, to: node.end, text: '' });
    if (calledOn(node, 'redirect')) edits.push(...node.arguments.flatMap(one => slashOf(one) ?? []));
  });
  return edited(source.text, edits);
}
