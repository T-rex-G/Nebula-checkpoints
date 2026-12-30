/*
 * Addresses whose site a test has settled.
 *
 * `const url = new URL(to); if (url.origin !== SITE) return …` says which site `url`, and `to`, lead to. It says nothing of
 * what else is in the address, so it counts only where one is called, gone to or given back, and not for `url.searchParams`.
 */
import ts from 'typescript';
import { givenTo, type Module, type Modules } from './uranus-ts-modules.ts';
import { unwrap } from './uranus-ts-symbols.ts';
import { chainOf } from './uranus-ts-text.ts';

export const calledOn = (node: ts.Expression, ...names: readonly string[]): ts.Expression | null => {
  const called = ts.isCallExpression(node) ? unwrap(node.expression) : null;
  return called && ts.isPropertyAccessExpression(called) && names.includes(called.name.text) ? called.expression : null;
};
/* What is asked about: `x`, or `req.query.x`; `x.toLowerCase()` and `String(x)` ask about `x`. */
function askedOf(expression: ts.Expression): ts.Expression {
  const node = unwrap(expression);
  const inner = calledOn(node, 'toLowerCase', 'toUpperCase', 'toString') ?? (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === 'String' ? node.arguments[0] : undefined);
  return inner ? askedOf(inner) : node;
}
export const asked = (expression: ts.Expression | undefined): string | null => (expression ? chainOf(askedOf(expression))?.text ?? null : null);

const DEEPEST_CHOICE = 4;
/* What each `new URL(to, SITE)` reads, of one, or of a choice between such: `isAddress(to) ? new URL(to) : new URL(HOME)`. Null for anything else. */
function readBy(expression: ts.Expression | null, depth = 0): readonly string[] | null {
  const node = expression && unwrap(expression);
  if (!node) return null;
  if (ts.isConditionalExpression(node)) {
    if (depth >= DEEPEST_CHOICE) return null;
    const [one, other] = [readBy(node.whenTrue, depth + 1), readBy(node.whenFalse, depth + 1)];
    return one && other && [...one, ...other];
  }
  if (!ts.isNewExpression(node) || chainOf(node.expression)?.text !== 'URL') return null;
  const from = asked(node.arguments?.[0]);
  return from === null ? [] : [from];
}
/* The names whose site is known once this part of an address is: `url` and `to` for `url.origin`, `to` for `new URL(to).host`; none for anything else. */
export function addressed(part: ts.Expression | undefined, module: Module): readonly string[] {
  if (!part) return [];
  const named = askedOf(part);
  /* `const { hostname } = new URL(to)` is `hostname = url$1.hostname` by then. */
  const given = ts.isIdentifier(named) ? givenTo(named.text, module, named) : null;
  const node = given ? askedOf(given) : named;
  if (!ts.isPropertyAccessExpression(node) || !/^(?:origin|host|hostname)$/.test(node.name.text)) return [];
  const base = unwrap(node.expression);
  if (!ts.isIdentifier(base)) return readBy(base) ?? [];
  const read = readBy(givenTo(base.text, module, base));
  return read ? [base.text, ...read] : [];
}

const DEEPEST = 6;
/* What the program itself says: a literal, a setting, or a part of an address that is made of such. */
export function isOwnWord(expression: ts.Expression, module: Module, modules: Modules, depth = 0): boolean {
  const node = unwrap(expression);
  if (depth > DEEPEST) return false;
  const again = (one: ts.Expression, where = module): boolean => isOwnWord(one, where, modules, depth + 1);
  if (ts.isStringLiteralLike(node) || chainOf(node)?.text.startsWith('process.env.')) return true;
  if (ts.isBinaryExpression(node)) return [ts.SyntaxKind.QuestionQuestionToken, ts.SyntaxKind.BarBarToken].includes(node.operatorToken.kind) && again(node.left) && again(node.right);
  if (ts.isNewExpression(node)) return chainOf(node.expression)?.text === 'URL' && Boolean(node.arguments?.length) && Boolean(node.arguments?.every(one => again(one)));
  const place = ts.isIdentifier(node) || ts.isPropertyAccessExpression(node) ? modules.named(module, node) : null;
  if (place && ts.isExpression(place.node) && place.node !== node) return again(place.node, place.module);
  return ts.isPropertyAccessExpression(node) && /^(?:origin|host|hostname|href)$/.test(node.name.text) && again(node.expression);
}

/* Whether all of an address goes on where it stands: `load(to)`, `url.href`; not `url.searchParams`, nor `to.split("/")`. */
export function isWhole(use: ts.Node): boolean {
  const { parent } = use;
  const isRead = (ts.isPropertyAccessExpression(parent) || ts.isElementAccessExpression(parent)) && parent.expression === use;
  return !isRead || (ts.isPropertyAccessExpression(parent) && /^(?:href|origin|toString|toJSON)$/.test(parent.name.text));
}
