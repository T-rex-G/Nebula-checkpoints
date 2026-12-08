// Koa 1 supplies a generator's receiver. A constructed Koa application
// supplies the first argument to ordinary Koa 2 middleware.
import ts from 'typescript';
import { intact, library } from './uranus-ts-libraries.ts';
import { constInitializer, member, methodReplaced, reassigned, unwrap } from './uranus-ts-symbols.ts';
import type { SemanticValue } from './uranus-ts-values.ts';

function application(fn: ts.FunctionLikeDeclaration, checker: ts.TypeChecker): ts.Expression | null {
  if (!ts.isArrowFunction(fn) && !ts.isFunctionExpression(fn)) return null;
  const call = fn.parent;
  if (!ts.isCallExpression(call) || call.arguments.length !== 1 || call.arguments[0] !== fn) return null;
  const use = member(call.expression, checker);
  if (use?.name !== 'use' || !intact(use.base, ['use'], checker) || methodReplaced(call, use.base, 'use', checker)) return null;
  let node = unwrap(use.base);
  for (let i = 0; i < 12 && ts.isIdentifier(node); i++) {
    const init = constInitializer(node, checker);
    if (!init) return null;
    node = unwrap(init);
  }
  if (!ts.isCallExpression(node) && !ts.isNewExpression(node)) return null;
  if (Boolean(fn.asteriskToken) !== ts.isCallExpression(node)) return null;
  const pkg = library(node.expression, checker);
  return pkg?.package === 'koa' && pkg.moduleObject ? use.base : null;
}

function context(expr: ts.Expression, checker: ts.TypeChecker): ts.Expression | null {
  let node = unwrap(expr);
  for (let i = 0; i < 12 && ts.isIdentifier(node); i++) {
    const init = constInitializer(node, checker);
    if (!init) break;
    node = unwrap(init);
  }
  if (node.kind === ts.SyntaxKind.ThisKeyword) {
    for (let p: ts.Node = node.parent; p && !ts.isSourceFile(p); p = p.parent) {
      if (ts.isClassLike(p)) return null;
      if (ts.isFunctionLike(p) && !ts.isArrowFunction(p))
        return ts.isFunctionExpression(p) && p.asteriskToken ? application(p, checker) : null;
    }
  }
  if (!ts.isIdentifier(node)) return null;
  const decl = checker.getSymbolAtLocation(node)?.valueDeclaration;
  if (!decl || !ts.isParameter(decl) || decl.name !== decl.parent.parameters[0]?.name || decl.dotDotDotToken ||
      decl.initializer || reassigned(decl, checker)) return null;
  const fn = decl.parent;
  return (ts.isFunctionExpression(fn) || ts.isArrowFunction(fn)) && !fn.asteriskToken ? application(fn, checker) : null;
}

export function koaInput(expression: ts.Expression, checker: ts.TypeChecker): boolean {
  const prop = member(expression, checker);
  if (!prop) return false;
  let base = prop.base;
  const parent = member(base, checker);
  if (parent?.name === 'query' || parent?.name === 'headers') base = parent.base;
  else if (!['url', 'originalUrl', 'path', 'querystring', 'search'].includes(prop.name)) return false;
  const request = member(base, checker);
  if (request?.name === 'request') base = request.base;
  const app = context(base, checker);
  if (!app || !intact(app, ['context', prop.name], checker) || !intact(app, ['context', 'request'], checker) || !intact(app, ['request', prop.name], checker)) return false;
  for (let n = expression; n !== base;) {
    const part = member(n, checker);
    if (!part || methodReplaced(n, part.base, part.name, checker) || !intact(part.base, [part.name], checker)) return false;
    n = part.base;
  }
  return true;
}

export function koaRedirect(call: ts.CallExpression, checker: ts.TypeChecker): ts.Expression | undefined {
  const method = member(call.expression, checker);
  if (method?.name !== 'redirect' || call.arguments.length !== 1 || !intact(method.base, ['redirect'], checker) ||
      methodReplaced(call, method.base, 'redirect', checker)) return undefined;
  const app = context(method.base, checker);
  return app && intact(app, ['context', 'redirect'], checker) ? call.arguments[0] : undefined;
}

// A path component after a fixed authority or local directory cannot choose
// the authority. Unknown leading expressions leave this question unresolved.
export function redirectValue(argument: ts.Expression, read: (e: ts.Expression) => SemanticValue): SemanticValue {
  let head = unwrap(argument);
  while (ts.isBinaryExpression(head) && head.operatorToken.kind === ts.SyntaxKind.PlusToken) head = unwrap(head.left);
  const prefix = ts.isTemplateExpression(head) ? head.head.text : read(head).atom;
  if (typeof prefix === 'string' && (/^https?:\/\/[\w.-]+(?::\d+)?\//i.test(prefix) || /^\/[\w.-]+\//.test(prefix)))
    return { kind: 'literal' };
  if (head !== unwrap(argument) && typeof prefix !== 'string' && read(head).kind !== 'input') return { kind: 'unknown' };
  return read(argument);
}
