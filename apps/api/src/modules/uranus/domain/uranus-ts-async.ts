// Prefixes which may prevent an async return from fulfilling. The ordinary
// return evaluator still owns parameter binding, branches, field reads and joins.
import ts from 'typescript';
import type { RuntimeFunction } from './uranus-ts-call-targets.ts';
import { runtimeFunction } from './uranus-ts-control.ts';
import { globalName, member, unwrap } from './uranus-ts-symbols.ts';

// Native async functions use intrinsics even when a lexical binding is named
// Promise. Exposure of the intrinsic prototype invalidates promise adoption.
export function exposesPromisePrototype(id: ts.Identifier, checker: ts.TypeChecker): boolean {
  if (!globalName(id, 'Promise', checker)) return false;
  const use = id.parent;
  if ((ts.isPropertyAccessExpression(use) || ts.isElementAccessExpression(use)) && use.expression === id) {
    const access = member(use, checker);
    return !access || access.name === 'prototype';
  }
  return !(ts.isNewExpression(use) && use.expression === id) && !ts.isTypeReferenceNode(use);
}

interface Prefix { site: ts.Node; expression?: ts.Expression }

export function asyncPrefixes(visit: () => boolean) {
  const cache = new WeakMap<RuntimeFunction, readonly Prefix[]>();
  return (fn: RuntimeFunction): readonly Prefix[] | null => {
    const prior = cache.get(fn);
    if (prior !== undefined) return prior;
    const checks: Prefix[] = [];
    // A value-only summary may discard an operand (comma, unused argument,
    // typeof, etc.). A rejection there still prevents the enclosing return.
    const expressions: ts.Node[] = [];
    if (!ts.isBlock(fn.body)) expressions.push(fn.body);
    const stack: ts.Statement[] = ts.isBlock(fn.body) ? [fn.body] : [];
    while (stack.length) {
      if (!visit()) return null;
      const node = stack.pop();
      if (!node) break;
      if (ts.isBlock(node)) {
        for (const child of node.statements) {
          if (!visit()) return null;
          stack.push(child);
        }
      } else if (ts.isIfStatement(node)) {
        // A simple guard can be indeterminate without executing application code.
        if (!ts.isIdentifier(unwrap(node.expression))) checks.push({ site: node, expression: node.expression });
        expressions.push(node.expression);
        stack.push(node.thenStatement);
        if (node.elseStatement) stack.push(node.elseStatement);
      } else if (ts.isVariableStatement(node)) {
        for (const decl of node.declarationList.declarations) {
          if (!visit()) return null;
          if (!ts.isIdentifier(decl.name)) checks.push({ site: decl });
          else if (decl.initializer) {
            checks.push({ site: decl, expression: decl.initializer });
            expressions.push(decl.initializer);
          }
        }
      } else if (ts.isExpressionStatement(node)) {
        checks.push({ site: node, expression: node.expression });
        expressions.push(node.expression);
      } else if (ts.isReturnStatement(node)) {
        if (node.expression) expressions.push(node.expression);
      } else if (!ts.isEmptyStatement(node) && !ts.isFunctionDeclaration(node))
        checks.push({ site: node });
    }
    while (expressions.length) {
      if (!visit()) return null;
      const expression = expressions.pop();
      if (!expression || runtimeFunction(expression)) continue;
      if (ts.isAwaitExpression(expression)) checks.push({ site: expression, expression });
      ts.forEachChild(expression, child => { expressions.push(child); });
    }
    cache.set(fn, checks);
    return checks;
  };
}
