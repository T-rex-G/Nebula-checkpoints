// A named field is a projection of the constructor input. The getter alone
// cannot establish an entrypoint. Read it in the caller's reaching environment.
import ts from 'typescript';
import { globalName, member, methodReplaced, unwrap } from './uranus-ts-symbols.ts';
import type { SemanticValue } from './uranus-ts-values.ts';

type Initializer = (use: ts.Identifier, otherRead: (ref: ts.Identifier) => boolean) => ts.Expression | null;

function namedGet(use: ts.Identifier): boolean {
  const access = use.parent;
  return ts.isPropertyAccessExpression(access) && access.expression === use && access.name.text === 'get' &&
    ts.isCallExpression(access.parent) && access.parent.expression === access && access.parent.arguments.length === 1 &&
    !!access.parent.arguments[0] && ts.isStringLiteralLike(access.parent.arguments[0]);
}

export function queryProjection(call: ts.CallExpression, checker: ts.TypeChecker, initializer: Initializer,
  read: (node: ts.Expression) => SemanticValue, platformIntact: () => boolean): SemanticValue | undefined {
  const access = member(call.expression, checker);
  if (access?.name !== 'get' || call.arguments.length !== 1 || !call.arguments[0] || !ts.isStringLiteralLike(call.arguments[0])) return;
  const receiver = unwrap(access.base);
  const init = ts.isIdentifier(receiver) ? initializer(receiver, namedGet) : receiver;
  const node = init && unwrap(init);
  if (!node || !ts.isNewExpression(node) || !globalName(node.expression, 'URLSearchParams', checker) ||
      !node.arguments || node.arguments.length !== 1 || !node.arguments[0] || ts.isSpreadElement(node.arguments[0]) ||
      !platformIntact() || methodReplaced(call, receiver, 'get', checker)) return;
  const input = read(node.arguments[0]);
  if (typeof input.atom === 'string') return { kind: 'literal' };
  if (input.kind !== 'input') return { kind: 'unknown', reason: 'unresolved-call' };
  return { ...input, wholeQuery: undefined, filterOperand: 'primitive', conditional: input.conditional || !input.wholeQuery };
}
