import ts from 'typescript';
import type { RuntimeFunction } from './uranus-ts-call-targets.ts';
import type { ReturnTerm } from './uranus-return-summary.ts';
import { member, unwrap } from './uranus-ts-symbols.ts';

interface Plan {
  slots: ts.Symbol[];
  body: ReturnTerm<ts.Expression>;
  exit: ts.Node;
}
type Term = ReturnTerm<ts.Expression>;

export function returnSummaries(symbol: (site: ts.Node) => ts.Symbol | undefined, stable: (id: ts.Symbol) => boolean,
    modeled: (site: ts.Expression) => boolean, visit: () => boolean) {
  const plans = new WeakMap<RuntimeFunction, Plan | null>();
  const capacity = 256;
  // Cold calls use the generic reader. A bounded FIFO of first observations
  // prevents single-use helpers from consuming the compiled-plan allowance.
  const seenOnce = new Set<RuntimeFunction>();
  let entries = 0;
  function compileReturn(fn: RuntimeFunction): Plan | null {
    let exit: ts.Node = fn.body;
    let expression: ts.Expression;
    if (ts.isBlock(fn.body)) {
      const first = fn.body.statements[0];
      if (fn.body.statements.length !== 1 || !first || !ts.isReturnStatement(first) || !first.expression) return null;
      exit = first;
      expression = first.expression;
    } else expression = fn.body;
    if (fn.parameters.length > 8) return null;
    const slots: ts.Symbol[] = [];
    for (const p of fn.parameters) {
      if (!visit() || !ts.isIdentifier(p.name) || p.initializer || p.dotDotDotToken) return null;
      const id = symbol(p.name);
      if (!id || !stable(id) || slots.includes(id)) return null;
      slots.push(id);
    }
    function slotOf(node: ts.Expression) {
      const id = ts.isIdentifier(node) && symbol(node);
      const index = id ? slots.indexOf(id) : -1;
      return index < 0 ? undefined : index;
    }
    let count = 0;
    function lower(expr: ts.Expression, depth: number): Term {
      const site = unwrap(expr);
      if (++count <= 24 && depth < 6 && visit()) {
        if (depth === 0 && ts.isConditionalExpression(site)) {
          return { op: 'choice', site, guard: site.condition, slot: slotOf(unwrap(site.condition)),
            yes: lower(site.whenTrue, depth + 1), no: lower(site.whenFalse, depth + 1) };
        }
        if (ts.isIdentifier(site)) {
          const slot = slotOf(site);
          if (slot !== undefined && !modeled(site)) return { op: 'argument', site, slot };
        }
        const field = member(site);
        if (field && !modeled(site)) {
          const base = lower(field.base, depth + 1);
          if (base.op !== 'read') return { op: 'field', site, base, name: field.name };
        }
      }
      // A capture or embedded call is read in the current lexical environment.
      return { op: 'read', site };
    }
    const body = lower(expression, 0);
    return body.op === 'read' ? null : { body, exit, slots };
  }
  return function lookup(fn: RuntimeFunction): Plan | null {
    const saved = plans.get(fn);
    if (saved !== undefined) return saved;
    if (entries >= capacity) return null;
    if (!seenOnce.delete(fn)) {
      if (seenOnce.size === capacity) {
        const oldest = seenOnce.values().next().value;
        if (oldest) seenOnce.delete(oldest);
      }
      seenOnce.add(fn);
      return null;
    }
    entries++;
    const plan = compileReturn(fn);
    plans.set(fn, plan);
    return plan;
  };
}
