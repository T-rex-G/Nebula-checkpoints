// Immediate JavaScript values and their bounded control-flow joins.
import type ts from 'typescript';

export interface SemanticValue {
  readonly kind: 'literal' | 'scalar' | 'encoded-text' | 'trusted-html' | 'input' | 'unknown';
  readonly origin?: ts.Node;
  readonly steps?: readonly ts.Node[];
  readonly conditional?: boolean;
  /** Observable only at an await or async return boundary. Never a synchronous field. */
  readonly fulfillment?: SemanticValue;
  /** The immediate value came from a resolved async invocation or its observed fulfillment. */
  readonly asyncResult?: true;
  readonly primitiveInput?: true;
  readonly wholeQuery?: true;
  readonly unresolvedReturn?: true;
  readonly pathConstruction?: true;
  /** Runtime shape for query fields. A node witnesses an unrestricted Express field. */
  readonly filterOperand?: ts.Node | 'primitive';
  readonly truth?: boolean;
  readonly atom?: string | number | boolean | null;
  readonly plain?: boolean;
  readonly reason?: string;
  readonly project?: (name: string, depth: number) => SemanticValue;
}
export const unknown: SemanticValue = { kind: 'unknown' };
export const unresolvedCall: SemanticValue = { kind: 'unknown', reason: 'unresolved-call' };
export const unresolvedTag: SemanticValue = { kind: 'unknown', reason: 'unresolved-tag' };
export const unresolvedMember: SemanticValue = { kind: 'unknown', reason: 'unresolved-member' };
export const literal: SemanticValue = { kind: 'literal' };
export const undefinedValue: SemanticValue = { kind: 'literal', truth: false, plain: true, reason: 'undefined' };
export const scalar: SemanticValue = { kind: 'scalar' };
const opaqueSettlement: SemanticValue = { ...unresolvedCall, unresolvedReturn: true };

function primitiveResult(value: SemanticValue): boolean {
  return value.kind === 'literal' || value.kind === 'scalar' || value.kind === 'encoded-text' || value.primitiveInput === true;
}

// Promise resolution can invoke an object's then method. Forward only values
// with a proven primitive result or a fulfillment from a resolved async call.
export function settle(value: SemanticValue): SemanticValue {
  if (value.fulfillment) return { ...value.fulfillment, asyncResult: true };
  if (primitiveResult(value)) return value;
  return value.asyncResult ? { ...opaqueSettlement, asyncResult: true } : opaqueSettlement;
}

export function pending(result: SemanticValue): SemanticValue {
  return { ...opaqueSettlement, truth: true, asyncResult: true, fulfillment: result };
}

export function through(value: SemanticValue, node: ts.Node): SemanticValue {
  if (value.fulfillment) {
    const { fulfillment, ...immediate } = value;
    return { ...through(immediate, node), fulfillment: through(fulfillment, node) };
  }
  const project = value.project;
  if (project) return { ...value, project: (name, depth) => through(project(name, depth), node) };
  if (value.kind !== 'input') return value;
  const prior = value.steps ?? [];
  if (prior.includes(node) || prior.length >= 10 || node === value.origin) return value;
  return { ...value, steps: [...prior, node] };
}

export function valueAlternatives(visit: () => boolean, cutoff: () => SemanticValue, maxDepth: number) {
  /* A join represents alternatives. A concrete input on only one arm remains a
   * witness, with its conditional status carried through every caller. */
  function alternatives(values: readonly SemanticValue[]): SemanticValue {
    if (values.length === 1 && values[0]) return values[0];
    if (values.some(value => value.fulfillment)) {
      const immediate = values.map(({ fulfillment, ...rest }) => rest);
      const raw = join(immediate);
      return { ...raw, unresolvedReturn: raw.unresolvedReturn || (raw.kind === 'unknown' && values.some(v => v.unresolvedReturn)) || undefined,
        asyncResult: values.every(v => v.asyncResult) || undefined, fulfillment: join(values.map(settle)) };
    }
    const result = join(values);
    if (!values.some(v => v.asyncResult)) return result;
    return { ...result, asyncResult: values.every(v => v.asyncResult) || undefined };
  }

  function join(values: readonly SemanticValue[]): SemanticValue {
    if (!values.length) return unknown;
    const witness = values.find(value => value.kind === 'input');
    if (witness) {
      const source = values.find(value => value.kind === 'input' && value.reason === 'unverified-tag') ??
        values.find(value => value.kind === 'input' && !value.conditional) ?? witness;
      const conditional = values.some(value => value.kind !== 'input' || value.conditional || value.origin !== source.origin);
      const open = values.find(v => v.filterOperand && v.filterOperand !== 'primitive');
      const filterOperand = open?.filterOperand ?? (values.every(v => v.filterOperand === 'primitive' || v.kind === 'scalar' ||
        v.kind === 'literal') ? 'primitive' : undefined);
      return { ...source, primitiveInput: values.every(primitiveResult) || undefined, conditional: source.conditional || conditional,
        filterOperand, wholeQuery: values.every(v => v.wholeQuery) || undefined };
    }
    const first = values[0];
    if (values.some(value => value.project)) {
      return { kind: 'unknown', truth: values.every(value => value.truth === true) ? true : undefined,
        project(name, depth) {
            if (depth >= maxDepth || !visit()) return cutoff();
            const fields: SemanticValue[] = [];
            for (const value of values) {
              if (!visit()) return cutoff();
              fields.push(value.project?.(name, depth + 1) ?? unknown);
            }
            return alternatives(fields);
          } };
    }
    if (values.some(value => value.reason === 'unresolved-tag')) return unresolvedTag;
    if (values.some(value => value.kind === 'unknown' && value.reason === 'unresolved-call')) return unresolvedCall;
    if (values.some(value => value.reason === 'unresolved-member'))
      return values.every(value => value.reason === 'unresolved-member' || value.kind === 'literal' || value.kind === 'scalar') ? unresolvedMember : unknown;
    if (first && values.every(value => value.kind === first.kind)) {
      if (first.kind === 'literal' || first.kind === 'scalar') return { kind: first.kind,
        pathConstruction: values.every(value => value.pathConstruction) ? true : undefined,
        truth: values.every(value => value.truth === first.truth) ? first.truth : undefined, plain: values.every(value => value.plain),
        atom: values.every(value => value.atom === first.atom) ? first.atom : undefined,
        reason: values.every(value => value.reason === first.reason) ? first.reason : undefined };
      return first;
    }
    if (values.every(value => value.kind === 'literal' || value.kind === 'scalar')) return literal;
    return unknown;
  }

  return alternatives;
}
