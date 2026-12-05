// Per-walk primitive facts. A local is identified by its declaration and
// expires at the end of its enclosing block. Fields never acquire constants.
import { at, closing, isPunc, partners, ternary, type Tokens } from './uranus-cfamily-lex.ts';
import { joinArms, type Scope } from './uranus-cfamily-values.ts';
import { javaValue, JAVA_UNKNOWN, JAVA_UNTRUSTED, sameJavaValue, type JavaValue } from './uranus-java-values.ts';

interface Binding { type: string; declaration: number; end: number; value: JavaValue }
const writes = new Set(['=', '+=', '-=', '*=', '/=', '%=', '^=', '&=', '|=', '<<=', '>>=', '>>>=', '++', '--']);
export class JavaLocals {
  private readonly scopes = new WeakMap<Scope, Map<string, Binding>>();
  private readonly tokens: Tokens;
  constructor(tokens: Tokens) { this.tokens = tokens; }

  reset(scope: Scope): void { this.scopes.delete(scope); }
  copy(scope: Scope): Scope {
    const copy = new Map(scope);
    const bindings = this.scopes.get(scope);
    if (bindings) this.scopes.set(copy, new Map(bindings));
    return copy;
  }
  join(scope: Scope, arms: readonly Scope[], covered: boolean): void {
    joinArms(scope, arms, covered);
    const bindings = this.scopes.get(scope);
    if (!bindings) return;
    for (const [name, before] of bindings) {
      let result = covered ? undefined : before.value;
      for (const arm of arms) {
        const binding = this.scopes.get(arm)?.get(name);
        if (!binding || binding.declaration !== before.declaration || (result && !sameJavaValue(result, binding.value))) {
          result = JAVA_UNKNOWN; break;
        }
        result = binding.value;
      }
      bindings.set(name, { ...before, value: result ?? JAVA_UNKNOWN });
    }
  }
  read(from: number, to: number, scope: Scope): JavaValue {
    const bindings = this.scopes.get(scope);
    return javaValue(this.tokens, from, to, name => {
      const local = bindings?.get(name);
      return local && local.end > from ? local.value : scope.get(name) ? JAVA_UNTRUSTED : JAVA_UNKNOWN;
    });
  }
  // A sink in a conditional initializer or return expression runs only on
  // the selected arm. Bound recursive inspection separately from value reads.
  visitChoice(scope: Scope, from: number, to: number, visit: (a: number, b: number, conditional: boolean) => void): boolean {
    if (to - from > 128) return false;
    if (at(this.tokens, from).v === 'return') from++;
    while (isPunc(this.tokens[from], '(') && closing(this.tokens, from) === to - 1) { from++; to--; }
    const choice = ternary(this.tokens, from, to);
    if (!choice) return false;
    const [question, colon] = choice;
    const condition = this.read(from, question, scope);
    visit(from, question, false);
    if (condition.kind !== 'boolean' || condition.value) visit(question + 1, colon, condition.kind !== 'boolean');
    if (condition.kind !== 'boolean' || !condition.value) visit(colon + 1, to, condition.kind !== 'boolean');
    return true;
  }
  forget(scope: Scope, from: number, to: number): void {
    const bindings = this.scopes.get(scope);
    if (!bindings?.size) return;
    if (to - from > 4096) { bindings.clear(); return; }
    for (let i = from; i < to; i++) {
      const op = at(this.tokens, i);
      if (op.t !== 'punc' || !writes.has(op.v)) continue;
      for (const index of op.v === '++' || op.v === '--' ? [i - 1, i + 1] : [i - 1]) {
        const id = at(this.tokens, index);
        if (id.t !== 'id') {
          // Parenthesized and other compound lvalues can conceal the binding.
          if (id.v === ')' || id.v === '(') bindings.clear();
          continue;
        }
        const old = bindings.get(id.v);
        if (old) bindings.set(id.v, { ...old, value: JAVA_UNKNOWN });
      }
    }
  }
  guardEnd(start: number, body: number): number {
    const before = at(this.tokens, start - 1);
    if (before.t !== 'punc' || !['{', ';', '}'].includes(before.v)) return body;
    return this.end(start);
  }
  declare(scope: Scope, from: number, to: number): void {
    const start = at(this.tokens, from).v === 'final' ? from + 1 : from;
    if (['String', 'int', 'char', 'boolean'].includes(at(this.tokens, start).v) && to === start + 2 && at(this.tokens, to - 1).t === 'id') this.assign(scope, start, to, JAVA_UNKNOWN);
  }
  private end(start: number): number {
    const pairs = partners(this.tokens);
    for (let i = start - 1, steps = 0; i >= 0 && steps++ < 128; i--) {
      const t = at(this.tokens, i);
      if (t.t !== 'punc') continue;
      if (t.v === '{') return closing(this.tokens, i);
      if (t.v === '(') break;
      if (t.v === '}' || t.v === ')' || t.v === ']') i = pairs[i] ?? -1;
    }
    return -1;
  }
  assign(scope: Scope, start: number, op: number, value: JavaValue): void {
    if (at(this.tokens, start).v === 'final') start++;
    const target = at(this.tokens, op - 1);
    if (target.t !== 'id') return;
    let bindings = this.scopes.get(scope);
    let binding = bindings?.get(target.v);
    if (op === start + 2) {
      const type = at(this.tokens, start).v;
      const end = this.end(start);
      if (!['String', 'int', 'char', 'boolean'].includes(type) || end <= op) {
        bindings?.delete(target.v); return;
      }
      if (!bindings) { bindings = new Map(); this.scopes.set(scope, bindings); }
      if (bindings.size >= 256 && !binding) return;
      binding = { type, end, declaration: start, value: JAVA_UNKNOWN };
    } else if (op !== start + 1 || !binding || binding.end <= start) return;
    if (!binding || !bindings) return;
    if (binding.type === 'int' && value.kind === 'char') value = { kind: 'int', value: value.value };
    if (value.kind !== 'untrusted' && value.kind !== (binding.type === 'String' ? 'string' : binding.type)) value = JAVA_UNKNOWN;
    bindings.set(target.v, { ...binding, value });
  }
}
