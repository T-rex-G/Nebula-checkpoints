// Values used to decide feasible Java paths. Only operations with known JVM
// semantics can yield a constant. Repository methods are never invoked.
import { at, isPunc, PAIRS, type Tokens } from './uranus-cfamily-lex.ts';

export type JavaValue =
  | { readonly kind: 'int' | 'char'; readonly value: number }
  | { readonly kind: 'string'; readonly value: string }
  | { readonly kind: 'boolean'; readonly value: boolean }
  | { readonly kind: 'unknown' | 'untrusted' };

export const JAVA_UNKNOWN = Object.freeze({ kind: 'unknown' } as const);
export const JAVA_UNTRUSTED = Object.freeze({ kind: 'untrusted' } as const);
const MAX_TOKENS = 128;
const MAX_DEPTH = 32;
const MAX_STRING = 512;
const int = (value: number): JavaValue => ({ kind: 'int', value: value | 0 });
const bool = (value: boolean): JavaValue => ({ kind: 'boolean', value });
const numeric = (v: JavaValue): number | undefined => v.kind === 'int' || v.kind === 'char' ? v.value : undefined;

export function sameJavaValue(left: JavaValue, right: JavaValue): boolean {
  return left.kind === right.kind && (!('value' in left) || ('value' in right && left.value === right.value));
}

export function javaCaseEqual(selector: JavaValue, label: JavaValue): boolean | undefined {
  const a = numeric(selector), b = numeric(label);
  if (a !== undefined && b !== undefined) return a === b;
  if (selector.kind === 'string' && label.kind === 'string') return selector.value === label.value;
  return undefined;
}

/* Nondecimal int literals may use all 32 bits. Decimal 2147483648 is
 * permitted only as the immediate operand of unary minus. */
function literalInt(text: string, negated = false): JavaValue {
  if (text.length > 64) return JAVA_UNKNOWN;
  let base = 10;
  if (/^0[xX]/.test(text)) base = 16;
  else if (/^0[bB]/.test(text)) base = 2;
  else if (text.length > 1 && text[0] === '0') base = 8;
  const digits = text.slice(base === 16 || base === 2 ? 2 : 0);
  const pattern = base === 16 ? /^[\da-f](?:_*[\da-f])*$/i : base === 2 ? /^[01](?:_*[01])*$/ :
    base === 8 ? /^[0-7](?:_*[0-7])*$/ : /^\d(?:_*\d)*$/;
  if (!pattern.test(digits)) return JAVA_UNKNOWN;
  const n = Number.parseInt(digits.replaceAll('_', ''), base);
  if (n > (base !== 10 ? 0xffffffff : negated ? 0x80000000 : 0x7fffffff)) return JAVA_UNKNOWN;
  return int(negated ? -n : n);
}

const precedence = new Map<string, number>([
  ['||', 1], ['&&', 2], ['|', 3], ['^', 4], ['&', 5], ['==', 6], ['!=', 6],
  ['<', 7], ['<=', 7], ['>', 7], ['>=', 7], ['<<', 8], ['>>', 8], ['>>>', 8],
  ['+', 9], ['-', 9], ['*', 10], ['/', 10], ['%', 10]
]);

function stringPart(value: JavaValue): string | undefined {
  if (value.kind === 'char') return String.fromCharCode(value.value);
  if ('value' in value) return String(value.value);
  return undefined;
}

function binary(op: string, left: JavaValue, right: JavaValue): JavaValue {
  if (left.kind === 'boolean') {
    if (op === '&&' && !left.value) return left;
    if (op === '||' && left.value) return left;
    if (right.kind === 'boolean') {
      switch (op) {
        case '&&': case '&': return bool(left.value && right.value);
        case '||': case '|': return bool(left.value || right.value);
        case '==': return bool(left.value === right.value);
        case '^': case '!=': return bool(left.value !== right.value);
      }
    }
  }
  if (left.kind === 'untrusted' || right.kind === 'untrusted') return JAVA_UNTRUSTED;
  if (op === '+' && (left.kind === 'string' || right.kind === 'string')) {
    const a = stringPart(left), b = stringPart(right);
    return a !== undefined && b !== undefined && a.length + b.length <= MAX_STRING ? { kind: 'string', value: a + b } : JAVA_UNKNOWN;
  }
  // String == tests object identity, which is absent from this domain.
  const a = numeric(left), b = numeric(right);
  if (a === undefined || b === undefined) return JAVA_UNKNOWN;
  switch (op) {
    case '+': return int(a + b);
    case '-': return int(a - b);
    case '*': return int(Math.imul(a, b));
    case '/': return b === 0 ? JAVA_UNKNOWN : int(Math.trunc(a / b));
    case '%': return b === 0 ? JAVA_UNKNOWN : int(a % b);
    case '<<': return int(a << b);
    case '>>': return int(a >> b);
    case '>>>': return int(a >>> b);
    case '|': return int(a | b);
    case '^': return int(a ^ b);
    case '&': return int(a & b);
    case '<': return bool(a < b);
    case '>': return bool(a > b);
    case '<=': return bool(a <= b);
    case '>=': return bool(a >= b);
    case '==': return bool(a === b);
    case '!=': return bool(a !== b);
    default: return JAVA_UNKNOWN;
  }
}

export function javaValue(tokens: Tokens, from: number, to: number, lookup: (name: string) => JavaValue | undefined): JavaValue {
  if (from < 0 || to > tokens.length || from >= to || to - from > MAX_TOKENS) return JAVA_UNKNOWN;
  let cursor = from;
  let valid = true, skipped = false;
  function fail(): JavaValue { valid = false; return JAVA_UNKNOWN; }
  function take(v: string): boolean {
    if (cursor >= to || !isPunc(tokens[cursor], v)) return false;
    cursor++;
    return true;
  }
  // Arguments in a short-circuited operand never execute. Consume an opaque
  // call only there, requiring every delimiter to close inside this expression.
  function skippedArguments(): JavaValue {
    if (!skipped) return fail();
    const stack = [')'];
    while (cursor < to && stack.length <= MAX_DEPTH) {
      const token = at(tokens, cursor++);
      if (token.t !== 'punc') continue;
      const close = PAIRS.get(token.v);
      if (close) stack.push(close);
      else if (token.v === ')' || token.v === ']' || token.v === '}') {
        if (stack.pop() !== token.v) break;
        if (!stack.length) return JAVA_UNKNOWN;
      }
    }
    return fail();
  }
  function atom(depth: number): JavaValue {
    if (depth > MAX_DEPTH || cursor >= to) return fail();
    const token = at(tokens, cursor++);
    let result: JavaValue;
    if (token.t === 'num') result = literalInt(token.v);
    else if (token.t === 'id') {
      if (take('(')) result = skippedArguments();
      else result = token.v === 'true' ? bool(true) : token.v === 'false' ? bool(false) : lookup(token.v) ?? JAVA_UNKNOWN;
    } else if (token.javaLiteral === 'string' && token.v.length <= MAX_STRING) result = { kind: 'string', value: token.v };
    else if (token.javaLiteral === 'char' && token.v.length === 1) result = { kind: 'char', value: token.v.charCodeAt(0) };
    else if (token.t === 'str') result = JAVA_UNKNOWN;
    else if (token.t === 'punc' && token.v === '(') {
      const type = at(tokens, cursor);
      if (type.t === 'id' && ['int', 'byte', 'short', 'char'].includes(type.v) && isPunc(tokens[cursor + 1], ')')) {
        cursor += 2;
        const operand = atom(depth + 1), n = numeric(operand);
        if (n === undefined) return operand.kind === 'untrusted' ? operand : JAVA_UNKNOWN;
        if (type.v === 'byte') return int(n << 24 >> 24);
        if (type.v === 'short') return int(n << 16 >> 16);
        return type.v === 'char' ? { kind: 'char', value: n & 0xffff } : int(n);
      }
      result = expression(0, depth + 1);
      if (!take(')')) return fail();
    } else if (token.t === 'punc' && ['!', '+', '-', '~'].includes(token.v)) {
      const next = at(tokens, cursor);
      if (token.v === '-' && next.t === 'num') { cursor++; return literalInt(next.v, true); }
      const operand = atom(depth + 1);
      if (operand.kind === 'untrusted') return operand;
      if (token.v === '!') return operand.kind === 'boolean' ? bool(!operand.value) : JAVA_UNKNOWN;
      const n = numeric(operand);
      return n === undefined ? JAVA_UNKNOWN : int(token.v === '-' ? -n : token.v === '~' ? ~n : n);
    } else return fail();
    while (take('.')) {
      const method = at(tokens, cursor++);
      if (method.t !== 'id') return fail();
      if (skipped) { result = take('(') ? skippedArguments() : JAVA_UNKNOWN; continue; }
      if (!take('(')) return fail();
      if (method.v === 'length' && take(')')) {
        result = result.kind === 'string' ? int(result.value.length) : JAVA_UNKNOWN;
      } else if (method.v === 'charAt' || method.v === 'equals') {
        const argument = expression(0, depth + 1);
        if (!take(')')) return fail();
        if (result.kind !== 'string') result = JAVA_UNKNOWN;
        else if (method.v === 'equals') result = argument.kind === 'string' ? bool(result.value === argument.value) : JAVA_UNKNOWN;
        else {
          const index = numeric(argument);
          result = index !== undefined && index >= 0 && index < result.value.length ?
            { kind: 'char', value: result.value.charCodeAt(index) } : JAVA_UNKNOWN;
        }
      } else return fail();
    }
    return result;
  }
  function expression(minimum: number, depth: number): JavaValue {
    let left = atom(depth);
    while (valid && cursor < to) {
      const op = at(tokens, cursor);
      const level = op.t === 'punc' ? precedence.get(op.v) : undefined;
      if (level === undefined || level < minimum) break;
      cursor++;
      const enclosing = skipped;
      skipped = enclosing || (left.kind === 'boolean' && (op.v === '&&' && !left.value || op.v === '||' && left.value));
      const right = expression(level + 1, depth + 1);
      skipped = enclosing;
      left = binary(op.v, left, right);
    }
    if (valid && minimum === 0 && take('?')) {
      const yes = expression(0, depth + 1);
      if (!take(':')) return fail();
      const no = expression(0, depth + 1);
      // Mixed or unknown branch types may change binary numeric promotion.
      if (yes.kind !== no.kind) return JAVA_UNKNOWN;
      if (left.kind === 'boolean') return left.value ? yes : no;
      return sameJavaValue(yes, no) ? yes : JAVA_UNKNOWN;
    }
    return left;
  }
  const result = expression(0, 0);
  return valid && cursor === to ? result : JAVA_UNKNOWN;
}
