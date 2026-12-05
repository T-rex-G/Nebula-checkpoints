// Structured control on bounded Java token ranges. Each switch group is
// visited once, with both its possible direct entry and its fallthrough entry.
import { absentName, at, closing, isPunc, isWord, type Tokens } from './uranus-cfamily-lex.ts';
import type { Scope } from './uranus-cfamily-values.ts';
import { javaCaseEqual, type JavaValue } from './uranus-java-values.ts';

interface Walk {
  copy(scope: Scope): Scope;
  join(scope: Scope, arms: readonly Scope[], covered: boolean): void;
  value(from: number, to: number, scope: Scope): JavaValue;
  head(from: number, to: number, scope: Scope, conditional: boolean): void;
  leaf(from: number, to: number, scope: Scope, conditional: boolean, opaque: boolean): void;
}

const MAX_DEPTH = 48;
const MAX_LABELS = 64;
type Completion = { normal: boolean; returns: boolean; breaks: boolean };
const normal: Completion = { normal: true, returns: false, breaks: false };

interface Statement {
  end: number;
  body?: number;
  otherwise?: number;
  opaque?: boolean;
}

function structure(tokens: Tokens, start: number, limit: number, depth: number): Statement | null {
  if (depth > MAX_DEPTH || start >= limit) return null;
  const first = at(tokens, start);
  if (isPunc(first, '{')) {
    const close = closing(tokens, start, limit);
    return close < 0 ? null : { end: close + 1 };
  }
  if (first.t === 'id' && /^(if|switch|while|for|synchronized)$/.test(first.v)) {
    if (!isPunc(tokens[start + 1], '(')) return null;
    const close = closing(tokens, start + 1, limit);
    if (close < 0) return null;
    const body = close + 1;
    const then = structure(tokens, body, limit, depth + 1);
    if (!then) return null;
    if (first.v === 'if' && isWord(tokens[then.end], 'else') && then.end < limit) {
      const other = structure(tokens, then.end + 1, limit, depth + 1);
      return other && { body, otherwise: then.end + 1, end: other.end };
    }
    return { body, end: then.end, opaque: first.v !== 'if' && first.v !== 'switch' };
  }
  if (isWord(first, 'try')) {
    let cursor = start + 1;
    if (isPunc(tokens[cursor], '(')) {
      const close = closing(tokens, cursor, limit);
      if (close < 0) return null;
      cursor = close + 1;
    }
    for (;;) {
      if (!isPunc(tokens[cursor], '{')) return null;
      const close = closing(tokens, cursor, limit);
      if (close < 0) return null;
      cursor = close + 1;
      if (isWord(tokens[cursor], 'finally')) { cursor++; continue; }
      if (!isWord(tokens[cursor], 'catch')) break;
      const end = closing(tokens, cursor + 1, limit);
      if (end < 0) return null;
      cursor = end + 1;
    }
    return { end: cursor, opaque: true };
  }
  // Loops with a trailing test, labels and type declarations need a distinct
  // abrupt-completion target. Retain the old walk for the enclosing range.
  if ((first.t === 'id' && /^(do|class|interface|enum|record|else|catch|finally)$/.test(first.v)) || isPunc(tokens[start + 1], ':')) return null;
  for (let i = start; i < limit; i++) {
    if (isPunc(tokens[i], ';')) return { end: i + 1 };
    if (isPunc(tokens[i], '(') || isPunc(tokens[i], '[') || isPunc(tokens[i], '{')) {
      const close = closing(tokens, i, limit);
      if (close < 0) return null;
      i = close;
    }
  }
  return null;
}

/* A literal default applies only when no non-null input value is present.
 * Keep the incoming witness (including any earlier uncertainty) in that case. */
function nullDefault(tokens: Tokens, condition: number, body: number, end: number): string | null {
  const name = absentName(tokens, condition, body - 1);
  if (!name) return null;
  if (isPunc(tokens[condition], '(')) condition++;
  if (!isWord(tokens[condition + 2], 'null') || !isPunc(tokens[condition + 1], '==')) return null;
  if (isPunc(tokens[body], '{') && closing(tokens, body) === end - 1) { body++; end--; }
  return end === body + 4 && isWord(tokens[body], name) && isPunc(tokens[body + 1], '=') &&
    at(tokens, body + 2).javaLiteral === 'string' && isPunc(tokens[body + 3], ';') ? name : null;
}

interface Group { label: number; body: number; arrow: boolean; end: number }

function groupsOf(tokens: Tokens, open: number, close: number): Group[] | null {
  const groups: Group[] = [];
  let i = open + 1;
  while (i < close) {
    if (isWord(tokens[i], 'case') || isWord(tokens[i], 'default')) {
      const label = i++;
      while (i < close && !isPunc(tokens[i], ':') && !isPunc(tokens[i], '->')) {
        if (isPunc(tokens[i], '?') || isPunc(tokens[i], ',') || isWord(tokens[i], 'when')) return null;
        i++;
      }
      if (i === close || groups.length >= MAX_LABELS) return null;
      const prior = groups[groups.length - 1];
      if (prior) prior.end = label;
      groups.push({ label, body: i + 1, end: close, arrow: isPunc(tokens[i], '->') });
    } else if (!groups.length) return null;
    else if (isPunc(tokens[i], '{') || isPunc(tokens[i], '(') || isPunc(tokens[i], '[')) {
      const end = closing(tokens, i, close);
      if (end < 0) return null;
      i = end;
    }
    i++;
  }
  return groups;
}

export function walkJava(tokens: Tokens, from: number, to: number, scope: Scope, walk: Walk): void {
  function sequence(start: number, limit: number, local: Scope, conditional: boolean, depth: number, onBreak?: (state: Scope) => void): Completion {
    let returns = false, broken = false;
    while (start < limit) {
      const uncertain = conditional || returns || broken;
      const part = structure(tokens, start, limit, depth);
      if (!part || depth >= MAX_DEPTH) {
        walk.leaf(start, limit, local, uncertain, true);
        break;
      }
      const first = at(tokens, start);
      let result = normal;
      if (part.opaque) walk.leaf(start, part.end, local, uncertain, true);
      else if (isPunc(first, '{')) {
        const block = walk.copy(local);
        result = sequence(start + 1, part.end - 1, block, uncertain, depth + 1, onBreak);
        if (result.normal) walk.join(local, [block], true);
      } else if (part.body !== undefined && isWord(first, 'if')) {
        const fact = walk.value(start + 2, part.body - 1, local);
        const decision = fact.kind === 'boolean' ? fact.value : undefined;
        walk.head(start, part.end, local, uncertain);
        const fallback = decision === undefined && part.otherwise === undefined ? nullDefault(tokens, start + 2, part.body, part.end) : null;
        const before = fallback ? local.get(fallback) : null;
        const arms: Scope[] = [];
        let exits = false, stops = false;
        const arm = (a: number, b: number) => {
          const branch = walk.copy(local);
          const flow = sequence(a, b, branch, uncertain || decision === undefined, depth + 1, onBreak);
          if (flow.normal) arms.push(branch);
          exits ||= flow.returns;
          stops ||= flow.breaks;
        };
        if (decision !== false) arm(part.body, part.otherwise === undefined ? part.end : part.otherwise - 1);
        if (decision !== true && part.otherwise !== undefined) arm(part.otherwise, part.end);
        const rest = decision !== true && part.otherwise === undefined;
        walk.join(local, arms, !rest);
        if (fallback && before) local.set(fallback, before);
        result = { normal: rest || arms.length > 0, returns: exits, breaks: stops };
      } else if (part.body !== undefined && isWord(first, 'switch')) {
        const groups = isPunc(tokens[part.body], '{') && groupsOf(tokens, part.body, part.end - 1);
        if (groups) result = cases(start, part.body, part.end, groups, local, uncertain, depth);
        else walk.leaf(start, part.end, local, uncertain, true);
      } else {
        walk.leaf(start, part.end, local, uncertain, false);
        if (isWord(first, 'return') || isWord(first, 'throw')) return { normal: false, returns: true, breaks: broken };
        if (onBreak && isWord(first, 'break') && isPunc(tokens[start + 1], ';')) {
          onBreak(local);
          return { normal: false, returns, breaks: true };
        }
      }
      returns ||= result.returns;
      broken ||= result.breaks;
      if (!result.normal) return { normal: false, returns, breaks: broken };
      start = part.end;
    }
    return { normal: true, returns, breaks: broken };
  }

  function cases(start: number, open: number, end: number, groups: readonly Group[], local: Scope, conditional: boolean, depth: number): Completion {
    const selector = walk.value(start + 2, open - 1, local);
    walk.head(start, end, local, conditional);
    const matches = groups.map(group => isWord(tokens[group.label], 'default') ? null :
      javaCaseEqual(selector, walk.value(group.label + 1, group.body - 1, local)));
    const found = matches.includes(true);
    const bypass = !found && !matches.includes(null);
    const direct = matches.map(match => match === null ? !found : match !== false);
    const ambiguous = direct.filter(Boolean).length + Number(bypass) > 1;
    let fall: Scope | undefined, returns = false, stopped = false;
    let exit: Scope | undefined;
    const onBreak = (state: Scope) => {
      if (exit) walk.join(exit, [state], false);
      else exit = walk.copy(state);
    };
    for (const [index, group] of groups.entries()) {
      if (!direct[index] && !fall) continue;
      const entry = walk.copy(local);
      if (fall) walk.join(entry, [fall], !direct[index]);
      const flow = sequence(group.body, group.end, entry, conditional || ambiguous || returns || stopped, depth + 1, onBreak);
      returns ||= flow.returns;
      stopped ||= flow.breaks;
      if (flow.normal && group.arrow) onBreak(entry);
      fall = flow.normal && !group.arrow ? entry : undefined;
    }
    if (fall) onBreak(fall);
    walk.join(local, exit ? [exit] : [], !bypass);
    return { normal: bypass || !!exit, returns, breaks: false };
  }
  sequence(from, to, scope, false, 0);
}
