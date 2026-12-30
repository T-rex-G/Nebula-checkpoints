/*
 * What one function leaves for the next, read where the next takes it.
 *
 * `res.locals.region = req.query.region` in a function that runs before the handler makes `res.locals.region` there what the
 * caller sent. Only what is left in one place of a program is read so, and only what comes from a request as it was sent: where
 * the function that leaves it tests it first, in a way that nothing here can judge, it stays as it is.
 *
 * And a test that says less than it seems to: after `if (!NAMES.has(name)) console.warn(…)`, `name` is still anything.
 */
import ts from 'typescript';
import { calledOn } from './uranus-ts-address.ts';
import { leaves, TESTS } from './uranus-ts-inline.ts';
import { givenTo, type Module, type Modules } from './uranus-ts-modules.ts';
import { CHANNELS } from './uranus-ts-request.ts';
import { unwrap } from './uranus-ts-symbols.ts';
import { accessed, chainOf, each, edited, lineOf, usesIn, type Chain, type Edit, type Origin } from './uranus-ts-text.ts';

const REQUEST = /^(?:req|request|ctx|context)$/;
/* The fields that a request or a context has by itself. */
const OWN: ReadonlySet<string> = new Set([...CHANNELS, 'app', 'count', 'fresh', 'host', 'hostname', 'id', 'ip', 'ips', 'log', 'method', 'nextUrl', 'originalUrl', 'path', 'protocol', 'raw',
  'req', 'request', 'res', 'respond', 'response', 'route', 'secure', 'session', 'signal', 'state', 'stale', 'status', 'subdomains', 'throw', 'type', 'url', 'user', 'xhr']);
const DEEPEST = 8;
/* What a program may leave in all, and how far its values are followed in a file. */
const MOST_KEPT = 500;
const MOST_STEPS = 4000;

/* Where something is left: `locals.region` of `res.locals.region`, `state.click` of `ctx.state.click.page`, `own.filters` of `req.filters`; with the keys after it. */
function keptAt({ root, keys }: Chain): { readonly at: string; readonly rest: readonly string[] } | null {
  const [first = '', second] = keys;
  if (/^(?:res|response|reply)$/.test(root)) return first === 'locals' && second !== undefined ? { at: `locals.${second}`, rest: keys.slice(2) } : null;
  if (!REQUEST.test(root)) return null;
  if (first === 'state') return second === undefined ? null : { at: `state.${second}`, rest: keys.slice(2) };
  return first && !OWN.has(first) ? { at: `own.${first}`, rest: keys.slice(1) } : null;
}

interface Kept { readonly module: Module; readonly value: ts.Expression; readonly by: ts.Node }
const functionOf = (node: ts.Node): ts.Node | null => {
  let one = node.parent;
  while (one && !ts.isFunctionLike(one)) one = one.parent;
  return one ?? null;
};

/* What a value is in the words of the request, `req.query.region ?? "coast"`, and where it is read of it. */
interface Said { readonly text: string; readonly from: ts.Node | null }
interface Reading { readonly module: Module; readonly request: string; readonly budget: { left: number } }
function saidOf(expression: ts.Expression, keys: readonly string[], reading: Reading, depth = 0): Said | null {
  const node = unwrap(expression);
  const { module, request, budget } = reading;
  const again = (one: ts.Expression, more: readonly string[] = keys): Said | null => saidOf(one, more, reading, depth + 1);
  budget.left -= 1;
  if (depth > DEEPEST || budget.left < 0) return null;
  if (ts.isStringLiteralLike(node) || ts.isNumericLiteral(node)) return keys.length ? null : { text: JSON.stringify(node.text), from: null };
  const chain = chainOf(node);
  if (chain && REQUEST.test(chain.root) && chain.keys.some(key => CHANNELS.has(key))) return { text: [...chain.keys, ...keys].reduce(accessed, request), from: node };
  if (chain) {
    const given = givenTo(chain.root, module);
    return given && again(given, [...chain.keys, ...keys]);
  }
  if (ts.isObjectLiteralExpression(node)) {
    const [key, ...rest] = keys;
    if (key === undefined) return null;
    /* The last that gives the key, or a copy that may. */
    for (const one of [...node.properties].reverse()) {
      if (ts.isSpreadAssignment(one)) {
        const copied = again(one.expression, keys);
        if (copied) return copied;
      } else if (one.name && (ts.isIdentifier(one.name) || ts.isStringLiteralLike(one.name)) && one.name.text === key) {
        if (ts.isShorthandPropertyAssignment(one)) return again(one.name, rest);
        return ts.isPropertyAssignment(one) ? again(one.initializer, rest) : null;
      }
    }
    return null;
  }
  if (ts.isBinaryExpression(node) && [ts.SyntaxKind.QuestionQuestionToken, ts.SyntaxKind.BarBarToken].includes(node.operatorToken.kind)) {
    const [left, right] = [again(node.left), again(node.right)];
    return left && right ? { text: `(${left.text} ?? ${right.text})`, from: left.from ?? right.from } : left;
  }
  if (keys.length || !ts.isCallExpression(node)) return null;
  const called = unwrap(node.expression);
  if (ts.isPropertyAccessExpression(called) && !node.arguments.length && /^(?:trim|toLowerCase|toUpperCase|toString)$/.test(called.name.text)) {
    const inner = again(called.expression);
    return inner && { text: `${inner.text}.${called.name.text}()`, from: inner.from };
  }
  const inner = ts.isIdentifier(called) && called.text === 'String' && node.arguments[0] ? again(node.arguments[0]) : null;
  return inner && { text: `String(${inner.text})`, from: inner.from };
}

/* A pattern that is open at an end, `/[0-9a-f]{7}/`, says nothing of what stands before or after what it finds. */
const isOpen = (pattern: string): boolean => !/^\/\^/.test(pattern) || !/(?:^|[^\\])\$\/[a-z]*$/.test(pattern);
/* The names that a function tests in a way that may stop it, and that nothing here can judge. */
function testedIn(by: ts.Node, module: Module, modules: Modules): ReadonlySet<string> {
  const names = new Set<string>();
  each(by, node => {
    if (!ts.isIfStatement(node) || !TESTS.test(node.expression.getText()) || isIdle(node.thenStatement)) return;
    const tests: ts.CallExpression[] = [];
    each(node.expression, one => { if (ts.isCallExpression(one)) tests.push(one); });
    const isOnlyOpen = tests.every(test => {
      const pattern = calledOn(test, 'test');
      const said = pattern && (modules.named(module, pattern)?.node ?? unwrap(pattern));
      return said !== null && ts.isRegularExpressionLiteral(said) && isOpen(said.text);
    });
    if (!isOnlyOpen) usesIn(node.expression).forEach(({ text }) => { if (!REQUEST.test(text)) names.add(text); });
  });
  return names;
}
/* Whether what a function leaves is one of these, or is made of one. */
const isTested = ({ module, value }: Kept, names: ReadonlySet<string>): boolean => usesIn(value).some(({ text }) => {
  const given = names.has(text) ? null : givenTo(text, module);
  return names.has(text) || Boolean(given && usesIn(given).some(one => names.has(one.text)));
});

/* What the functions of a file leave: where, `locals.region`, and which value. */
interface Leaving { readonly at: string; readonly value: ts.Expression; readonly by: ts.Node }
export function leftIn(source: ts.SourceFile): readonly Leaving[] {
  const found: Leaving[] = [];
  each(source, node => {
    if (!ts.isBinaryExpression(node) || node.operatorToken.kind !== ts.SyntaxKind.EqualsToken) return;
    const chain = chainOf(node.left);
    const place = chain && keptAt(chain);
    const by = place && !place.rest.length ? functionOf(node) : null;
    if (place && by) found.push({ at: place.at, value: node.right, by });
  });
  return found;
}
/* What each program leaves, by where it leaves it; null for what is left in more than one place. */
const known = new WeakMap<Modules, ReadonlyMap<string, Kept | null>>();
function keptBy(modules: Modules): ReadonlyMap<string, Kept | null> {
  const before = known.get(modules);
  if (before) return before;
  /* What a file that is not gone through with these leaves is not known. */
  const all = new Map<string, Kept | null>(modules.others.flatMap(({ left }) => left.map((at): [string, null] => [at, null])));
  modules.all.forEach(module => {
    leftIn(module.source).forEach(({ at, value, by }) => {
      if (all.has(at) || all.size < MOST_KEPT) all.set(at, all.has(at) ? null : { module, value, by });
    });
  });
  const tested = new Map<ts.Node, ReadonlySet<string>>();
  all.forEach((kept, at) => {
    if (!kept) return;
    const names = tested.get(kept.by) ?? testedIn(kept.by, kept.module, modules);
    tested.set(kept.by, names);
    if (isTested(kept, names)) all.set(at, null);
  });
  known.set(modules, all);
  return all;
}

/* The name that a request has where something is read: the parameter of the function around it. */
function requestAt(node: ts.Node): string | null {
  for (let one = functionOf(node); one; one = functionOf(one)) {
    const name = ts.isFunctionLike(one) ? one.parameters.flatMap(({ name: own }) => (ts.isIdentifier(own) && REQUEST.test(own.text) ? [own.text] : []))[0] : undefined;
    if (name) return name;
  }
  return null;
}
const isInside = (node: ts.Node, around: ts.Node): boolean => node.getSourceFile() === around.getSourceFile() && node.pos >= around.pos && node.end <= around.end;
const isGiven = (node: ts.Node): boolean => ts.isBinaryExpression(node.parent) && node.parent.left === node && node.parent.operatorToken.kind >= ts.SyntaxKind.FirstAssignment && node.parent.operatorToken.kind <= ts.SyntaxKind.LastAssignment;

/* A test that is asked and not acted on: what it leads to only says or counts something. */
const SAYS = /^(?:console|log|logger|res|response|reply|next)$/;
function isIdle(statement: ts.Statement): boolean {
  if (ts.isBlock(statement)) return statement.statements.every(isIdle);
  if (!ts.isExpressionStatement(statement)) return false;
  const node = unwrap(statement.expression);
  if (ts.isPostfixUnaryExpression(node) || ts.isPrefixUnaryExpression(node)) return true;
  /* `refused += 1`, `ctx.status = 404`, `res.statusCode = 404`. */
  if (ts.isBinaryExpression(node)) return ts.isNumericLiteral(unwrap(node.right)) && (node.operatorToken.kind === ts.SyntaxKind.PlusEqualsToken || /\.(?:status|statusCode)$/.test(chainOf(node.left)?.text ?? ''));
  let one = node;
  while (ts.isCallExpression(one) || ts.isPropertyAccessExpression(one)) one = unwrap(one.expression);
  const said = ts.isCallExpression(node) ? chainOf(node.expression) : null;
  if (said?.text === 'c.status') return true;
  return ts.isCallExpression(node) && ((ts.isIdentifier(one) && SAYS.test(one.text)) || Boolean(said?.keys.slice(0, -1).some(key => /^(?:log|logger)$/.test(key))));
}
const isQuiet = (expression: ts.Expression): boolean => {
  let found = true;
  each(expression, one => { if (ts.isAwaitExpression(one)) found = false; });
  return found;
};
export function stateRead(module: Module, modules: Modules, origins: Origin[]): string {
  const { source, path } = module;
  const edits: Edit[] = [];
  const kept = keptBy(modules);
  const budget = { left: MOST_STEPS };
  each(source, node => {
    if (ts.isIfStatement(node) && !node.elseStatement && TESTS.test(node.expression.getText(source)) && !leaves(node.thenStatement, true) && isIdle(node.thenStatement) && isQuiet(node.expression)) {
      edits.push({ from: node.expression.getStart(source), to: node.expression.end, text: 'true' });
    }
    if (!kept.size || !(ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node)) || isGiven(node)) return;
    if (ts.isPropertyAccessExpression(node.parent) && node.parent.expression === node && !(ts.isCallExpression(node.parent.parent) && node.parent.parent.expression === node.parent)) return;
    const own = chainOf(node);
    if (!own) return;
    /* `const click = ctx.state.click; … click.page`. */
    const given = givenTo(own.root, module);
    const from = given && chainOf(given);
    const place = keptAt(from ? { ...from, keys: [...from.keys, ...own.keys] } : own);
    const left = place && kept.get(place.at);
    if (!left || isInside(node, left.by)) return;
    const request = requestAt(node);
    const said = request && saidOf(left.value, place.rest, { module: left.module, request, budget });
    if (!said) return;
    edits.push({ from: node.getStart(source), to: node.end, text: said.text });
    if (said.from) origins.push({ path, line: lineOf(node), from: { path: left.module.path, line: lineOf(said.from) }, note: 'left for the next function' });
  });
  return edited(source.text, edits);
}
