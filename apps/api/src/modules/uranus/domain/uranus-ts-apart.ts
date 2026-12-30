/*
 * One value at a time.
 *
 * The tracer says of a function which of its parameters reaches an operation, and of `path.join(ROOT, folder, file)`,
 * `` `convert ${size} ${name}` `` or `{ race, bib }` it keeps one, so that what a request sends as another is lost. Where such
 * a thing is made of more than one parameter, the operation is written once for each before it stands as it was, with the
 * others as plain texts: `(read(path.join(ROOT, folder, "x")), read(path.join(ROOT, "x", file)), read(…))`.
 */
import ts from 'typescript';
import { MONGO_METHODS } from './uranus-ts-candidates.ts';
import { givenTo, type Module } from './uranus-ts-modules.ts';
import { unwrap } from './uranus-ts-symbols.ts';
import { chainOf, each, edited, rendered, usesIn, type Edit } from './uranus-ts-text.ts';

const OPERATIONS = /^(?:exec|execSync|query|execute|raw|whereRaw|orderByRaw|prepare|unsafe|\$queryRawUnsafe|\$executeRawUnsafe|readFile|readFileSync|createReadStream|writeFile|writeFileSync|createWriteStream|appendFile|appendFileSync|unlink|unlinkSync|rm|rmSync|sendFile|download|redirect|fetch|got|request|send|end|write|html)$/;
const PATHS = /^path\.(?:join|resolve|normalize)$/;
const REQUESTS = /^(?:req|request|ctx|context|c|res|response|reply)$/;
const DEEPEST = 4;
const MOST_VALUES = 6;
const LONGEST = 2000;
/* How much of a file is read for what its operations are made of, in signs, however often its names lead back to one text. */
const MOST_READ = 1_000_000;

/* What is known where an operation stands: the names that its function takes, and what is left to be read. */
interface Place { readonly module: Module; readonly parameters: ReadonlySet<string>; readonly budget: { left: number } }
/* Each function's names are read once. */
const read = new WeakMap<ts.Node, ReadonlySet<string>>();
function parametersAt(node: ts.Node): ReadonlySet<string> {
  let one = node.parent;
  while (one && !ts.isFunctionLike(one)) one = one.parent;
  if (!one || !ts.isFunctionLike(one)) return new Set();
  const before = read.get(one);
  if (before) return before;
  const names = new Set<string>();
  /* The request and the answer are left out. */
  const take = (name: ts.BindingName): void => {
    if (ts.isIdentifier(name)) { if (!REQUESTS.test(name.text)) names.add(name.text); } else name.elements.forEach(element => { if (ts.isBindingElement(element)) take(element.name); });
  };
  one.parameters.forEach(({ name }) => { take(name); });
  read.set(one, names);
  return names;
}
/* What a name is given where it stands, not followed for ever. */
const meant = (node: ts.Expression, module: Module, depth: number): ts.Expression | null => (ts.isIdentifier(node) && depth < DEEPEST ? givenTo(node.text, module, node) : null);
/* The first parameter that a value is made of, by itself or through the names between. */
function madeOf(node: ts.Node, place: Place, depth = 0): string | null {
  place.budget.left -= node.end - node.pos;
  if (place.budget.left < 0) return null;
  const uses = usesIn(node);
  const own = uses.find(({ text }) => place.parameters.has(text));
  if (own) return own.text;
  return uses.reduce<string | null>((found, one) => {
    const given = found === null && place.budget.left > 0 ? meant(one, place.module, depth) : null;
    return given ? madeOf(given, place, depth + 1) : found;
  }, null);
}

const isSum = (node: ts.Node): node is ts.BinaryExpression => ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.PlusToken;
/* What a text, a path or a filter is put together from; null for anything else. */
function partsOf(expression: ts.Expression): readonly ts.Expression[] | null {
  const node = unwrap(expression);
  if (ts.isTemplateExpression(node)) return node.templateSpans.map(({ expression: one }) => one);
  if (isSum(node)) return [node.left, node.right];
  if (ts.isCallExpression(node) && PATHS.test(chainOf(node.expression)?.text ?? '')) return [...node.arguments];
  if (!ts.isObjectLiteralExpression(node)) return null;
  const values = node.properties.flatMap(one => {
    if (ts.isPropertyAssignment(one)) return [one.initializer];
    return ts.isShorthandPropertyAssignment(one) ? [one.name] : [];
  });
  return values.length === node.properties.length ? values : null;
}
/* The values of an operation that are made of a parameter, each with the first that it is made of, and everything that holds one. */
interface Found { readonly values: Map<ts.Expression, string>; readonly around: Set<ts.Node> }
function find(expression: ts.Expression, place: Place, found: Found, depth = 0): boolean {
  if (place.budget.left < 0 || found.values.size > MOST_VALUES) return false;
  const node = unwrap(expression);
  const parts = depth < DEEPEST ? partsOf(meant(node, place.module, depth) ?? node) : null;
  if (!parts) {
    const of = madeOf(node, place);
    if (of !== null) found.values.set(node, of);
    return of !== null;
  }
  place.budget.left -= parts.length;
  const holds = parts.filter(one => find(one, place, found, depth + 1)).length > 0;
  if (holds) found.around.add(node);
  return holds;
}
/* An operation's text with one of its values, and plain texts for the others. */
function withOnly(expression: ts.Expression, keep: ts.Expression, found: Found, module: Module, depth = 0): string {
  const node = unwrap(expression);
  if (found.values.has(node)) return node === keep ? rendered(node, module.source, new Map()) : '\'x\'';
  if (!found.around.has(node)) return rendered(node, module.source, new Map());
  const given = meant(node, module, depth);
  const whole = given ? unwrap(given) : node;
  const text = rendered(whole, module.source, new Map(), new Map((partsOf(whole) ?? []).map(one => [one, withOnly(one, keep, found, module, depth + 1)])));
  return given && depth > 0 ? `(${text})` : text;
}
/* What is called, as the tracer knows it by itself: `res.send` for `res.type("html").send`, and `child_process.exec` for `spawn(line, { shell: true })`. Null for anything that asks for more to be done. */
function calledAs(node: ts.CallExpression, module: Module): string | null {
  const called = unwrap(node.expression);
  const own = ts.isIdentifier(called) ? called.text : '';
  const name = ts.isPropertyAccessExpression(called) ? called.name.text : own;
  const chain = chainOf(called);
  if (/^spawn(?:Sync)?$/.test(name)) return /\bshell\s*:\s*(?:true|['"`])/.test(node.arguments.at(-1)?.getText(module.source).slice(0, LONGEST) ?? '') ? 'child_process.exec' : null;
  if (!MONGO_METHODS.has(name) && !OPERATIONS.test(name)) return null;
  if (chain) return chain.text;
  let root: ts.Expression = called;
  while (ts.isPropertyAccessExpression(root) || ts.isCallExpression(root)) root = unwrap(root.expression);
  return ts.isIdentifier(root) && /^(?:res|response|reply)$/.test(root.text) ? `${root.text}.${name}` : null;
}

export function takenApart(module: Module): string {
  const { source } = module;
  const edits: Edit[] = [];
  const budget = { left: MOST_READ };
  each(source, node => {
    if (!ts.isCallExpression(node) || budget.left < 0) return;
    const [first] = node.arguments;
    const called = first ? calledAs(node, module) : null;
    if (!first || called === null) return;
    const parameters = parametersAt(node);
    if (parameters.size < 2) return;
    const found: Found = { values: new Map(), around: new Set() };
    find(first, { module, parameters, budget }, found);
    if (found.values.size > MOST_VALUES || new Set(found.values.values()).size < 2) return;
    const before = [...found.values.keys()].map(one => `${called}(${withOnly(first, one, found, module)}), `).join('');
    if (before.length > LONGEST) return;
    const at = node.getStart(source);
    edits.push({ from: at, to: at, text: `${ts.isExpressionStatement(node.parent) ? 'void ' : ''}(${before}` }, { from: node.end, to: node.end, text: ')' });
  });
  return edited(source.text, edits);
}
