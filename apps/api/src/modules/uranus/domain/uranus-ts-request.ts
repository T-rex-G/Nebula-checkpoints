/*
 * A request taken apart, written as reads of its fields.
 *
 * `const { body } = req`, `const { query: { id } } = req`, `({ params: { file } }, res) =>` and `const input = { ...req.body }`
 * say what `req.query.id` says where it is used, and the tracers follow that one. The names that a file takes from
 * `node:path` are written with it, too: `resolve(root, name)` is `path.resolve(root, name)`.
 */
import ts from 'typescript';
import { accessed, chainOf, each, edited, isUse, laidOut, usesIn, type Edit, type Piece } from './uranus-ts-text.ts';
import { unwrap } from './uranus-ts-symbols.ts';

/* What a request has of the caller's. */
export const CHANNELS: ReadonlySet<string> = new Set(['query', 'params', 'body', 'headers', 'cookies', 'signedCookies', 'files', 'file']);
export const REQUEST_NAME = /^(?:req|request|ctx|context)$/;
const RESPONSE_NAME = /^_?(?:res|response|reply)$/;
/* `app.get(…, handler)`, `router.route('/a').post(handler)`, `app.use(handler)`. */
const REGISTERS: ReadonlySet<string> = new Set(['get', 'post', 'put', 'patch', 'delete', 'head', 'options', 'all', 'use', 'route']);

const keyOf = (element: ts.BindingElement): ts.PropertyName | null => element.propertyName ?? (ts.isIdentifier(element.name) ? element.name : null);
const keysOf = (pattern: ts.ObjectBindingPattern): string[] => pattern.elements.flatMap(element => {
  const key = keyOf(element);
  return key && (ts.isIdentifier(key) || ts.isStringLiteralLike(key)) ? [key.text] : [];
});
/* Whether a function is given to a route, by itself or in the hands of another: `app.get('/a', wrap(handler))`. */
export function isRegistered(node: ts.Node): boolean {
  const { parent } = node;
  if (!ts.isCallExpression(parent) || parent.expression === node) return ts.isParenthesizedExpression(parent) && isRegistered(parent);
  const called = unwrap(parent.expression);
  return ts.isPropertyAccessExpression(called) && REGISTERS.has(called.name.text) ? true : isRegistered(parent);
}
/* Whether a function answers a request: its second parameter is the answer, by its name, or it is given to a route. */
function answers(node: ts.SignatureDeclaration, at: number): boolean {
  const next = node.parameters[at + 1]?.name;
  return (next !== undefined && ts.isIdentifier(next) && RESPONSE_NAME.test(next.text)) || isRegistered(node);
}

/* `name = req.query.name`, for each name that a pattern gives, where it stands. A default that is a text or a name stays. */
function readsOf(pattern: ts.BindingPattern, base: string, source: ts.SourceFile): Piece[] {
  return pattern.elements.flatMap((element, index): Piece[] => {
    if (ts.isOmittedExpression(element)) return [];
    const key = ts.isObjectBindingPattern(pattern) ? keyOf(element) : null;
    const at = element.getStart(source);
    const path = element.dotDotDotToken ? base
      : !key ? (ts.isArrayBindingPattern(pattern) ? `${base}[${index}]` : base)
        : ts.isComputedPropertyName(key) ? `${base}[${key.expression.getText(source)}]`
          : accessed(base, ts.isIdentifier(key) || ts.isStringLiteralLike(key) || ts.isNumericLiteral(key) ? key.text : key.getText(source));
    if (!ts.isIdentifier(element.name)) return readsOf(element.name, path, source);
    const other = element.initializer && unwrap(element.initializer);
    const isPlain = other !== undefined && (ts.isStringLiteralLike(other) || ts.isNumericLiteral(other) || ts.isIdentifier(other));
    return [{ at, text: `${element.name.text} = ${path}${isPlain ? ` ?? ${other.getText(source)}` : ''}` }];
  });
}

/* `{ ...req.body }` and `Object.assign({}, req.body)`: a copy of one thing and nothing else. */
function copied(expression: ts.Expression): ts.Expression {
  const node = unwrap(expression);
  const [only, more] = ts.isObjectLiteralExpression(node) ? node.properties : [];
  if (only && !more && ts.isSpreadAssignment(only)) return only.expression;
  if (ts.isCallExpression(node) && node.arguments.length === 2 && ts.isPropertyAccessExpression(node.expression) && node.expression.getText().replace(/\s/g, '') === 'Object.assign') {
    const [target, from] = node.arguments;
    if (target && from && ts.isObjectLiteralExpression(target) && !target.properties.length) return from;
  }
  return node;
}

/* The request's name inside a function that takes it apart in its parameters: one that nothing else there has. */
function freeName(node: ts.Node): string | null {
  const taken = new Set<string>();
  each(node, one => { if (ts.isIdentifier(one) && (isUse(one) || !ts.isPropertyAccessExpression(one.parent))) taken.add(one.text); });
  return ['req', 'request'].find(name => !taken.has(name)) ?? null;
}

type Handler = ts.FunctionDeclaration | ts.FunctionExpression | ts.ArrowFunction | ts.MethodDeclaration;
const isHandler = (node: ts.Node): node is Handler => ts.isFunctionDeclaration(node) || ts.isFunctionExpression(node) || ts.isArrowFunction(node) || ts.isMethodDeclaration(node);

/* A function's request in its parameters, `({ body }, res) => …`, as a parameter with a name and reads of it at the start. */
function parameterEdits(node: Handler, source: ts.SourceFile, parts: Set<string>): Edit[] {
  const at = node.parameters.findIndex(({ name, dotDotDotToken }) => ts.isObjectBindingPattern(name) && !dotDotDotToken && keysOf(name).some(key => CHANNELS.has(key)));
  const parameter = node.parameters[at];
  const { body } = node;
  if (at < 0 || at > 1 || !parameter || !body || !ts.isObjectBindingPattern(parameter.name) || !answers(node, at)) return [];
  const name = freeName(node);
  if (name === null) return [];
  const reads = readsOf(parameter.name, name, source).map(({ text }) => text);
  reads.forEach(read => { parts.add(read.slice(0, read.indexOf(' '))); });
  const said = reads.length ? ` const ${reads.join(', ')};` : '';
  if (said.includes('\n')) return [];
  const { initializer } = parameter;
  return [
    { from: parameter.name.getStart(source), to: parameter.name.end, text: name },
    ...(initializer ? [{ from: (parameter.type ?? parameter.name).end, to: initializer.end, text: '' }] : []),
    ...(ts.isBlock(body) ? [{ from: body.getStart(source) + 1, to: body.getStart(source) + 1, text: said }]
      : [{ from: body.getStart(source), to: body.getStart(source), text: `{${said} return ` }, { from: body.end, to: body.end, text: '; }' }])
  ];
}

const PATH_MODULE = /^(?:node:)?path(?:\/posix)?$/;
const isPathImport = (node: ts.Node): node is ts.ImportDeclaration => ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier) && PATH_MODULE.test(node.moduleSpecifier.text);
const isPathRequire = (node: ts.Node): node is ts.VariableDeclaration => {
  const call = ts.isVariableDeclaration(node) && node.initializer ? unwrap(node.initializer) : undefined;
  const [module] = call && ts.isCallExpression(call) && ts.isIdentifier(call.expression) && call.expression.text === 'require' ? call.arguments : [];
  return module !== undefined && ts.isStringLiteral(module) && PATH_MODULE.test(module.text);
};
/* Each name of `node:path`'s that the file has by itself, written with the module's: `resolve(` is `path.resolve(`. */
function pathEdits(source: ts.SourceFile, declared: ReadonlyMap<string, readonly ts.Node[]>): Edit[] {
  if (!/['"](?:node:)?path(?:\/posix)?['"]/.test(source.text)) return [];
  const edits: Edit[] = [];
  const taken = new Map<string, string>();
  each(source, node => {
    const bindings = isPathImport(node) ? node.importClause?.namedBindings : isPathRequire(node) ? node.name : undefined;
    if (!bindings) return;
    const elements = ts.isNamedImports(bindings) || ts.isObjectBindingPattern(bindings) ? [...bindings.elements] : [];
    const names = elements.map((element): readonly [string, string] | null => {
      const key = element.propertyName ?? element.name;
      return ts.isIdentifier(element.name) && ts.isIdentifier(key) && declared.get(element.name.text)?.length === 1 ? [element.name.text, key.text] : null;
    });
    if (!names.length || names.some(name => name === null)) return;
    names.forEach(name => { if (name) taken.set(name[0], name[1]); });
    const hasDefault = isPathImport(node) && node.importClause?.name;
    /* The module itself, where nothing in the file has its name yet. */
    if (!declared.has('path') && !hasDefault) edits.push({ from: bindings.getStart(source), to: bindings.end, text: isPathImport(node) ? '* as path' : 'path' });
  });
  const own = declared.get('path') ?? [];
  if (!taken.size || (own.length > 0 && !(own.length === 1 && own[0] && (isPathRequire(own[0]) || (ts.isImportClause(own[0]) && isPathImport(own[0].parent)) || (ts.isNamespaceImport(own[0]) && isPathImport(own[0].parent.parent)))))) return [];
  return [...edits, ...usesIn(source).flatMap(node => {
    const member = taken.get(node.text);
    return member === undefined ? [] : [{ from: node.getStart(source), to: node.end, text: `${ts.isShorthandPropertyAssignment(node.parent) ? `${node.text}: ` : ''}path.${member}` }];
  })];
}

/* Each request that a file takes apart, as reads of its fields. */
export function requestRead(source: ts.SourceFile, declared: ReadonlyMap<string, readonly ts.Node[]>): string {
  const edits = pathEdits(source, declared);
  /* The names that a part of a request has: `const { body } = req` gives `body`. */
  const parts = new Set<string>();
  const isRequest = (name: string): boolean => REQUEST_NAME.test(name) || parts.has(name);
  each(source, node => {
    if (isHandler(node)) edits.push(...parameterEdits(node, source, parts));
    if (!ts.isVariableDeclaration(node) || !node.initializer) return;
    const init = copied(node.initializer);
    /* `const { hostname } = new URL(to)` is `url = new URL(to), hostname = url.hostname`. */
    if (ts.isObjectBindingPattern(node.name) && ts.isNewExpression(init) && init.expression.getText(source) === 'URL') {
      const [at, name] = [node.getStart(source), `url$${node.pos}`];
      const parts = [{ at, text: `${name} = ${init.getText(source)}` }, ...readsOf(node.name, name, source)];
      edits.push({ from: at, to: node.end, text: laidOut(source.text, at, parts, ', ') });
      return;
    }
    const chain = chainOf(init);
    if (!chain || !(isRequest(chain.root) || (ts.isObjectBindingPattern(node.name) && /^(?:res|response|reply)\.locals\b/.test(chain.text))) || (REQUEST_NAME.test(chain.root) && !chain.keys.length && ts.isIdentifier(node.name))) return;
    if (ts.isIdentifier(node.name)) {
      parts.add(node.name.text);
      if (init !== unwrap(node.initializer)) edits.push({ from: node.initializer.getStart(source), to: node.initializer.end, text: chain.text });
      return;
    }
    const reads = readsOf(node.name, chain.text, source);
    reads.forEach(({ text }) => { parts.add(text.slice(0, text.indexOf(' '))); });
    if (reads.length) edits.push({ from: node.getStart(source), to: node.end, text: laidOut(source.text, node.getStart(source), reads, ', ') });
  });
  return edited(source.text, edits);
}
