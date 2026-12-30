/*
 * What other frameworks call a request and an answer, written as Express does.
 *
 * `c.req.query("name")` of Hono, `@Query("name") name` of NestJS and `ctx.body = page` of Koa are `req.query.name` and
 * `res.send(page)`. So is an answer that sets something first (`res.status(404).send(page)`) or by hand (`Location`), and a
 * shell that is asked for in another way (`promisify(exec)`, `execFile("/bin/sh", ["-c", line])`). Types are left out: the
 * token tracer reads `pool.query<Row>(text)` as two comparisons.
 */
import ts from 'typescript';
import type { Module, Modules } from './uranus-ts-modules.ts';
import { unwrap } from './uranus-ts-symbols.ts';
import { accessed, chainOf, each, edited, type Edit } from './uranus-ts-text.ts';

type Taker = ts.ArrowFunction | ts.FunctionExpression | ts.FunctionDeclaration | ts.MethodDeclaration;
const isTaker = (node: ts.Node): node is Taker => ts.isArrowFunction(node) || ts.isFunctionExpression(node) || ts.isFunctionDeclaration(node) || ts.isMethodDeclaration(node);
const nameOf = (node: ts.Node | undefined): string => (node && ts.isIdentifier(node) ? node.text : '');
/* The method that is called, and on what: `send` and `res.status(404)`. */
const callOf = (node: ts.Node): { readonly on: ts.Expression; readonly name: string; readonly given: ts.NodeArray<ts.Expression> } | null => {
  const called = ts.isCallExpression(node) ? unwrap(node.expression) : null;
  return called && ts.isPropertyAccessExpression(called) && ts.isCallExpression(node) ? { on: called.expression, name: called.name.text, given: node.arguments } : null;
};
const textOf = (node: ts.Expression | undefined): string | null => (node && ts.isStringLiteralLike(node) ? node.text : null);
const isMarkup = (text: string): boolean => /^\s*<|<\/?[a-z][^<>]*>/i.test(text);
/* What the text of a function says of the answers that it gives; each function is read once. */
interface Says { readonly markup: boolean; readonly plain: boolean }
const said = new WeakMap<ts.Node, Says>();
function saysOf(node: ts.Node, source: ts.SourceFile): Says {
  const before = said.get(node);
  if (before) return before;
  const text = node.getText(source);
  const says = { markup: isMarkup(text), plain: /text\/plain|\btype\(\s*['"](?:te?xt|json)|\bctx\.(?:type|set)\b[^;\n]{0,80}(?:json|'text'|"text"|csv)/.test(text) };
  said.set(node, says);
  return says;
}
const functionOf = (node: ts.Node): ts.Node => {
  let one = node.parent;
  while (one.parent && !ts.isFunctionLike(one)) one = one.parent;
  return one;
};

/* A parameter with others beside it, `(req, res, c) => …`, where it may stand without parentheses: `c => …`. */
const taking = (node: Taker, parameter: ts.ParameterDeclaration, source: ts.SourceFile, names: readonly string[]): Edit => {
  const isBare = ts.isArrowFunction(node) && !source.text.slice(node.getStart(source), parameter.getStart(source)).includes('(');
  return { from: parameter.getStart(source), to: parameter.end, text: isBare ? `(${names.join(', ')})` : names.join(', ') };
};

/* ---- Hono ------------------------------------------------------------------------------------- */

const HONO_READS: Readonly<Record<string, string>> = { query: 'req.query', queries: 'req.query', param: 'req.params', header: 'req.headers', json: 'req.body', parseBody: 'req.body', text: 'req.body', formData: 'req.body' };
const HONO_ANSWERS: Readonly<Record<string, string>> = { html: 'res.send', redirect: 'res.redirect' };
/* A function that is given Hono's context: `(c) => c.html(…)`, `(c: Context) => …`. */
function honoEdits(node: Taker, source: ts.SourceFile): Edit[] {
  const [first] = node.parameters;
  const name = nameOf(first?.name);
  if (!first || !name || !node.body || (name !== 'c' && !/^Context\b/.test(first.type?.getText(source) ?? ''))) return [];
  const edits: Edit[] = [];
  each(node.body, one => {
    const call = callOf(one);
    if (!call) return;
    const on = chainOf(call.on)?.text;
    const from = one.getStart(source);
    const [key] = call.given;
    const field = HONO_READS[call.name];
    if (on === `${name}.req` && field) {
      const at = textOf(key);
      const isAwaited = ts.isAwaitExpression(one.parent) ? one.parent : one;
      edits.push({ from: isAwaited.getStart(source), to: one.end, text: at === null ? field : accessed(field, at) });
    }
    const answer = HONO_ANSWERS[call.name];
    if (on === name && answer) edits.push({ from, to: call.given.pos, text: `${answer}(` });
    if (on === name && call.name === 'get' && textOf(key) !== null) edits.push({ from, to: one.end, text: accessed('res.locals', textOf(key) ?? '') });
    if (on === name && call.name === 'set' && textOf(key) !== null && call.given[1]) edits.push({ from, to: call.given[1].getStart(source), text: `${accessed('res.locals', textOf(key) ?? '')} = (` });
  });
  return edits.length ? [taking(node, first, source, ['req', 'res', first.getText(source)]), ...edits] : [];
}

/* ---- NestJS ------------------------------------------------------------------------------------ */

const NEST_READS: Readonly<Record<string, string>> = { Query: 'req.query', Param: 'req.params', Body: 'req.body', Headers: 'req.headers', UploadedFile: 'req.file', UploadedFiles: 'req.files' };
/* What a rule of class-validator leaves of a value: a number, or one of the program's own texts. */
const NEST_SETTLES = /^(?:IsInt|IsNumber|IsBoolean|IsIn|IsEnum|IsUUID|IsMongoId|IsPositive|IsDateString|IsISO8601|IsAlphanumeric|IsAlpha|IsNumberString|IsHexadecimal)$/;
/* And one that leaves a text, whatever is in it. */
const NEST_TEXTS = /^(?:IsString|IsEmail|IsUrl|Length|MinLength|MaxLength|Matches|Contains|IsLowercase|IsUppercase)$/;
/* A class with more fields is taken as it was sent. */
const MOST_FIELDS = 60;
const NEST_PIPES = /\bParse(?:Int|Float|Bool|UUID|Enum|Date)Pipe\b/;
const decoratorsOf = (node: ts.Node): { readonly name: string; readonly given: readonly ts.Expression[] }[] => (ts.canHaveDecorators(node) ? ts.getDecorators(node) ?? [] : []).flatMap(({ expression }) => {
  const call = ts.isCallExpression(expression) ? expression : null;
  const name = nameOf(call ? call.expression : expression);
  return name ? [{ name, given: call ? [...call.arguments] : [] }] : [];
});
/* The fields of a class that a request's body is checked against, each as what is left of it: `{ days: 1, queue: req.body.queue }`. */
function fieldsOf(type: ts.TypeNode | undefined, whole: string, module: Module, modules: Modules): ReadonlyMap<string, string> | null {
  const place = type && ts.isTypeReferenceNode(type) && ts.isIdentifier(type.typeName) ? modules.classOf(module, type.typeName.text) : null;
  if (!place || place.heritageClauses?.length || place.members.length > MOST_FIELDS) return null;
  const fields = place.members.flatMap((member): [string, string][] => {
    if (!ts.isPropertyDeclaration(member) || !ts.isIdentifier(member.name)) return [];
    const [rules, field] = [decoratorsOf(member), accessed(whole, member.name.text)];
    if (rules.some(({ name }) => NEST_SETTLES.test(name))) return [[member.name.text, '1']];
    return [[member.name.text, rules.some(({ name }) => NEST_TEXTS.test(name)) ? `String(${field})` : field]];
  });
  return fields.length ? new Map(fields) : null;
}
function nestEdits(node: Taker, source: ts.SourceFile, module: Module, modules: Modules): Edit[] {
  if (!ts.isMethodDeclaration(node) || !node.body) return [];
  const isChecked = modules.has(/\bValidationPipe\b/);
  const read = node.parameters.map(({ name, type, initializer, ...rest }, at) => {
    const [decorator] = decoratorsOf(node.parameters[at] ?? node).filter(one => NEST_READS[one.name]);
    const field = decorator && NEST_READS[decorator.name];
    if (!decorator || !field || rest.dotDotDotToken) return null;
    const key = textOf(decorator.given[0]);
    const isSettled = decorator.given.some(one => NEST_PIPES.test(one.getText(source)));
    const whole = key === null ? field : accessed(field, key);
    const checked = isChecked && key === null ? fieldsOf(type, whole, module, modules) : null;
    const given = (what: string, value: string, other: ts.Expression | undefined): string => `${what} = ${value}${other ? ` ?? ${other.getText(source)}` : ''}`;
    if (ts.isIdentifier(name)) return given(name.text, isSettled ? '1' : checked ? `{ ${[...checked].map(one => one.join(': ')).join(', ')} }` : whole, initializer);
    /* `@Body() { queue, days = 7 }: Search`. */
    const names = ts.isObjectBindingPattern(name) ? name.elements.map(element => {
      const from = element.propertyName ?? element.name;
      return element.dotDotDotToken || !ts.isIdentifier(element.name) || !(ts.isIdentifier(from) || ts.isStringLiteralLike(from)) ? null : given(element.name.text, checked?.get(from.text) ?? accessed(whole, from.text), element.initializer);
    }) : [];
    return names.length && !names.includes(null) ? names.join(', ') : null;
  });
  const taken = read.filter(one => one !== null);
  const [first, last, start] = [node.parameters[0], node.parameters.at(-1), node.body.getStart(source) + 1];
  if (!taken.length || !first || !last || taken.some(one => one.includes('\n'))) return [];
  const others = node.parameters.filter((_, at) => read[at] === null).map(({ name }) => name.getText(source)).filter(name => !/^(?:req|res)$/.test(name));
  const edits: Edit[] = [{ from: first.getFullStart(), to: last.end, text: ['req', 'res', ...others].join(', ') }, { from: start, to: start, text: ` const ${taken.join(', ')};` }];
  /* What a method gives back is sent as a page where it is a text, unless something says that it is another thing. */
  if (decoratorsOf(node).some(({ name }) => name === 'Header' || name === 'Render' || name === 'Redirect')) return edits;
  const isOwnReturn = (one: ts.Node): boolean => { let at = one.parent; while (!ts.isFunctionLike(at) && at.parent) at = at.parent; return at === node; };
  each(node.body, one => {
    if (!ts.isReturnStatement(one) || !one.expression || !isOwnReturn(one)) return;
    const value = unwrap(one.expression);
    const isText = ts.isTemplateExpression(value) || (ts.isBinaryExpression(value) && value.operatorToken.kind === ts.SyntaxKind.PlusToken) || ts.isIdentifier(value);
    if (isText) edits.push({ from: one.expression.getStart(source), to: one.expression.getStart(source), text: 'res.send(' }, { from: one.expression.end, to: one.expression.end, text: ')' });
  });
  return edits;
}

/* ---- Koa ------------------------------------------------------------------------------------- */

/* `ctx.body = page` of a Koa function, where the page has markup: Koa sends a text that begins with it as HTML. */
function koaEdits(node: Taker, source: ts.SourceFile): Edit[] {
  const [first] = node.parameters;
  const last = node.parameters.at(-1);
  if (nameOf(first?.name) !== 'ctx' || !last || !node.body || last.dotDotDotToken) return [];
  const { markup, plain } = saysOf(node, source);
  if (!markup || plain) return [];
  const edits: Edit[] = [];
  each(node.body, one => {
    if (!ts.isBinaryExpression(one) || one.operatorToken.kind !== ts.SyntaxKind.EqualsToken || chainOf(one.left)?.text !== 'ctx.body') return;
    const value = unwrap(one.right);
    if (ts.isObjectLiteralExpression(value) || ts.isArrayLiteralExpression(value)) return;
    edits.push({ from: one.getStart(source), to: one.right.getStart(source), text: 'res.end(' }, { from: one.right.end, to: one.right.end, text: ')' });
  });
  return edits.length ? [taking(node, last, source, [last.getText(source), 'res']), ...edits] : [];
}

/* ---- Every framework -------------------------------------------------------------------------- */

const ANSWER = /^(?:res|response|reply)$/;
const SETS = /^(?:status|code|type|set|header|contentType|vary|links|cookie)$/;
const PLAIN_TYPE = /plain|json|csv|xml|octet|^te?xt$/;
/* Where an answer sets something and sends in one line, the setting left out: `res.status(404).send(page)`. Not one that says that it is no page. */
function answerEdits(node: ts.Node, source: ts.SourceFile): Edit[] {
  const call = callOf(node);
  if (!call) return [];
  let [on, isPlain] = [unwrap(call.on), false];
  for (let inner = callOf(on); inner && SETS.test(inner.name); inner = callOf(on)) {
    isPlain ||= inner.given.some(one => PLAIN_TYPE.test(textOf(one) ?? ''));
    on = unwrap(inner.on);
  }
  if (!ts.isIdentifier(on) || !ANSWER.test(on.text)) return [];
  const [first, second] = call.given;
  /* Express sends a text as a page, whether or not it has a tag of its own: `res.send(`No report ${name}`)`. */
  const page = call.name === 'send' && on.text !== 'reply' && !isPlain && first && ts.isTemplateExpression(unwrap(first)) ? unwrap(first) : null;
  const isBare = page !== null && !isMarkup(page.getText(source)) && !saysOf(functionOf(node), source).plain;
  const marked: Edit[] = isBare ? [{ from: page.getStart(source), to: page.getStart(source) + 1, text: '`<p>' }] : [];
  if (marked.length) return marked;
  /* `res.setHeader("Location", page)`, `res.location(page)` and `res.writeHead(302, { Location: page })`. */
  const isLocation = /^(?:setHeader|header|set|append)$/.test(call.name) && textOf(first)?.toLowerCase() === 'location';
  if (isLocation && second) return [{ from: node.getStart(source), to: second.getStart(source), text: `${on.text}.redirect(` }];
  if (call.name === 'location' && first) return [{ from: node.getStart(source), to: first.getStart(source), text: `${on.text}.redirect(` }];
  if (call.name !== 'writeHead') return [];
  const headers = [second, call.given[2]].flatMap(one => (one && ts.isObjectLiteralExpression(unwrap(one)) ? [unwrap(one)] : []))[0];
  const location = headers && ts.isObjectLiteralExpression(headers) ? headers.properties.find(({ name }) => name && (ts.isIdentifier(name) || ts.isStringLiteralLike(name)) && name.text.toLowerCase() === 'location') : undefined;
  return location && ts.isPropertyAssignment(location) ? [{ from: node.getStart(source), to: node.end, text: `${on.text}.redirect(${location.initializer.getText(source)})` }] : [];
}

const SHELL = /^(?:\/(?:usr\/)?bin\/)?(?:sh|bash|zsh|dash|ksh)$|^cmd(?:\.exe)?$|^(?:powershell|pwsh)(?:\.exe)?$/i;
const SHELL_FLAG = /^-[a-z]*c$|^\/c$|^-Command$/i;
/* A command line that a shell reads, asked for by another name: `run(line)` of `const run = promisify(exec)`, `execFile("sh", ["-c", line])`. */
function shellEdits(node: ts.CallExpression, source: ts.SourceFile, module: Module, modules: Modules): Edit[] {
  const called = unwrap(node.expression);
  const known = ts.isIdentifier(called) ? modules.named(module, called)?.node : undefined;
  const isPromised = known && ts.isCallExpression(known) && /(?:^|\.)promisify$/.test(chainOf(known.expression)?.text ?? '');
  const inner = isPromised ? chainOf(known.arguments[0] ?? known)?.keys.at(-1) ?? nameOf(known.arguments[0]) : '';
  const own = ts.isPropertyAccessExpression(called) ? called.name.text : nameOf(called);
  const [program, list] = node.arguments;
  const given = list && unwrap(list);
  const [flag, line] = /^(?:spawn|execFile)(?:Sync)?$/.test(inner || own) && SHELL.test(textOf(program) ?? '') && given && ts.isArrayLiteralExpression(given) ? given.elements : [];
  if (list && line && SHELL_FLAG.test(textOf(flag) ?? '')) return [{ from: node.getStart(source), to: list.end, text: `child_process.exec(${line.getText(source)}` }];
  return /^(?:exec|execFile)$/.test(inner) ? [{ from: called.getStart(source), to: called.end, text: `child_process.${inner}` }] : [];
}

/* `https://${name}.example/`: the host is not fixed before the address has its first `/` after it, so nothing of it is. */
const OPEN_HOST = /^https?:\/\/[^/?#]*$/i;
/* What takes a statement, an address or a filter, and says the type of what comes back: `pool.query<Row>(text)`. */
const WITH_TYPES = /^(?:query|execute|exec|raw|unsafe|all|any|get|one|many|run|prepare|post|put|patch|request|fetch|got|axios|find|findOne|\$queryRawUnsafe|\$executeRawUnsafe|\$queryRaw|\$executeRaw)$/;

export function frameworkRead(module: Module, modules: Modules): string {
  const { source } = module;
  const edits: Edit[] = [];
  const isHono = /['"]hono(?:\/|['"])/.test(source.text) || modules.has(/from\s+['"]hono['"]/);
  const isRawKnown = module.declared.has('raw') && /['"]hono\/html['"]/.test(source.text);
  const isTyped = /\.[cm]?tsx?$/.test(module.path);
  each(source, node => {
    if (isTaker(node)) edits.push(...isHono ? honoEdits(node, source) : [], ...nestEdits(node, source, module, modules), ...koaEdits(node, source));
    if (ts.isCallExpression(node)) {
      const [own] = [answerEdits(node, source), shellEdits(node, source, module, modules)].filter(one => one.length);
      edits.push(...own ?? []);
      const call = callOf(node);
      if (isTyped && node.typeArguments && WITH_TYPES.test(call?.name ?? nameOf(node.expression))) edits.push({ from: node.typeArguments.pos - 1, to: node.typeArguments.end + 1, text: '' });
      /* `path.join(ROOT, ...parts)`: a list that is spread is what is in it. */
      if (/^(?:join|resolve)$/.test(call?.name ?? nameOf(node.expression))) node.arguments.forEach(one => { if (ts.isSpreadElement(one) && ts.isIdentifier(one.expression)) edits.push({ from: one.getStart(source), to: one.end, text: one.expression.text }); });
      /* `req.get("x-name")` and `ctx.get("x-name")` read a header; `await request.json()` what was sent. */
      const root = call && /^(?:req|request|ctx)$/.test(nameOf(unwrap(call.on))) ? nameOf(unwrap(call.on)) : '';
      const header = call && /^(?:get|header)$/.test(call.name) ? textOf(call.given[0]) : null;
      if (root && header !== null && /^[\w-]+$/.test(header)) edits.push({ from: node.getStart(source), to: node.end, text: accessed(`${root}.headers`, header) });
      /* `raw(text)` of Hono is markup that a page takes as it is. */
      if (isRawKnown && nameOf(node.expression) === 'raw' && node.arguments.length) edits.push({ from: node.expression.getStart(source), to: node.expression.end, text: 'res.send' });
      if (root && call && !call.given.length && /^(?:json|formData|text)$/.test(call.name) && ts.isAwaitExpression(node.parent)) edits.push({ from: node.parent.getStart(source), to: node.end, text: `${root}.body` });
    }
    /* `(req.query as Search).name`, `req.params.id!`. */
    if (isTyped && (ts.isAsExpression(node) || ts.isNonNullExpression(node)) && /^(?:req|request|ctx)$/.test(chainOf(node.expression)?.root ?? '')) edits.push({ from: node.expression.end, to: node.end, text: '' });
    if (ts.isTemplateExpression(node) && OPEN_HOST.test(node.head.text)) edits.push({ from: node.head.getStart(source), to: node.head.end, text: '`${' });
  });
  return edited(source.text, edits);
}
