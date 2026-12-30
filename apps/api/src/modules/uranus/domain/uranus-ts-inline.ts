/*
 * Small functions of the program's own, written out where they are called.
 *
 * `readId(req)` is `req.query.id`, `if (!isInside(ROOT, file)) return` asks what the function asks, and `notFound(name)` is the
 * page that it makes. Only a function that reads a field of the request it is given, tests a value, looks one up or makes a
 * page is written out: it has nothing but constants, tests that stop it, and one result. Every other call is followed as it is.
 */
import ts from 'typescript';
import type { Module, Modules, Place } from './uranus-ts-modules.ts';
import { CHANNELS } from './uranus-ts-request.ts';
import { unwrap } from './uranus-ts-symbols.ts';
import { accessed, chainOf, each, edited, lineOf, rendered, usesIn, type Edit, type Origin } from './uranus-ts-text.ts';

interface Local { readonly name: string; readonly value: ts.Expression }
/* A name that a call gives a value: a whole argument, or one field of it, and what it is where nothing is given. */
interface Taken { readonly name: string; readonly at: number; readonly key: string | null; readonly other: string | null }
/* A test that stops a function: `if (!ok) throw …`, or `if (!ok) return HOME`, with what it gives back then. */
interface Stop { readonly test: ts.Expression; readonly throws: boolean; readonly gives: ts.Expression | null }
interface Helper {
  readonly module: Module;
  readonly taken: readonly Taken[];
  readonly locals: readonly Local[];
  readonly stops: readonly Stop[];
  readonly result: ts.Expression | null;
}
/* A function that may be written out: whether it is worth it wherever it is called, and what of a request it reads itself. */
export interface Known { readonly helper: Helper; readonly tells: boolean; readonly read: ts.Node | null }

const MOST_STATEMENTS = 8;
/* A longer call, or one that would be longer written out, is followed as it is; a page may be longer. */
const LONGEST = 800;
const LONGEST_PAGE = 4000;
const MOST_CALLS = 200;
/* What tells that a value is tested for what it may be: `NAMES.has(name)`, `key in PAGES`, `url.origin === SITE`; not `name.trim()`. */
export const TESTS = /\.(?:startsWith|endsWith|relative|isAbsolute|has|includes|test|indexOf|match|hasOwn|hasOwnProperty)\s*\(|\.(?:origin|host|hostname)\b|\bin\b/;
const MARKUP = /<\/?[a-z!][^<>]*>/i;
export const isNothing = (node: ts.Expression | null | undefined): boolean => !node || node.kind === ts.SyntaxKind.NullKeyword || node.kind === ts.SyntaxKind.FalseKeyword ||
  (ts.isIdentifier(node) && node.text === 'undefined') || (ts.isStringLiteralLike(node) && !node.text);
/* Whether a statement always ends what it stands in; `isAny` for one that may give any value back. */
export function leaves(statement: ts.Statement | undefined, isAny: boolean): boolean {
  if (!statement) return false;
  if (ts.isBlock(statement)) return leaves(statement.statements.at(-1), isAny);
  if (isThrown(statement)) return true;
  if (ts.isReturnStatement(statement)) return isAny || isNothing(statement.expression && unwrap(statement.expression));
  return isAny && (ts.isContinueStatement(statement) || ts.isBreakStatement(statement));
}
/* `throw …`, and what always throws: `ctx.throw(404)`. */
export const isThrown = (statement: ts.Statement): boolean => ts.isThrowStatement(statement) ||
  (ts.isExpressionStatement(statement) && ts.isCallExpression(statement.expression) && /^(?:(?:ctx|context)\.throw|process\.exit)$/.test(chainOf(statement.expression.expression)?.text ?? ''));
/* How a statement ends the function that it stands in; null for one that may not. */
function endOf(statement: ts.Statement | undefined): Pick<Stop, 'throws' | 'gives'> | null {
  if (!statement) return null;
  if (ts.isBlock(statement)) return endOf(statement.statements.at(-1));
  if (isThrown(statement)) return { throws: true, gives: null };
  return ts.isReturnStatement(statement) ? { throws: false, gives: statement.expression ? unwrap(statement.expression) : null } : null;
}

const literalText = (node: ts.Expression | undefined): string | null => (node && (ts.isStringLiteralLike(node) || ts.isNumericLiteral(node)) ? node.getText() : null);
/* What the parameters take: `(req, name)`, `({ title, body = "" })`; null for a rest, a pattern in a pattern, or a default that is no literal. */
function takenBy(parameters: readonly ts.ParameterDeclaration[]): readonly Taken[] | null {
  const taken: Taken[] = [];
  for (const [at, { name, dotDotDotToken, initializer }] of parameters.entries()) {
    if (dotDotDotToken || (initializer && literalText(initializer) === null)) return null;
    if (ts.isIdentifier(name)) taken.push({ name: name.text, at, key: null, other: literalText(initializer) });
    else if (!ts.isObjectBindingPattern(name)) return null;
    else {
      for (const element of name.elements) {
        const key = element.propertyName ?? element.name;
        const other = literalText(element.initializer);
        if (element.dotDotDotToken || !ts.isIdentifier(element.name) || !(ts.isIdentifier(key) || ts.isStringLiteralLike(key)) || (element.initializer && other === null)) return null;
        taken.push({ name: element.name.text, at, key: key.text, other });
      }
    }
  }
  return taken.length ? taken : null;
}
function helperOf({ module, node }: Place): Helper | null {
  if (!(ts.isFunctionDeclaration(node) || ts.isFunctionExpression(node) || ts.isArrowFunction(node) || ts.isMethodDeclaration(node)) || node.asteriskToken || !node.body || node.end - node.pos > LONGEST_PAGE) return null;
  const taken = takenBy(node.parameters);
  if (!taken) return null;
  const base = { module, taken };
  if (!ts.isBlock(node.body)) return { ...base, locals: [], stops: [], result: unwrap(node.body) };
  const [only, more] = node.body.statements;
  /* `try { … } catch { return false; }`: what cannot be read stops it, too. */
  const { statements } = only && !more && ts.isTryStatement(only) && !only.finallyBlock && leaves(only.catchClause?.block, false) ? only.tryBlock : node.body;
  const [locals, stops]: [Local[], Stop[]] = [[], []];
  if (!statements.length || statements.length > MOST_STATEMENTS) return null;
  for (const [index, one] of statements.entries()) {
    const end = ts.isIfStatement(one) && !one.elseStatement ? endOf(one.thenStatement) : null;
    if (ts.isVariableStatement(one) && one.declarationList.flags & ts.NodeFlags.Const) {
      for (const { name, initializer } of one.declarationList.declarations) {
        if (!ts.isIdentifier(name) || !initializer) return null;
        locals.push({ name: name.text, value: initializer });
      }
    } else if (ts.isIfStatement(one) && end) {
      stops.push({ test: one.expression, ...end });
    } else if (ts.isReturnStatement(one) && one.expression && index === statements.length - 1) {
      return { ...base, locals, stops, result: unwrap(one.expression) };
    } else {
      return null;
    }
  }
  /* One that gives nothing back says something only where it throws: `check(name)`. */
  return stops.length && stops.every(({ throws }) => throws) ? { ...base, locals, stops, result: null } : null;
}
const partsOf = ({ locals, stops, result }: Helper): ts.Expression[] => [...locals.map(({ value }) => value), ...stops.flatMap(({ test, gives }) => (gives ? [test, gives] : [test])), ...result ? [result] : []];

/* What a reading of a value may call: `value.trim()`, `path.relative(root, file)`, `new URL(value)`. A function that calls anything else does more than read. */
const READS: ReadonlySet<string> = new Set(['trim', 'trimStart', 'trimEnd', 'toLowerCase', 'toUpperCase', 'toString', 'slice', 'substring', 'split', 'replace', 'replaceAll', 'at', 'charAt', 'concat', 'join',
  'startsWith', 'endsWith', 'includes', 'indexOf', 'match', 'test', 'has', 'get', 'hasOwn', 'hasOwnProperty', 'call', 'keys', 'some', 'every', 'map', 'filter', 'find', 'isArray', 'isInteger', 'isSafeInteger', 'isFinite', 'isNaN',
  'resolve', 'normalize', 'relative', 'isAbsolute', 'basename', 'extname', 'dirname', 'parse', 'canParse', 'String', 'Number', 'Boolean', 'parseInt', 'parseFloat', 'URL', 'URLSearchParams', 'encodeURIComponent', 'decodeURIComponent']);
const calledName = (node: ts.CallExpression | ts.NewExpression): string => {
  const called = unwrap(node.expression);
  if (ts.isPropertyAccessExpression(called)) return called.name.text;
  return ts.isIdentifier(called) ? called.text : '';
};
/* `row => row.name`: a function that is one expression, of names. */
const isSmall = (node: ts.Node): boolean => ts.isArrowFunction(node) && !ts.isBlock(node.body) && node.parameters.every(({ name, initializer }) => ts.isIdentifier(name) && !initializer);
export const onlyReads = (part: ts.Node): boolean => {
  let isPlain = true;
  each(part, node => {
    if ((ts.isCallExpression(node) || ts.isNewExpression(node)) && !READS.has(calledName(node))) isPlain = false;
    if (ts.isAwaitExpression(node) || (ts.isFunctionLike(node) && !isSmall(node)) || ts.isTaggedTemplateExpression(node)) isPlain = false;
    /* What belongs to the function alone, or to the object that it is called on. */
    if (node.kind === ts.SyntaxKind.ThisKeyword || node.kind === ts.SyntaxKind.SuperKeyword || (ts.isIdentifier(node) && node.text === 'arguments')) isPlain = false;
    if (ts.isBinaryExpression(node) && node.operatorToken.kind >= ts.SyntaxKind.FirstAssignment && node.operatorToken.kind <= ts.SyntaxKind.LastAssignment) isPlain = false;
  });
  return isPlain;
};
/* `<h1>` in one of the texts that it puts together; not in a pattern, as in `value.replace(/</g, "&lt;")`. */
const makesPage = ({ result }: Helper): boolean => {
  let found = false;
  if (result && !ts.isObjectLiteralExpression(result)) each(result, node => { found ||= (ts.isStringLiteralLike(node) || ts.isTemplateHead(node) || ts.isTemplateMiddleOrTemplateTail(node)) && MARKUP.test(node.text); });
  return found;
};
/* What a function is, where it may be written out at all: worth it where it reads what a caller sends from its parameter, takes a field by a name it is given, looks a value up, tests one, or makes a page. */
function knownOf(place: Place): Known | null {
  const helper = helperOf(place);
  const parts = helper ? partsOf(helper) : [];
  if (!helper || !parts.every(onlyReads)) return null;
  const { taken, stops, result } = helper;
  const names = new Set(taken.filter(({ key }) => key === null).map(({ name }) => name));
  const isParameter = (node: ts.Expression | undefined): boolean => node !== undefined && names.has(chainOf(node)?.text ?? '');
  const takesSearch = parts.some(part => /searchParams/i.test(part.getText()));
  const isRead = (node: ts.Node): boolean => {
    const chain = ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node) ? chainOf(node) ?? chainOf(node.expression) : null;
    const own = ts.isPropertyAccessExpression(node) ? chainOf(node) : null;
    return (chain !== null && names.has(chain.root) && chain.keys.some(key => CHANNELS.has(key))) || (takesSearch && own !== null && names.has(own.root) && own.keys.join() === 'url');
  };
  /* `NAMES.get(key)`, `NAMES[key]`: whatever comes out is the program's own. */
  const isLookup = (node: ts.Node): boolean => (ts.isElementAccessExpression(node) && isParameter(node.argumentExpression) && !names.has(chainOf(node.expression)?.root ?? '')) ||
    (ts.isCallExpression(node) && calledName(node) === 'get' && isParameter(node.arguments[0]));
  let read: ts.Node | null = null;
  /* `new URL(value)` of a function that gives nothing for what is no address. */
  const isAddress = result !== null && ts.isNewExpression(result) && calledName(result) === 'URL' && isParameter(result.arguments?.[0]);
  let tells = makesPage(helper) || isAddress || (result !== null && ts.isElementAccessExpression(result) && names.has(chainOf(result.expression)?.root ?? '') && !stops.length) ||
    [...stops.map(({ test }) => test), ...result ? [result] : []].some(part => TESTS.test(part.getText()));
  parts.forEach(part => { each(part, node => { if (isRead(node)) read ??= node; tells ||= isLookup(node); }); });
  return { helper, tells: tells || read !== null, read };
}
/* `readOptions(ctx.query)` of a function that takes the fields of what it is given, whole or apart. */
const takesRequest = ({ taken }: Helper, call: ts.CallExpression): boolean => taken.some(({ at }) => {
  const given = call.arguments[at];
  return given !== undefined && CHANNELS.has(chainOf(given)?.keys.at(-1) ?? '');
});

/* The names that every file has: `path` is written with its module by then (uranus-ts-request.ts). */
const EVERYWHERE = /^(?:path|process|__dirname|__filename|Object|Set|Map|String|Number|URL|undefined)$/;
/* What a name that a function takes from its own file is worth elsewhere: a constant's text. Null where it is anything else. */
function constantText(place: Place | null): string | null {
  if (!place || !ts.isExpression(place.node)) return null;
  const { node, module } = place;
  let isConstant = node.end - node.pos <= LONGEST;
  if (isConstant) {
    each(node, one => {
      if (ts.isFunctionLike(one) || ts.isAwaitExpression(one)) isConstant = false;
      if (ts.isIdentifier(one) && !EVERYWHERE.test(one.text) && usesIn(one.parent).includes(one)) isConstant = false;
    });
  }
  return isConstant ? `(${rendered(node, module.source, new Map())})` : null;
}
/* What a call gives a name. */
function givenFor({ at, key, other }: Taken, call: ts.CallExpression, source: ts.SourceFile): string | null {
  const given = call.arguments[at];
  if (!given) return other ?? 'undefined';
  if (key === null) return rendered(given, source, new Map());
  const node = unwrap(given);
  const chain = chainOf(node);
  if (chain) return `${accessed(chain.text, key)}${other === null ? '' : ` ?? ${other}`}`;
  if (!ts.isObjectLiteralExpression(node)) return null;
  const found = node.properties.find(({ name }) => name && (ts.isIdentifier(name) || ts.isStringLiteralLike(name)) && name.text === key);
  /* `page({ ...room, title })`: what is not said is the room's. */
  const [copied, more] = node.properties.filter(one => ts.isSpreadAssignment(one));
  if (copied && (more || node.properties[0] !== copied)) return null;
  if (!found && copied) { const from = chainOf(copied.expression); return from && accessed(from.text, key); }
  if (!found) return other ?? 'undefined';
  if (ts.isShorthandPropertyAssignment(found)) return found.name.text;
  return ts.isPropertyAssignment(found) ? rendered(found.initializer, source, new Map()) : null;
}

interface Written { readonly before: string; readonly value: string }
/* A call written out: what has to come before the statement it stands in, and what stands for it. `round` keeps its names apart from those of the other rounds. */
function written(helper: Helper, call: ts.CallExpression, caller: Module, modules: Modules, round: number, isOurs: IsOurs): Written | null {
  if (call.arguments.some(ts.isSpreadElement)) return null;
  const fresh = (name: string): string => `${name}$${round}_${call.pos}`;
  const parts = partsOf(helper);
  /* The names of the small functions in it, `row` of `rows.map(row => …)`: nothing that is given may have one. */
  const bound = new Set<string>();
  parts.forEach(part => { each(part, node => { if (ts.isParameter(node) && ts.isIdentifier(node.name)) bound.add(node.name.text); }); });
  if (bound.size && (helper.taken.some(({ name }) => bound.has(name)) || call.arguments.some(given => usesIn(given).some(({ text }) => bound.has(text))))) return null;
  const names = new Map<string, string>();
  let before = '';
  for (const one of helper.taken) {
    const text = givenFor(one, call, caller.source);
    if (text === null) return null;
    /* A test holds for a name: `if (!url.startsWith("https://")) throw …` says nothing of a second read of `req.query.url`. */
    const isPlain = /^[\w$]+$/.test(text) || /^(?:'[^'\\]*'|"[^"\\]*")$/.test(text);
    if (helper.stops.length > 0 && !isPlain) {
      before += `const ${fresh(one.name)} = ${text}; `;
      names.set(one.name, fresh(one.name));
    } else {
      names.set(one.name, isPlain || /^[\w$.]+$/.test(text) ? text : `(${text})`);
    }
  }
  const inside = new Set([...names.keys(), ...bound, ...helper.locals.map(({ name }) => name)]);
  for (const one of parts.flatMap(part => usesIn(part))) {
    if (inside.has(one.text) || names.has(one.text)) continue;
    const isOwn = helper.module.declared.has(one.text);
    if (helper.module === caller) {
      /* The same name has to be the same thing where the call stands. */
      if (isOwn && !(helper.module.declared.get(one.text)?.length === 1 && (caller.locals.has(one.text) || caller.imports.has(one.text)))) return null;
    } else if (isOwn ? one.text !== 'path' : caller.declared.has(one.text)) {
      const place = modules.value(helper.module, one.text);
      const text = constantText(place);
      /* A list that a caller has a say in is not what it is at first. */
      if (text === null || (place && modules.mayChange(place.node) && !isOurs(one, helper.module))) return null;
      names.set(one.text, text);
    }
  }
  const said = (node: ts.Expression): string => rendered(node, helper.module.source, names);
  for (const { name, value } of helper.locals) {
    before += `const ${fresh(name)} = ${said(value)}; `;
    names.set(name, fresh(name));
  }
  for (const { test, throws } of helper.stops) if (throws) before += `if (${said(test)}) throw 0; `;
  /* `if (!a) return false; return b;` is `a && b`, and `if (!a) return HOME; return b;` is `a ? b : HOME`. */
  const result = helper.stops.reduceRight((rest, { test, throws, gives }) => {
    if (throws) return rest;
    return isNothing(gives) ? `(!(${said(test)}) && ${rest})` : `(${said(test)} ? ${gives ? said(gives) : 'undefined'} : ${rest})`;
  }, helper.result ? said(helper.result) : 'undefined');
  if (before.length + result.length > (makesPage(helper) ? LONGEST_PAGE : LONGEST)) return null;
  return { before, value: helper.result && chainOf(helper.result) && result === said(helper.result) ? result : `(${result})` };
}

/* The statement that a call stands in, where another may be put before it. With a test, none for a call that is made only sometimes, as in `isOld && check(name)` or `if (isOld) check(name);`. */
function statementOf(node: ts.Node, isAlways: boolean): ts.Statement | null {
  for (let one = node; one.parent; one = one.parent) {
    const { parent } = one;
    const isListed = ts.isStatement(one) && (ts.isBlock(parent) || ts.isSourceFile(parent) || ts.isCaseOrDefaultClause(parent));
    if (ts.isStatement(one) && (isListed || isAlways)) return isListed ? one : null;
    if (ts.isFunctionLike(parent) || (isAlways && ts.isConditionalExpression(parent) && parent.condition !== one)) return null;
    if (isAlways && ts.isBinaryExpression(parent) && parent.right === one &&
      [ts.SyntaxKind.AmpersandAmpersandToken, ts.SyntaxKind.BarBarToken, ts.SyntaxKind.QuestionQuestionToken].includes(parent.operatorToken.kind)) return null;
  }
  return null;
}

/* Whether a caller has no say in what the list that a name stands for holds (uranus-ts-lists.ts). */
export type IsOurs = (name: ts.Expression, module: Module) => boolean;
/* A file with the calls of such functions written out. What each function is, is found once in a round. */
export function writtenOut(module: Module, modules: Modules, known: Map<ts.Node, Known | null>, round: number, origins: Origin[], isOurs: IsOurs): string {
  const { source, path } = module;
  const edits: Edit[] = [];
  each(source, node => {
    if (!ts.isCallExpression(node) || edits.length > MOST_CALLS || node.end - node.pos > LONGEST_PAGE) return;
    const place = modules.named(module, node.expression);
    if (!place || modules.isChanged(place.node)) return;
    if (!known.has(place.node)) known.set(place.node, knownOf(place));
    const of = known.get(place.node);
    if (!of || !(of.tells || takesRequest(of.helper, node))) return;
    const said = written(of.helper, node, module, modules, round, isOurs);
    const statement = said?.before ? statementOf(node, of.helper.stops.some(({ throws }) => throws)) : null;
    if (!said || (said.before && !statement)) return;
    const [from, at] = [node.getStart(source), statement?.getStart(source)];
    if (at !== undefined && at !== from) edits.push({ from: at, to: at, text: said.before });
    edits.push({ from, to: node.end, text: at === from ? said.before + said.value : said.value });
    if (of.read) origins.push({ path, line: lineOf(statement ?? node), from: { path: of.helper.module.path, line: lineOf(of.read) }, note: 'given back by a function' });
  });
  return edited(source.text, edits);
}
