/*
 * Whose a list is. `NAMES.includes(name)` proves something of `name` only where the program alone says what is in the list, and
 * nothing once `NAMES.push(req.body.name)` has been done. In a list is what it is given at first, and what any file puts into
 * it by any of its names (uranus-ts-changes.ts). Of each of these it is asked whether it is a constant, or something else that
 * is the program's own, a setting, an id that it makes, a row that it looks up; or whether it was sent, as far as can be seen.
 */
import ts from 'typescript';
import { SELF, callsBy, functionOf, holdsMore, isSeen, isSeenIn, isWord, keyOf, kindOf, nameOf, namesIn, type At, type Kind, type Notes, type Put } from './uranus-ts-changes.ts';
import { type Handle, type Module, type Modules } from './uranus-ts-modules.ts';
import { CHANNELS, REQUEST_NAME } from './uranus-ts-request.ts';
import { unwrap } from './uranus-ts-symbols.ts';
import { chainOf, declarationOf, each, isAtTop, isLiteral } from './uranus-ts-text.ts';

export type Whose = 'fixed' | 'ours' | 'sent';
/* What is asked about: one thing; what a collection is asked for, which of a record are its keys; or all that is in it. */
type Of = 'one' | 'asked' | 'all';
/* A collection of nothing but constants: one of its keys, and whether what stands under them is constant as well. */
interface Sample { readonly kind: 'list' | 'record' | 'map'; readonly key: string }
export interface Fixed extends Sample { readonly isPlain: boolean }
/* What the tests of a program say: of a value where it stands, and of a name where a condition is met. */
export interface Tests {
  readonly at: (node: ts.Expression, module: Module) => Whose | null;
  readonly where: (condition: ts.Expression, name: string, module: Module) => Whose | null;
}
const ORDER: readonly Whose[] = ['fixed', 'ours', 'sent'];
const worst = (all: readonly Whose[]): Whose => all.reduce((one, other) => (ORDER.indexOf(other) > ORDER.indexOf(one) ? other : one), 'fixed');

/* What of a request is the caller's: its parts, and the address that it asks for. */
const SENT: ReadonlySet<string> = new Set([...CHANNELS, 'url', 'originalUrl']);
/* What stands on a request that the program puts there itself. */
const PUT_THERE: ReadonlySet<string> = new Set(['account', 'app', 'auth', 'locals', 'session', 'state', 'user']);
/* What reads a request: `req.json()`, `c.req.query("name")`, `req.get("host")`. */
const READS: ReadonlySet<string> = new Set(['arrayBuffer', 'blob', 'body', 'cookie', 'formData', 'get', 'header', 'json', 'param', 'params', 'parseBody', 'queries', 'query', 'text']);
/* What reads what was sent out of a request, by its name: `readBody(req)`, `getQuery(event)`; not `userOf(req)`. */
const READS_SENT = /body|form|json|param|payload|query|search/i;
const [APP, ANSWER, GLOBAL] = [/^(?:api|app|application|fastify|server)$/, /^(?:reply|res|response)$/, /^(?:global|globalThis)$/];
const COMMON = [REQUEST_NAME, APP, ANSWER, GLOBAL];
/* What gives back what it is given, or is called on, in another form: `split` of `String(known).split(",")`; not `load`, whose answer is the program's own. */
const HANDS_ON = /^(?:Array|Map|Set|String|assign|at|concat|entries|filter|find|flat|flatMap|freeze|from|fromEntries|get|getAll|join|keys|map|match|of|padEnd|padStart|parse|pop|replace|replaceAll|reverse|shift|slice|sort|split|structuredClone|substring|toLowerCase|toReversed|toSorted|toString|toUpperCase|trim|trimEnd|trimStart|values)$/;
/* The same of a function that is not seen, by its name: `parseList(names)`, `toArray(names)`; not `listOf(tenant)`. */
const TAKES_APART = /^(?:as|cast|clean|compact|ensure|flat|normali[sz]e|parse|saniti[sz]e|split|to|uniq)(?![a-z])|^(?:compact|flatten|uniq|unique)$/;
/* What a function is called on that is no value of the program's: `Object.fromEntries(pairs)`, `_.uniq(names)`. */
const OF_THE_LANGUAGE = /^(?:Array|JSON|Object|Reflect|String|_|lodash)$/;
/* What a program makes an id with that nobody else can choose. */
const MAKERS: ReadonlySet<string> = new Set(['createId', 'cuid', 'cuid2', 'nanoid', 'now', 'random', 'randomBytes', 'randomInt', 'randomString', 'randomUUID', 'ulid', 'uuid', 'uuidv1', 'uuidv4', 'uuidv7', 'v1', 'v4', 'v7']);
/* What is a number or a truth whatever it is made of. */
const COUNTS = /^(?:(?:Number\.)?parse(?:Int|Float)|BigInt|Boolean|Number|Math\.\w+)$/;
/* What gives each thing of a list to a function: `names.forEach(name => …)`. */
const EACH: ReadonlySet<string> = new Set(['every', 'filter', 'find', 'findIndex', 'findLast', 'flatMap', 'forEach', 'map', 'some', 'sort', 'then']);
const COLLECTIONS: ReadonlySet<string> = new Set(['Array', 'Map', 'Set', 'WeakSet', 'URLSearchParams']);
/* What a function looks up itself hands on to another: `db.query(sql, (error, rows) => …)`; not `socket.on("message", text => …)`. */
const LOOKS_UP = /^(?:aggregate|all|each|execute|find\w*|get|load\w*|query|read\w*|toArray)$/;
/*
 * How far one thing is followed to another; how many steps are taken for a whole program, and how many uses of names are looked
 * at, each name for as much as ten; and how many calls of a function are. A list that is asked about after that is no proof, so
 * that nothing is hidden by it.
 */
const DEEPEST = 48;
const MOST_STEPS = 200_000;
const MOST_LOOKS = 1_000_000;
const LOOKS_A_NAME = 10;
const MOST_CALLS = 100;

const isAccess = (node: ts.Node): node is ts.PropertyAccessExpression | ts.ElementAccessExpression => ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node);
/* An expression without what is said of it, and without waiting for it. */
function bare(expression: ts.Expression): ts.Expression {
  const node = unwrap(expression);
  return ts.isAwaitExpression(node) ? bare(node.expression) : node;
}
/* `config`, or `this`, and `["names"]` of `config.names`; null for what is read of anything else. */
interface Path { readonly root: ts.Expression; readonly name: string; readonly keys: readonly string[] }
function pathOf(expression: ts.Expression): Path | null {
  const node = unwrap(expression);
  if (ts.isIdentifier(node)) return { root: node, name: node.text, keys: [] };
  if (node.kind === ts.SyntaxKind.ThisKeyword) return { root: node, name: SELF, keys: [] };
  const key = keyOf(node);
  const base = key !== null && isAccess(node) ? pathOf(node.expression) : null;
  return base && key !== null ? { ...base, keys: [...base.keys, key] } : null;
}
/* `(one) => …`: the name of what it is given, and what it gives back. */
export function oneByOne(expression: ts.Expression | undefined): { readonly name: string; readonly body: ts.Expression } | null {
  const node = expression && unwrap(expression);
  if (!node || !ts.isArrowFunction(node) || ts.isBlock(node.body)) return null;
  const [only, ...others] = node.parameters;
  return only && ts.isIdentifier(only.name) && others.every(({ name }) => ts.isIdentifier(name)) ? { name: only.name.text, body: unwrap(node.body) } : null;
}
/* What an object that is written out, or a class, has under a key. */
function partOf(node: ts.Node, key: string): ts.Expression | null {
  if (ts.isClassLike(node)) {
    const field = node.members.find(member => ts.isPropertyDeclaration(member) && nameOf(member.name) === key);
    return field && ts.isPropertyDeclaration(field) ? field.initializer ?? null : null;
  }
  const part = ts.isObjectLiteralExpression(node) ? node.properties.find(({ name }) => nameOf(name) === key) : undefined;
  if (part && ts.isShorthandPropertyAssignment(part)) return part.name;
  return part && ts.isPropertyAssignment(part) ? part.initializer : null;
}
/* What a function gives back, wherever it does. */
function returnsOf(by: ts.SignatureDeclaration): readonly ts.Expression[] {
  const body = 'body' in by ? by.body : undefined;
  if (!body || !ts.isBlock(body)) return body && ts.isExpression(body) ? [body] : [];
  const found: ts.Expression[] = [];
  const visit = (node: ts.Node): void => {
    if (ts.isReturnStatement(node) && node.expression) found.push(node.expression);
    if (!ts.isFunctionLike(node)) ts.forEachChild(node, visit);
  };
  visit(body);
  return found;
}

/* What is put into a collection, and in which file that stands. `isSeen`: whether nothing else is done with it. */
interface Filled { readonly puts: readonly (Put & { readonly module: Module })[]; readonly isSeen: boolean }
/* Something at the top of a file, and what of it is asked about: `node` is what the program gives it at first, null where that is not seen. */
interface Place { readonly module: Module; readonly owner: ts.Node; readonly path: readonly string[]; readonly node: ts.Expression | null }

/* What is known already of the things that were asked about, and what is being looked at: how deep each stands. */
interface Asked { readonly known: Map<ts.Node, Whose>; readonly going: Map<ts.Node, number> }
const askedOf = (): Readonly<Record<Of, Asked>> => ({ one: { known: new Map(), going: new Map() }, asked: { known: new Map(), going: new Map() }, all: { known: new Map(), going: new Map() } });

export class Lists {
  private readonly modules: Modules;
  private readonly tests: Tests;
  private readonly first = askedOf();
  private readonly later = askedOf();
  private readonly fixed = new Map<ts.Node, Fixed | null>();
  private readonly filled = new Map<ts.Node, Map<string, Filled>>();
  private readonly common = new Map<string, Filled>();
  private commonNames: readonly { readonly module: Module; readonly name: string }[] | null = null;
  /* Whether it is asked about something that is put into a list later. What a function is given by a caller that is not seen may be anything then; a list that it is given is taken for one of the program's. */
  private isPut = false;
  private depth = 0;
  /* The outermost thing that was asked about again while it was looked at, by its depth. */
  private outermost = Infinity;
  private left = MOST_STEPS;
  private looks = MOST_LOOKS;
  constructor(modules: Modules, tests: Tests) {
    this.modules = modules;
    this.tests = tests;
  }

  /* Whether a caller has no say in what a collection is asked for, as far as can be seen. */
  isOurs(expression: ts.Expression, module: Module): boolean { return this.during(false, () => this.whose(expression, module, 'asked')) !== 'sent'; }
  /*
   * A collection of the program's own texts and numbers; null for any other. Most of what is read by an index is none, `rows[0]`:
   * that is seen by what it is given at first, before all that is done with it is gone through. `isTest`: it is asked whether
   * something is in it, so that a field is looked for as well that is given its list later, `app.locals.names = ["a"]`.
   */
  fixedOf(expression: ts.Expression, module: Module, isTest: boolean): Fixed | null {
    const node = bare(expression);
    const before = this.fixed.get(node);
    if (before || (before === null && !isTest)) return before;
    const sample = this.sampleOf(node, module) ?? (isTest ? this.laterSampleOf(node, module) : null);
    const isFixed = sample !== null && this.during(false, () => this.whose(node, module, 'asked')) === 'fixed';
    const found = isFixed ? { ...sample, isPlain: this.during(false, () => this.whose(node, module, 'all')) === 'fixed' } : null;
    if (this.outermost === Infinity) this.fixed.set(node, found);
    return found;
  }
  private during<T>(isPut: boolean, ask: () => T): T {
    const before = this.isPut;
    this.isPut = isPut;
    try { return ask(); } finally { this.isPut = before; }
  }

  private whose(expression: ts.Expression, module: Module, of: Of): Whose {
    const node = bare(expression);
    const { known, going } = (this.isPut ? this.later : this.first)[of];
    const before = known.get(node);
    if (before) return before;
    /* What is made of itself says nothing against it. That holds while it is asked about, and is not kept for what stands within. */
    const at = going.get(node);
    if (at !== undefined) { this.outermost = Math.min(this.outermost, at); return 'fixed'; }
    this.left -= 1;
    if (this.depth >= DEEPEST || this.left < 0) return 'sent';
    const [depth, outer] = [this.depth, this.outermost];
    [this.depth, this.outermost] = [depth + 1, Infinity];
    going.set(node, depth);
    try {
      const found = this.look(node, module, of);
      if (this.outermost >= depth) { known.set(node, found); this.outermost = Infinity; }
      return found;
    } finally {
      going.delete(node);
      [this.depth, this.outermost] = [depth, Math.min(outer, this.outermost)];
    }
  }

  private look(node: ts.Expression, module: Module, of: Of): Whose {
    if (isWord(node)) return 'fixed';
    const again = (part: ts.Expression, as: Of = of): Whose => this.whose(part, module, as);
    const path = pathOf(node);
    if (path) {
      const found = this.named(path, module, of);
      return found === 'sent' ? this.tests.at(node, module) ?? found : found;
    }
    /* `LISTS[kind]`, `(await load()).names`. */
    if (isAccess(node)) return again(node.expression, 'all');
    if (ts.isConditionalExpression(node)) return worst([again(node.whenTrue), again(node.whenFalse)]);
    if (ts.isTemplateExpression(node)) return worst(node.templateSpans.map(span => again(span.expression, 'one')));
    if (ts.isSpreadElement(node)) return again(node.expression, of === 'one' ? 'all' : of);
    if (ts.isArrayLiteralExpression(node)) return worst(node.elements.map(part => again(part, ts.isSpreadElement(part) ? of : 'one')));
    if (ts.isObjectLiteralExpression(node)) return worst(node.properties.flatMap(part => this.ofPart(part, module, of)));
    if (ts.isNewExpression(node)) return this.made(node, module, of);
    if (ts.isCallExpression(node)) return this.given(node, module, of);
    if (!ts.isBinaryExpression(node)) return ts.isFunctionLike(node) || ts.isPrefixUnaryExpression(node) || ts.isPostfixUnaryExpression(node) || ts.isRegularExpressionLiteral(node) ? 'fixed' : 'ours';
    const { left, right, operatorToken: { kind } } = node;
    if (kind === ts.SyntaxKind.AmpersandAmpersandToken || kind === ts.SyntaxKind.CommaToken || kind === ts.SyntaxKind.EqualsToken) return again(right);
    /* What is compared is a truth, and what is counted a number. */
    return [ts.SyntaxKind.BarBarToken, ts.SyntaxKind.QuestionQuestionToken, ts.SyntaxKind.PlusToken].includes(kind) ? worst([again(left), again(right)]) : 'fixed';
  }
  /* A key of an object is what it is asked for; what stands under it is asked about besides, where all of it is. */
  private ofPart(part: ts.ObjectLiteralElementLike, module: Module, of: Of): readonly Whose[] {
    if (ts.isSpreadAssignment(part)) return [this.whose(part.expression, module, of === 'one' ? 'all' : of)];
    const key = part.name && ts.isComputedPropertyName(part.name) ? [this.whose(part.name.expression, module, 'one')] : [];
    if (of === 'asked') return key;
    if (ts.isShorthandPropertyAssignment(part)) return [...key, this.whose(part.name, module, 'one')];
    return ts.isPropertyAssignment(part) ? [...key, this.whose(part.initializer, module, 'one')] : key;
  }
  /* `new Set(names)`, `new Map([[key, value]])`; and one of a class, which holds what it is made of. */
  private made(node: ts.NewExpression, module: Module, of: Of): Whose {
    const given = node.arguments ?? [];
    const [first] = given;
    if (!ts.isIdentifier(node.expression) || !COLLECTIONS.has(node.expression.text)) return worst(['ours', ...given.map(part => this.whose(part, module, 'one'))]);
    const pairs = first && unwrap(first);
    if (node.expression.text !== 'Map' || of !== 'asked' || !pairs || !ts.isArrayLiteralExpression(pairs)) return worst(given.map(part => this.whose(part, module, of)));
    return worst(pairs.elements.map(pair => {
      const key = ts.isArrayLiteralExpression(pair) ? pair.elements[0] : undefined;
      return key ? this.whose(key, module, 'one') : this.whose(pair, module, 'asked');
    }));
  }
  /* What a call gives. */
  private given(node: ts.CallExpression, module: Module, of: Of): Whose {
    const called = unwrap(node.expression);
    const text = chainOf(called)?.text ?? '';
    const name = keyOf(called) ?? text;
    const on = isAccess(called) ? called.expression : null;
    const { arguments: args } = node;
    const [first] = args;
    if (COUNTS.test(text)) return 'fixed';
    if (MAKERS.has(name)) return 'ours';
    const from = on && pathOf(on);
    if (from && REQUEST_NAME.test(from.name) && READS.has(name) && !from.keys.some(key => PUT_THERE.has(key))) return 'sent';
    if (first && (text === 'Object.keys' || text === 'Object.values' || text === 'Object.entries')) return this.whose(first, module, text === 'Object.keys' ? 'asked' : 'all');
    const each = oneByOne(first);
    /* `asked.filter(name => KNOWN.includes(name))`: what is left is known, whatever was asked for. */
    const left = on && each && name === 'filter' ? this.tests.where(each.body, each.name, module) : null;
    if (left) return left;
    if (on && each && (name === 'map' || name === 'flatMap')) return this.whose(each.body, module, 'one');
    const all = (as: Of): Whose => worst([...on && !OF_THE_LANGUAGE.test(on.getText()) ? [this.whose(on, module, as)] : [], ...args.map(part => this.whose(part, module, as))]);
    if (HANDS_ON.test(name)) return all(of === 'asked' && name !== 'get' && name !== 'find' ? 'asked' : 'all');
    /* A function of the program's: what it gives back, of whatever it is given. */
    const own = functionOf(this.declaredBy(called, module)) ?? functionOf(this.modules.named(module, called)?.node);
    const place = this.modules.named(module, called);
    const returned = own ? returnsOf(own) : [];
    if (returned.length) return worst(returned.map(part => this.whose(part, own === functionOf(place?.node) && place ? place.module : module, of)));
    if (of === 'one' || TAKES_APART.test(name)) return worst(['ours', all('all')]);
    return args.some(part => isAllSent(part, READS_SENT.test(name))) ? 'sent' : 'ours';
  }
  private declaredBy(called: ts.Expression, module: Module): ts.Node | undefined {
    return ts.isIdentifier(called) ? declarationOf(called.text, module.declared, called) : undefined;
  }

  /* What a name stands for, or a field of it: what it is given at first, and what is put into it. */
  private named(path: Path, module: Module, of: Of): Whose {
    const first = this.atFirst(path, module, of);
    if (first === 'sent') return 'sent';
    const declared = this.meaningOf(path, module);
    const isOnce = !path.keys.length && declared !== undefined && ts.isVariableDeclaration(declared) && Boolean(ts.getCombinedNodeFlags(declared) & ts.NodeFlags.Const);
    if (of === 'one' && isOnce) return first;
    const place = this.placeOf(path, module);
    const given = place ? place.node : this.givenTo(declared, path.keys);
    const { puts, isSeen: isAll } = this.filledBy(path, module, place, given);
    /* Of what is written out all has to be seen; of what `load()` gives, only what is seen to change it counts. */
    if (this.looks < 0 || (!isAll && given && isWritten(bare(given)))) return 'sent';
    const asked = puts.filter(({ isAsked }) => isAsked || of !== 'asked');
    /* A field that the program gives a list is that list, whatever else it knows of the object. */
    const isGivenAnew = path.keys.length > 0 && !given && first === 'ours' && puts.some(({ isAnew }) => isAnew);
    return worst([isGivenAnew ? 'fixed' : first, ...this.during(true, () => asked.map(({ what, isMany, module: at }) => this.whose(what, at, isMany ? of : 'one')))]);
  }
  /* `config.names`, of `names` in `const { names } = config` and of `known` in `const known = config.names`. */
  private meant(path: Path, module: Module, depth = 0): Path {
    const declared = this.meaningOf(path, module);
    const isPart = declared !== undefined && ts.isBindingElement(declared) && !declared.initializer && !declared.dotDotDotToken && ts.isObjectBindingPattern(declared.parent);
    const key = isPart ? nameOf(declared.propertyName ?? declared.name) : null;
    const from = isPart ? declared.parent.parent : declared;
    const given = from && ts.isVariableDeclaration(from) && (key !== null || !isPart) && from.initializer ? pathOf(from.initializer) : null;
    return given && depth < DEEPEST ? this.meant({ ...given, keys: [...given.keys, ...key === null ? [] : [key], ...path.keys] }, module, depth + 1) : path;
  }
  /* What declares a name where it stands. */
  private meaningOf({ root, name }: Path, module: Module): ts.Node | undefined { return name === SELF ? undefined : declarationOf(name, module.declared, root); }
  private givenTo(declared: ts.Node | undefined, keys: readonly string[]): ts.Expression | null {
    const given = declared && ts.isVariableDeclaration(declared) && ts.isIdentifier(declared.name) ? declared.initializer : undefined;
    return given ? keys.reduce<ts.Expression | null>((node, key) => node && partOf(bare(node), key), given) : null;
  }
  private atFirst(path: Path, module: Module, of: Of): Whose {
    const { root, name, keys } = path;
    if (REQUEST_NAME.test(name)) {
      if (keys.some(key => SENT.has(key))) return 'sent';
      return of === 'one' && !keys.some(key => PUT_THERE.has(key)) ? 'sent' : 'ours';
    }
    const place = this.placeOf(path, module);
    if (place) return place.node ? this.whose(place.node, place.module, of) : this.whoseIs(place.owner, place.module);
    if (name !== SELF) return this.declaredAs(this.meaningOf(path, module), keys, module, of);
    const [key, ...rest] = keys;
    const given = key === undefined ? null : fieldOf(root, key);
    return given ? this.under(given, rest, module, of) : 'ours';
  }
  /* What is not written out, by what it is: a function, a class, or what a function gives. */
  private whoseIs(node: ts.Node, module: Module): Whose { return ts.isExpression(node) && !ts.isObjectLiteralExpression(node) ? this.whose(node, module, 'all') : 'ours'; }
  /* What a declaration gives a name, or a field of it. */
  private declaredAs(node: ts.Node | undefined, keys: readonly string[], module: Module, of: Of): Whose {
    if (!node) return 'ours';
    if (ts.isParameter(node)) return this.handed(node, keys, module, of);
    if (ts.isBindingElement(node)) {
      const pattern = node.parent;
      const key = ts.isArrayBindingPattern(pattern) || node.dotDotDotToken ? null : nameOf(node.propertyName ?? node.name);
      const defaults = node.initializer ? [this.under(node.initializer, keys, module, of)] : [];
      /* `const [first] = names`: one of them, whichever. */
      return worst([...defaults, this.declaredAs(pattern.parent, key === null ? [] : [key, ...keys], module, key === null ? 'all' : of)]);
    }
    if (!ts.isVariableDeclaration(node)) return 'ours';
    if (node.initializer) return this.under(node.initializer, keys, module, of);
    if (ts.isCatchClause(node.parent)) return 'sent';
    const loop = node.parent.parent;
    return ts.isForOfStatement(loop) || ts.isForInStatement(loop) ? this.whose(loop.expression, module, 'all') : 'fixed';
  }
  /* What stands under some keys of what an expression gives. */
  private under(expression: ts.Expression, keys: readonly string[], module: Module, of: Of): Whose {
    const node = bare(expression);
    const [key, ...rest] = keys;
    if (key === undefined) return this.whose(node, module, of);
    const path = pathOf(node);
    if (path) return this.named({ ...path, keys: [...path.keys, ...keys] }, module, of);
    const part = partOf(node, key);
    return part ? this.under(part, rest, module, of) : this.whose(node, module, 'all');
  }
  /* What a function is given as a parameter: each thing of a list, or what each of its calls says. Whoever else calls it may give it anything. */
  private handed(parameter: ts.ParameterDeclaration, keys: readonly string[], module: Module, of: Of): Whose {
    const by = parameter.parent;
    const index = by.parameters.indexOf(parameter);
    const call = ts.isCallExpression(by.parent) && by.parent.expression !== by ? by.parent : null;
    const unseen = this.isPut ? 'sent' : 'ours';
    if (call) {
      const called = unwrap(call.expression);
      const name = keyOf(called) ?? '';
      if (isAccess(called) && EACH.has(name)) return this.whose(called.expression, module, 'all');
      return LOOKS_UP.test(name) && !by.parameters.some(one => REQUEST_NAME.test(nameOf(one.name) ?? '')) ? 'ours' : unseen;
    }
    const calls = this.callsOf(by, module);
    if (!calls?.length || calls.length > MOST_CALLS) return unseen;
    const defaults = parameter.initializer ? [this.under(parameter.initializer, keys, module, of)] : [];
    return worst([...defaults, ...calls.map(({ node: { arguments: args }, module: at }) => {
      const given = args[index];
      if (parameter.dotDotDotToken || args.slice(0, index + 1).some(ts.isSpreadElement)) return 'sent';
      return given ? this.under(given, keys, at, of) : 'fixed';
    })]);
  }
  /* Each call of a function in these files; null where not every one of them is seen. */
  private callsOf(by: ts.SignatureDeclaration, module: Module): readonly { readonly node: ts.CallExpression; readonly module: Module }[] | null {
    const name = ts.isFunctionDeclaration(by) ? by.name : ts.isVariableDeclaration(by.parent) && ts.isIdentifier(by.parent.name) ? by.parent.name : undefined;
    const known = this.modules.handles(by);
    if (known.length ? this.modules.isTakenBeyond(module) : !name) return null;
    const handles: readonly Handle[] = known.length || !name ? known : [{ module, name: name.text, where: name, path: [] }];
    const calls = handles.map(handle => callsBy(handle.module, handle)?.map(node => ({ node, module: handle.module })) ?? null);
    return calls.every(found => found !== null) ? calls.flat() : null;
  }

  /* What a path leads to from the top of a file, `config.names`, in whichever file that is written out. */
  private placeOf(path: Path, module: Module): Place | null {
    const { name, keys } = path;
    const declared = this.meaningOf(path, module);
    if (name === SELF || (declared && !isAtTop(declared))) return null;
    const [key, ...others] = keys;
    const whole = key === undefined ? null : this.modules.exportOf(module, name, key);
    const from = whole ?? this.modules.top(module, name);
    if (!from) return null;
    const step = (place: Place, one: string): Place => {
      const part = place.node && partOf(place.node, one);
      const own = part && unwrap(part);
      const meant = own && ts.isIdentifier(own) ? this.modules.top(place.module, own.text) : null;
      if (meant) return { module: meant.module, owner: meant.node, path: [], node: ts.isExpression(meant.node) ? unwrap(meant.node) : null };
      return { ...place, path: [...place.path, one], node: own ?? null };
    };
    const { node } = from;
    const start: Place = { module: from.module, owner: node, path: [], node: ts.isExpression(node) || ts.isClassLike(node) ? (node as ts.Expression) : null };
    const end = (whole ? others : keys).reduce(step, start);
    return { ...end, node: end.node && !ts.isClassDeclaration(end.node) ? end.node : null };
  }
  /* The names under which a field is known in the whole program: `app.locals.names` and `req.app.locals.names`, `req.session.names`, `globalThis.names`. */
  private shared({ name, keys }: Path): readonly { readonly is: RegExp; readonly keys: readonly string[] }[] {
    const at = keys.indexOf('locals');
    const isApp = (APP.test(name) && at === 0) || (at > 0 && keys[at - 1] === 'app');
    if (isApp) return [{ is: APP, keys: keys.slice(at) }, ...[REQUEST_NAME, ANSWER].map(is => ({ is, keys: ['app', ...keys.slice(at)] }))];
    return [REQUEST_NAME, ANSWER, GLOBAL].filter(is => is.test(name) && keys.length).map(is => ({ is, keys }));
  }
  /* All that is put into a collection, by whichever name. */
  private filledBy(path: Path, module: Module, place: Place | null, given: ts.Expression | null): Filled {
    const { name, keys } = path;
    const shared = place ? [] : this.shared(path);
    const declared = this.meaningOf(path, module);
    /* What a program has in common is asked about once for all of its files. */
    const owner = place?.owner ?? (shared.length ? null : declared ?? module.source);
    const key = place ? place.path.join(' ') : [...shared.length ? [] : [name], ...shared[0]?.keys ?? keys].join(' ');
    const known = (owner ? this.filled.get(owner) : this.common) ?? new Map<string, Filled>();
    if (owner) this.filled.set(owner, known);
    const before = known.get(key);
    if (before) return before;
    const handles = (): readonly Handle[] => {
      if (place) return this.modules.handles(place.owner).map(one => ({ ...one, path: [...one.path, ...place.path] }));
      if (!shared.length) return [{ module, name, where: declared, path: keys }];
      this.commonNames ??= this.modules.all.flatMap(one => namesIn(one).filter(used => COMMON.some(is => is.test(used))).map(used => ({ module: one, name: used })));
      return this.commonNames.flatMap(one => shared.filter(({ is }) => is.test(one.name)).map(({ keys: under }) => ({ ...one, path: under })));
    };
    const isHidden = place ? this.modules.isOpen(place.owner) : shared.some(({ keys: under }) => this.isSaidBeyond(under));
    const found = this.fill(handles(), kindOf(given), holdsMore(given), !isHidden);
    known.set(key, found);
    return found;
  }
  /* Whether a file that is not here may put something into a field that the whole program has: `req.app.locals.names.push(x)`. */
  private isSaidBeyond(keys: readonly string[]): boolean {
    const last = keys.at(-1) ?? '';
    const said = new RegExp(String.raw`\b${last.replace(/\$/g, '\\$&')}\s*(?:=(?!=)|\[|\??\.\s*(?:add|push|set|splice|unshift)\b)`);
    return this.modules.others.some(({ text }) => text.includes(last) && said.test(text));
  }
  private fill(from: readonly Handle[], kind: Kind, isDeep: boolean, isAll: boolean): Filled {
    const puts: (Put & { module: Module })[] = [];
    let isEach = isAll;
    const seen = new Set<string | ts.Node>();
    const note = (module: Module, ask: (notes: Notes) => boolean): void => {
      const notes: Notes = { puts: [], passed: [], returned: [], looks: 0 };
      if (this.looks < 0 || !ask(notes)) isEach = false;
      this.looks -= LOOKS_A_NAME + notes.looks;
      puts.push(...notes.puts.map(one => ({ ...one, module })));
      notes.passed.forEach(({ called, index, ...at }) => { follow(module, called, index, at); });
      /* What a function gives back is asked of those that call it in other files. */
      notes.returned.filter(({ by }) => !seen.has(by)).forEach(({ by, ...at }) => {
        seen.add(by);
        this.modules.handles(by).filter(one => one.module !== module).forEach(one => { note(one.module, more => isSeen(one.module, { ...at, name: one.name, where: one.where, path: [...one.path, ...at.path] }, kind, more)); });
      });
    };
    const follow = (module: Module, called: ts.Expression, index: number, at: At): void => {
      const place = this.modules.named(module, called);
      const by = place ? functionOf(place.node) : undefined;
      const parameter = by?.parameters[index];
      if (!place || !by || parameter?.dotDotDotToken) isEach = false;
      else if (parameter && !seen.has(parameter)) { seen.add(parameter); note(place.module, more => isSeenIn(place.module, parameter.name, by, at, kind, more)); }
    };
    from.forEach(({ module, name, where, path }) => { note(module, more => isSeen(module, { name, where, path, isDeep }, kind, more)); });
    return { puts, isSeen: isEach };
  }

  /* One of the keys of what a collection is given at first, as it is written; null where that is no collection that is written out. Each is looked for once, and one that is made of itself has none. */
  private readonly samples = new Map<ts.Node, Sample | null>();
  private sampleOf(expression: ts.Expression, module: Module): Sample | null {
    const node = bare(expression);
    const before = this.samples.get(node);
    if (before !== undefined) return before;
    this.samples.set(node, null);
    const found = this.sampleIn(node, module);
    this.samples.set(node, found);
    return found;
  }
  private sampleIn(node: ts.Expression, module: Module): Sample | null {
    const again = (part: ts.Expression | undefined, at = module): Sample | null => (part ? this.sampleOf(part, at) : null);
    const list = (key: string): Sample => ({ kind: 'list', key });
    if (ts.isSpreadElement(node)) return again(node.expression);
    if (ts.isArrayLiteralExpression(node)) {
      const word = node.elements.find(isLiteral);
      const spread = node.elements.find(ts.isSpreadElement);
      if (word || !spread) return node.elements.length ? list(word?.getText() ?? '\'a\'') : null;
      const from = again(spread);
      return from && list(from.key);
    }
    if (ts.isObjectLiteralExpression(node)) {
      const named = node.properties.find(part => nameOf(part.name) !== null);
      const spread = node.properties.find(ts.isSpreadAssignment);
      return named ? { kind: 'record', key: JSON.stringify(nameOf(named.name)) } : again(spread?.expression);
    }
    if (ts.isNewExpression(node) && ts.isIdentifier(node.expression) && node.arguments?.[0]) {
      const [given] = node.arguments;
      const pairs = unwrap(given);
      if (node.expression.text === 'Set' || node.expression.text === 'Array') { const from = again(given); return from && list(from.key); }
      const key = ts.isArrayLiteralExpression(pairs) ? pairs.elements.flatMap(pair => (ts.isArrayLiteralExpression(pair) && pair.elements[0] ? [pair.elements[0]] : [])).find(isLiteral) : undefined;
      return node.expression.text === 'Map' && key ? { kind: 'map', key: key.getText() } : null;
    }
    if (ts.isConditionalExpression(node)) return again(node.whenTrue);
    if (ts.isBinaryExpression(node)) return again(node.left) ?? again(node.right);
    if (ts.isCallExpression(node)) {
      const called = unwrap(node.expression);
      const name = keyOf(called) ?? '';
      if (!isAccess(called) || !HANDS_ON.test(name)) return null;
      /* `"a,b".split(",")`, `asked.filter(name => KNOWN.includes(name))`, `Object.keys(MAP)`, `Object.freeze(["a"])`. */
      if (isLiteral(called.expression) || (name === 'filter' && oneByOne(node.arguments[0]))) return list('\'a\'');
      const from = OF_THE_LANGUAGE.test(called.expression.getText()) ? again(node.arguments[0]) : again(called.expression);
      return from && (name === 'freeze' || name === 'assign' || name === 'fromEntries' ? from : list(from.key));
    }
    const named = pathOf(node);
    if (!named) return null;
    const path = this.meant(named, module);
    const place = this.placeOf(path, module);
    return again((place ? place.node : this.givenTo(this.meaningOf(path, module), path.keys)) ?? undefined, place?.module);
  }
  /* The same of a field that is given its list later, and of one that is empty at first. */
  private laterSampleOf(node: ts.Expression, module: Module): Sample | null {
    const named = pathOf(node);
    if (!named) return null;
    const path = this.meant(named, module);
    const place = this.placeOf(path, module);
    const { puts } = this.filledBy(path, module, place, place ? place.node : this.givenTo(this.meaningOf(path, module), path.keys));
    const put = puts.find(({ isAsked, isAnew }) => isAsked && isAnew) ?? puts.find(({ isAsked }) => isAsked);
    if (!put) return null;
    return put.isMany ? this.sampleOf(put.what, put.module) : { kind: 'list', key: isLiteral(put.what) ? put.what.getText() : '\'a\'' };
  }
}

/* Whether an expression is all that was sent, `req.body`, or the request that a function reads it out of. */
function isAllSent(expression: ts.Expression, isRead: boolean): boolean {
  const chain = chainOf(expression);
  if (!chain || !REQUEST_NAME.test(chain.root)) return false;
  const last = chain.keys.at(-1);
  return last === undefined ? isRead : SENT.has(last);
}
/* What the class around `this` gives a field where it declares it. */
function fieldOf(node: ts.Node, key: string): ts.Expression | null {
  if (ts.isClassLike(node)) return partOf(node, key);
  return node.parent ? fieldOf(node.parent, key) : null;
}
/* Whether a collection stands there written out: `["a"]`, `{ a: 1 }`, `new Set(names)`. */
const isWritten = (node: ts.Node): boolean => ts.isArrayLiteralExpression(node) || ts.isObjectLiteralExpression(node) || ts.isNewExpression(node);
